//! QA of VEZHA-240: the cases the first tests of `tunnel_closed_tests` leave out (every kind of
//! session through a replacement, a session stopped before the stream ends, the hub path next to the
//! relayed one, a wedged or a failing NATS, locks, an idle live terminal). A child module of
//! `tunnel_closed_tests`: it uses that module's rig.

use super::*;

/// A NATS client that is never connected and holds four commands at most: after four publishes the
/// fifth waits for room that never comes (a wedged connection with a full client buffer).
async fn wedged_client() -> async_nats::Client {
    async_nats::ConnectOptions::new()
        .retry_on_initial_connect()
        .client_capacity(4)
        .connect("nats://127.0.0.1:1")
        .await
        .expect("a client that retries in the background")
}

/// A NATS client whose connection is gone for good: every publish fails.
async fn failing_client(stub: &NatsStub) -> async_nats::Client {
    let client = async_nats::connect(stub.url()).await.expect("connect");
    client.drain().await.expect("drain");
    let deadline = Instant::now() + Duration::from_secs(5);
    while client
        .publish("vezha.qa.probe", Vec::new().into())
        .await
        .is_ok()
    {
        assert!(
            Instant::now() < deadline,
            "the drained client still takes publishes"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    client
}

#[tokio::test]
async fn a_replaced_stream_closes_every_kind_of_session_and_a_reused_id_is_the_new_streams() {
    let rig = rig().await;
    let old = rig.connect().await;
    let (term, vnc, exec) = (session(), session(), session());
    rig.ask(&old, &term, "start-terminal").await;
    rig.ask(&old, &vnc, "start-vnc").await;
    rig.ask(&old, &exec, "start-docker-exec").await;
    let newer = rig.connect_as(old.id).await;
    let closed = rig.wait_closed(3).await;
    let mut expected = vec![
        closed_subject(&term, old.id),
        closed_subject(&vnc, old.id),
        closed_subject(&exec, old.id),
    ];
    expected.sort();
    assert_eq!(subjects(&closed), expected);
    assert_eq!(rig.hub.nats_session_count().await, 0);

    // the browser node of `term` starts it again (the same id) on the new stream: it is the new
    // stream's session, so the late end of the old stream (twice) must not close it
    rig.ask(&newer, &term, "start-terminal").await;
    assert!(!rig.end(&old).await);
    assert!(!rig.end(&old).await);
    assert_eq!(rig.closed().await.len(), 3, "nothing was published again");
    assert_eq!(rig.hub.nats_session_count().await, 1);
    rig.end(&newer).await;
    let closed = rig.wait_closed(4).await;
    assert_eq!(
        closed
            .iter()
            .filter(|p| p.subject == closed_subject(&term, old.id))
            .count(),
        2,
        "the reused id is closed once per stream that ran it"
    );
}

#[tokio::test]
async fn a_session_stopped_before_the_stream_ends_gets_no_closed_message() {
    let rig = rig().await;
    let a = rig.connect().await;
    let (t, v, e, live) = (session(), session(), session(), session());
    for (id, start) in [
        (&t, "start-terminal"),
        (&v, "start-vnc"),
        (&e, "start-docker-exec"),
        (&live, "start-terminal"),
    ] {
        rig.ask(&a, id, start).await;
    }
    rig.ask(&a, &t, "stop-terminal").await;
    rig.ask(&a, &v, "stop-vnc").await;
    rig.ask(&a, &e, "stop-docker-exec").await;
    assert_eq!(rig.hub.nats_session_count().await, 1);
    rig.end(&a).await;
    let closed = rig.wait_closed(1).await;
    assert_eq!(subjects(&closed), vec![closed_subject(&live, a.id)]);
    // a second end of the same stream has nothing left to tell
    assert!(!rig.end(&a).await);
    assert_eq!(rig.closed().await.len(), 1);
    assert_eq!(rig.hub.tunnel_relay_stats().closed_published, 1);
}

#[tokio::test]
async fn the_hub_path_and_the_relayed_path_of_one_stream_end_each_in_its_own_way() {
    let rig = rig().await;
    let a = rig.connect().await;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
    let hub_session = session();
    let guard = rig
        .hub
        .register_tunnel_with_stop(a.id, hub_session.clone(), tx, Some(9))
        .await;
    let relayed = session();
    rig.ask(&a, &relayed, "start-terminal").await;
    // a replacement: the hub path's tunnel is closed (its channel ends), the relayed session is
    // told over NATS, and nothing is published for the hub path's session
    let _newer = rig.connect_as(a.id).await;
    assert!(guard.agent_stream_ended());
    assert!(rx.recv().await.is_none(), "the hub path's channel ended");
    let closed = rig.wait_closed(1).await;
    assert_eq!(subjects(&closed), vec![closed_subject(&relayed, a.id)]);
    assert!(
        !subjects(&closed).iter().any(|s| s.contains(&hub_session)),
        "no closed message for a hub path session"
    );
}

#[tokio::test]
async fn a_wedged_nats_connection_does_not_delay_the_cleanup_and_the_batch_is_bounded() {
    // The batch of `closed` messages is published by a detached task: the cleanup of the stream
    // does not wait on NATS at all (VEZHA-240 TL; QA found it waited up to 2 s inline), and the
    // task itself gives up within its bound.
    let mut rig = rig().await;
    rig.nats = Some(crate::nats_stub::bus_of(&wedged_client().await));
    let a = rig.connect().await;
    for _ in 0..NATS_SESSIONS_PER_SERVER_MAX {
        rig.ask(&a, &session(), "start-terminal").await;
    }
    assert_eq!(
        rig.hub.nats_session_count().await,
        NATS_SESSIONS_PER_SERVER_MAX
    );
    let started = Instant::now();
    let ended = rig.end(&a).await;
    let took = started.elapsed();
    assert!(ended, "the stream owned the registration");
    assert!(
        took < TUNNEL_CLOSED_PUBLISH_BOUND / 2,
        "the cleanup waited for the wedged NATS ({took:?})"
    );
    // everything else of the cleanup happened at once, the batch is still stuck on NATS
    assert_eq!(rig.hub.nats_session_count().await, 0);
    assert!(!rig.hub.is_online(a.id).await);
    assert_eq!(rig.hub.stream_cleanups(), 1);
    assert_eq!(
        rig.hub.closed_batches_in_flight(),
        1,
        "the batch waits for the wedged connection: the test proves nothing otherwise"
    );
    // the task gives the batch up within its bound
    tokio::time::timeout(
        TUNNEL_CLOSED_PUBLISH_BOUND + Duration::from_secs(3),
        rig.settle(),
    )
    .await
    .expect("the detached publish is bounded");
    assert!(
        started.elapsed() >= TUNNEL_CLOSED_PUBLISH_BOUND - Duration::from_millis(200),
        "the publish was not wedged ({:?})",
        started.elapsed()
    );
    // best effort: part of the batch went out (the client's buffer), the rest is given up
    let published = rig.hub.tunnel_relay_stats().closed_published;
    assert!(
        published < NATS_SESSIONS_PER_SERVER_MAX as u64,
        "{published} of {NATS_SESSIONS_PER_SERVER_MAX}"
    );
}

#[tokio::test]
async fn a_registration_replacing_a_stream_does_not_wait_for_a_wedged_nats() {
    // (and so the agent's Welcome, which is sent once the stream is registered, is not delayed)
    let mut rig = rig().await;
    rig.nats = Some(crate::nats_stub::bus_of(&wedged_client().await));
    let old = rig.connect().await;
    for _ in 0..40 {
        rig.ask(&old, &session(), "start-terminal").await;
    }
    let (tx, _commands) = mpsc::channel(8);
    let started = Instant::now();
    let registration = rig.hub.register_relaying(old.id, tx, &rig.nats).await;
    assert!(
        started.elapsed() < TUNNEL_CLOSED_PUBLISH_BOUND / 2,
        "a registration waited for the wedged NATS ({:?})",
        started.elapsed()
    );
    assert!(registration.generation > old.generation);
    assert_eq!(
        rig.hub.current_generation(old.id).await,
        Some(registration.generation)
    );
    assert_eq!(rig.hub.nats_session_count().await, 0);
    assert_eq!(rig.hub.closed_batches_in_flight(), 1, "the batch is stuck");
    tokio::time::timeout(
        TUNNEL_CLOSED_PUBLISH_BOUND + Duration::from_secs(3),
        rig.settle(),
    )
    .await
    .expect("the detached publish is bounded");
}

#[tokio::test]
async fn while_the_closed_messages_wait_for_nats_no_hub_lock_is_held() {
    // the publish of one server's batch is stuck (a wedged NATS): the hub keeps serving everything
    // else (the batch task holds no registry, it was handed the session ids)
    let mut rig = rig().await;
    rig.nats = Some(crate::nats_stub::bus_of(&wedged_client().await));
    let (a, other) = (rig.connect().await, rig.connect().await);
    for _ in 0..40 {
        rig.ask(&a, &session(), "start-terminal").await;
    }
    // the sweep ran (A's sessions are forgotten) and the batch is stuck on the wedged connection
    assert!(rig.end(&a).await);
    assert_eq!(rig.hub.nats_session_count().await, 0);
    assert_eq!(rig.hub.closed_batches_in_flight(), 1, "the batch is stuck");
    tokio::time::timeout(Duration::from_millis(500), async {
        let (tx, _rx) = mpsc::channel::<Vec<u8>>(8);
        let _guard = rig
            .hub
            .register_tunnel_with_stop(other.id, session(), tx, Some(9))
            .await;
        rig.ask(&other, &session(), "start-terminal").await;
        assert_eq!(rig.hub.nats_session_count().await, 1);
        assert!(rig.hub.is_online(other.id).await);
        let (tx, _commands) = mpsc::channel(8);
        rig.hub.register_relaying(Uuid::new_v4(), tx, &None).await;
    })
    .await
    .expect("the registries were locked while the closed messages waited for NATS");
    assert_eq!(rig.hub.closed_batches_in_flight(), 1, "(still waiting)");
    tokio::time::timeout(
        TUNNEL_CLOSED_PUBLISH_BOUND + Duration::from_secs(3),
        rig.settle(),
    )
    .await
    .expect("the batch is bounded");
}

#[tokio::test]
async fn a_failing_publish_gives_up_the_batch_and_the_cleanup_still_completes() {
    let mut rig = rig().await;
    rig.nats = Some(crate::nats_stub::bus_of(&failing_client(&rig.stub).await));
    let (a, b) = (rig.connect().await, rig.connect().await);
    let b_session = session();
    rig.ask(&b, &b_session, "start-terminal").await;
    for _ in 0..5 {
        rig.ask(&a, &session(), "start-terminal").await;
    }
    let started = Instant::now();
    assert!(rig.end(&a).await);
    assert!(
        started.elapsed() < TUNNEL_CLOSED_PUBLISH_BOUND,
        "a failed publish is not a wait"
    );
    rig.settle().await;
    assert_eq!(rig.hub.tunnel_relay_stats().closed_published, 0);
    assert_eq!(rig.hub.nats_session_count().await, 1, "only B's is left");
    assert!(!rig.hub.is_online(a.id).await);
    assert_eq!(rig.hub.stream_cleanups(), 1);
    // a replacement with a failing publish registers the newer stream all the same
    let (tx, _commands) = mpsc::channel(8);
    let newer = rig.hub.register_relaying(b.id, tx, &rig.nats).await;
    assert_eq!(
        rig.hub.current_generation(b.id).await,
        Some(newer.generation)
    );
    assert_eq!(
        rig.hub.nats_session_count().await,
        0,
        "B's old session was swept"
    );
}

#[tokio::test]
async fn an_idle_live_terminal_is_not_closed_across_three_heartbeats() {
    // the agent's heartbeat is a zero-length terminal frame about every 6 s: three of them, with
    // another agent reconnecting meanwhile, close nothing and are relayed as they are
    let rig = rig().await;
    let (live, visitor) = (rig.connect().await, rig.connect().await);
    let s = session();
    rig.ask(&live, &s, "start-terminal").await;
    for beat in 0..3 {
        rig.frame(&live, &s, b"").await;
        let v = rig.connect_as(visitor.id).await;
        rig.end(&v).await;
        assert!(
            rig.closed().await.is_empty(),
            "heartbeat {beat}: a closed message was published"
        );
    }
    assert_eq!(rig.hub.nats_session_count().await, 1);
    let beats = rig.stub.published_on(&format!("vezha.tunnel-out.{s}."));
    assert_eq!(beats.len(), 3);
    assert!(beats.iter().all(|p| p.payload.is_empty()));
    assert_eq!(rig.hub.tunnel_relay_stats().closed_published, 0);
}

#[tokio::test]
async fn closed_is_consumed_whatever_its_body_and_only_the_exact_kind_closes() {
    let hub = AgentHub::new();
    let (s, mine) = (session(), Uuid::new_v4());
    for len in [0usize, 1, 4096] {
        assert_eq!(
            hub.classify_tunnel_out(&closed_subject(&s, mine), &s, mine, len),
            TunnelOutVerdict::Closed
        );
    }
    // a kind that merely resembles the word is a frame, not a close
    for kind in ["closed-ish", "CLOSED", "closedx", "xclosed"] {
        let subject = format!("vezha.tunnel-out.{s}.{kind}.{mine}");
        assert_eq!(
            classify(&hub, &subject, &s, mine),
            TunnelOutVerdict::Payload,
            "{kind}"
        );
    }
}
