//! QA of VEZHA-171: the NATS publishes of an agent's inbound loop are bounded.
//!
//! `handle_agent_message` awaits `nats.publish` for the telemetry it accepted and for the tunnel
//! frames of a NATS-relayed session. The client's command queue holds 2048 messages, so a
//! connection that is wedged or down for long fills it and the next publish waits for room that
//! never comes: that agent's whole loop (telemetry, command results, the cleanup at the end of its
//! stream) would wait with it, and so would every other agent's, since the client is shared. The
//! wait is bounded now (`AgentHub::publish_to_nats_bounded`): the message is dropped, counted,
//! logged once, and the publishes of the loops pause for a few bounds.
//!
//! A child module of `tunnel_closed_tests`: it uses that module's rig. The wedged client is the one
//! of the QA of VEZHA-240 (never connected, four commands of room: the fifth publish waits).

use super::*;

/// A NATS client that is never connected and holds four commands at most.
async fn wedged_client() -> async_nats::Client {
    async_nats::ConnectOptions::new()
        .retry_on_initial_connect()
        .client_capacity(4)
        .connect("nats://127.0.0.1:1")
        .await
        .expect("a client that retries in the background")
}

/// The wedged client's room for commands.
const ROOM: usize = 4;

/// The bound the tests give the hub, real time.
const BOUND: Duration = Duration::from_millis(300);

/// The longest a call that should not wait for the bound may take (the bound is 300 ms).
const PROMPT: Duration = Duration::from_millis(150);

async fn wedged_rig() -> (Rig, Agent, String) {
    let mut rig = rig().await;
    rig.nats = Some(wedged_client().await);
    rig.hub.set_nats_publish_bound(BOUND);
    let agent = rig.connect().await;
    let session = session();
    rig.ask(&agent, &session, "start-terminal").await;
    assert_eq!(rig.hub.nats_session_count().await, 1);
    (rig, agent, session)
}

/// One telemetry sample of `from`, as its stream handler receives it.
async fn telemetry(rig: &Rig, from: &Agent, seq: u64) {
    handle_agent_message(
        &rig.hub,
        from.id,
        from.generation,
        grpc::AgentToServer {
            payload: Some(grpc::agent_to_server::Payload::Telemetry(
                grpc::TelemetrySample {
                    server_id: from.id.to_string(),
                    seq,
                    ..Default::default()
                },
            )),
        },
        &None,
        &rig.nats,
    )
    .await;
}

/// Runs `call` under a hard cap, so that a publish that is not bounded fails the test instead of
/// hanging it.
async fn capped<T>(what: &str, call: impl Future<Output = T>) -> (T, Duration) {
    let started = Instant::now();
    let out = tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .unwrap_or_else(|_| {
            panic!("{what}: still waiting after 10 s: the NATS publish is not bounded")
        });
    (out, started.elapsed())
}

#[tokio::test]
async fn a_wedged_nats_holds_the_agent_loop_for_one_bound_and_then_for_none() {
    let (rig, agent, session) = wedged_rig().await;
    // the client takes four frames, the fifth waits for room that never comes
    for n in 0..ROOM as u8 {
        let ((), took) = capped(
            "a frame the client has room for",
            rig.frame(&agent, &session, &[n]),
        )
        .await;
        assert!(took < PROMPT, "a frame with room took {took:?}");
    }
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(stats.published, ROOM as u64);
    assert_eq!(stats.nats_publish_dropped, 0);

    let ((), took) = capped(
        "the first frame without room",
        rig.frame(&agent, &session, b"x"),
    )
    .await;
    assert!(
        took >= BOUND - Duration::from_millis(30),
        "the publish was not wedged: {took:?}"
    );
    assert!(
        took < BOUND + Duration::from_secs(2),
        "the wait is the bound: {took:?}"
    );
    assert_eq!(rig.hub.tunnel_relay_stats().nats_publish_dropped, 1);

    // the loops pause: a flood of frames costs nothing, each one is dropped and counted
    let ((), took) = capped("a flood while paused", async {
        for _ in 0..200 {
            rig.frame(&agent, &session, b"y").await;
        }
    })
    .await;
    assert!(took < BOUND, "200 frames while paused took {took:?}");
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(stats.nats_publish_dropped, 201);
    assert_eq!(stats.published, ROOM as u64, "nothing more went out");

    // and the telemetry of the same agent is stored at once, with no wait for NATS
    let ((), took) = capped("telemetry while paused", telemetry(&rig, &agent, 77)).await;
    assert!(
        took < PROMPT,
        "telemetry took {took:?} while the publishes were paused"
    );
    assert_eq!(
        rig.hub.latest_telemetry(agent.id).await.map(|s| s.seq),
        Some(77)
    );

    // after the pause one publish tries again: still wedged, one more bound, one more pause
    tokio::time::sleep(BOUND * 4 + Duration::from_millis(100)).await;
    let ((), took) = capped(
        "the probe after the pause",
        rig.frame(&agent, &session, b"z"),
    )
    .await;
    assert!(
        took >= BOUND - Duration::from_millis(30),
        "the probe did not wait: {took:?}"
    );
    assert_eq!(rig.hub.tunnel_relay_stats().nats_publish_dropped, 203);
    let ((), took) = capped("paused again", rig.frame(&agent, &session, b"z")).await;
    assert!(took < PROMPT, "{took:?}");
}

#[tokio::test]
async fn a_wedged_nats_costs_an_agent_with_a_telemetry_and_a_frame_stream_one_bound_in_all() {
    // the real shape of an agent: telemetry and terminal frames mixed; the first publish that
    // finds no room (whichever kind) pays the bound, everything after is dropped without a wait
    let (rig, agent, session) = wedged_rig().await;
    let ((), took) = capped("a mixed run", async {
        for n in 0..40u64 {
            if n % 2 == 0 {
                telemetry(&rig, &agent, n + 1).await;
            } else {
                rig.frame(&agent, &session, &[n as u8]).await;
            }
        }
    })
    .await;
    assert!(
        took < BOUND + Duration::from_secs(1),
        "40 messages with a wedged NATS took {took:?}: more than one bound"
    );
    // every sample was stored whatever NATS did
    assert_eq!(
        rig.hub.latest_telemetry(agent.id).await.map(|s| s.seq),
        Some(39)
    );
    let stats = rig.hub.tunnel_relay_stats();
    // four messages fit (two of them frames), the fifth paid the bound, it and the other 35 were dropped
    assert_eq!(stats.published, 2, "{stats:?}");
    assert_eq!(stats.nats_publish_dropped, 40 - ROOM as u64, "{stats:?}");
}

#[tokio::test]
async fn a_healthy_nats_loses_nothing_and_keeps_order_and_is_never_paused() {
    // false-positive check: a client that takes everything inside the bound is never counted or
    // paused, however many frames go through (the bound is per publish, not per run)
    let rig = rig().await;
    rig.hub.set_nats_publish_bound(BOUND);
    let agent = rig.connect().await;
    let session = session();
    rig.ask(&agent, &session, "start-terminal").await;
    for n in 0..300u16 {
        rig.frame(&agent, &session, &n.to_be_bytes()).await;
    }
    rig.nats.as_ref().unwrap().flush().await.unwrap();
    let prefix = format!("vezha.tunnel-out.{session}.terminal.");
    wait_until("the frames to reach the stub", || {
        rig.stub.published_on(&prefix).len() == 300
    })
    .await;
    let got: Vec<u16> = rig
        .stub
        .published_on(&prefix)
        .iter()
        .map(|p| u16::from_be_bytes([p.payload[0], p.payload[1]]))
        .collect();
    assert_eq!(got, (0..300u16).collect::<Vec<_>>());
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!((stats.published, stats.nats_publish_dropped), (300, 0));
}

#[tokio::test(start_paused = true)]
async fn the_bound_is_per_publish_the_pause_ends_and_a_slow_publish_inside_the_bound_goes_out() {
    let hub = AgentHub::new();
    hub.set_nats_publish_bound(Duration::from_secs(2));
    // a publish that takes 1.9 s is slow, not wedged: published, not counted, no pause
    let slow = async {
        tokio::time::sleep(Duration::from_millis(1900)).await;
        true
    };
    assert!(hub.publish_to_nats_bounded("t", slow).await);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 0);
    let ready = async { true };
    assert!(hub.publish_to_nats_bounded("t", ready).await);
    // a publish the client refuses (its connection is closed) is a failure, not a wedge: no pause
    assert!(!hub.publish_to_nats_bounded("t", async { false }).await);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 0);
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);

    // one that never finishes: the bound, then the pause of four bounds
    let start = tokio::time::Instant::now();
    // (capped: a publish that is not bounded fails here instead of hanging the test run)
    let wedged = tokio::time::timeout(
        Duration::from_secs(60),
        hub.publish_to_nats_bounded("t", std::future::pending::<bool>()),
    )
    .await
    .expect("the NATS publish is not bounded");
    assert!(!wedged);
    assert_eq!(start.elapsed(), Duration::from_secs(2));
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 1);
    // inside the pause even a publish that would succeed is skipped, at no cost
    tokio::time::advance(Duration::from_secs(7)).await;
    let before = tokio::time::Instant::now();
    assert!(!hub.publish_to_nats_bounded("t", async { true }).await);
    assert_eq!(before.elapsed(), Duration::ZERO);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 2);
    // at the end of the pause (4 x the bound = 8 s after the timeout) publishing resumes
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 2);
}
