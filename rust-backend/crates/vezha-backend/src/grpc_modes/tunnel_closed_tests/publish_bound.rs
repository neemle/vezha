//! QA of VEZHA-171: the NATS publishes of an agent's inbound loop are bounded.
//!
//! `handle_agent_message` awaits `nats.publish` for the telemetry it accepted and for the tunnel
//! frames of a NATS-relayed session. The client's command queue holds 2048 messages, so a
//! connection that is wedged or down for long fills it and the next publish waits for room that
//! never comes: that agent's whole loop (telemetry, command results, the cleanup at the end of its
//! stream) would wait with it, and so would every other agent's, since the client is shared. The
//! wait is bounded now (`AgentHub::publish_to_nats_bounded`): the message is dropped, counted,
//! logged once, and the publishes of the loops pause (one bound, doubling while the probes after
//! each pause also time out, up to four bounds; the first probe the server takes ends the pause).
//! The telemetry `SET` into Redis in the same loop has the same bound and pause; the stub of the
//! tests answers every `SET` but never the one of a stalled stub (`RedisStub::stall_sets`).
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
const BOUND: Duration = Duration::from_secs(1);

/// The longest a call that should not wait for the bound may take (the bound is 1 s).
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
    telemetry_via(rig, from, seq, &None).await;
}

/// The same with a Redis connection.
async fn telemetry_via(
    rig: &Rig,
    from: &Agent,
    seq: u64,
    redis: &Option<redis::aio::ConnectionManager>,
) {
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
        redis,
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

    // after the pause (one bound) one publish tries again: still wedged, one more bound, one more
    // pause (the growth of the pause is pinned under a paused clock below)
    tokio::time::sleep(BOUND + Duration::from_millis(100)).await;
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

    // one that never finishes: the bound, then a pause of ONE bound (the first timeout)
    let start = tokio::time::Instant::now();
    assert!(!wedged(&hub).await);
    assert_eq!(start.elapsed(), Duration::from_secs(2));
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 1);
    // inside the pause even a publish that would succeed is skipped, at no cost
    tokio::time::advance(Duration::from_millis(1900)).await;
    let before = tokio::time::Instant::now();
    assert!(!hub.publish_to_nats_bounded("t", async { true }).await);
    assert_eq!(before.elapsed(), Duration::ZERO);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 2);
    // at the end of the pause publishing resumes: the probe goes through, nothing more is counted
    tokio::time::advance(Duration::from_millis(100)).await;
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, 2);
}

/// A publish that never finishes, under a hard cap so that an unbounded one fails the test.
async fn wedged(hub: &AgentHub) -> bool {
    tokio::time::timeout(
        Duration::from_secs(60),
        hub.publish_to_nats_bounded("t", std::future::pending::<bool>()),
    )
    .await
    .expect("the NATS publish is not bounded")
}

#[tokio::test(start_paused = true)]
async fn each_probe_that_times_out_doubles_the_pause_up_to_four_bounds_and_one_that_goes_through_ends_it()
 {
    let hub = AgentHub::new();
    let bound = Duration::from_secs(2);
    hub.set_nats_publish_bound(bound);
    let mut dropped = 0;
    // pauses of 1, 2, 4, 4, 4 bounds after the first, second, ... timeout in a row
    for (n, factor) in [1u32, 2, 4, 4, 4].into_iter().enumerate() {
        let started = tokio::time::Instant::now();
        assert!(!wedged(&hub).await, "probe {n}");
        assert_eq!(
            started.elapsed(),
            bound,
            "probe {n} waits the bound, no more"
        );
        dropped += 1;
        let pause = bound * factor;
        // skipped to the last moment of the pause ...
        tokio::time::advance(pause - Duration::from_millis(1)).await;
        assert!(!hub.publish_to_nats_bounded("t", async { true }).await);
        dropped += 1;
        // ... and the next publish is the probe
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            hub.tunnel_relay_stats().nats_publish_dropped,
            dropped,
            "probe {n}"
        );
    }
    // the probe goes through: the streak is over, the next pause is one bound again
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);
    assert!(!wedged(&hub).await);
    tokio::time::advance(bound - Duration::from_millis(1)).await;
    assert!(!hub.publish_to_nats_bounded("t", async { true }).await);
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(hub.publish_to_nats_bounded("t", async { true }).await);
    assert_eq!(hub.tunnel_relay_stats().nats_publish_dropped, dropped + 2);
}

#[tokio::test(start_paused = true)]
async fn while_a_probe_waits_the_other_loops_skip_and_the_redis_gate_is_apart_from_the_nats_one() {
    let hub = AgentHub::new();
    hub.set_nats_publish_bound(Duration::from_secs(2));
    hub.set_redis_publish_bound(Duration::from_secs(2));
    assert!(!wedged(&hub).await);
    tokio::time::advance(Duration::from_secs(2)).await;
    // the pause is over: this publish is the probe and hangs; a second loop must not also wait
    let probe = hub.publish_to_nats_bounded("t", std::future::pending::<bool>());
    tokio::pin!(probe);
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(probe.as_mut().poll(cx))).await;
    assert!(first.is_pending());
    let before = tokio::time::Instant::now();
    assert!(!hub.publish_to_nats_bounded("t", async { true }).await);
    assert_eq!(
        before.elapsed(),
        Duration::ZERO,
        "a loop waited behind the probe"
    );
    // a wedged NATS does not pause Redis, and the other way round
    assert!(hub.publish_to_redis_bounded(async { true }).await);
    assert!(!probe.await);
    let stats = hub.tunnel_relay_stats();
    assert_eq!(
        (stats.nats_publish_dropped, stats.redis_publish_dropped),
        (3, 0)
    );
    let redis_wedged = hub.publish_to_redis_bounded(std::future::pending::<bool>());
    assert!(
        !tokio::time::timeout(Duration::from_secs(60), redis_wedged)
            .await
            .expect("the Redis publish is not bounded")
    );
    assert!(!hub.publish_to_redis_bounded(async { true }).await);
    let stats = hub.tunnel_relay_stats();
    assert_eq!(
        (stats.nats_publish_dropped, stats.redis_publish_dropped),
        (3, 2)
    );
}

#[tokio::test]
async fn a_redis_that_never_answers_the_telemetry_set_holds_the_agent_loop_for_one_bound_only() {
    // the SET of the sample into Redis is awaited in the same loop: the connection manager has no
    // response timeout, so a Redis that accepts the command and hangs would hold the loop for good
    let rig = rig().await;
    rig.hub.set_redis_publish_bound(BOUND);
    let agent = rig.connect().await;
    let stub = crate::redis_stub::RedisStub::start().await;
    let conn = redis::aio::ConnectionManager::new(redis::Client::open(stub.url()).unwrap())
        .await
        .expect("connect to the stub");
    let redis = Some(conn);
    let key = format!("vezha:telemetry:{}", agent.id);

    // a healthy Redis: no wait, nothing counted
    let ((), took) = capped("a healthy Redis", telemetry_via(&rig, &agent, 1, &redis)).await;
    assert!(took < PROMPT, "{took:?}");
    assert_eq!(stub.set_count(&key), 1);
    assert_eq!(rig.hub.tunnel_relay_stats().redis_publish_dropped, 0);

    stub.stall_sets();
    let ((), took) = capped(
        "the first SET nobody answers",
        telemetry_via(&rig, &agent, 2, &redis),
    )
    .await;
    assert!(
        took >= BOUND - Duration::from_millis(30),
        "the SET was not wedged: {took:?}"
    );
    assert!(took < BOUND + Duration::from_secs(2), "{took:?}");
    assert_eq!(stub.set_count(&key), 2, "the stub received the stalled SET");
    // the sample is stored in the hub whatever Redis does
    assert_eq!(
        rig.hub.latest_telemetry(agent.id).await.map(|s| s.seq),
        Some(2)
    );

    // then the loop pays nothing: the SETs are skipped (counted), the samples stored, and NATS
    // goes on publishing every one of them
    let ((), took) = capped("samples while paused", async {
        for seq in 3..=52u64 {
            telemetry_via(&rig, &agent, seq, &redis).await;
        }
    })
    .await;
    assert!(took < BOUND, "50 samples while paused took {took:?}");
    assert_eq!(
        rig.hub.latest_telemetry(agent.id).await.map(|s| s.seq),
        Some(52)
    );
    assert_eq!(
        stub.set_count(&key),
        2,
        "no SET reached the stub while paused"
    );
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(
        (stats.redis_publish_dropped, stats.nats_publish_dropped),
        (51, 0)
    );
    rig.nats.as_ref().unwrap().flush().await.unwrap();
    wait_until("every sample to reach NATS", || {
        rig.stub.published_on("vezha.telemetry.accepted").len() == 52
    })
    .await;
}
