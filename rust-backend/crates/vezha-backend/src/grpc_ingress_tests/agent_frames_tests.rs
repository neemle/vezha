//! VEZHA-173: what the agent stream does while an agent stays connected, end to end (the real
//! ingress server, a raw stream, the disposable database):
//!
//! * `servers.last_seen_at` is refreshed by an accepted telemetry sample and by a heartbeat, at
//!   most once per 30 s of stream time (the runtime's clock, moved with `jump_clock`), and a
//!   refresh is independent of how many frames arrive. The refreshes are counted by a trigger on
//!   the table, not by the code under test.
//! * a frame that cannot be read in the middle of a stream ends it with the fixed status
//!   `[0x000C0018]` (nothing of the decoder, nothing of the bytes).
//!
//! The matrix of every frame kind is `frames_matrix` in the parent module; the counters and the
//! pool rules (no statement while the pool is in its hold-off) are in
//! `grpc_modes/agent_frames_tests.rs`.

use super::*;
use grpc::agent_to_server::Payload;

/// The window of the refresh, as the server keeps it. Written out here on purpose: a change of
/// the constant must be a decision that changes this test too.
const WINDOW: Duration = Duration::from_secs(30);

fn heartbeat_frame(server: Uuid, seq: u64) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(Payload::Heartbeat(grpc::HeartbeatEvent {
            server_id: server.to_string(),
            seq,
            ..Default::default()
        })),
    }
}

/// Seconds since `servers.last_seen_at` of the server, by the database's clock.
async fn last_seen_age(world: &World, server: Uuid) -> f64 {
    world
        .db
        .query_one(
            "SELECT EXTRACT(EPOCH FROM (NOW() - last_seen_at))::float8 FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("the server row")
        .get::<_, Option<f64>>(0)
        .expect("last_seen_at is set (the hello wrote it)")
}

async fn make_stale(world: &World, server: Uuid) {
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NOW() - INTERVAL '1 hour' WHERE id = '{server}'"
        ))
        .await;
}

/// A trigger that writes one row per statement that sets `last_seen_at` of the server: the count
/// of the refreshes as the DATABASE saw them.
async fn audit_last_seen_updates(world: &World, server: Uuid) {
    world
        .exec(&format!(
            "CREATE TABLE last_seen_audit (n BIGSERIAL PRIMARY KEY);
             CREATE FUNCTION last_seen_audit_fn() RETURNS trigger LANGUAGE plpgsql AS $f$
               BEGIN INSERT INTO last_seen_audit DEFAULT VALUES; RETURN NEW; END $f$;
             CREATE TRIGGER last_seen_audit_trg AFTER UPDATE OF last_seen_at ON servers
               FOR EACH ROW WHEN (NEW.id = '{server}') EXECUTE FUNCTION last_seen_audit_fn();"
        ))
        .await;
}

async fn audited_updates(world: &World) -> i64 {
    world
        .db
        .query_one("SELECT COUNT(*) FROM last_seen_audit", &[])
        .await
        .expect("the audit table")
        .get(0)
}

/// The stream's clock moves past one window (in steps shorter than the h2 keep-alive timeout).
async fn pass_one_window() {
    for _ in 0..2 {
        jump_clock(Duration::from_secs(16)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_fresh(world: &World, server: Uuid, what: &str) {
    within(what, STEP, async {
        while last_seen_age(world, server).await > 120.0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// Sends a marker sample and waits for the hub to hold it: every frame before it was handled.
async fn flush(stream: &OpenStream, hub: &Hub, server: Uuid, seq: &mut u64) {
    *seq += 1;
    stream.send(telemetry_frame(server, *seq)).await;
    wait_sample(hub, server, *seq).await;
}

/// The refresh, whichever frame proves the agent alive: stale before, untouched inside the
/// window however many frames come, fresh after the window, bounded again after that.
async fn refresh_follows_the_frames(
    server_name: &str,
    frame: fn(Uuid, u64) -> grpc::AgentToServer,
    markers: bool,
) {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id(server_name);
    let stream = raw_agent(&world, &ingress, server_name).await;
    let mut seq = 1_000u64;
    make_stale(&world, server).await;

    // inside the first window: a burst of frames refreshes nothing
    for _ in 0..20 {
        seq += 1;
        stream.send(frame(server, seq)).await;
    }
    settle(markers, &stream, &hub, server, &mut seq).await;
    assert!(
        last_seen_age(&world, server).await > 3_000.0,
        "no refresh inside the window"
    );

    // one window of stream time later the next frame refreshes it
    pass_one_window().await;
    seq += 1;
    stream.send(frame(server, seq)).await;
    settle(markers, &stream, &hub, server, &mut seq).await;
    wait_fresh(
        &world,
        server,
        "last_seen_at to advance while the agent stays connected",
    )
    .await;

    // and the window starts again: stale once more, a burst inside it changes nothing
    make_stale(&world, server).await;
    for _ in 0..20 {
        seq += 1;
        stream.send(frame(server, seq)).await;
    }
    settle(markers, &stream, &hub, server, &mut seq).await;
    assert!(
        last_seen_age(&world, server).await > 3_000.0,
        "a refresh made inside the window that follows a refresh"
    );
    pass_one_window().await;
    seq += 1;
    stream.send(frame(server, seq)).await;
    settle(markers, &stream, &hub, server, &mut seq).await;
    wait_fresh(&world, server, "the next window's refresh").await;
    assert!(hub.is_online(server).await);
}

/// Waits until the frames sent so far were handled: with a marker sample (which is itself a
/// frame that proves the agent alive, so a test of the heartbeat alone cannot use it), or, with
/// none, by time (a frame is handled in milliseconds; the statement is a detached task).
async fn settle(markers: bool, stream: &OpenStream, hub: &Hub, server: Uuid, seq: &mut u64) {
    if markers {
        flush(stream, hub, server, seq).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn last_seen_at_advances_while_telemetry_keeps_arriving() {
    refresh_follows_the_frames("s_total", telemetry_frame, true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn last_seen_at_advances_on_heartbeats_alone() {
    // the frames of an agent told to IGNORE: no telemetry, only the heartbeat every 10 s
    refresh_follows_the_frames("s_total", heartbeat_frame, false).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn many_frames_make_few_statements() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let stream = raw_agent(&world, &ingress, "s_total").await;
    audit_last_seen_updates(&world, server).await;
    let mut seq = 1_000u64;

    // 600 heartbeats and 4 windows of stream time between them: one statement per window, not
    // one per frame (the statement count is the table's own, from the trigger)
    for window in 1..=4i64 {
        pass_one_window().await;
        for _ in 0..150 {
            seq += 1;
            stream.send(heartbeat_frame(server, seq)).await;
        }
        flush(&stream, &hub, server, &mut seq).await;
        within("the window's statement", STEP, async {
            while audited_updates(&world).await < window {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            audited_updates(&world).await,
            window,
            "exactly one statement per window of {WINDOW:?}, after {} frames",
            window * 151
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_frame_that_cannot_be_read_ends_the_stream_with_the_fixed_status() {
    const FIXED: &str = "[0x000C0018] agent message could not be read";
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let mut truncated = prost::Message::encode_to_vec(&telemetry_frame(world.id("s_720"), 7));
    truncated.truncate(truncated.len() / 2);
    for (what, name, bytes) in [
        (
            "bytes that are not protobuf",
            "s_360",
            vec![0xff, 0xff, 0xff, 0xff, 0x0f],
        ),
        ("a truncated message", "s_720", truncated),
    ] {
        let mut stream = raw_agent(&world, &ingress, name).await;
        stream.send_raw(bytes).await;
        let status = within("the status of the failed stream", STEP, async {
            loop {
                match stream.next(STEP).await {
                    Inbound::Message(_) => continue,
                    Inbound::Failed(status) => return status,
                    other => panic!("{what}: the stream must fail with a status, not {other:?}"),
                }
            }
        })
        .await;
        assert_eq!(status.code(), tonic::Code::Internal, "{what}");
        assert_eq!(status.message(), FIXED, "{what}: the text, exactly");
        for decoder_word in [
            "decode",
            "Protobuf",
            "wire",
            "AgentToServer",
            "invalid",
            "{",
        ] {
            assert!(
                !status.message().contains(decoder_word),
                "{what}: `{decoder_word}` in {:?}",
                status.message()
            );
        }
        wait_offline(&hub, world.id(name)).await;
    }
}

mod qa;
