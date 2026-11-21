//! VEZHA-173 QA, database tier: several streams at once, a reset against an unreadable frame, the
//! 4 MiB limit, a stream that ends during its refresh, and the streams that must never be
//! refreshed (an owner who is blocked, a hello that was refused).

use super::*;
use crate::raw_h2::{RawH2, grpc_message};

/// The largest number of refresh statements of the whole process that may be in flight at once.
/// Written out here on purpose, like `WINDOW`.
const MOST_IN_FLIGHT: usize = 8;

/// A trigger that writes the id of the server of every statement that sets `last_seen_at` (any
/// server): the refreshes as the DATABASE saw them, per server.
async fn audit_every_last_seen_update(world: &World) {
    world
        .exec(
            "CREATE TABLE last_seen_audit_all (n BIGSERIAL PRIMARY KEY, server UUID NOT NULL);
             CREATE FUNCTION last_seen_audit_all_fn() RETURNS trigger LANGUAGE plpgsql AS $f$
               BEGIN INSERT INTO last_seen_audit_all (server) VALUES (NEW.id); RETURN NEW; END $f$;
             CREATE TRIGGER last_seen_audit_all_trg AFTER UPDATE OF last_seen_at ON servers
               FOR EACH ROW EXECUTE FUNCTION last_seen_audit_all_fn();",
        )
        .await;
}

async fn audited_for(world: &World, server: Uuid) -> i64 {
    world
        .db
        .query_one(
            "SELECT COUNT(*) FROM last_seen_audit_all WHERE server = $1",
            &[&server],
        )
        .await
        .expect("the audit table")
        .get(0)
}

async fn audited_total(world: &World) -> i64 {
    world
        .db
        .query_one("SELECT COUNT(*) FROM last_seen_audit_all", &[])
        .await
        .expect("the audit table")
        .get(0)
}

/// SEVERAL STREAMS AT ONCE, each on its own window: the database sees exactly one statement per
/// stream per window, however many frames each of them sends, and the process never has more
/// than its allowance in flight; every slot is back at the end.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn several_streams_make_one_statement_each_per_window() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    // an agent in ACTIVE mode and one told to IGNORE side by side; both send heartbeats here
    let names = ["s_total", "s_360", "s_720", "s_ignore"];
    let mut streams = Vec::new();
    for name in names {
        streams.push(raw_agent(&world, &ingress, name).await);
    }
    audit_every_last_seen_update(&world).await;
    let mut seq = 1_000u64;

    for window in 1..=3i64 {
        pass_one_window().await;
        for (stream, name) in streams.iter().zip(names) {
            for _ in 0..50 {
                seq += 1;
                stream.send(heartbeat_frame(world.id(name), seq)).await;
            }
        }
        within("one statement per stream", STEP, async {
            while audited_total(&world).await < window * names.len() as i64 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        for name in names {
            assert_eq!(
                audited_for(&world, world.id(name)).await,
                window,
                "{name}: exactly one statement per window of {WINDOW:?}, after {} frames",
                window * 50
            );
        }
    }
    let stats = hub.agent_frame_stats();
    assert_eq!(stats.last_seen_written, 3 * names.len() as u64, "{stats:?}");
    assert_eq!(
        (stats.last_seen_failed, stats.last_seen_deferred_busy),
        (0, 0),
        "{stats:?}"
    );
    assert!(
        (1..=MOST_IN_FLIGHT).contains(&stats.last_seen_peak_in_flight),
        "{stats:?}"
    );
    assert_eq!(
        stats.last_seen_in_flight, 0,
        "every slot is back: {stats:?}"
    );
}

/// A CONNECTION that fails is not a message that cannot be read. The call is reset (the client
/// drops it) after a good frame: the stream ends, `connection_failures` counts it and the
/// `unreadable_frames` counter, the one the fixed status goes with, does not move. A client that
/// half-closes (says it is done) is neither.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_reset_is_counted_apart_from_an_unreadable_frame() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let before = hub.agent_frame_stats();

    // the ways a call ends under a stream: the client resets it with INTERNAL_ERROR (2) and its
    // connection goes away without a word (TCP closed under the call): both fail the read, and
    // a failure with the code Internal is exactly what must not look like a decoder's. A reset
    // with CANCEL (8) is read by hyper as the end of the request body, not as an error: it is
    // neither (the same as a half-close).
    let mut previous = before;
    for (what, name, reset, failure) in [
        ("an RST_STREAM(INTERNAL_ERROR)", "s_total", Some(2), 1),
        ("a closed connection", "s_360", None, 1),
        ("an RST_STREAM(CANCEL)", "s_720", Some(8), 0),
    ] {
        let server = world.id(name);
        let raw = RawH2::connect(ingress.addr(), None).await;
        raw.open_call(&[]).await;
        raw.send_data(
            &grpc_message(&prost::Message::encode_to_vec(&hello_message(
                default_hello(server),
            ))),
            false,
        )
        .await;
        wait_online(&hub, server).await;
        let frame = telemetry_frame(server, 3_000);
        raw.send_data(&grpc_message(&prost::Message::encode_to_vec(&frame)), false)
            .await;
        wait_sample(&hub, server, 3_000).await;
        match reset {
            Some(code) => raw.reset_call(code).await,
            None => raw.close_connection().await,
        }
        wait_offline(&hub, server).await;
        let now = hub.agent_frame_stats();
        assert_eq!(
            (now.connection_failures, now.unreadable_frames),
            (
                previous.connection_failures + failure,
                previous.unreadable_frames
            ),
            "{what}: a failed connection is not an unreadable frame: {now:?}"
        );
        previous = now;
    }

    // half-close: a clean end of the agent's side, no failure of either kind
    let mut stream = raw_agent(&world, &ingress, "s_ignore").await;
    stream.close_send();
    wait_offline(&hub, world.id("s_ignore")).await;
    let after_close = hub.agent_frame_stats();
    assert_eq!(
        (
            after_close.connection_failures,
            after_close.unreadable_frames
        ),
        (previous.connection_failures, previous.unreadable_frames),
        "a half-close is not a failure: {after_close:?}"
    );
}

/// The 4 MiB limit of a message from the agent (tonic's default): a larger one in the middle of a
/// stream ends it with the fixed status, like any message that cannot be read, and counts as an
/// unreadable frame, not as a connection failure.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_message_over_the_size_limit_ends_the_stream_with_the_fixed_status() {
    const FIXED: &str = "[0x000C0018] agent message could not be read";
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(&world, &ingress, "s_total").await;
    let before = hub.agent_frame_stats();
    stream.send_raw(vec![0u8; 5 * 1024 * 1024]).await;
    let status = within("the status of the failed stream", STEP, async {
        loop {
            match stream.next(STEP).await {
                Inbound::Message(_) => continue,
                Inbound::Failed(status) => return status,
                other => panic!("the stream must fail with a status, not {other:?}"),
            }
        }
    })
    .await;
    assert_eq!(status.code(), tonic::Code::Internal);
    assert_eq!(status.message(), FIXED);
    wait_offline(&hub, server).await;
    let after = hub.agent_frame_stats();
    assert_eq!(
        (after.unreadable_frames, after.connection_failures),
        (before.unreadable_frames + 1, before.connection_failures),
        "{after:?}"
    );
}

/// A stream that ends while its refresh statement is still in flight (the database does not
/// answer): the stream's end does not wait for it, the statement is given up at its bound by the
/// detached task, its slot comes back, nothing is left running.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stream_that_ends_during_its_refresh_leaves_nothing_in_flight() {
    let world = World::create().await;
    let url = world
        .app
        .db
        .as_ref()
        .expect("the world has a database")
        .url()
        .to_string();
    let endpoint = crate::db_fault_harness::FaultyPostgres::forwarding(&url).await;
    let pool = crate::PgPool::new(endpoint.url(), "vezha173-qa")
        .await
        .expect("a pool through the fault endpoint");
    let ingress = Ingress::start_on_pool(
        &world.app.state,
        pool,
        IngressOptions::default(),
        Default::default(),
        0,
    )
    .await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(&world, &ingress, "s_total").await;

    // past the window; the policy refresh of the stream (its tick is at 30 s) runs on a working
    // database and is over when its PolicyUpdate reaches the agent; from there on the network
    // drops every packet and the next frame starts the refresh
    pass_one_window().await;
    within("the policy refresh to reach the agent", STEP, async {
        loop {
            if let Inbound::Message(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(_)),
            }) = stream.next(STEP).await
            {
                return;
            }
        }
    })
    .await;
    endpoint.blackhole();
    stream.send(heartbeat_frame(server, 5_000)).await;
    within("the refresh statement to be in flight", STEP, async {
        while hub.agent_frame_stats().last_seen_in_flight != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let began = std::time::Instant::now();

    // the stream ends now, with the statement unanswered
    drop(stream);
    wait_offline(&hub, server).await;

    // the detached task gives the statement up at its bound and gives its slot back
    within("the refresh task to end", STEP, async {
        while hub.agent_frame_stats().last_seen_in_flight != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "the refresh task outlived its 1 s bound: {:?}",
        began.elapsed()
    );
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (stats.last_seen_failed, stats.last_seen_written),
        (1, 0),
        "{stats:?}"
    );
    endpoint.restore();
}

/// An owner who is blocked while the agent is connected: the stream is ended at the next policy
/// refresh (VEZHA-163) and nothing refreshes `last_seen_at` afterwards, whatever else the agent
/// sends in the window.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stream_whose_owner_is_blocked_gets_no_refresh_once_it_is_cut() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let stream = raw_agent(&world, &ingress, "s_total").await;
    make_stale(&world, server).await;
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{}'",
            world.id("owner")
        ))
        .await;

    // inside the window (16 s): frames, no refresh yet; then the policy refresh at 30 s finds the
    // owner blocked and ends the stream, and the window's refresh is never started
    jump_clock(Duration::from_secs(16)).await;
    for seq in 6_000..6_020 {
        stream.send(heartbeat_frame(server, seq)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    jump_clock(Duration::from_secs(16)).await;
    wait_offline(&hub, server).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        last_seen_age(&world, server).await > 3_000.0,
        "last_seen_at moved for a stream whose owner is blocked"
    );
    let stats = hub.agent_frame_stats();
    assert_eq!(
        (stats.last_seen_written, stats.last_seen_failed),
        (0, 0),
        "{stats:?}"
    );
}

/// A hello that is refused because the owner is blocked leaves the stream to its linger: whatever
/// the "agent" sends meanwhile is read and dropped, counted nowhere, and `last_seen_at` is not
/// touched (the hello wrote nothing, the refresh does not exist for a stream that was refused).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_stream_is_never_refreshed() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_blocked_owner");
    let sql = format!("SELECT last_seen_at::text FROM servers WHERE id = '{server}'");
    let seen = || async {
        world
            .db
            .query_one(sql.as_str(), &[])
            .await
            .expect("the server row")
            .get::<_, Option<String>>(0)
    };
    let before = seen().await;
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_ne!(
        welcome.admission,
        grpc::AdmissionStatus::Admitted as i32,
        "premise: the blocked owner's server is refused"
    );
    // (the server may end a refused call at once: the frames are best effort)
    let mut sent = 0;
    for seq in 1..=20 {
        sent += usize::from(stream.try_send(heartbeat_frame(server, seq)).await);
        sent += usize::from(stream.try_send(telemetry_frame(server, seq)).await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    pass_one_window().await;
    for seq in 21..=25 {
        sent += usize::from(stream.try_send(heartbeat_frame(server, seq)).await);
    }
    eprintln!("a refused stream: {sent} of 45 frames were accepted by the call");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(seen().await, before, "last_seen_at of a refused server");
    assert!(!hub.is_online(server).await);
    assert_eq!(
        hub.agent_frame_stats(),
        crate::grpc_modes::AgentFrameStats::default(),
        "nothing of a refused stream is handled or counted"
    );
}
