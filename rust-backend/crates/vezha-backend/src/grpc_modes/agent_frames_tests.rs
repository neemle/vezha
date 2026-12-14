//! VEZHA-173 in the plain tier (no database server): the counters of the frames of the agent
//! stream that nothing consumes, and the rules of the `last_seen_at` refresh against a pool on a
//! fake database ([`FaultyPostgres`]): its rate, that it never waits, never reconnects a dead pool
//! and never tries while the pool is in its hold-off after a failed reconnect (VEZHA-214).
//!
//! The end-to-end proof that `servers.last_seen_at` really advances while an agent is connected,
//! counted by a trigger on the table, is in `grpc_ingress_tests/agent_frames_tests.rs` (database
//! tier).

use super::agent_frames::{
    AgentFrameStats, LAST_SEEN_REFRESH_INTERVAL, LAST_SEEN_UPDATE_BOUND, LastSeenRefresher,
};
use super::*;
use crate::db_fault_harness::FaultyPostgres;

/// The runtime's clock, moved by `by` and resumed at once (the pattern of `jump_clock` of the
/// ingress suite): a timer of the code fires, real I/O goes on.
async fn jump_clock(by: StdDuration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
}

async fn poll_until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn frame(payload: Option<grpc::agent_to_server::Payload>) -> grpc::AgentToServer {
    grpc::AgentToServer { payload }
}

/// What a frame is, the frame, and the reader of the counter that must move for it.
type FrameKind = (
    &'static str,
    grpc::AgentToServer,
    fn(&AgentFrameStats) -> u64,
);

/// The payload of every frame kind of the stream, with the counter that must move for it (the
/// field of [`AgentFrameStats`], as a reader) and what the frame is.
fn frame_kinds() -> Vec<FrameKind> {
    use grpc::agent_to_server::Payload;
    vec![
        (
            "heartbeat",
            frame(Some(Payload::Heartbeat(Default::default()))),
            |s| s.heartbeats,
        ),
        (
            "user session event",
            frame(Some(Payload::UserSessionEvent(Default::default()))),
            |s| s.user_session_events,
        ),
        (
            "removable storage event",
            frame(Some(Payload::RemovableStorageEvent(Default::default()))),
            |s| s.removable_storage_events,
        ),
        ("no payload", frame(None), |s| s.empty_frames),
        (
            "a second hello",
            frame(Some(Payload::Hello(Default::default()))),
            |s| s.repeated_hellos,
        ),
        (
            "a command result nobody waits for",
            frame(Some(Payload::CommandResult(grpc::CommandResult {
                command_id: Uuid::new_v4().to_string(),
                ..Default::default()
            }))),
            |s| s.unmatched_command_results,
        ),
        (
            "terminal data for a session nobody opened",
            frame(Some(Payload::TerminalData(grpc::TerminalData {
                session_id: "nobody".to_string(),
                data: b"x".to_vec(),
                action: 1,
                ..Default::default()
            }))),
            |s| s.unrouted_tunnel_frames,
        ),
        (
            "VNC data for a session nobody opened",
            frame(Some(Payload::VncData(grpc::VncData {
                session_id: "nobody".to_string(),
                data: b"x".to_vec(),
                action: 1,
            }))),
            |s| s.unrouted_tunnel_frames,
        ),
    ]
}

/// No frame of a kind the backend has no use for is dropped without a counter: each one moves
/// exactly its own counter, by one, and nothing else.
#[tokio::test]
async fn every_frame_without_a_consumer_is_counted_once_and_only_in_its_own_counter() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    for (what, message, read) in frame_kinds() {
        let before = hub.agent_frame_stats();
        handle_agent_message(
            &hub,
            server,
            1,
            message,
            &crate::redis_stub::disabled_cache(),
            &None,
        )
        .await;
        let after = hub.agent_frame_stats();
        assert_eq!(read(&after), read(&before) + 1, "{what}: its counter");
        let sum = |s: &AgentFrameStats| {
            s.heartbeats
                + s.user_session_events
                + s.removable_storage_events
                + s.empty_frames
                + s.repeated_hellos
                + s.unmatched_command_results
                + s.unrouted_tunnel_frames
        };
        assert_eq!(sum(&after), sum(&before) + 1, "{what}: exactly one count");
        assert_eq!(
            (after.last_seen_written, after.unreadable_frames),
            (0, 0),
            "{what}: no refresh, no unreadable frame"
        );
    }
    // every kind of the table counted: heartbeat, user, removable, empty, hello, command, tunnel x2
    let end = hub.agent_frame_stats();
    assert_eq!(
        (
            end.heartbeats,
            end.user_session_events,
            end.removable_storage_events,
            end.empty_frames,
            end.repeated_hellos,
            end.unmatched_command_results,
            end.unrouted_tunnel_frames
        ),
        (1, 1, 1, 1, 1, 1, 2)
    );
}

/// A frame kind that is added to the proto must be decided here: the match over the payload has
/// no catch-all arm, so the compiler refuses a build that does not say what happens to it. (A
/// `_ => {}` is how heartbeat, user session and removable storage events used to disappear.)
#[test]
fn the_payload_match_of_the_stream_handler_has_no_catch_all_arm() {
    let source = crate::source_corpus::GRPC_MODES;
    let start = source
        .find("async fn handle_agent_message(")
        .expect("the handler");
    let body = &source[start..];
    // the first item after the handler, in the handler's own file whichever file that is (VEZHA-37 G1e: the end anchor
    // is spelled ONCE with the handler's real neighbour, so the cuts of the utilities that stood after it and of the
    // stream helpers that hold it leave this test alone)
    let end = body
        .find("\nasync fn relay_agent_tunnel_frame(")
        .expect("the next function");
    let handler = &body[..end];
    assert!(
        !handler.contains("_ =>"),
        "handle_agent_message has a catch-all arm: decide each frame kind, count the ones nothing uses"
    );
    for kind in [
        "Payload::Hello",
        "Payload::Telemetry",
        "Payload::Heartbeat",
        "Payload::UserSessionEvent",
        "Payload::RemovableStorageEvent",
        "Payload::CommandResult",
        "Payload::VncData",
        "Payload::TerminalData",
    ] {
        assert!(handler.contains(kind), "the handler must name {kind}");
    }
}

/// A refresher on a fake database, and the pieces a test reads.
struct Rig {
    fake: FaultyPostgres,
    hub: Arc<AgentHub>,
    refresher: LastSeenRefresher,
}

async fn rig(fake: FaultyPostgres) -> Rig {
    let hub = AgentHub::new();
    // (VEZHA-29 S-RAW-7: the refresh is the agent runtime's statement, on a pool of the adapter over the same endpoint)
    let runtime = crate::bootstrap::config::open_agent_runtime(fake.url(), 8)
        .expect("the agent runtime over the faulty endpoint");
    let refresher = LastSeenRefresher::new(runtime, Uuid::new_v4(), hub.agent_frames.clone());
    Rig {
        fake,
        hub,
        refresher,
    }
}

/// Past the first window of the stream.
async fn past_the_window() {
    jump_clock(LAST_SEEN_REFRESH_INTERVAL + StdDuration::from_secs(1)).await;
}

/// THE BOUND. Thousands of frames inside a window start no statement at all; the first one after
/// it starts exactly one however many follow, and the loop never waits for it (the database
/// here never answers a statement: the call returns at once and the statement is given up at its
/// bound, counted as a failure, not left running).
#[tokio::test]
async fn the_refresh_starts_one_statement_per_window_and_never_waits_for_the_database() {
    let mut rig = rig(FaultyPostgres::never_answering_a_query().await).await;
    let started = std::time::Instant::now();
    for _ in 0..5_000 {
        rig.refresher.alive();
    }
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert_eq!(
        rig.fake.swallowed(),
        0,
        "no statement inside the first window"
    );
    assert_eq!(rig.hub.agent_frame_stats(), AgentFrameStats::default());

    past_the_window().await;
    for _ in 0..5_000 {
        rig.refresher.alive();
    }
    assert!(
        started.elapsed() < LAST_SEEN_UPDATE_BOUND,
        "10 000 calls returned without waiting for the database: {:?}",
        started.elapsed()
    );
    poll_until("the statement to reach the database", || {
        rig.fake.swallowed() > 0
    })
    .await;
    let reached = rig.fake.swallowed();
    // the statement is given up at its bound and counted; only one was ever started
    poll_until("the unanswered statement to be given up", || {
        rig.hub.agent_frame_stats().last_seen_failed == 1
    })
    .await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    let stats = rig.hub.agent_frame_stats();
    assert_eq!(
        (stats.last_seen_failed, stats.last_seen_written),
        (1, 0),
        "{stats:?}"
    );
    assert_eq!(
        rig.fake.swallowed(),
        reached,
        "one statement, not one per frame"
    );

    // the next window: one more
    past_the_window().await;
    for _ in 0..100 {
        rig.refresher.alive();
    }
    poll_until("the second window's statement", || {
        rig.fake.swallowed() > reached
    })
    .await;
}

/// The refresher over the DOUBLE of the agent runtime (VEZHA-29 S-RAW-7): the rules of the refresh that belong to the backend (its rate, its
/// bound, what it counts, that it does not try while the store holds off or retries inside a window) are tested against a runtime whose
/// behaviour the test scripts; what the adapter's statement does is the contract and the database tier's.
fn double_rig() -> (
    Arc<vezha_application::testing::InMemoryAgentRuntime>,
    Arc<AgentHub>,
    LastSeenRefresher,
) {
    let runtime = Arc::new(vezha_application::testing::InMemoryAgentRuntime::new(
        Arc::new(vezha_application::testing::ManualClock::at_unix(
            1_798_761_600,
        )),
    ));
    let hub = AgentHub::new();
    let refresher =
        LastSeenRefresher::new(runtime.clone(), Uuid::new_v4(), hub.agent_frames.clone());
    (runtime, hub, refresher)
}

/// A refresh the store answers with an error is counted and logged, not retried before the next window, and nothing reaches the caller
/// (it has no way to see it).
#[tokio::test]
async fn a_failed_refresh_is_counted_and_not_retried_inside_the_window() {
    let (runtime, hub, mut refresher) = double_rig();
    runtime.fail_with(Some(vezha_application::RepoError::ConnectionLost));
    past_the_window().await;
    for _ in 0..1_000 {
        refresher.alive();
    }
    poll_until("the failure to be counted", || {
        hub.agent_frame_stats().last_seen_failed >= 1
    })
    .await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    let stats = hub.agent_frame_stats();
    assert_eq!(
        stats.last_seen_failed, 1,
        "one failure, one statement: {stats:?}"
    );
    assert_eq!(stats.last_seen_written, 0);
    assert_eq!(runtime.touch_calls(), 1, "not one call per frame");
}

/// VEZHA-214: a store in its hold-off after a failed connect is not asked: no call is made and the skip is counted; once the hold-off is
/// over the next window's refresh runs.
#[tokio::test]
async fn no_statement_is_sent_while_the_store_is_backing_off() {
    let (runtime, hub, mut refresher) = double_rig();
    runtime.set_backing_off(true);
    past_the_window().await;
    for _ in 0..1_000 {
        refresher.alive();
    }
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    assert_eq!(
        runtime.touch_calls(),
        0,
        "no call while the store backs off"
    );
    let stats = hub.agent_frame_stats();
    assert_eq!(stats.last_seen_skipped_cooling, 1, "{stats:?}");
    assert_eq!(
        (stats.last_seen_failed, stats.last_seen_written),
        (0, 0),
        "{stats:?}"
    );

    // the hold-off is over: the next window's refresh is made
    runtime.set_backing_off(false);
    past_the_window().await;
    for _ in 0..10 {
        refresher.alive();
    }
    poll_until("the call after the hold-off", || runtime.touch_calls() == 1).await;
    poll_until("the refresh to be counted", || {
        hub.agent_frame_stats().last_seen_written == 1
    })
    .await;
}

/// A refresh that finds no connection to be had (the store's `Unavailable`: the pool is full or held off) is SKIPPED and counted, not a
/// failure and not retried inside the window: reconnecting is the work of the callers that need an answer, the stream's policy loop among
/// them.
#[tokio::test]
async fn a_refresh_that_finds_no_connection_is_skipped_counted_and_not_retried() {
    let (runtime, hub, mut refresher) = double_rig();
    runtime.fail_with(Some(vezha_application::RepoError::Unavailable(
        "no connection".to_string(),
    )));
    past_the_window().await;
    for _ in 0..100 {
        refresher.alive();
    }
    poll_until("the skip to be counted", || {
        hub.agent_frame_stats().last_seen_skipped_unavailable == 1
    })
    .await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    let stats = hub.agent_frame_stats();
    assert_eq!((stats.last_seen_failed, stats.last_seen_written), (0, 0));
    assert_eq!(stats.last_seen_skipped_unavailable, 1, "{stats:?}");
    assert_eq!(runtime.touch_calls(), 1, "one call, no retry");
}

mod qa;
