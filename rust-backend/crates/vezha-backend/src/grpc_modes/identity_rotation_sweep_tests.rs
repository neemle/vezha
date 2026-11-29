//! The sweeper of the pending identity secrets against a database that never answers, and the
//! wiring of its production build (VEZHA-178 TL F5, F15). The database is the fake of
//! `db_fault_harness`, so these tests are in every `cargo test`; the batch, the two replicas and
//! the locked row are database-tier tests (`grpc_ingress_tests/identity_rotation_fix_tests.rs`).

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;

/// The bound of a tick's database steps in this test (production: `ENROLMENT_DB_CALL_TIMEOUT`).
const BOUND: StdDuration = StdDuration::from_millis(400);

/// The runtime's clock moved by `by` and resumed at once: the interval of the sweeper fires, real
/// I/O goes on (the pattern of `policy_loop_bound_tests::jump_clock`).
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

fn state_over(pool: PgPool) -> GrpcRuntimeState {
    GrpcRuntimeState::new(
        pool,
        AgentHub::new(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    )
    .with_db_call_limit(BOUND)
}

/// A tick on a connection that is up and never answers a statement ends at the bound with the
/// fixed `Internal` text (not at the caller's patience), condemns the connection, and the sweeper
/// goes on to the next tick. Planted failure: without `within_db_bound_on` the first tick never
/// returns and this test times out.
#[tokio::test]
async fn a_sweep_tick_on_a_database_that_never_answers_ends_at_the_bound_and_the_sweeper_goes_on() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::new(fake.url(), "vezha178sweep").await.unwrap();
    let state = Arc::new(state_over(pool.clone()));

    // one tick, called directly
    let started = std::time::Instant::now();
    let err = tokio::time::timeout(
        StdDuration::from_secs(20),
        identity_rotation::sweep_tick(&state),
    )
    .await
    .expect("the tick ends by itself (an unbounded statement would still be waiting)")
    .expect_err("nothing answered");
    assert_eq!(err.code(), Code::Internal);
    assert!(err.message().contains("0x000C0001"), "{}", err.message());
    let took = started.elapsed();
    assert!(took >= BOUND, "{took:?}");
    assert!(took < BOUND + StdDuration::from_secs(10), "{took:?}");
    assert!(fake.swallowed() >= 1, "the statement reached the dead end");

    // the sweeper itself: a tick at 10 minutes, out of time at the bound, the task still running,
    // the next tick reaches the database again (the connection was replaced)
    let accepted = fake.accepted();
    let sweeper = identity_rotation::spawn_sweeper(state.clone());
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    let swallowed = fake.swallowed();
    jump_clock(StdDuration::from_secs(10 * 60 + 1)).await;
    poll_until("the first tick to reach the database", || {
        fake.swallowed() > swallowed
    })
    .await;
    tokio::time::sleep(BOUND + StdDuration::from_millis(1200)).await;
    assert!(
        !sweeper.0.is_finished(),
        "a tick out of time ends the tick, not the sweeper"
    );
    let swallowed = fake.swallowed();
    jump_clock(StdDuration::from_secs(10 * 60 + 1)).await;
    poll_until("the next tick to reach the database", || {
        fake.swallowed() > swallowed
    })
    .await;
    assert!(
        fake.accepted() > accepted,
        "the connection that did not answer was replaced"
    );
    assert!(!sweeper.0.is_finished());
    drop(sweeper);
}

/// The production wiring is where the review put it (a source check: nothing in a test run would
/// notice a bound that was left out): the sweeper's tick goes through the bounded-call helper with
/// the runtime's own limit and one set-based statement; the counters are compiled in every build
/// and logged with every tick.
#[test]
fn the_sweeper_is_bounded_set_based_and_logs_the_counters_in_production_builds() {
    let src = crate::source_corpus::grpc_modes_file("grpc_modes/identity_rotation.rs")
        .replace("\r\n", "\n");
    let body_of = |signature: &str| -> String {
        let start = src
            .find(signature)
            .unwrap_or_else(|| panic!("{signature} exists"));
        let end = src[start..].find("\n}\n").expect("the function ends") + start;
        src[start..end].to_string()
    };
    let tick = body_of("pub(crate) async fn sweep_tick(");
    assert!(
        tick.contains("within_db_bound_on(&state.business_db, state.db_call_limit"),
        "{tick}"
    );
    assert!(tick.contains("sweep_expired(&db, SWEEP_BATCH)"), "{tick}");
    let spawn = body_of("pub(crate) fn spawn_sweeper(");
    assert!(spawn.contains("sweep_tick(&state)"), "{spawn}");
    assert!(spawn.contains("log_counters("), "{spawn}");
    assert!(
        !spawn.contains("state.db()"),
        "the sweeper's tick does not reach for a connection outside the bound: {spawn}"
    );

    // one statement, batch-limited, rows the other replica holds are skipped, the audit rows are
    // written by the same statement
    let sql = src
        .split("const SWEEP_SQL: &str = \"")
        .nth(1)
        .and_then(|rest| rest.split("\";\n").next())
        .expect("the sweep statement");
    assert!(sql.contains("LIMIT $1"), "{sql}");
    assert!(sql.contains("FOR UPDATE OF s SKIP LOCKED"), "{sql}");
    assert!(sql.contains("INSERT INTO audit_log"), "{sql}");
    assert!(
        sql.contains("FOR KEY SHARE SKIP LOCKED"),
        "the cluster row is locked before the server row: {sql}"
    );
    assert!(
        !body_of("pub(crate) async fn sweep_expired(").contains("for row in"),
        "no loop of statements"
    );

    // F15: the counters exist in a production build (not under cfg(test)) and are logged
    assert!(
        !src.contains("#[cfg(test)]\npub(crate) fn counters"),
        "counters() is compiled in production builds"
    );
    assert!(
        !src.contains("#[cfg(test)]\n#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]\npub(crate) struct Counters"),
        "Counters is compiled in production builds"
    );
    let log = body_of("pub(crate) fn log_counters(");
    for field in [
        "staged",
        "reissued",
        "promoted_by_ack",
        "promoted_by_hello",
        "already_current",
        "expired",
        "refused_renewals",
        "refused_acknowledgements",
    ] {
        assert!(
            log.contains(&format!("{field} = c.{field}")),
            "{field}: {log}"
        );
    }
    assert!(!log.contains("secret ="), "numbers only: {log}");
}
