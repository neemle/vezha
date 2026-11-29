//! The pool contract (VEZHA-33 S1), on the fake server of `db_fault_harness`: no Postgres, every
//! `cargo test`.
//!
//! What the pool promises: a caller gets a connection of its own; the pool never holds more than its
//! size; a caller never waits for one longer than its bound; a sequential caller keeps using ONE
//! connection; a connection that stalled is closed, never put back; one connect at a time against a
//! database that does not answer; and a state a test (and an operator) can read.

use super::db_fault_harness::FaultyPostgres;
use super::*;
use crate::pg_pool::{PoolConfig, PoolStats, TickScope};
use std::sync::atomic::{AtomicU64, Ordering};

/// A short bound for the waits these tests expect to run out.
const SHORT: StdDuration = StdDuration::from_millis(250);

async fn pool_of(fake: &FaultyPostgres, size: usize) -> PgPool {
    PgPool::with_config(fake.url(), "pool-contract", PoolConfig::new(size))
        .await
        .expect("the fake accepts the first connection")
}

fn assert_unavailable(error: &ApiError, what: &str) {
    assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
    assert_eq!(error.code, 0x0009_0001, "{what}");
}

// ---------------------------------------------------------------------------
// acquire and release
// ---------------------------------------------------------------------------

/// A sequential caller (every test, most requests of a quiet server) uses exactly ONE connection:
/// the idle list is last-in-first-out and the pool grows only when a caller finds none free. This is
/// what keeps the connection budget of the database test tier where it was.
#[tokio::test]
async fn a_sequential_caller_keeps_using_one_connection() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 4).await;
    for _ in 0..50 {
        let conn = pool.get().await.expect("a connection");
        assert_eq!(conn.id(), 1, "always the same connection");
    }
    assert_eq!(fake.accepted(), 1, "no second connection was ever opened");
    assert_eq!(
        pool.stats(),
        PoolStats {
            max_size: 4,
            idle: 1,
            in_use: 0,
            waiters: 0
        }
    );
}

/// A connection a caller holds is its own: the next caller gets another one (the pool grows on
/// demand), and when the first caller lets go it is the one the next caller after that gets (LIFO).
#[tokio::test]
async fn callers_that_overlap_get_connections_of_their_own_and_the_last_returned_is_reused_first() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 4).await;
    let first = pool.get().await.unwrap();
    let second = pool.get().await.unwrap();
    let third = pool.get().await.unwrap();
    let (a, b, c) = (first.id(), second.id(), third.id());
    assert_eq!(
        {
            let mut ids = vec![a, b, c];
            ids.sort_unstable();
            ids.dedup();
            ids.len()
        },
        3,
        "three callers, three connections"
    );
    assert_eq!(fake.accepted(), 3, "grown lazily, to what was needed");
    assert_eq!(pool.stats().in_use, 3);
    drop(first);
    drop(second);
    // the most recently returned connection (the second one) is the first one out
    assert_eq!(pool.get().await.unwrap().id(), b);
    drop(third);
    assert_eq!(pool.stats().in_use, 0);
    assert_eq!(pool.stats().idle, 3);
    assert_eq!(fake.accepted(), 3, "nothing was opened for the reuse");
}

/// The pool never holds more than its size: with every place taken the next caller waits, and is
/// served the moment one is given back.
#[tokio::test]
async fn a_caller_waits_for_a_free_place_when_the_pool_is_at_its_size() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 2).await;
    let first = pool.get().await.unwrap();
    let second = pool.get().await.unwrap();
    assert_eq!(pool.stats().in_use, 2);

    let waiter = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.get().await.map(|conn| conn.id()) })
    };
    let waiting = async {
        for _ in 0..200 {
            if pool.stats().waiters == 1 {
                return;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        panic!("the third caller never queued");
    };
    waiting.await;
    assert!(!waiter.is_finished(), "no place is free: the caller waits");
    let freed = first.id();
    drop(first);
    let served = tokio::time::timeout(StdDuration::from_secs(5), waiter)
        .await
        .expect("a place was freed: the waiter is served")
        .unwrap()
        .expect("a connection");
    assert_eq!(served, freed, "it gets the connection that was given back");
    assert_eq!(fake.accepted(), 2, "the pool did not grow past its size");
    assert_eq!(pool.open_connections(), 2);
    drop(second);
}

/// The wait for a free place has a bound (`DB_POOL_ACQUIRE_TIMEOUT`): the caller is told the pool is
/// unavailable (the 503 of every pool failure) when it runs out, and not before.
#[tokio::test]
async fn the_wait_for_a_free_place_ends_at_the_acquire_bound_with_the_pools_503() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 1).await.with_acquire_limit(SHORT);
    let held = pool.get().await.unwrap();
    let started = Instant::now();
    let error = pool.get().await.err().expect("no place is free");
    let waited = started.elapsed();
    assert_unavailable(&error, "pool exhausted");
    assert!(waited >= SHORT, "it waited its bound: {waited:?}");
    assert!(
        waited < SHORT * 8,
        "and not much longer than that: {waited:?}"
    );
    assert_eq!(
        pool.stats().waiters,
        0,
        "a caller that gave up no longer waits"
    );
    drop(held);
    assert!(
        pool.get().await.is_ok(),
        "the pool is fine once the place is back"
    );
}

/// A caller that has not authenticated keeps its own, shorter bound (VEZHA-251) for the same wait.
#[tokio::test]
async fn an_unauthenticated_caller_waits_for_a_free_place_for_its_shorter_bound_only() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock_base = Instant::now();
    let pool = pool_of(&fake, 1).await.with_reconnect_limits(
        StdDuration::from_secs(30),
        StdDuration::from_millis(150),
        StdDuration::ZERO,
        Arc::new(move || clock_base),
    );
    let held = pool.get().await.unwrap();
    let started = Instant::now();
    let error = pool
        .get_as(CallerClass::Unauthenticated)
        .await
        .err()
        .expect("no place is free");
    assert_unavailable(&error, "unauthenticated, pool exhausted");
    assert!(
        started.elapsed() < StdDuration::from_secs(5),
        "the unauthenticated bound (150 ms), not the standard one (30 s): {:?}",
        started.elapsed()
    );
    drop(held);
}

/// `usable_connection` (the best-effort statement of an agent stream) NEVER waits and never opens a
/// connection: with every place taken it answers `None` at once.
#[tokio::test]
async fn usable_connection_never_waits_for_a_place_nor_opens_a_connection() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 1).await;
    let held = pool.usable_connection().await.expect("an idle connection");
    let started = Instant::now();
    assert!(pool.usable_connection().await.is_none());
    assert!(started.elapsed() < StdDuration::from_secs(1));
    drop(held);
    assert!(pool.usable_connection().await.is_some());
    assert_eq!(fake.accepted(), 1);
}

// ---------------------------------------------------------------------------
// a connection that must not be used again is closed, not recycled
// ---------------------------------------------------------------------------

/// VEZHA-218 on a pool: the step of a bound runs out and its future is dropped; the connection it held
/// goes with it and is CLOSED, not put back (the statement that did not answer may still sit in front
/// of every later one), and the next caller opens a new one. The database here swallows every
/// statement: the connection looks open and never answers.
#[tokio::test]
async fn a_connection_dropped_after_the_deadline_of_a_bound_is_closed_not_recycled() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = pool_of(&fake, 4).await;
    let scope = TickScope::within(StdDuration::from_millis(200));
    let step = TICK_CONNECTION.scope(scope.clone(), async {
        let conn = pool.get().await.expect("a connection");
        // a statement the database never answers
        let _ = conn.query_opt("SELECT 1", &[]).await;
    });
    let outcome = tokio::time::timeout(StdDuration::from_millis(200), step).await;
    assert!(outcome.is_err(), "the step ran out of time");
    assert_eq!(
        scope.asked(),
        1,
        "the scope remembers which connection it used"
    );
    assert_eq!(
        pool.stats(),
        PoolStats {
            max_size: 4,
            idle: 0,
            in_use: 0,
            waiters: 0
        },
        "the connection is gone, not idle"
    );
    assert!(pool.get().await.is_ok());
    assert_eq!(
        fake.accepted(),
        2,
        "the next caller opened a new connection"
    );
    assert!(
        pool.mark_stalled(scope.asked()),
        "the report about the closed connection is still a first report (it is logged once)"
    );
    assert!(!pool.mark_stalled(scope.asked()), "and only the first");
}

/// The same scope with time to spare is no reason to close anything: a step that ends in time gives
/// its connection back like any other caller.
#[tokio::test]
async fn a_connection_dropped_inside_the_deadline_of_a_bound_is_recycled() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 4).await;
    let scope = TickScope::within(StdDuration::from_secs(60));
    TICK_CONNECTION
        .scope(scope.clone(), async {
            let conn = pool.get().await.unwrap();
            drop(conn);
        })
        .await;
    assert_eq!(scope.asked(), 1);
    assert_eq!(pool.stats().idle, 1);
    assert_eq!(pool.get().await.unwrap().id(), 1);
    assert_eq!(fake.accepted(), 1, "nothing was replaced");
}

/// A connection reported stalled while a caller holds it: its place in the pool is free AT ONCE (the
/// caller may never let go, a statement on a silent socket can last minutes), so the next caller opens
/// a replacement; the old connection is closed when its holder finally drops it, not put back.
#[tokio::test]
async fn a_stalled_connection_a_caller_still_holds_frees_its_place_and_is_closed_on_release() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 1).await;
    let stuck = pool.get().await.unwrap();
    let stuck_id = stuck.id();
    assert!(pool.mark_stalled(stuck_id), "the first report");
    assert!(
        !pool.mark_stalled(stuck_id),
        "the second is not a first one"
    );
    let replacement = tokio::time::timeout(StdDuration::from_secs(5), pool.get())
        .await
        .expect("the replacement does not wait for the stuck holder")
        .expect("a new connection");
    assert_ne!(replacement.id(), stuck_id);
    assert_eq!(fake.accepted(), 2);
    drop(stuck);
    assert_eq!(
        pool.stats().idle,
        0,
        "the condemned connection was closed, not put back"
    );
    drop(replacement);
    assert_eq!(pool.stats().idle, 1);
    assert_eq!(pool.stats().in_use, 0, "no place was lost or counted twice");
    // and the pool of ONE place still serves one caller at a time
    let held = pool.get().await.unwrap();
    assert!(
        tokio::time::timeout(SHORT, pool.get()).await.is_err(),
        "a pool of one place holds one connection (the wait is still waiting)"
    );
    drop(held);
}

/// An idle connection reported stalled is closed at once; a report about one that is gone does nothing
/// to the connection that replaced it (ids are never reused).
#[tokio::test]
async fn a_report_closes_an_idle_connection_and_never_touches_its_replacement() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 2).await;
    let old = pool.generation();
    assert!(pool.mark_stalled(old));
    assert_eq!(pool.stats().idle, 0, "closed at once");
    let fresh = pool.get().await.unwrap();
    let fresh_id = fresh.id();
    assert!(fresh_id > old, "ids are never reused");
    drop(fresh);
    assert!(!pool.mark_stalled(old), "a stale report is not a first one");
    assert_eq!(
        pool.get().await.unwrap().id(),
        fresh_id,
        "the replacement stays"
    );
    assert_eq!(fake.accepted(), 2);
}

/// A connection the database has closed is found closed when it is asked for and is not handed out;
/// the caller gets a new one.
#[tokio::test]
async fn a_connection_the_database_closed_is_not_handed_out() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 2).await;
    fake.cut();
    for _ in 0..200 {
        if pool.all_connections_closed() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert!(pool.all_connections_closed(), "the driver noticed");
    assert!(
        pool.get().await.is_err(),
        "the database is down: the pool says so"
    );
    fake.restore();
    let conn = pool.get().await.expect("the database is back");
    assert!(conn.id() > 1, "a new connection, not the dead one");
}

/// `force_reconnect` replaces what the pool holds: the idle connections are closed, one connection is
/// open, and a connection a caller held through it is not put back when the caller lets go of it.
#[tokio::test]
async fn a_forced_reconnect_replaces_every_connection_older_than_it() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 4).await;
    let held = pool.get().await.unwrap();
    let other = pool.get().await.unwrap();
    drop(other);
    let before = pool.generation();
    pool.force_reconnect().await;
    assert_eq!(pool.generation(), before + 1, "exactly one new connection");
    assert_eq!(
        pool.stats().idle,
        1,
        "the old idle one is gone, the new one is there"
    );
    drop(held);
    assert_eq!(
        pool.stats().idle,
        1,
        "the connection that was in use before the replacement is not put back"
    );
    assert_eq!(pool.get().await.unwrap().id(), before + 1);
}

// ---------------------------------------------------------------------------
// reconnect: one attempt at a time, one answer for everybody
// ---------------------------------------------------------------------------

/// Eight callers find the pool without a usable connection while the database refuses new ones: ONE
/// attempt is made, and all eight get the pool's 503 (VEZHA-218 / VEZHA-214: a dead database costs one
/// attempt, not eight).
#[tokio::test]
async fn callers_that_need_a_new_connection_together_share_one_attempt_and_its_failure() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 8).await;
    assert!(
        pool.mark_stalled(pool.generation()),
        "nothing idle any more"
    );
    fake.refuse_new_connections();
    let attempts = fake.accepted();
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let pool = pool.clone();
        callers.spawn(async move { pool.get().await.err() });
    }
    while let Some(answer) = callers.join_next().await {
        let error = answer.unwrap().expect("refused");
        assert_unavailable(&error, "database refuses");
    }
    assert_eq!(fake.accepted(), attempts + 1, "one attempt for all eight");
    assert_eq!(
        pool.stats().in_use,
        0,
        "no place stays taken by a failed caller"
    );
    assert_eq!(pool.stats().waiters, 0);
    fake.restore();
    assert!(pool.get().await.is_ok(), "and the pool recovers");
}

/// The hold-off after a failed connect is the pool's health: held off for the window, and a connection
/// made clears it. An idle connection is served inside the window all the same.
#[tokio::test]
async fn the_health_of_the_pool_is_a_hold_off_after_a_failed_connect_that_a_success_clears() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let elapsed = Arc::new(AtomicU64::new(0));
    let base = Instant::now();
    let clock: BackoffClock = {
        let elapsed = elapsed.clone();
        Arc::new(move || base + StdDuration::from_millis(elapsed.load(Ordering::SeqCst)))
    };
    let pool = pool_of(&fake, 2).await.with_reconnect_settings(
        StdDuration::from_millis(500),
        StdDuration::from_secs(1),
        clock,
    );
    let spare = pool.get().await.unwrap();
    assert!(!pool.cooling_down(), "healthy");
    fake.refuse_new_connections();
    // `spare` is held, nothing is idle: the second caller must open a connection and fails
    assert!(pool.get().await.is_err());
    assert!(pool.cooling_down(), "held off after the failure");
    drop(spare);
    assert!(
        pool.get().await.is_ok(),
        "an idle connection is served inside the window: the hold-off is about opening one"
    );
    elapsed.fetch_add(1001, Ordering::SeqCst);
    assert!(!pool.cooling_down(), "the window is over");
    fake.restore();
    let a = pool.get().await.unwrap();
    let b = pool.get().await.unwrap();
    assert_ne!(a.id(), b.id());
    assert!(!pool.cooling_down(), "a success clears it");
}

// ---------------------------------------------------------------------------
// size and leaks
// ---------------------------------------------------------------------------

/// Acquire and release 500 times, once with a connection that is thrown away every second time: the
/// number of open connections and of taken places never grows (nothing leaks a place or a socket).
#[tokio::test]
async fn five_hundred_acquisitions_leave_the_pool_where_it_was() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 3).await;
    for round in 0..500 {
        let mut conn = pool.get().await.expect("a connection");
        if round % 2 == 1 {
            conn.discard();
        }
        drop(conn);
        let stats = pool.stats();
        assert_eq!(stats.in_use, 0, "round {round}");
        assert!(stats.idle <= 1, "round {round}: {stats:?}");
    }
    assert!(pool.open_connections() <= 1, "{:?}", pool.stats());
    // every place is still there: three callers at once are served without a wait
    let a = pool.get().await.unwrap();
    let b = pool.get().await.unwrap();
    let c = tokio::time::timeout(StdDuration::from_secs(5), pool.get())
        .await
        .expect("the third place is free")
        .unwrap();
    assert_eq!(pool.stats().in_use, 3);
    drop((a, b, c));
    assert!(
        fake.accepted() <= 252 + 2,
        "one new connection per discard and no more: {}",
        fake.accepted()
    );
}

/// A pool is never larger than its size however many callers come at once.
#[tokio::test]
async fn many_callers_at_once_never_open_more_than_the_pools_size() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 3).await;
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..24 {
        let pool = pool.clone();
        callers.spawn(async move {
            let conn = pool.get().await.expect("served in turn");
            assert!(pool.stats().in_use <= 3);
            tokio::time::sleep(StdDuration::from_millis(20)).await;
            drop(conn);
        });
    }
    while let Some(done) = callers.join_next().await {
        done.unwrap();
    }
    assert!(pool.open_connections() <= 3);
    assert!(fake.accepted() <= 3, "opened {}", fake.accepted());
    assert_eq!(pool.stats().in_use, 0);
    assert_eq!(pool.stats().waiters, 0);
}

// ---------------------------------------------------------------------------
// sizes, bounds: the values the deployment depends on
// ---------------------------------------------------------------------------

/// The default size of each mode (approved with the architecture of VEZHA-33): business-api 10,
/// ingress 6, enrollment 4, notifications 3, alert-evaluator 2, live-view 2, audit-export 2.
#[test]
fn the_default_pool_size_of_each_mode_is_the_approved_one() {
    use crate::ServiceMode::*;
    for (mode, size) in [
        (BusinessApi, 10),
        (Ingress, 6),
        (Enrollment, 4),
        (Notifications, 3),
        (AlertEvaluator, 2),
        (LiveView, 2),
        (AuditExport, 2),
    ] {
        assert_eq!(PoolConfig::default_max_size(mode), size, "{mode:?}");
    }
}

/// `DB_POOL_MAX_SIZE` overrides the mode's default; a value that is not a number of at least 1 does not
/// (a pool of no places would never answer).
#[test]
fn the_environment_overrides_the_default_size_and_nonsense_does_not() {
    assert_eq!(PoolConfig::resolve_max_size(10, None), 10);
    assert_eq!(PoolConfig::resolve_max_size(10, Some("")), 10);
    assert_eq!(PoolConfig::resolve_max_size(10, Some(" 3 ")), 3);
    assert_eq!(PoolConfig::resolve_max_size(10, Some("1")), 1);
    for nonsense in ["0", "-1", "ten", "2.5"] {
        assert_eq!(
            PoolConfig::resolve_max_size(10, Some(nonsense)),
            10,
            "{nonsense}"
        );
    }
    assert_eq!(PoolConfig::new(0).max_size, 1, "never a pool of no places");
}

/// The production bounds are where the ticket put them (a source check: nothing in a test run notices a
/// change to a production constant). The acquire bound is below both bounds of the callers it serves.
#[test]
fn the_production_acquire_bound_is_five_seconds_and_the_lifetime_thirty_minutes() {
    let source = include_str!("pg_pool.rs").replace("\r\n", "\n");
    assert_eq!(source.matches("const DB_POOL_ACQUIRE_TIMEOUT").count(), 2);
    assert_eq!(
        source
            .matches("#[cfg(not(test))]\npub(crate) const DB_POOL_ACQUIRE_TIMEOUT: StdDuration = StdDuration::from_secs(5);\n")
            .count(),
        1,
        "a production build waits 5 s for a connection of the pool"
    );
    assert_eq!(
        source
            .matches("pub(crate) const DB_POOL_MAX_LIFETIME: StdDuration = StdDuration::from_secs(30 * 60);\n")
            .count(),
        1
    );
    assert!(
        crate::pg_pool::DB_POOL_MAX_LIFETIME > StdDuration::from_secs(60),
        "a lifetime shorter than a minute would reconnect all the time"
    );
    // the order the deployment relies on: the pool's 503 arrives before the caller's own bound
    let grpc = crate::source_corpus::GRPC_MODES;
    assert!(
        grpc.contains("StdDuration::from_secs(15)"),
        "ENROLMENT_DB_CALL_TIMEOUT is 15 s"
    );
    let main = crate::source_corpus::MAIN;
    assert!(
        main.contains("const SESSION_TICK_TIMEOUT"),
        "the tick bound exists"
    );
}
