//! The hold-off of `PgPool::get` after a failed reconnect (VEZHA-214).
//!
//! VEZHA-96 bounds one reconnect at 10 s and VEZHA-218 lets the callers that QUEUED on a failing
//! attempt share its failure. A caller that asks just AFTER the failure still made an attempt of
//! its own, a whole bound long, and the callers behind it queued on it in turn: against a database
//! that drops packets, N such callers were served about N x 10 s apart. The pool now remembers
//! the failure for `RECONNECT_BACKOFF` and answers its 503 at once in that window.
//!
//! The tests use a pool with a SHORT connect bound and a clock of their own that they move by
//! hand (`PgPool::with_reconnect_settings`): the window is never waited out. The database is the
//! fake of `db_fault_harness` (a connect that is accepted and then swallowed, as by a firewall
//! that drops packets, is what makes an attempt last its whole bound), so there is no server and
//! the tests are in every `cargo test`.

use super::db_fault_harness::FaultyPostgres;
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// The bound of one reconnect attempt in these tests (the production one is 10 s).
const BOUND: StdDuration = StdDuration::from_millis(1500);
/// The hold-off window of these tests, moved past by `ManualClock::advance`, never waited for.
const WINDOW: StdDuration = StdDuration::from_secs(1);

/// A clock that only moves when the test says so.
#[derive(Clone)]
struct ManualClock {
    base: Instant,
    elapsed_ms: Arc<AtomicU64>,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            elapsed_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn as_clock(&self) -> BackoffClock {
        let this = self.clone();
        Arc::new(move || {
            this.base + StdDuration::from_millis(this.elapsed_ms.load(Ordering::SeqCst))
        })
    }

    fn advance(&self, by: StdDuration) {
        self.elapsed_ms
            .fetch_add(by.as_millis() as u64, Ordering::SeqCst);
    }
}

/// A pool on the fake with a condemned connection (so that the next `get()` must reconnect).
async fn condemned_pool(fake: &FaultyPostgres, clock: &ManualClock) -> PgPool {
    let pool = PgPool::new(fake.url(), "backoff-test")
        .await
        .unwrap()
        .with_reconnect_settings(BOUND, WINDOW, clock.as_clock());
    assert!(pool.get().await.is_ok(), "a healthy pool");
    assert!(pool.mark_stalled(pool.generation()));
    pool
}

/// The window is measured from the failure, ends when it is over, and a success forgets it.
#[test]
fn the_hold_off_lasts_the_window_after_a_failure_and_a_success_clears_it() {
    let clock = ManualClock::new();
    let backoff = ReconnectBackoff::new(WINDOW, clock.as_clock());
    assert!(!backoff.holding_off(), "no failure, no hold-off");
    backoff.failed();
    assert!(backoff.holding_off());
    clock.advance(WINDOW - StdDuration::from_millis(1));
    assert!(backoff.holding_off(), "still inside the window");
    clock.advance(StdDuration::from_millis(1));
    assert!(!backoff.holding_off(), "the window is over");
    backoff.failed();
    assert!(backoff.holding_off(), "a new failure starts a new window");
    backoff.succeeded();
    assert!(!backoff.holding_off(), "a connection forgets the failure");
    // a zero window (the default of a test process) never holds anything off
    let none = ReconnectBackoff::new(StdDuration::ZERO, clock.as_clock());
    none.failed();
    assert!(!none.holding_off());
}

/// THE STORM. The database drops packets, so one attempt lasts the whole bound. The first caller
/// waits that bound and fails; the 16 that ask right after it (the queue of a busy server) get
/// the pool's 503 at ONCE and make no attempt (the endpoint accepts nothing new) instead of
/// 16 x BOUND one after another. After the window one caller tries for all 16 behind it: about
/// ONE bound for the lot, one attempt.
#[tokio::test]
async fn callers_after_a_failed_reconnect_fail_fast_instead_of_one_bound_each() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = condemned_pool(&fake, &clock).await;
    fake.blackhole();
    let attempts = fake.accepted();

    let started = Instant::now();
    let first = pool
        .get()
        .await
        .err()
        .expect("the blackholed connect fails");
    assert!(
        started.elapsed() >= BOUND,
        "premise: the first attempt lasts the whole bound ({:?})",
        started.elapsed()
    );
    assert_eq!(fake.accepted(), attempts + 1, "one attempt");
    assert_eq!(first.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(first.code, 0x0009_0001);

    // inside the window: 16 callers, all answered at once, no attempt
    let started = Instant::now();
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let pool = pool.clone();
        callers.spawn(async move { pool.get().await.err() });
    }
    while let Some(answer) = callers.join_next().await {
        let err = answer.unwrap().expect("held off: the pool's error");
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.code, 0x0009_0001);
    }
    assert!(
        started.elapsed() < BOUND / 2,
        "16 callers in the window must fail fast, not wait a bound each: {:?}",
        started.elapsed()
    );
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "no attempt inside the window"
    );

    // after the window: ONE attempt for all of them, about one bound in all
    clock.advance(WINDOW);
    let started = Instant::now();
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let pool = pool.clone();
        callers.spawn(async move { pool.get().await.is_err() });
    }
    while let Some(failed) = callers.join_next().await {
        assert!(failed.unwrap(), "the database still does not answer");
    }
    let took = started.elapsed();
    assert!(
        took >= BOUND && took < BOUND * 2,
        "one attempt for 16 callers, about one bound, not 16: {took:?}"
    );
    assert_eq!(fake.accepted(), attempts + 2, "one more attempt, for all");
}

/// A recovered database is never masked for longer than the window: held off until the window is
/// over, and the first `get()` after it connects.
#[tokio::test]
async fn the_hold_off_never_masks_a_recovered_database_past_its_window() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = condemned_pool(&fake, &clock).await;
    let generation = pool.generation();
    fake.refuse_new_connections();
    assert!(pool.get().await.is_err(), "the refused reconnect fails");
    fake.restore();
    let attempts = fake.accepted();

    clock.advance(WINDOW - StdDuration::from_millis(100));
    assert!(
        pool.get().await.is_err(),
        "the database is back but the window is not over"
    );
    assert_eq!(fake.accepted(), attempts, "and nobody even tried");

    clock.advance(StdDuration::from_millis(100));
    assert!(pool.get().await.is_ok(), "window over: the pool reconnects");
    assert_eq!(pool.generation(), generation + 1);
    assert_eq!(fake.accepted(), attempts + 1);
}

/// A success resets the hold-off: after a connection is made INSIDE a window (the forced
/// reconnect ignores the window) the next failure of a connection finds no memory of the old one.
#[tokio::test]
async fn a_connection_made_inside_the_window_clears_the_hold_off() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = condemned_pool(&fake, &clock).await;
    fake.refuse_new_connections();
    assert!(pool.get().await.is_err());
    assert!(pool.health.backoff.holding_off(), "premise: held off");
    fake.restore();
    pool.force_reconnect().await;
    assert!(!pool.health.backoff.holding_off(), "a success clears it");
    // the clock did not move: without the reset this `get()` would be held off
    assert!(pool.mark_stalled(pool.generation()));
    assert!(
        pool.get().await.is_ok(),
        "the next reconnect is not held off by the failure before the success"
    );
}

/// The production hold-off is three seconds (one until VEZHA-251) and the test process has none
/// (source check, like the connect bound's: nothing in a test run would notice a change to the
/// production value).
#[test]
fn a_production_build_holds_off_for_three_seconds() {
    let main = include_str!("pg_pool.rs").replace("\r\n", "\n");
    assert_eq!(main.matches("const RECONNECT_BACKOFF").count(), 2);
    assert_eq!(
        main.matches(
            "#[cfg(not(test))]\nconst RECONNECT_BACKOFF: StdDuration = StdDuration::from_secs(3);\n"
        )
        .count(),
        1,
        "a production build holds off for 3 s after a failed reconnect"
    );
    assert_eq!(
        main.matches("#[cfg(test)]\nconst RECONNECT_BACKOFF: StdDuration = StdDuration::ZERO;\n")
            .count(),
        1
    );
    assert!(
        main.contains("ReconnectBackoff::new(RECONNECT_BACKOFF, Arc::new(Instant::now))"),
        "the pool takes the window from the constant and the time from the system clock"
    );
}

/// QA (VEZHA-214): a caller that is HELD OFF does not renew the hold-off. The window is measured
/// from the failed attempt alone: refusals inside it (however many, however late) leave its end
/// where it was, so the database is never masked for longer than one window after the failure;
/// the attempt that fails after the window starts a window of its own.
#[tokio::test]
async fn a_refusal_inside_the_window_does_not_extend_it() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let clock = ManualClock::new();
    let pool = condemned_pool(&fake, &clock).await;
    fake.refuse_new_connections();
    assert!(pool.get().await.is_err(), "the failed attempt, at t = 0");
    let attempts = fake.accepted();

    // refusals late in the window; had one of them renewed it, t = 1.1 s would still be inside
    clock.advance(StdDuration::from_millis(900));
    for _ in 0..5 {
        assert!(pool.get().await.is_err(), "held off at t = 0.9 s");
    }
    assert_eq!(fake.accepted(), attempts, "no attempt inside the window");
    clock.advance(StdDuration::from_millis(200));
    assert!(pool.get().await.is_err(), "the database still refuses");
    assert_eq!(
        fake.accepted(),
        attempts + 1,
        "t = 1.1 s: the window ended where the FAILURE put it, so this caller tried"
    );

    // the failure of that attempt starts a window of its own: 1.1 s -> 2.1 s
    clock.advance(StdDuration::from_millis(900));
    assert!(pool.get().await.is_err());
    assert_eq!(fake.accepted(), attempts + 1, "t = 2.0 s: held off again");
    clock.advance(StdDuration::from_millis(200));
    fake.restore();
    assert!(pool.get().await.is_ok(), "t = 2.2 s: the pool reconnects");
    assert_eq!(fake.accepted(), attempts + 2);
}
