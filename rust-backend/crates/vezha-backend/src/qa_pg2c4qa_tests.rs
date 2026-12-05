//! VEZHA-35 PG2c-4 QA: tests the review added to the dev's own (adding tests is always allowed, rulebook 701.1).
//!
//! Plain tier (the fake server of `db_fault_harness`): everything here is a COUNT or an answer, never a duration.

use super::db_fault_harness::FaultyPostgres;
use super::*;
use crate::pg_pool::{PoolConfig, VERIFY_IDLE_AFTER};

/// The check is given 300 ms here (the product's is 1 s).
const BOUND: StdDuration = StdDuration::from_millis(300);

/// Twice the product's idleness threshold, given to a connection by hand.
const LONG_IDLE: StdDuration = StdDuration::from_secs(10);

/// v08 of the dev's plants, killed by BEHAVIOUR (the dev's own test only reads the text): the SECOND place of `get_as` that takes an idle
/// connection (after the connect lock, when "somebody else may have opened one, or given one back, while this caller waited its turn")
/// verifies too. A caller waits for the connect lock; a connection comes back meanwhile and has sat idle for long; the caller must not
/// be handed it unasked. The fake fails every statement, so a connection that is asked is closed and replaced (a new id, a second
/// accepted connection); one that is handed out unasked keeps its id.
#[tokio::test]
async fn a_connection_that_comes_back_while_a_caller_waits_for_the_connect_lock_is_verified_too() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::with_config(fake.url(), "qa-pg2c4-lock", PoolConfig::new(2))
        .await
        .expect("a pool")
        .with_verification(VERIFY_IDLE_AFTER, BOUND);
    let held = pool.get().await.expect("the pool's one connection");
    let first = held.id();
    // another caller's connect is in progress: the single-attempt lock is taken
    let connecting = pool.health.reconnecting.lock().await;
    let waiter = tokio::spawn({
        let pool = pool.clone();
        async move { pool.get().await.map(|conn| conn.id()) }
    });
    // the waiter has no idle connection to take (the only one is held) and runs up to the wait for the lock (a current-thread runtime:
    // a yield lets it run until it cannot go on)
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        pool.stats().idle,
        0,
        "premise: nothing idle at the first look"
    );
    // the connection comes back and it is OLD, then the lock is let go
    drop(held);
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    drop(connecting);
    let id = waiter
        .await
        .expect("the waiter ran")
        .expect("it got a connection");
    assert!(
        id > first,
        "the old idle connection was asked, failed its check and was replaced ({id} against {first})"
    );
    assert_eq!(fake.accepted(), 2, "one new connection was opened");
}

/// t02 of the dev's plants, killed by BEHAVIOUR (the dev's own kill is a text pin of the source): a session tick asks the access port AS
/// A SESSION TICK (`as_session_tick` in `session_tick_outcome_within`), which makes the adapter's pool give a tick that queued behind
/// another caller's FAILED connect an attempt of its own instead of the failure it would otherwise adopt. The endpoint forwards to a port
/// nobody listens on and takes 400 ms to fail every new connection: an ordinary call starts the connect, the tick queues behind it, the
/// connect fails; the tick must then dial itself (a second connection accepted), not share the failure (one). Counts, not durations: the
/// delay only keeps the tick in the queue.
#[tokio::test]
async fn a_tick_that_queued_behind_a_failed_connect_makes_an_attempt_of_its_own() {
    use crate::http::ws_session::{SessionRecheck, SessionVerdict, session_tick_within};
    let endpoint = FaultyPostgres::forwarding("postgres://postgres@127.0.0.1:1/none").await;
    endpoint.delay_new_connections(StdDuration::from_millis(400));
    let access = crate::pg2c3_standing_tests::adapter_on(endpoint.url(), 4);
    let mut state = (*super::http_harness::TestApp::unconnected().await.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        cluster_access: access.clone(),
        ..(*state.ports).clone()
    });
    // an ordinary call starts the connect that is going to fail
    let ordinary = tokio::spawn({
        let access = access.clone();
        async move { access.account_standing(Uuid::new_v4()).await }
    });
    while endpoint.accepted() == 0 {
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    // the tick queues behind it
    let verdict = session_tick_within(
        &state,
        Uuid::new_v4(),
        &SessionRecheck::PlatformAdmin,
        StdDuration::from_secs(8),
    )
    .await;
    assert_eq!(verdict, SessionVerdict::Keep, "no answer keeps the session");
    assert!(ordinary.await.expect("the ordinary call ran").is_err());
    assert_eq!(
        endpoint.accepted(),
        2,
        "the ordinary call's attempt and the tick's own: the tick did not adopt the failure it queued behind"
    );
}

/// A caller whose deadline is already over asks nothing and closes nothing: `take_idle_verified` puts the connection it popped back
/// (`remaining.is_zero()`), the caller gets the pool's 503, and the idle connections that sat idle for long are all still there for the next
/// caller. A deadline of zero is the exact case (the permit is free, so the wait for it succeeds at once, and nothing is left to ask in).
/// On a server that never answers a check, a caller that DID ask would have swallowed one statement and closed all three.
#[tokio::test]
async fn a_caller_whose_deadline_is_over_asks_nothing_and_closes_nothing() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::with_config(fake.url(), "qa-pg2c4-late", PoolConfig::new(4))
        .await
        .expect("a pool")
        .with_verification(VERIFY_IDLE_AFTER, BOUND);
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(pool.get().await.expect("a connection"));
    }
    drop(held);
    assert_eq!(pool.stats().idle, 3, "premise: three idle connections");
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    let late = pool.clone().with_acquire_limit(StdDuration::ZERO);
    let error = late
        .get()
        .await
        .err()
        .expect("no time left: the pool's 503");
    assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fake.swallowed(), 0, "nothing was asked of a connection");
    assert_eq!(
        pool.stats().idle,
        3,
        "nothing was closed: the connections wait for a caller that has time"
    );
}
