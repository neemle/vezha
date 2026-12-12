//! VEZHA-35 PG2c-4 (the F-1 of the PG2c-3 QA): the in-tree pool verifies an idle connection when it hands it out.
//!
//! After a network black hole of the database the sockets of the pool look open and nothing comes back; the pool has no bound on a
//! statement, so the first ordinary request took such a connection and waited for ever (PG2c-3: no answer in 15 s). PG2c-3 told the pool
//! about it from the session tick (a generation report), which only worked for a tick that ran out of its own bound, and made the pool
//! hold twice its size while the old holders ran (F-6). The pool now asks a connection that has sat idle for longer than
//! `VERIFY_IDLE_AFTER` an EMPTY query (no SQL text; at most `VERIFY_TIMEOUT`, never beyond the caller's own deadline) before it hands
//! it out; a connection that does not answer is closed and the caller goes on to the next one or opens a new one.
//!
//! Plain tier (the fake server of `db_fault_harness`, no Postgres): the shape and the counts. Database tier: a black hole in front of a
//! REAL server, and what a caller gets after the heal. NOTHING here depends on how long the host takes: idleness is moved by hand
//! (`PgPool::backdate_idle`: the connections were last used 10 s earlier than they were, against the product's 5 s) and the properties
//! are COUNTS (how many connections were opened, how many statements reached the dead end) and answers, never a duration.

use super::db_fault_harness::FaultyPostgres;
use super::*;
use crate::pg_pool::{PoolConfig, VERIFY_IDLE_AFTER, VERIFY_TIMEOUT};

/// A check is given 300 ms here (the product's is 1 s, pinned below): the swallowed ones wait that long, and no test asserts on it.
const BOUND: StdDuration = StdDuration::from_millis(300);

/// The idleness the tests give a connection by hand: twice the product's threshold.
const LONG_IDLE: StdDuration = StdDuration::from_secs(10);

/// A pool with the PRODUCT's idle threshold (5 s) and a short check bound.
async fn pool_of(fake: &FaultyPostgres, size: usize) -> PgPool {
    PgPool::with_config(fake.url(), "pg2c4-verify", PoolConfig::new(size))
        .await
        .expect("the fake accepts the first connection")
        .with_verification(VERIFY_IDLE_AFTER, BOUND)
}

/// `n` connections open at once, then all idle (the pool of a server that has served a crowd).
async fn open_idle(pool: &PgPool, n: usize) {
    let mut held = Vec::new();
    for _ in 0..n {
        held.push(pool.get().await.expect("a connection"));
    }
    drop(held);
    assert_eq!(pool.stats().idle, n, "premise: {n} idle connections");
}

/// The product's numbers are the owner's decision in ONE place and a test pins them (a change is made on purpose): 5 s of idleness, 1 s
/// for the answer.
#[test]
fn the_production_threshold_and_bound_are_5_seconds_and_1_second() {
    assert_eq!(VERIFY_IDLE_AFTER, StdDuration::from_secs(5));
    assert_eq!(VERIFY_TIMEOUT, StdDuration::from_secs(1));
    // the pool of a test process starts with the product's values: the knobs of these tests are set by `with_verification` only
    let health = crate::pg_pool::PoolHealth::new();
    let load =
        |value: &std::sync::atomic::AtomicU64| value.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(load(&health.verify_idle_after_ms), 5_000);
    assert_eq!(load(&health.verify_timeout_ms), 1_000);
}

/// The hot path costs nothing: connections used a moment ago are handed out as they are. On a server that fails every statement a
/// check would close the connection and open another, so one accepted connection after 200 gets says that nothing was asked.
#[tokio::test]
async fn a_connection_used_a_moment_ago_is_not_asked_anything() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    // the pool exactly as the product builds it: no knob of the test
    let pool = PgPool::with_config(fake.url(), "pg2c4-hot", PoolConfig::new(4))
        .await
        .expect("a pool");
    for _ in 0..200 {
        let conn = pool.get().await.expect("a connection");
        assert_eq!(conn.id(), 1, "always the same connection");
    }
    assert_eq!(fake.accepted(), 1, "no connection was closed or opened");
}

/// A connection that has been in use for long is FRESH when it is given back: the idleness is counted from the release, not from the last
/// time it was in the idle list (a busy pool must not ask every connection it hands out).
#[tokio::test]
async fn a_connection_given_back_is_fresh_whatever_it_carried() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 4).await;
    let mut conn = pool.get().await.expect("a connection");
    conn.pretend_it_was_idle_since_long_ago(LONG_IDLE);
    drop(conn);
    let again = pool.get().await.expect("a connection");
    assert_eq!(again.id(), 1, "the same connection, not asked");
    assert_eq!(fake.accepted(), 1);
}

/// A connection that has been idle for longer than the threshold is asked, and one that cannot answer (the fake fails every statement:
/// the check ends in an error at once) is closed and replaced; the replacement is fresh and is handed out again without a check.
#[tokio::test]
async fn an_idle_connection_that_fails_its_check_is_closed_and_the_caller_gets_a_new_one() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = pool_of(&fake, 4).await;
    let first = pool.generation();
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    let conn = pool.get().await.expect("a connection");
    assert_eq!(conn.id(), first + 1, "the idle connection was replaced");
    assert_eq!(fake.accepted(), 2, "one new connection was opened");
    assert_eq!(
        pool.open_connections(),
        1,
        "the old one was closed, not kept"
    );
    drop(conn);
    let again = pool.get().await.expect("a connection");
    assert_eq!(
        again.id(),
        first + 1,
        "the new one is fresh: not asked again"
    );
    assert_eq!(fake.accepted(), 2);
}

/// The black hole: the check of the connection is swallowed. The connection is closed at the bound, and the others that have sat idle as
/// long are closed WITH it, instead of one check each (ten idle connections would otherwise spend the caller's whole deadline on ten
/// checks): exactly ONE statement reached the dead end, and the caller got a new connection.
#[tokio::test]
async fn a_swallowed_check_closes_the_connection_and_every_other_that_sat_idle_as_long() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = pool_of(&fake, 4).await;
    open_idle(&pool, 3).await;
    let accepted = fake.accepted();
    let generation = pool.generation();
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    let conn = pool
        .get()
        .await
        .expect("a new connection within the deadline");
    assert_eq!(
        fake.swallowed(),
        1,
        "ONE check reached the dead end: the other two were closed with the first"
    );
    assert_eq!(fake.accepted(), accepted + 1, "one new connection");
    assert!(conn.id() > generation, "the caller got a NEW connection");
    assert_eq!(
        pool.open_connections(),
        1,
        "the three idle connections are closed"
    );
}

/// The sweep closes the connections that sat idle as long and no other: a connection given back a moment ago survives the check that
/// failed, and is the one the caller gets (nothing new is opened). Three idle connections, the two most recently used backdated.
#[tokio::test]
async fn a_swallowed_check_leaves_a_connection_used_a_moment_ago_alone() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = pool_of(&fake, 4).await;
    open_idle(&pool, 3).await;
    let accepted = fake.accepted();
    let fresh_id = pool.generation() - 2; // the oldest of the three idle connections: position 0
    pool.backdate_idle(LONG_IDLE, 1..3);
    let conn = pool.get().await.expect("a connection");
    assert_eq!(fake.swallowed(), 1, "one check reached the dead end");
    assert_eq!(
        fake.accepted(),
        accepted,
        "nothing was opened: a fresh one was there"
    );
    assert_eq!(
        conn.id(),
        fresh_id,
        "the connection used a moment ago is the one handed out"
    );
    assert_eq!(pool.open_connections(), 1);
}

/// A connection used a moment ago is not asked: after a swallowed check the pool's NEW connection is handed out again and again with
/// nothing asked of it.
#[tokio::test]
async fn the_connection_made_after_a_swallowed_check_is_not_asked() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = pool_of(&fake, 4).await;
    open_idle(&pool, 2).await;
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    drop(pool.get().await.expect("a new connection"));
    let swallowed = fake.swallowed();
    for _ in 0..20 {
        assert!(pool.get().await.is_ok());
    }
    assert_eq!(
        fake.swallowed(),
        swallowed,
        "a connection used just now is not asked"
    );
}

/// The check never outlasts the caller's own deadline: with a deadline of 300 ms and a check bound of 5 s the caller is turned away
/// with the pool's 503 at its deadline, never later, and the connection it was asking is closed (it was not judged healthy).
#[tokio::test]
async fn the_check_is_bounded_by_the_callers_deadline() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::with_config(fake.url(), "pg2c4-deadline", PoolConfig::new(2))
        .await
        .expect("a pool")
        .with_acquire_limit(BOUND)
        .with_verification(VERIFY_IDLE_AFTER, StdDuration::from_secs(5));
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    // The clock is PAUSED from here (after the pool's own connect, which is real I/O): the runtime jumps to the next timer whenever it
    // is idle, so the time the call takes is VIRTUAL and exact, not the host's: a check that ran for its own 5 s would take 5 s of it.
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let outcome = pool.get().await;
    let took = started.elapsed();
    let error = outcome
        .err()
        .expect("no answer, no connection: the pool's 503");
    assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error.code, 0x0009_0001);
    // (what reached the fake is NOT asserted here: under a paused clock the runtime may jump to the timer before the socket's event is
    // dispatched; the swallowed statement is counted by the tests above, in real time)
    assert!(
        took <= BOUND + StdDuration::from_millis(50),
        "the check was cut at the caller's deadline ({BOUND:?}), not at its own 5 s: {took:?} of virtual time"
    );
}

/// The two places in `get_as` that take an idle connection (the fast path and the one after the connect lock) both verify; no other
/// caller of the pool's idle list does (the best-effort `usable_connection*` never waits and never asks), and nothing of PG2c-3's
/// report from the tick is left (a source check of the production text, the pattern of the other source pins of this crate).
#[test]
fn get_as_verifies_at_both_places_and_the_generation_report_is_gone() {
    let source = include_str!("pg_pool.rs");
    let get_as = source
        .split("pub(crate) async fn get_as(")
        .nth(1)
        .expect("get_as");
    let get_as = get_as
        .split("pub(crate) fn cooling_down")
        .next()
        .expect("the end of get_as");
    assert_eq!(
        get_as
            .matches("take_idle_verified(permit, deadline)")
            .count(),
        2,
        "get_as verifies at its fast path and again after the connect lock"
    );
    assert!(
        !get_as.contains("self.take_idle(permit)"),
        "get_as hands out no idle connection unasked"
    );
    assert!(
        !source.contains("mark_generation_stalled"),
        "the generation report of PG2c-3 is gone (F-6: it made a pool of 4 hold 8 connections)"
    );
    let tick = include_str!("http/ws_session.rs");
    assert!(
        !tick.contains("mark_generation_stalled") && !tick.contains("generation_at_start"),
        "the session tick tells the in-tree pool nothing about a generation"
    );
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

/// A connection that answers its check is KEPT (the check went over the wire, the connection is the same one), on a real server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_connection_that_answers_its_check_is_kept() {
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let pool = pool_of_endpoint(&endpoint, 2).await;
    let first = pool.get().await.expect("a connection").id();
    let relayed = endpoint.relayed();
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    let conn = pool.get().await.expect("a connection");
    assert_eq!(conn.id(), first, "the same connection: it answered");
    assert_eq!(endpoint.accepted(), 1, "no connection was opened");
    assert!(
        endpoint.relayed() > relayed,
        "the check went over the wire to the server"
    );
    conn.simple_query("SELECT 1").await.expect("it works");
}

async fn pool_of_endpoint(endpoint: &FaultyPostgres, size: usize) -> PgPool {
    PgPool::with_config(endpoint.url(), "pg2c4-db", PoolConfig::new(size))
        .await
        .expect("a pool")
        .with_verification(VERIFY_IDLE_AFTER, BOUND)
}

/// THE F-1 SCENARIO at the pool: a warm pool, a black hole in front of a real server, the heal. The connections the hole swallowed look
/// open and never answer; the first caller after the heal must get a connection that works. Without the check the statement on a
/// swallowed connection never ends (the outer 60 s is the failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_first_caller_after_a_black_hole_gets_a_connection_that_works() {
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a test database");
    let endpoint = FaultyPostgres::forwarding(db.url()).await;
    let pool = pool_of_endpoint(&endpoint, 4).await;
    open_idle(&pool, 3).await;
    let old: u64 = pool.generation();
    endpoint.blackhole();
    endpoint.restore();
    pool.backdate_idle(LONG_IDLE, 0..usize::MAX);
    let answer = tokio::time::timeout(StdDuration::from_secs(60), async {
        let conn = pool.get().await?;
        let id = conn.id();
        conn.simple_query("SELECT 1")
            .await
            .map_err(|_| ApiError::pool_unavailable())?;
        Ok::<u64, ApiError>(id)
    })
    .await
    .expect("the first caller after the heal is answered: it got a connection that never answers");
    let id = answer.expect("a working connection");
    assert!(
        id > old,
        "a NEW connection, not one of the swallowed: {id} (the old ones were up to {old})"
    );
    // and the pool serves on: a second caller does not need another
    for _ in 0..5 {
        pool.get()
            .await
            .expect("a connection")
            .simple_query("SELECT 1")
            .await
            .expect("it works");
    }
}
