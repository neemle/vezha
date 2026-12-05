//! VEZHA-35 PG2c-5 (F-A of the PG2c-4 QA): the IN-TREE pool's connections against a REAL network black hole (the adapter's are
//! `vezha-adapter-postgres/tests/real_netfault.rs`, which holds the reasoning; the helper that makes the hole is the same file,
//! included below).
//!
//! The idle check of PG2c-4 covers a QUIET pool only: a connection used less than 5 s ago is handed out unasked, and the in-tree pool has
//! no bound on a statement, so a hole that starts right after use left every statement waiting for the kernel (about 15 minutes) and the
//! pool exhausted. The guard (`tcp_user_timeout` 10 s, keepalive 10 s + 3 x 5 s: `connect_postgres_within` dials with it) turns that
//! into an error at ten seconds. Kernel timers, not the host's speed, decide every bound here; the margins are written next to them.
//!
//! Run by `scripts/ci/netfault-tests.sh` (root or `CAP_NET_ADMIN`, `iptables`, `ss`); `#[ignore]`d, `real_netfault` in the names, skipped
//! by the database tier.

use std::time::{Duration, Instant};

use super::*;
use crate::pg_pool::PoolConfig;

#[path = "../../vezha-adapter-postgres/tests/common/netfault.rs"]
mod netfault_support;
use netfault_support::{NetHole, secs};

/// Data sent into a hole ends the connection at 10 s (the kernel clamps its last retransmission timer to the user timeout, so 10 to 11
/// s); three times that is the margin for timer granularity and the tasks' scheduling.
const SENT_INTO_A_HOLE_ENDS_WITHIN: Duration = Duration::from_secs(30);

/// 10 s idle, 3 probes 5 s apart: 25 s at most (less when the user timeout ends it first); twice that.
const IDLE_THROUGH_A_HOLE_ENDS_WITHIN: Duration = Duration::from_secs(50);

/// A pool of `size` connections on a fresh test database, the product's idle threshold and check bound (5 s, 1 s), and the database
/// (kept alive by the caller) whose server the hole is made for.
async fn pool_on_the_test_server(size: usize) -> (crate::pg_test_harness::TestDb, PgPool) {
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a test database");
    let pool = PgPool::with_config(db.url(), "pg2c5-netfault", PoolConfig::new(size))
        .await
        .expect("a pool");
    (db, pool)
}

/// `n` connections used at once and given back: all idle and FRESH (used a moment ago), the state of every connection of a busy replica.
async fn warm(pool: &PgPool, n: usize) {
    let mut held = Vec::new();
    for _ in 0..n {
        let conn = pool.get().await.expect("a connection");
        conn.simple_query("SELECT 1").await.expect("it works");
        held.push(conn);
    }
    drop(held);
    assert_eq!(pool.stats().idle, n, "premise: {n} fresh idle connections");
}

/// `n` callers, each takes a connection and sends `sql`; the tasks' results `(time until the statement ended, ended in an error)`
/// within `outer`; `Err` when at least one had not ended by then.
async fn callers(
    pool: &PgPool,
    n: usize,
    sql: &'static str,
    outer: Duration,
) -> Result<Vec<(Duration, bool)>, ()> {
    let began = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..n {
        let pool = pool.clone();
        tasks.spawn(async move {
            let conn = pool.get().await.expect("a connection");
            let failed = conn.simple_query(sql).await.is_err();
            (began.elapsed(), failed)
        });
    }
    let all = async {
        let mut ended = Vec::new();
        while let Some(done) = tasks.join_next().await {
            ended.push(done.expect("the task ran"));
        }
        ended
    };
    tokio::time::timeout(outer, all).await.map_err(|_| ())
}

/// The first ordinary request after the heal: a connection and a statement, answered; the time is printed (the connections of the hole
/// are closed, so it is one connect).
async fn first_request_after_the_heal(pool: &PgPool, within: Duration) -> Duration {
    let started = Instant::now();
    tokio::time::timeout(within, async {
        let conn = pool.get().await.expect("a connection after the heal");
        conn.simple_query("SELECT 1")
            .await
            .expect("a statement after the heal");
    })
    .await
    .expect(
        "the first request after the heal is answered: it does not wait for a swallowed connection",
    );
    started.elapsed()
}

/// THE F-A SCENARIO on the in-tree pool: three connections used a moment ago (fresh: handed out unasked), the network starts to drop
/// everything, three callers take them and send a statement. Each ends with an error at `tcp_user_timeout`; the first request after
/// the heal is answered. The kernel's view of the option is read too: a keepalive timer of at most 10 s on the pool's connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN): scripts/ci/netfault-tests.sh"]
async fn real_netfault_in_tree_a_hole_right_after_use_ends_the_statements_and_the_pool_serves_after_the_heal()
 {
    let (db, pool) = pool_on_the_test_server(3).await;
    let mut hole = NetHole::to(db.url());
    warm(&pool, 3).await;
    let timers = hole.keepalive_timers();
    eprintln!("netfault in-tree | keepalive timers of the warm pool: {timers:?}");
    // (the harness's own admin connection to the same server, if it holds one, runs the driver's default two hours: only the count of
    // the pool's three is asserted)
    assert!(
        timers
            .iter()
            .filter(|left| **left > 0.0 && **left <= 10.5)
            .count()
            >= 3,
        "three connections with an idle time of 10 s on the kernel's own books: {timers:?}"
    );
    hole.open();
    let ended = callers(
        &pool,
        3,
        "SELECT 1",
        SENT_INTO_A_HOLE_ENDS_WITHIN + secs(30),
    )
    .await
    .expect("every statement ended: the guard turns a swallowed statement into an error");
    let slowest = ended.iter().map(|(took, _)| *took).max().unwrap();
    eprintln!("netfault in-tree | right after use: {ended:?}; slowest {slowest:?}");
    assert!(ended.iter().all(|(_, failed)| *failed), "{ended:?}");
    assert!(
        slowest <= SENT_INTO_A_HOLE_ENDS_WITHIN,
        "a statement sent into the hole ended after {slowest:?}, the bound is {SENT_INTO_A_HOLE_ENDS_WITHIN:?}"
    );
    hole.heal();
    let took = first_request_after_the_heal(&pool, secs(30)).await;
    eprintln!("netfault in-tree | right after use: first request after the heal {took:?}");
}

/// A hole that begins while a statement is running (nothing in flight to retransmit): the keepalive probes find it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN): scripts/ci/netfault-tests.sh"]
async fn real_netfault_in_tree_a_hole_under_a_running_statement_is_found_by_the_keepalive() {
    let (db, pool) = pool_on_the_test_server(3).await;
    let mut hole = NetHole::to(db.url());
    warm(&pool, 3).await;
    let running = tokio::spawn({
        let pool = pool.clone();
        async move {
            // (the statement would run for 100 s on its own: far beyond the 50 s bound, so an end inside it is the guard's)
            callers(
                &pool,
                3,
                "SELECT pg_sleep(100)",
                IDLE_THROUGH_A_HOLE_ENDS_WITHIN + secs(30),
            )
            .await
        }
    });
    tokio::time::sleep(secs(1)).await; // the statements are running on the server
    hole.open();
    let ended = running
        .await
        .expect("the task ran")
        .expect("every statement ended: the keepalive turns a silent hole into an error");
    let slowest = ended.iter().map(|(took, _)| *took).max().unwrap();
    eprintln!("netfault in-tree | under a running statement: {ended:?}; slowest {slowest:?}");
    assert!(ended.iter().all(|(_, failed)| *failed), "{ended:?}");
    assert!(
        slowest <= IDLE_THROUGH_A_HOLE_ENDS_WITHIN + secs(1),
        "a statement under a hole ended after {slowest:?}, the bound is {IDLE_THROUGH_A_HOLE_ENDS_WITHIN:?}"
    );
    hole.heal();
    let took = first_request_after_the_heal(&pool, secs(30)).await;
    eprintln!(
        "netfault in-tree | under a running statement: first request after the heal {took:?}"
    );
}
