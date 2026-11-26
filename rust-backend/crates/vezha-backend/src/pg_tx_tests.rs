//! The pool and its transaction API on a real Postgres (VEZHA-33 S1): commit, rollback on drop,
//! savepoints, the timeouts the SERVER enforces, a connection that dies in the middle of a transaction,
//! exhaustion, leaks and concurrent use. Database tier: `#[ignore]`d, run with
//! `cargo test -p vezha-backend -- --ignored` against the disposable Postgres (TESTING.md).
//!
//! Each test has a database of its own (`TestDb::create_empty`) and a table `tx_probe`; nothing here
//! asserts on a process-wide counter (other tests run beside these ones).

use super::pg_test_harness::TestDb;
use super::tx_fault_harness::{assert_atomic_under_planted_failure, cuttable_pool, plant_failure};
use super::*;
use crate::pg_pool::{PoolConfig, TxOptions};
use tokio_postgres::error::SqlState;

struct Fixture {
    // declared first so that it is dropped (closed) before the database is removed
    admin: tokio_postgres::Client,
    db: TestDb,
}

async fn fixture() -> Fixture {
    let db = TestDb::create_empty().await.expect("a test database");
    let admin = connect_postgres(db.url(), "tx-test-admin")
        .await
        .expect("an admin connection");
    admin
        .batch_execute(
            "CREATE TABLE tx_probe (id int PRIMARY KEY, n int NOT NULL DEFAULT 0, note text); \
             CREATE TABLE tx_probe_audit (id serial PRIMARY KEY, probe_id int NOT NULL); \
             INSERT INTO tx_probe (id, n) VALUES (1, 0);",
        )
        .await
        .expect("the probe tables");
    Fixture { db, admin }
}

impl Fixture {
    async fn pool(&self, size: usize) -> PgPool {
        PgPool::with_config(self.db.url(), "tx-test", PoolConfig::new(size))
            .await
            .expect("a pool on the test database")
    }

    async fn scalar(&self, sql: &str) -> String {
        let row = self.admin.query_one(sql, &[]).await.expect(sql);
        row.get::<_, String>(0)
    }

    async fn probe_rows(&self) -> String {
        self.scalar("SELECT count(*)::text FROM tx_probe").await
    }
}

fn sql_state(error: &tokio_postgres::Error) -> Option<SqlState> {
    error.code().cloned()
}

// ---------------------------------------------------------------------------
// commit, rollback
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_committed_transaction_persists_every_statement_and_keeps_its_connection() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let id = conn.id();
    let tx = conn.begin().await.unwrap();
    tx.execute("INSERT INTO tx_probe (id, n) VALUES (2, 7)", &[])
        .await
        .unwrap();
    tx.execute("INSERT INTO tx_probe_audit (probe_id) VALUES (2)", &[])
        .await
        .unwrap();
    assert_eq!(
        f.scalar("SELECT count(*)::text FROM tx_probe WHERE id = 2")
            .await,
        "0",
        "nothing is visible to others before the commit"
    );
    tx.commit().await.unwrap();
    drop(conn);
    assert_eq!(
        f.scalar("SELECT n::text FROM tx_probe WHERE id = 2").await,
        "7"
    );
    assert_eq!(
        f.scalar("SELECT count(*)::text FROM tx_probe_audit").await,
        "1"
    );
    assert_eq!(
        pool.get().await.unwrap().id(),
        id,
        "the connection was put back and reused"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_transaction_dropped_without_commit_is_rolled_back_and_its_connection_closed() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let id = conn.id();
    {
        let tx = conn.begin().await.unwrap();
        tx.execute("INSERT INTO tx_probe (id, n) VALUES (2, 7)", &[])
            .await
            .unwrap();
        // dropped: an early return, a `?`, a handler future that went away
    }
    drop(conn);
    assert_eq!(f.probe_rows().await, "1", "the insert was rolled back");
    assert_eq!(
        pool.stats().idle,
        0,
        "the connection that carried it is closed, not recycled"
    );
    let fresh = pool.get().await.unwrap();
    assert_ne!(fresh.id(), id);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_explicit_rollback_undoes_the_work_and_keeps_the_connection() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let id = conn.id();
    let tx = conn.begin().await.unwrap();
    tx.execute("UPDATE tx_probe SET n = 99 WHERE id = 1", &[])
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    drop(conn);
    assert_eq!(
        f.scalar("SELECT n::text FROM tx_probe WHERE id = 1").await,
        "0"
    );
    assert_eq!(pool.get().await.unwrap().id(), id);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_statement_rolls_back_the_statements_before_it() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let tx = conn.begin().await.unwrap();
    tx.execute("INSERT INTO tx_probe (id, n) VALUES (2, 7)", &[])
        .await
        .unwrap();
    let duplicate = tx
        .execute("INSERT INTO tx_probe (id, n) VALUES (1, 7)", &[])
        .await
        .expect_err("the primary key refuses the second row");
    assert_eq!(sql_state(&duplicate), Some(SqlState::UNIQUE_VIOLATION));
    let aborted = tx
        .execute("INSERT INTO tx_probe (id, n) VALUES (3, 7)", &[])
        .await
        .expect_err("a Postgres transaction is dead after an error");
    assert_eq!(
        sql_state(&aborted),
        Some(SqlState::IN_FAILED_SQL_TRANSACTION)
    );
    drop(tx);
    drop(conn);
    assert_eq!(
        f.probe_rows().await,
        "1",
        "nothing of the transaction survived"
    );
}

// ---------------------------------------------------------------------------
// savepoints: a best-effort statement
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_best_effort_statement_that_fails_is_rolled_back_alone_and_the_transaction_goes_on() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    tx.execute("INSERT INTO tx_probe (id, n) VALUES (2, 7)", &[])
        .await
        .unwrap();
    // fails: a table that does not exist (the swallowed upsert of the unified `otps`, the legacy cleanup)
    let failed = tx
        .best_effort("INSERT INTO a_table_nobody_made (x) VALUES (1)", &[])
        .await
        .expect_err("the best-effort statement fails");
    assert_eq!(sql_state(&failed), Some(SqlState::UNDEFINED_TABLE));
    // fails too, half way: the row it wrote before the constraint refused it is undone with it
    let refused = tx
        .best_effort("INSERT INTO tx_probe (id, n) VALUES (3, 1), (1, 1)", &[])
        .await
        .expect_err("the second row is refused");
    assert_eq!(sql_state(&refused), Some(SqlState::UNIQUE_VIOLATION));
    // the transaction is alive: a later statement works, and a best-effort one that succeeds counts
    tx.execute("INSERT INTO tx_probe_audit (probe_id) VALUES (2)", &[])
        .await
        .expect("the transaction was not aborted by the best-effort failures");
    assert_eq!(
        tx.best_effort("INSERT INTO tx_probe (id, n) VALUES (4, 4)", &[])
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    drop(conn);
    assert_eq!(
        f.scalar("SELECT string_agg(id::text, ',' ORDER BY id) FROM tx_probe")
            .await,
        "1,2,4",
        "the statements of the transaction and the best-effort one that succeeded, nothing of the failed ones"
    );
    assert_eq!(
        f.scalar("SELECT count(*)::text FROM tx_probe_audit").await,
        "1"
    );
    assert_eq!(
        pool.stats().idle,
        1,
        "a savepoint that was rolled back does not cost the connection"
    );
}

// ---------------------------------------------------------------------------
// the timeouts the server enforces
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_transaction_starts_with_the_default_server_side_timeouts_and_they_end_with_it() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let tx = conn.begin().await.unwrap();
    let show = |name: &'static str| {
        let tx = &tx;
        async move {
            let row = tx.query_one(&format!("SHOW {name}"), &[]).await.unwrap();
            row.get::<_, String>(0)
        }
    };
    assert_eq!(show("lock_timeout").await, "5s");
    assert_eq!(show("statement_timeout").await, "15s");
    assert_eq!(show("idle_in_transaction_session_timeout").await, "30s");
    tx.commit().await.unwrap();
    let row = conn.query_one("SHOW statement_timeout", &[]).await.unwrap();
    assert_eq!(
        row.get::<_, String>(0),
        "0",
        "SET LOCAL: the connection outside the transaction has no timeout of its own"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_ends_a_statement_that_runs_past_the_statement_timeout() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let id = conn.id();
    let tx = conn
        .begin_with(TxOptions {
            statement_timeout: StdDuration::from_millis(200),
            ..TxOptions::default()
        })
        .await
        .unwrap();
    let started = Instant::now();
    let error = tx
        .query("SELECT pg_sleep(20)", &[])
        .await
        .expect_err("the server cancels the statement");
    assert_eq!(sql_state(&error), Some(SqlState::QUERY_CANCELED));
    assert!(
        started.elapsed() < StdDuration::from_secs(10),
        "at the timeout, not after the sleep: {:?}",
        started.elapsed()
    );
    drop(tx);
    drop(conn);
    assert_ne!(
        pool.get().await.unwrap().id(),
        id,
        "and the dead transaction cost its connection"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_ends_a_wait_for_a_lock_past_the_lock_timeout() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    // another session holds the row
    let holder = connect_postgres(f.db.url(), "tx-test-holder")
        .await
        .unwrap();
    holder
        .batch_execute("BEGIN; UPDATE tx_probe SET n = 1 WHERE id = 1;")
        .await
        .unwrap();
    let mut conn = pool.get().await.unwrap();
    let tx = conn
        .begin_with(TxOptions {
            lock_timeout: StdDuration::from_millis(200),
            ..TxOptions::default()
        })
        .await
        .unwrap();
    let started = Instant::now();
    let error = tx
        .execute("UPDATE tx_probe SET n = 2 WHERE id = 1", &[])
        .await
        .expect_err("the row is locked by the other session");
    assert_eq!(sql_state(&error), Some(SqlState::LOCK_NOT_AVAILABLE));
    assert!(
        started.elapsed() < StdDuration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    drop(tx);
    holder.batch_execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_ends_a_transaction_that_sits_idle_even_though_the_client_never_lets_go() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut conn = pool.get().await.unwrap();
    let id = conn.id();
    let tx = conn
        .begin_with(TxOptions {
            idle_in_transaction_timeout: StdDuration::from_millis(300),
            ..TxOptions::default()
        })
        .await
        .unwrap();
    tx.execute("UPDATE tx_probe SET n = 5 WHERE id = 1", &[])
        .await
        .unwrap();
    // the client forgets the transaction (a future parked on something else): the server does not
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    let error = tx
        .execute("UPDATE tx_probe SET n = 6 WHERE id = 1", &[])
        .await
        .expect_err("the server ended the session");
    let _ = error;
    drop(tx);
    drop(conn);
    assert_eq!(
        f.scalar("SELECT n::text FROM tx_probe WHERE id = 1").await,
        "0",
        "the work of the abandoned transaction is gone and its row lock with it"
    );
    assert_ne!(
        pool.get().await.unwrap().id(),
        id,
        "the connection the server closed is not handed out"
    );
}

// ---------------------------------------------------------------------------
// atomicity pattern (planted failure) and a connection that dies mid-transaction
// ---------------------------------------------------------------------------

/// The operation a later slice writes: two statements that must stand or fall together.
async fn write_probe_and_audit(pool: &PgPool, id: i32) -> bool {
    let Ok(mut conn) = pool.get().await else {
        return false;
    };
    let Ok(tx) = conn.begin().await else {
        return false;
    };
    if tx
        .execute("INSERT INTO tx_probe (id, n) VALUES ($1, 1)", &[&id])
        .await
        .is_err()
    {
        return false;
    }
    if tx
        .execute("INSERT INTO tx_probe_audit (probe_id) VALUES ($1)", &[&id])
        .await
        .is_err()
    {
        return false;
    }
    tx.commit().await.is_ok()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_planted_on_the_second_statement_leaves_nothing_of_the_first() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let (before, after) = assert_atomic_under_planted_failure(
        &f.admin,
        "tx_probe_audit",
        "INSERT",
        "probe row + audit row in one transaction",
        || f.scalar("SELECT (SELECT count(*) FROM tx_probe)::text || '/' || (SELECT count(*) FROM tx_probe_audit)::text"),
        || write_probe_and_audit(&pool, 10),
    )
    .await;
    assert_eq!(
        (before.as_str(), after.as_str()),
        ("1/0", "2/1"),
        "exactly one set of rows after the retry"
    );
}

/// The control of the pattern: the same two statements WITHOUT a transaction leave the first one
/// behind, and the helper says so (a pattern that cannot fail proves nothing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_planted_failure_pattern_catches_a_write_that_is_not_atomic() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let planted = plant_failure(&f.admin, "tx_probe_audit", "INSERT").await;
    let conn = pool.get().await.unwrap();
    conn.execute("INSERT INTO tx_probe (id, n) VALUES (10, 1)", &[])
        .await
        .unwrap();
    let second = conn
        .execute("INSERT INTO tx_probe_audit (probe_id) VALUES (10)", &[])
        .await;
    assert!(second.is_err(), "the planted failure fires");
    planted.remove(&f.admin).await;
    assert_eq!(
        f.probe_rows().await,
        "2",
        "without a transaction the first statement stays: this is what the pattern detects"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_that_dies_in_the_middle_of_a_transaction_leaves_nothing_and_the_pool_recovers()
 {
    let f = fixture().await;
    let cut = cuttable_pool(f.db.url(), 2).await;
    let pool = &cut.pool;
    let id = pool.generation();
    {
        let mut conn = pool.get().await.unwrap();
        let tx = conn.begin().await.unwrap();
        tx.execute("INSERT INTO tx_probe (id, n) VALUES (2, 1)", &[])
            .await
            .unwrap();
        tx.execute("INSERT INTO tx_probe_audit (probe_id) VALUES (2)", &[])
            .await
            .unwrap();
        // the last statement is done, the commit is not: the database goes away
        cut.proxy.cut();
        let committed = tx.commit().await;
        assert!(
            committed.is_err(),
            "a commit on a dead connection cannot succeed"
        );
    }
    assert_eq!(
        f.probe_rows().await,
        "1",
        "the server rolled the transaction back with the connection"
    );
    assert_eq!(
        f.scalar("SELECT count(*)::text FROM tx_probe_audit").await,
        "0"
    );
    assert!(
        pool.get().await.is_err(),
        "the pool reports the outage while the database is away"
    );
    cut.proxy.restore();
    assert!(
        write_probe_and_audit(pool, 3).await,
        "the same pool works again"
    );
    assert_eq!(
        f.scalar("SELECT string_agg(id::text, ',' ORDER BY id) FROM tx_probe")
            .await,
        "1,3"
    );
    assert!(pool.generation() > id);
}

// ---------------------------------------------------------------------------
// exhaustion, leaks, concurrency
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn five_callers_on_a_pool_of_two_all_complete_and_none_deadlocks() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    let mut callers = tokio::task::JoinSet::new();
    for n in 0..5 {
        let pool = pool.clone();
        callers.spawn(async move {
            let conn = pool.get().await.expect("served in turn");
            conn.query_one("SELECT pg_sleep(0.15), $1::int", &[&n])
                .await
                .unwrap();
            n
        });
    }
    let mut done = Vec::new();
    let all = async {
        while let Some(result) = callers.join_next().await {
            done.push(result.unwrap());
        }
    };
    tokio::time::timeout(StdDuration::from_secs(30), all)
        .await
        .expect("no deadlock: five callers on two places finish");
    done.sort_unstable();
    assert_eq!(done, vec![0, 1, 2, 3, 4]);
    assert!(pool.open_connections() <= 2);
    assert_eq!(pool.stats().waiters, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_acquire_timeout_is_honoured_on_a_real_pool_and_the_pool_serves_again_afterwards() {
    let f = fixture().await;
    let limit = StdDuration::from_millis(300);
    let pool = f.pool(2).await.with_acquire_limit(limit);
    let first = pool.get().await.unwrap();
    let second = pool.get().await.unwrap();
    let mut late = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let pool = pool.clone();
        late.spawn(async move {
            let started = Instant::now();
            let answer = pool.get().await.err().map(|e| e.code);
            (answer, started.elapsed())
        });
    }
    while let Some(result) = late.join_next().await {
        let (answer, waited) = result.unwrap();
        assert_eq!(answer, Some(0x0009_0001), "the pool's 503");
        assert!(
            waited >= limit && waited < StdDuration::from_secs(10),
            "{waited:?}"
        );
    }
    drop((first, second));
    let again = pool.get().await.expect("served again");
    again.query_one("SELECT 1", &[]).await.unwrap();
}

/// Nesting is the way a small pool deadlocks: a caller that holds the only place and asks for a
/// second one waits for itself until its bound runs out. The 503 is the visible symptom.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pool_of_one_place_runs_a_transaction_but_refuses_a_nested_get_with_the_503() {
    let f = fixture().await;
    let pool = f
        .pool(1)
        .await
        .with_acquire_limit(StdDuration::from_millis(300));
    let mut conn = pool.get().await.unwrap();
    let tx = conn.begin().await.unwrap();
    let nested = pool
        .get()
        .await
        .err()
        .expect("the only place is taken by this very transaction");
    assert_eq!(nested.code, 0x0009_0001);
    tx.execute("UPDATE tx_probe SET n = 1 WHERE id = 1", &[])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop(conn);
    assert_eq!(
        f.scalar("SELECT n::text FROM tx_probe WHERE id = 1").await,
        "1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn five_hundred_acquisitions_on_a_real_database_leave_the_pool_and_the_server_bounded() {
    let f = fixture().await;
    let pool = f.pool(2).await;
    for round in 0..500 {
        let mut conn = pool.get().await.unwrap();
        conn.query_one("SELECT 1", &[]).await.unwrap();
        if round % 100 == 99 {
            conn.discard();
        }
    }
    assert_eq!(pool.stats().in_use, 0);
    assert!(pool.open_connections() <= 2, "{:?}", pool.stats());
    let on_server: i64 = f
        .admin
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        on_server <= 2 + 3,
        "the pool's two places, this test's own sessions and no leaked socket: {on_server}"
    );
}

/// The statement the architect's atomicity rule exists for: two transactions on one row serialise
/// (no lost update), here eight tasks on a pool of four, on several threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_transactions_on_one_row_serialise_and_lose_no_update() {
    let f = fixture().await;
    let pool = f.pool(4).await;
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let pool = pool.clone();
        workers.spawn(async move {
            for _ in 0..5 {
                let mut conn = pool.get().await.expect("a connection");
                let tx = conn.begin().await.expect("begin");
                let row = tx
                    .query_one("SELECT n FROM tx_probe WHERE id = 1 FOR UPDATE", &[])
                    .await
                    .expect("lock the row");
                let n: i32 = row.get(0);
                tx.execute("UPDATE tx_probe SET n = $1 WHERE id = 1", &[&(n + 1)])
                    .await
                    .expect("update");
                tx.commit().await.expect("commit");
            }
        });
    }
    tokio::time::timeout(StdDuration::from_secs(60), async {
        while let Some(done) = workers.join_next().await {
            done.unwrap();
        }
    })
    .await
    .expect("no deadlock");
    assert_eq!(
        f.scalar("SELECT n::text FROM tx_probe WHERE id = 1").await,
        "40"
    );
    assert!(pool.open_connections() <= 4);
}
