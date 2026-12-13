//! VEZHA-35 PG2c-8 QA (database tier): the `PoolActivity` counters attacked against a real server: failed statements, nested savepoints,
//! a multi-statement batch, a COMMIT that the server refuses, a transaction future that is dropped, a recycled connection, two pools in
//! one process under concurrency, and (a measurement, not an assertion) the cost of the instrumentation.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::IntoSql;
use diesel::sql_types::Integer;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use vezha_adapter_postgres::{ActivityCounts, PgPool, RepoError};

async fn one(conn: &mut AsyncPgConnection) -> Result<i32, RepoError> {
    diesel::select(1_i32.into_sql::<Integer>())
        .get_result::<i32>(conn)
        .await
        .map_err(RepoError::from)
}

async fn pool_of(db: &FavoritesDb, size: usize) -> PgPool {
    PgPool::connect(&common::config(db.url(), size))
        .await
        .expect("a pool")
}

/// A pool with one connection, warmed (its first connection open), so a later checkout runs the pool's recycle check: every later `get`
/// adds exactly one `SELECT 1` of the pool's own to the statements.
async fn warmed(pool: &PgPool) {
    drop(pool.get().await.expect("a connection"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_a_failed_statement_is_a_statement_and_a_failed_transaction_is_begun_and_rolled_back()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let pool = pool_of(&db, 1).await;
    warmed(&pool).await;
    let activity = pool.activity();

    // a statement that fails at the server: it was started, so it is counted
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        let failed = diesel::sql_query("SELECT 1/0").execute(&mut *conn).await;
        assert!(failed.is_err());
    }
    let spent = activity.counts().since(before);
    // the recycle check (1) + the failing statement (1)
    assert_eq!(
        spent,
        ActivityCounts {
            statements: 2,
            ..ActivityCounts::default()
        },
        "{spent:?}"
    );

    // a transaction whose statement fails: BEGIN, the failing statement, ROLLBACK
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        let failed: Result<(), RepoError> = conn
            .transaction(async |tx: &mut AsyncPgConnection| {
                diesel::sql_query("SELECT 1/0")
                    .execute(tx)
                    .await
                    .map_err(RepoError::from)?;
                Ok(())
            })
            .await;
        assert!(failed.is_err());
    }
    let spent = activity.counts().since(before);
    assert_eq!(
        spent,
        ActivityCounts {
            statements: 1 + 3,
            begun: 1,
            committed: 0,
            rolled_back: 1
        },
        "check + BEGIN + failing statement + ROLLBACK: {spent:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_nested_savepoints_are_one_transaction_and_a_batch_is_one_statement() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let pool = pool_of(&db, 1).await;
    warmed(&pool).await;
    let activity = pool.activity();

    // three levels: BEGIN, SAVEPOINT, SAVEPOINT, SELECT, RELEASE, RELEASE, COMMIT = 7 statements; one top-level transaction
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        conn.transaction::<_, RepoError, _>(async |a: &mut AsyncPgConnection| {
            a.transaction::<_, RepoError, _>(async |b: &mut AsyncPgConnection| {
                b.transaction::<_, RepoError, _>(async |c: &mut AsyncPgConnection| {
                    one(c).await?;
                    Ok(())
                })
                .await
            })
            .await
        })
        .await
        .expect("nested");
    }
    let spent = activity.counts().since(before);
    assert_eq!(
        spent,
        ActivityCounts {
            statements: 1 + 7,
            begun: 1,
            committed: 1,
            rolled_back: 0
        },
        "{spent:?}"
    );

    // a rolled-back savepoint inside a committed transaction: the top-level count is still begun 1 committed 1
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        conn.transaction::<_, RepoError, _>(async |a: &mut AsyncPgConnection| {
            let inner: Result<(), RepoError> = a
                .transaction(async |b: &mut AsyncPgConnection| {
                    one(b).await?;
                    Err(RepoError::Internal("inner rolled back".into()))
                })
                .await;
            assert!(inner.is_err());
            Ok(())
        })
        .await
        .expect("outer");
    }
    let spent = activity.counts().since(before);
    assert_eq!(
        (spent.begun, spent.committed, spent.rolled_back),
        (1, 1, 0),
        "a rolled-back SAVEPOINT is not a rollback of the database: {spent:?}"
    );

    // a multi-statement batch is ONE statement for the counter (what the application asked once)
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        conn.batch_execute("SELECT 1; SELECT 2; SELECT 3")
            .await
            .expect("a batch");
    }
    let spent = activity.counts().since(before);
    assert_eq!(spent.statements, 1 + 1, "check + one batch: {spent:?}");
}

/// What "committed" means: the count is of COMMITs the application SENT (diesel-async emits the event before the SQL). A COMMIT the
/// server refuses (a deferred unique constraint) is counted as `committed` although the transaction was rolled back by the server.
/// The test pins what is TRUE today so that the doc of the field can be made to say it; it is a statement about the counter, not a defect
/// of the property `s7d1` asserts (equal numbers for 2 and for 50 channels).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_committed_counts_the_commits_sent_not_the_commits_that_succeeded() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let pool = pool_of(&db, 1).await;
    warmed(&pool).await;
    let activity = pool.activity();
    let mut held = pool.get().await.expect("a connection");
    let conn: &mut AsyncPgConnection = &mut held;
    conn.batch_execute(
        "CREATE TEMP TABLE qa_c8 (a int, CONSTRAINT qa_c8_u UNIQUE (a) DEFERRABLE INITIALLY DEFERRED)",
    )
    .await
    .expect("a temp table");
    let before = activity.counts();
    let result: Result<(), RepoError> = conn
        .transaction(async |tx: &mut AsyncPgConnection| {
            tx.batch_execute("INSERT INTO qa_c8 VALUES (1), (1)")
                .await
                .map_err(RepoError::from)?;
            Ok(())
        })
        .await;
    assert!(result.is_err(), "the server refuses the COMMIT");
    let spent = activity.counts().since(before);
    eprintln!("qa_pg2c8 refused COMMIT: {spent:?}");
    assert_eq!(
        (spent.begun, spent.committed, spent.rolled_back),
        (1, 1, 0),
        "the commit event is emitted before the COMMIT is executed: a refused COMMIT is still `committed` here ({spent:?})"
    );
}

/// A transaction future that is dropped (a cancelled request): `begun` stays one ahead of `committed + rolled_back`, which is what the
/// module doc says; the connection is not returned to the pool as it is (the next checkout is a healthy connection).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_a_dropped_transaction_is_begun_and_neither_and_the_next_checkout_is_healthy() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let pool = pool_of(&db, 1).await;
    warmed(&pool).await;
    let activity = pool.activity();
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        let cancelled = tokio::time::timeout(Duration::from_millis(300), async {
            conn.transaction::<_, RepoError, _>(async |tx: &mut AsyncPgConnection| {
                one(tx).await?;
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(())
            })
            .await
        })
        .await;
        assert!(
            cancelled.is_err(),
            "the transaction was dropped by the timeout"
        );
    }
    let spent = activity.counts().since(before);
    assert_eq!(
        (spent.begun, spent.committed, spent.rolled_back),
        (1, 0, 0),
        "{spent:?}"
    );
    // the pool does not hand the connection with its open transaction out again: the next call works and starts nothing in a transaction
    let before = activity.counts();
    {
        let mut conn = pool.get().await.expect("a healthy connection");
        assert_eq!(one(&mut conn).await.unwrap(), 1);
    }
    let after = activity.counts().since(before);
    assert_eq!((after.begun, after.committed, after.rolled_back), (0, 0, 0));
}

/// A connection the pool REPLACES (an expired one) reports to the same counters: nothing is lost across the recycle, and the new
/// connection's `BEGIN` is counted once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_a_replaced_connection_reports_to_the_same_counters() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut config = common::config(db.url(), 1);
    config.max_lifetime = Duration::from_millis(1);
    let pool = PgPool::connect(&config).await.expect("a pool");
    let activity = pool.activity();
    let mut pids = std::collections::BTreeSet::new();
    let before = activity.counts();
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        pids.insert(common::pid(&mut *conn).await);
        conn.transaction::<_, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            one(tx).await?;
            Ok(())
        })
        .await
        .expect("a transaction");
    }
    let spent = activity.counts().since(before);
    assert!(
        pids.len() >= 4,
        "the connection really was replaced: {pids:?}"
    );
    assert_eq!(
        (spent.begun, spent.committed, spent.rolled_back),
        (6, 6, 0),
        "{spent:?}"
    );
}

/// Two pools of one process, many tasks on each, mixed statements, transactions and rollbacks: the begun / committed / rolled-back counts
/// are EXACT per pool and no pool sees the other's.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c8_two_pools_under_concurrency_count_exactly_their_own() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let a = Arc::new(pool_of(&db, 4).await);
    let b = Arc::new(pool_of(&db, 3).await);
    let run = |pool: Arc<PgPool>, tasks: usize, commits: usize, rollbacks: usize| {
        (0..tasks).map(move |_| {
            let pool = pool.clone();
            tokio::spawn(async move {
                for _ in 0..commits {
                    let mut held = pool.get().await.expect("a connection");
                    let conn: &mut AsyncPgConnection = &mut held;
                    conn.transaction::<_, RepoError, _>(async |tx: &mut AsyncPgConnection| {
                        one(tx).await?;
                        one(tx).await?;
                        Ok(())
                    })
                    .await
                    .expect("committed");
                }
                for _ in 0..rollbacks {
                    let mut held = pool.get().await.expect("a connection");
                    let conn: &mut AsyncPgConnection = &mut held;
                    let _: Result<(), RepoError> = conn
                        .transaction(async |tx: &mut AsyncPgConnection| {
                            one(tx).await?;
                            Err(RepoError::Internal("no".into()))
                        })
                        .await;
                }
            })
        })
    };
    let before_a = a.activity().counts();
    let before_b = b.activity().counts();
    let handles: Vec<_> = run(a.clone(), 24, 20, 5)
        .chain(run(b.clone(), 16, 30, 3))
        .collect();
    for handle in handles {
        handle.await.expect("a task");
    }
    let spent_a = a.activity().counts().since(before_a);
    let spent_b = b.activity().counts().since(before_b);
    assert_eq!(
        (spent_a.begun, spent_a.committed, spent_a.rolled_back),
        (24 * 25, 24 * 20, 24 * 5),
        "{spent_a:?}"
    );
    assert_eq!(
        (spent_b.begun, spent_b.committed, spent_b.rolled_back),
        (16 * 33, 16 * 30, 16 * 3),
        "{spent_b:?}"
    );
    // statements: BEGIN + 2 + COMMIT per commit, BEGIN + 1 + ROLLBACK per rollback, plus the recycle checks (at least none, at most one per checkout)
    let floor_a = 24 * (20 * 4 + 5 * 3);
    let floor_b = 16 * (30 * 4 + 3 * 3);
    assert!(
        (floor_a as u64..=floor_a as u64 + 24 * 25).contains(&spent_a.statements),
        "{spent_a:?} floor {floor_a}"
    );
    assert!(
        (floor_b as u64..=floor_b as u64 + 16 * 33).contains(&spent_b.statements),
        "{spent_b:?} floor {floor_b}"
    );
}
