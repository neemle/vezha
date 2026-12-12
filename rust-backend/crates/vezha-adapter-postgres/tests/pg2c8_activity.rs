//! VEZHA-35 PG2c-8: what a pool's connections were asked to do, counted by the application per pool (`PoolActivity`), against a real
//! server. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`). The event-level rules (a savepoint is not a transaction, the
//! counters are per pool) are `activity::tests`; here the diesel instrumentation really sees a real connection's statements and
//! transactions.

mod common;

use std::sync::Arc;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::IntoSql;
use diesel::sql_types::Integer;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::{ActivityCounts, PgPool, PoolActivity, RepoError};

async fn one(conn: &mut AsyncPgConnection) -> Result<i32, RepoError> {
    diesel::select(1_i32.into_sql::<Integer>())
        .get_result::<i32>(conn)
        .await
        .map_err(RepoError::from)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pool_counts_the_statements_and_the_top_level_transactions_of_its_own_connections() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let pool = PgPool::connect(&common::config(db.url(), 2))
        .await
        .expect("a pool");
    let other = PgPool::connect(&common::config(db.url(), 2))
        .await
        .expect("another pool");
    let activity = pool.activity();
    assert!(
        !Arc::ptr_eq(&activity, &other.activity()),
        "every pool counts for itself"
    );

    // a statement outside a transaction: one statement, no transaction
    let before = activity.counts();
    {
        let mut conn = pool.get().await.expect("a connection");
        assert_eq!(one(&mut conn).await.unwrap(), 1);
    }
    let spent = activity.counts().since(before);
    assert_eq!(
        (spent.begun, spent.committed, spent.rolled_back),
        (0, 0, 0),
        "{spent:?}"
    );
    // the checkout of the idle connection ran the pool's own check (a `SELECT 1`) and the call ran one more
    assert_eq!(spent.statements, 2, "{spent:?}");

    // a committed transaction of two statements, a rolled-back one, and a savepoint inside a third
    let before = activity.counts();
    {
        let mut held = pool.get().await.expect("a connection");
        let conn: &mut AsyncPgConnection = &mut held;
        conn.transaction::<_, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            one(tx).await?;
            one(tx).await?;
            Ok(())
        })
        .await
        .expect("committed");
        let refused: Result<(), RepoError> = conn
            .transaction(async |tx: &mut AsyncPgConnection| {
                one(tx).await?;
                Err(RepoError::Internal("rolled back on purpose".into()))
            })
            .await;
        assert!(refused.is_err());
        conn.transaction::<_, RepoError, _>(async |tx: &mut AsyncPgConnection| {
            tx.transaction::<_, RepoError, _>(async |inner: &mut AsyncPgConnection| {
                one(inner).await?;
                Ok(())
            })
            .await?;
            Ok(())
        })
        .await
        .expect("a savepoint inside a transaction");
    }
    let spent = activity.counts().since(before);
    assert_eq!(
        (spent.begun, spent.committed, spent.rolled_back),
        (3, 2, 1),
        "a savepoint is no transaction of the database: {spent:?}"
    );
    assert!(
        spent.statements >= 4,
        "the statements of the three transactions are counted: {spent:?}"
    );

    // nothing of it reached the other pool's counters
    assert_eq!(other.activity().counts(), ActivityCounts::default());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn counters_handed_in_through_the_configuration_are_the_ones_the_pool_reports_to() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mine = PoolActivity::new();
    let pool = PgPool::connect(&common::config(db.url(), 1).with_activity(mine.clone()))
        .await
        .expect("a pool");
    assert!(Arc::ptr_eq(&mine, &pool.activity()));
    let before = mine.counts();
    {
        let mut conn = pool.get().await.expect("a connection");
        one(&mut conn).await.unwrap();
    }
    assert!(mine.counts().since(before).statements >= 1);
    // a connection the pool opens LATER (the first was closed) reports to the same counters: the instrumentation is on every connection
    pool.close();
    let again = PgPool::connect(&common::config(db.url(), 1).with_activity(mine.clone()))
        .await
        .expect("a pool");
    let before = mine.counts();
    {
        let mut conn = again.get().await.expect("a connection");
        one(&mut conn).await.unwrap();
    }
    assert!(mine.counts().since(before).statements >= 1);
}
