//! VEZHA-35 PG2a QA, finding F-2: a repository call that is DROPPED half way (the HTTP client went away, a proxy gave up) must not hand its
//! connection back to the pool in the middle of a transaction.
//!
//! The create of a favourite is one transaction (`BEGIN`, the duplicate check, the insert, the audit insert, `COMMIT`). While it waits for a
//! lock the caller's future can be dropped; before this finding the pooled connection went back with the transaction open: the server kept it
//! `idle in transaction` (with the table lock the insert had taken) until the pool next handed that connection out and found it broken, or
//! `idle_in_transaction_session_timeout` (30 s) ended it. `call::checkout` now hands the connection out condemned and only `finish` lets
//! it live, so a dropped call closes its connection. Database tier.
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::sql_types::BigInt;
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgRepositories;
use vezha_application::testing::FavoritesFixture;
use vezha_application::{NewProcessFavorite, ProcessFavorites};

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_dropped_call_leaves_no_connection_in_a_transaction_and_the_pool_serves_the_next_call()
{
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    // a pool of ONE place: the next call is served by whatever the dropped call left in it, or by a replacement
    let repositories = PgRepositories::lazy(&db.config(1), &db.config(1), &db.config(1)).unwrap();
    // warm it: one connection
    assert!(
        repositories
            .favorites
            .list(cluster)
            .await
            .unwrap()
            .is_empty()
    );

    let mut holder = db.connection().await;
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .unwrap();
    let new = NewProcessFavorite {
        id: Uuid::new_v4(),
        user_id: user,
        cluster_id: cluster,
        cmdline_pattern: "qa dropped".to_string(),
        display_name: "qa".to_string(),
    };
    // the create waits for the lock; the caller gives up after half a second (its future is dropped)
    let gave_up = tokio::time::timeout(
        Duration::from_millis(500),
        repositories.favorites.create(new, Some("10.0.0.1")),
    )
    .await;
    assert!(
        gave_up.is_err(),
        "the create was still waiting for the lock"
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    // the server finishes (or abandons) the statement the dropped call had sent; give it the time
    tokio::time::sleep(Duration::from_millis(1_500)).await;

    let mut watcher = db.connection().await;
    let idle: Count = diesel::sql_query(
        "SELECT count(*)::bigint AS n FROM pg_stat_activity \
         WHERE datname = current_database() AND state LIKE 'idle in transaction%' AND pid <> pg_backend_pid()",
    )
    .get_result(&mut watcher)
    .await
    .unwrap();
    assert_eq!(
        idle.n, 0,
        "no backend is left idle in a transaction by the dropped call"
    );
    // the pool still serves: the next call gets a connection (a replacement for the closed one) and nothing was written
    assert!(
        repositories
            .favorites
            .list(cluster)
            .await
            .unwrap()
            .is_empty()
    );
    // (PG2c-1: the favourites are on their own pool; the directory pool was never asked)
    assert!(
        repositories.favorites_pool().stats().size <= 1 && repositories.pool().stats().size == 0,
        "the pool did not grow past its size: {:?}, the directory pool was not asked: {:?}",
        repositories.favorites_pool().stats(),
        repositories.pool().stats()
    );
}
