//! VEZHA-35 PG2a: the contract suite of the cluster directory port (`vezha_application::testing::port_contract_cluster_directory`),
//! the same text that runs against the in-memory double in the application crate, run against the REAL adapter on a database of its
//! own (the baseline schema, `common::favorites_db`). A double and an adapter that disagree on one line of it are a bug in one of
//! them. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`), except the one test that needs no server.
//!
//! Then what the port does not express: a database that cannot be reached is `Unavailable` (the handler's 503).
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use uuid::Uuid;
use vezha_adapter_postgres::{PgClusterDirectory, PgPool, PgRepositories};
use vezha_application::testing::{ClusterFixture, port_contract_cluster_directory};
use vezha_application::{ClusterDirectory, ProcessFavorites};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_cluster_directory_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.cluster_fixture().await;
    // room for the crowd (thirty-two callers at once)
    let directory = db.directory(16);
    port_contract_cluster_directory(directory.as_ref(), &fixture).await;
}

/// PG2c-2: the directory's `server_owner`, the contract of the servers' side (`port_contract_cluster_directory_servers`), run over the
/// real tables with the access fixture (it makes the servers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_server_owner_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    // room for the crowd (thirty-two callers at once)
    let directory = db.directory(16);
    vezha_application::testing::port_contract_cluster_directory_servers(
        directory.as_ref(),
        &fixture,
    )
    .await;
    // and on the directory of the shared pool, on a pool smaller than the crowd
    let repositories = PgRepositories::lazy(&db.config(4), &db.config(2), &db.config(2)).unwrap();
    vezha_application::testing::port_contract_cluster_directory_servers(
        &repositories.clusters,
        &fixture,
    )
    .await;
    assert!(repositories.pool().stats().size <= 4);
}

/// The same contract on the directory a process really has: the one that shares the directory pool with the access port, on a
/// pool SMALLER than the crowd (the callers queue for a connection instead of each taking one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_directory_of_the_shared_pool_passes_the_contract_on_a_pool_of_four() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.cluster_fixture().await;
    let repositories = PgRepositories::lazy(&db.config(4), &db.config(2), &db.config(2)).unwrap();
    port_contract_cluster_directory(&repositories.clusters, &fixture).await;
    // the favourites repository answers over its own pool, and no pool grew past its size
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    assert!(
        repositories
            .favorites
            .list(cluster)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(repositories.pool().stats().size <= 4);
    assert!(repositories.favorites_pool().stats().size <= 2);
}

/// A server nobody listens on: the call is `Unavailable` (nothing ran), never an `Internal` that the handler would answer with a
/// 500. Needs no server.
#[tokio::test]
async fn a_directory_whose_database_cannot_be_reached_is_unavailable() {
    let config = common::config("postgres://nobody@127.0.0.1:1/none", 1);
    let directory = PgClusterDirectory::new(PgPool::build(&config).unwrap());
    let error = tokio::time::timeout(Duration::from_secs(20), directory.owner(Uuid::new_v4()))
        .await
        .expect("the bounds of the pool end the call")
        .unwrap_err();
    assert!(error.is_unavailable(), "{error:?}");
    assert!(!format!("{error}").contains("nobody"), "{error}");
}
