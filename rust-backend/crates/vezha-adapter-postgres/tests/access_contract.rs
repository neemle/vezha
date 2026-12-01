//! VEZHA-35 PG2b: the contract suite of the cluster access port (`vezha_application::testing::port_contract_cluster_access`), the same
//! text that runs against the in-memory double in the application crate, run against the REAL adapter on a database of its own (the
//! baseline schema, `common::favorites_db`; the legacy grants table is made and dropped by the fixture, because the baseline has none).
//! A double and an adapter that disagree on one line of it are a bug in one of them. Database tier (`#[ignore]`d: it needs
//! `VEZHA_TEST_DATABASE_URL`), except the tests that need no server.
//!
//! Then what the port does not express: a database that cannot be reached is `Unavailable` (the handler's 503), a deployment WITHOUT
//! the legacy grants table is answered (nobody holds a grant), a table created later is seen by the very next call on the same
//! connection, and the three repositories share ONE pool.
mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use uuid::Uuid;
use vezha_adapter_postgres::{PgClusterAccess, PgPool, PgRepositories};
use vezha_application::testing::{AccessFixture, ClusterFixture, port_contract_cluster_access};
use vezha_application::{ClusterAccess, ClusterDirectory, ProcessFavorites};
use vezha_domain::access::OwnerState;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_postgres_adapter_passes_the_cluster_access_contract() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    // room for the crowd (thirty-two callers at once)
    let access = db.access(16);
    port_contract_cluster_access(access.as_ref(), &fixture).await;
}

/// The same contract on the repository a process really has: the one that shares its pool with the other repositories, on a pool
/// SMALLER than the crowd (the callers queue for a connection instead of each taking one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_access_repository_of_the_shared_pool_passes_the_contract_on_a_pool_of_four() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let repositories = PgRepositories::lazy(&db.config(4)).unwrap();
    port_contract_cluster_access(&repositories.access, &fixture).await;
    // the other repositories answer over the same pool, and the pool never grew past its size for the three of them
    let user = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, user).await;
    assert_eq!(
        repositories.clusters.owner(cluster).await.unwrap(),
        Some(user)
    );
    assert!(
        repositories
            .favorites
            .list(cluster)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(repositories.pool().stats().size <= 4);
}

/// A deployment that never had the legacy grants table: the answer is "nobody holds a grant" for every call, on the same connection
/// before and after the table is made (a statement that failed to prepare is not cached: the table made later is seen at once), and
/// after it is dropped again (the cached plan of a dropped table fails the same way). The pool has ONE connection, so it is the same
/// session throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_grants_table_may_come_and_go_under_one_connection() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(1);
    let owner = ClusterFixture::user(&fixture).await;
    let holder = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    for round in 0..3 {
        fixture.grants_table(false).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(false),
            "round {round}: no table"
        );
        fixture.grants_table(true).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(false),
            "round {round}: an empty table"
        );
        fixture.grant(cluster, holder).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(true),
            "round {round}: a grant"
        );
        fixture.grants_table(false).await;
        assert_eq!(
            access.holds_grant(cluster, holder).await,
            Ok(false),
            "round {round}: the table dropped under a connection that planned the statement"
        );
    }
    // the failed statements left the one connection usable: the other two questions are answered on it
    assert!(access.owner(cluster).await.unwrap().is_some());
    assert_eq!(access.member_role(cluster, holder).await, Ok(None));
}

/// The owner row is one statement: the account marks are the owner's of the CLUSTER, and a cluster whose owner is deleted is read as
/// such (the rule `Deleted` before `Blocked` is the domain's, here both marks are set at once).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_marks_of_the_owners_account_are_classified_by_the_domain_rule() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let access = db.access(2);
    let owner = ClusterFixture::user(&fixture).await;
    let cluster = ClusterFixture::cluster(&fixture, owner).await;
    let mut admin = db.connection().await;
    use diesel_async::SimpleAsyncConnection;
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET deleted_at = NOW(), blocked_at = NOW(), platform_paused = TRUE, is_admin = TRUE WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    let found = access.owner(cluster).await.unwrap().unwrap();
    assert_eq!(found.id, owner);
    assert_eq!(found.standing.state, OwnerState::Deleted);
    assert!(
        found.standing.is_admin,
        "the stored platform-admin flag is read with the marks"
    );
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    assert_eq!(
        access.owner(cluster).await.unwrap().unwrap().standing.state,
        OwnerState::Blocked
    );
    admin
        .batch_execute(&format!(
            "UPDATE app_users SET blocked_at = NULL WHERE id = '{owner}'"
        ))
        .await
        .unwrap();
    assert_eq!(
        access.owner(cluster).await.unwrap().unwrap().standing.state,
        OwnerState::PlatformPaused
    );
}

/// A server nobody listens on: the three calls are `Unavailable` (nothing ran), never an `Internal` that a handler would answer with a
/// 500. Needs no server.
#[tokio::test]
async fn an_access_repository_whose_database_cannot_be_reached_is_unavailable() {
    let config = common::config("postgres://nobody@127.0.0.1:1/none", 1);
    let access = PgClusterAccess::new(PgPool::build(&config).unwrap());
    let (cluster, user) = (Uuid::new_v4(), Uuid::new_v4());
    for error in [
        tokio::time::timeout(Duration::from_secs(20), access.owner(cluster))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(Duration::from_secs(20), access.member_role(cluster, user))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
        tokio::time::timeout(Duration::from_secs(20), access.holds_grant(cluster, user))
            .await
            .expect("the bounds of the pool end the call")
            .unwrap_err(),
    ] {
        assert!(error.is_unavailable(), "{error:?}");
        assert!(!format!("{error}").contains("nobody"), "{error}");
    }
}
