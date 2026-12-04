//! VEZHA-35 PG2c-4 (the F-4 of the PG2c-3 QA): the account standing has a small pool of its own, with its own single-flight connect
//! and its own hold-off. Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).
//!
//! * `the_account_standing_is_read_on_the_account_pool_and_nothing_else_is`: counted on the SERVER (`pg_stat_activity`, sessions named per
//!   pool): `account_standing` opens a connection of the account pool and none of the directory pool, the gate reads open the directory
//!   pool's and none of the account pool's.
//! * `a_directory_pool_whose_connections_are_all_held_does_not_delay_the_account_read`: every connection of the directory pool is held and
//!   the account read is answered at once (the sign-in beside a lock on the member rows: the gate reads that wait for the lock hold the
//!   directory pool, and the account read, which touches `app_users` alone, must not queue behind them).
//! * `a_failed_connect_of_one_pool_holds_off_that_pool_and_no_other`: the hold-off after a failed connect is the POOL's (its own
//!   `ConnectGate`): an account pool that cannot connect does not turn away the gate reads, and a directory pool that cannot connect does
//!   not turn away the account read (the QA measured that one failed connect of a shared pool armed the 3 s hold-off for everybody).

mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::sql_types::BigInt;
use diesel_async::RunQueryDsl;
use uuid::Uuid;
use vezha_adapter_postgres::{PgConfig, PgRepositories};
use vezha_application::testing::ClusterFixture;
use vezha_application::{ClusterAccess, ClusterDirectory};
use vezha_domain::access::OwnerState;

/// A configuration whose sessions are named `application` on the server (the count is of THEIR sessions).
fn named(db: &FavoritesDb, application: &str, max_size: usize) -> PgConfig {
    let url = db.url();
    let separator = if url.contains('?') { '&' } else { '?' };
    common::config(
        &format!("{url}{separator}application_name={application}"),
        max_size,
    )
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

async fn sessions(db: &FavoritesDb, application: &str) -> i64 {
    let mut conn = db.connection().await;
    diesel::sql_query(
        "SELECT count(*)::bigint AS n FROM pg_stat_activity \
         WHERE datname = current_database() AND application_name = $1 AND pid <> pg_backend_pid()",
    )
    .bind::<diesel::sql_types::Text, _>(application)
    .get_result::<Count>(&mut conn)
    .await
    .expect("count the sessions")
    .n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_account_standing_is_read_on_the_account_pool_and_nothing_else_is() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let tag = Uuid::new_v4().simple().to_string();
    let (directory, favorites, account) = (
        format!("pg2c4-dir-{tag}"),
        format!("pg2c4-fav-{tag}"),
        format!("pg2c4-acct-{tag}"),
    );
    let repositories = PgRepositories::lazy(
        &named(&db, &directory, 4),
        &named(&db, &favorites, 2),
        &named(&db, &account, 2),
    )
    .unwrap();
    assert_eq!(
        (
            sessions(&db, &directory).await,
            sessions(&db, &account).await
        ),
        (0, 0),
        "lazy opens nothing"
    );
    let user = ClusterFixture::user(&fixture).await;
    let standing = repositories
        .access
        .account_standing(user)
        .await
        .expect("a read")
        .expect("an account");
    assert_eq!(standing.state, OwnerState::Active);
    assert_eq!(
        (
            sessions(&db, &directory).await,
            sessions(&db, &account).await
        ),
        (0, 1),
        "the account read opened a connection of the account pool and none of the directory pool"
    );
    // the gate reads are the directory pool's and open none of the account pool's
    let cluster = ClusterFixture::cluster(&fixture, user).await;
    assert_eq!(
        repositories.clusters.owner(cluster).await.unwrap(),
        Some(user)
    );
    assert!(repositories.access.owner(cluster).await.unwrap().is_some());
    assert_eq!(
        (
            sessions(&db, &directory).await,
            sessions(&db, &account).await
        ),
        (1, 1),
        "the gate reads opened ONE connection of the directory pool (one at a time) and the account pool did not grow"
    );
    assert!(repositories.account_pool().stats().size <= 2);
    assert!(repositories.pool().stats().size <= 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_directory_pool_whose_connections_are_all_held_does_not_delay_the_account_read() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let repositories = PgRepositories::lazy(&db.config(2), &db.config(2), &db.config(2)).unwrap();
    let user = ClusterFixture::user(&fixture).await;
    // warm the account pool, then hold every connection of the directory pool
    repositories.access.account_standing(user).await.unwrap();
    let held = vec![
        repositories.pool().get().await.expect("a connection"),
        repositories.pool().get().await.expect("a connection"),
    ];
    // the gate read waits for a place that never comes (the directory pool's acquire bound is the test's 3 s) ...
    let gate = tokio::spawn({
        let access = repositories.access.clone();
        async move { access.owner(Uuid::nil()).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !gate.is_finished(),
        "the gate read waits behind the held pool"
    );
    // ... and the account read is answered all the same, many times over
    for _ in 0..20 {
        let standing = tokio::time::timeout(
            Duration::from_secs(2),
            repositories.access.account_standing(user),
        )
        .await
        .expect("the account read is not queued behind the directory pool")
        .expect("a read");
        assert_eq!(standing.map(|s| s.state), Some(OwnerState::Active));
    }
    assert!(!gate.is_finished(), "the gate read still waits");
    drop(held);
    let _ = gate.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_connect_of_one_pool_holds_off_that_pool_and_no_other() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.access_fixture().await;
    let user = ClusterFixture::user(&fixture).await;
    // a port nothing listens on: the connect is refused at once
    let dead = |max_size: usize| {
        let mut config =
            PgConfig::new("postgres://nobody@127.0.0.1:1/none", max_size).expect("a config");
        config.connect_timeout = Duration::from_secs(1);
        config.acquire_timeout = Duration::from_secs(2);
        config.reconnect_backoff = Duration::from_secs(3);
        config
    };
    let alive = |max_size: usize| {
        let mut config = db.config(max_size);
        config.reconnect_backoff = Duration::from_secs(3);
        config
    };

    // the ACCOUNT pool cannot connect: the account read fails (and arms ITS hold-off), the gate reads are not held off
    let repositories = PgRepositories::lazy(&alive(2), &alive(2), &dead(2)).unwrap();
    let refused = repositories
        .access
        .account_standing(user)
        .await
        .expect_err("the account pool cannot connect");
    assert!(refused.is_unavailable(), "{refused:?}");
    for _ in 0..3 {
        repositories
            .clusters
            .owner(Uuid::nil())
            .await
            .expect("the directory pool is not held off by the account pool's failure");
        repositories
            .access
            .owner(Uuid::nil())
            .await
            .expect("neither is the access port's gate read");
    }
    assert!(
        repositories.account_pool().cooling_down(),
        "the account pool holds itself off"
    );
    assert!(!repositories.pool().cooling_down());

    // the DIRECTORY pool cannot connect: the gate read fails (and arms ITS hold-off), the account read is not held off
    let repositories = PgRepositories::lazy(&dead(2), &alive(2), &alive(2)).unwrap();
    let refused = repositories
        .access
        .owner(Uuid::nil())
        .await
        .expect_err("the directory pool cannot connect");
    assert!(refused.is_unavailable(), "{refused:?}");
    for _ in 0..3 {
        let standing = repositories
            .access
            .account_standing(user)
            .await
            .expect("the account pool is not held off by the directory pool's failure");
        assert_eq!(standing.map(|s| s.state), Some(OwnerState::Active));
    }
    assert!(repositories.pool().cooling_down());
    assert!(!repositories.account_pool().cooling_down());
}
