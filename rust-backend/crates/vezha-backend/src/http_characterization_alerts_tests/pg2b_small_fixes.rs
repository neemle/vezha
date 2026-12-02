//! VEZHA-35 PG2b: the small fixes the PG2a QA left for this slice, on a real server (database tier).
//!
//! F-1: a repository READ runs in no transaction, so it had no `lock_timeout` and, until the pool was given its `statement_timeout`,
//! no bound at all: behind an `ACCESS EXCLUSIVE` lock on its table (a migration, a `TRUNCATE`) it waited for as long as the lock was
//! held, and four such reads held the whole pool of the repositories. The route-level test with the real 15 s is
//! `qa_pg2a::qa_the_owner_lookup_under_an_exclusive_lock_on_clusters_ends_at_the_statement_timeout`; here the bound is 1 s (the seam of
//! the composition root, `open_pg_adapters_with`) so that the pool can be crowded without sleeping for a minute.

use std::time::{Duration, Instant};

use uuid::Uuid;
use vezha_application::RepoError;

use super::{Built, Env, SUITE, TestDirs, assert_clean_environment, build_database_app, world_id};

async fn probe(built: &Built, label: &str) -> tokio_postgres::Client {
    crate::connect_postgres(built.app.db.as_ref().expect("a database").url(), label)
        .await
        .expect("a probe connection")
}

/// The repositories of the composition root on the test database with a statement bound of `bound`.
fn ports_with_bound(built: &Built, bound: Duration) -> crate::bootstrap::config::PgPorts {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    crate::bootstrap::config::open_pg_adapters_with(&url, 4, bound).expect("the adapters")
}

/// Every repository read ends at the pool's bound, with the port's `Timeout`, when its table is locked: the cluster directory and the
/// favourites list, one after the other and then six at once on the pool of four (which would hold it for ever without the bound: the
/// seventh call would be the pool's 503 at the 5 s acquire bound, not a `Timeout` at the statement's). When the lock is released the
/// same calls are served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_repository_read_behind_an_access_exclusive_lock_ends_at_the_pools_statement_timeout() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let ports = ports_with_bound(&built, Duration::from_secs(1));
    let cluster: Uuid = world_id(&built, "cluster_id").parse().unwrap();
    let owner: Uuid = world_id(&built, "owner_user_id").parse().unwrap();
    let holder = probe(&built, "pg2b-holder").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE clusters IN ACCESS EXCLUSIVE MODE; LOCK TABLE process_favorites IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();

    let started = Instant::now();
    let owner_read = ports.clusters.owner(cluster).await;
    let first = started.elapsed();
    assert_eq!(
        owner_read,
        Err(RepoError::Timeout),
        "the lookup of the owner"
    );
    assert!(
        first >= Duration::from_millis(900) && first < Duration::from_secs(10),
        "the bound (1 s) ended the lookup, not the 15 s of the production bound nor the lock (a ceiling of 10 s: a slow host moves the answer by seconds, the Timeout above says who ended it): {first:?}"
    );
    let started = Instant::now();
    let listed = ports.favorites.list(cluster).await;
    assert_eq!(listed, Err(RepoError::Timeout), "the list");
    assert!(started.elapsed() < Duration::from_secs(10));

    // six at once on a pool of four: each is bounded by the statement, none waits for a place for 5 s
    let started = Instant::now();
    let reads = (0..6).map(|_| ports.clusters.owner(cluster));
    let results = futures_util::future::join_all(reads).await;
    let crowd = started.elapsed();
    for result in &results {
        assert_eq!(result, &Err(RepoError::Timeout), "{results:?}");
    }
    assert!(
        crowd < Duration::from_secs(10),
        "six reads on four connections: the first four end at 1 s, the next two at 2 s, none at the pool's 5 s acquire bound (a ceiling of 10 s, under the 15 s production bound): {crowd:?}"
    );

    holder.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(ports.clusters.owner(cluster).await, Ok(Some(owner)));
    assert!(ports.favorites.list(cluster).await.is_ok());
}

/// The bound is the connection's own (the startup packet), not a transaction's `SET LOCAL`: a connection opened with the string the
/// repositories' pool dials has the bound before any statement ran on it, and the server says so.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_statement_timeout_is_in_the_connection_the_repositories_pool_dials() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    for (bound, shown) in [
        (Duration::from_millis(700), "700ms"),
        (
            crate::bootstrap::config::REPOSITORY_STATEMENT_TIMEOUT,
            "15s",
        ),
    ] {
        let config = crate::bootstrap::config::repository_pool_config_with(&url, 2, bound)
            .expect("a configuration");
        let dialled = config.dial_string().expect("the string the pool dials");
        let client = crate::connect_postgres(&dialled, "pg2b-bound")
            .await
            .expect("a connection with the bound");
        let row = client
            .query_one("SHOW statement_timeout", &[])
            .await
            .expect("SHOW");
        assert_eq!(row.get::<_, String>(0), shown);
    }
}
