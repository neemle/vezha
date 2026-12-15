//! VEZHA-35 PG2b, PG2c-1: the connection counts of the repositories' pools, measured on the SERVER (`pg_stat_activity`), now that the
//! access helpers of every cluster route read through them (the third repository, `PgClusterAccess`, on the SAME pool as the cluster
//! directory) and the favourites have a pool of their own (the bulkhead of PG2c-1).
//!
//! The state's repositories are rebuilt through the composition root's own constructor (`open_pg_adapters_for_each_pool`: the same code
//! as `open_pg_adapters`, a connection string for each pool) on strings that name their sessions (`application_name=pg2b-repositories`
//! for the directory pool, `pg2b-favourites` for the favourites'), so the server can tell each pool from the other and from the in-tree
//! pool, whatever the latter does under the same load.
//! What must hold: no connection of their own at the start, one per pool after sequential callers of the repositories on it, never more
//! than `REPOSITORY_POOL_MAX_SIZE` (8: PG2c-1b) for the cluster directory and the access port together and `FAVORITES_POOL_MAX_SIZE` (2) for the
//! favourites under a crowd, and the same under a crowd of real requests, each of which asks the access port several times.

use std::cell::Cell;
use std::time::Duration;

use axum::http::StatusCode;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};

const DIRECTORY_CONNECTIONS: &str = "SELECT count(*)::bigint FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name = 'pg2b-repositories'";

const FAVORITES_CONNECTIONS: &str = "SELECT count(*)::bigint FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name = 'pg2b-favourites'";

/// The repositories of the state (the composition root's own constructor: two pools, lazy, at most `REPOSITORY_POOL_MAX_SIZE` and `FAVORITES_POOL_MAX_SIZE` connections) on
/// connection strings whose sessions name themselves, apart; the router is rebuilt over them.
fn name_the_repositories_sessions(built: &mut Built) {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let separator = if url.contains('?') { '&' } else { '?' };
    let ports = crate::bootstrap::config::open_pg_adapters_for_each_pool(
        &format!("{url}{separator}application_name=pg2b-repositories"),
        &format!("{url}{separator}application_name=pg2b-favourites"),
        4,
    )
    .expect("the adapters");
    let mut state = (*built.app.state).clone();
    state.ports = std::sync::Arc::new(vezha_application::Ports {
        favorites: ports.favorites,
        clusters: ports.clusters,
        cluster_access: ports.cluster_access,
        ..(*state.ports).clone()
    });
    let state = std::sync::Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

/// The connections of the DIRECTORY pool (the cluster directory and the access port).
async fn repository_connections(probe: &tokio_postgres::Client) -> usize {
    count(probe, DIRECTORY_CONNECTIONS).await
}

/// The connections of the FAVOURITES pool.
async fn favorites_connections(probe: &tokio_postgres::Client) -> usize {
    count(probe, FAVORITES_CONNECTIONS).await
}

async fn count(probe: &tokio_postgres::Client, sql: &str) -> usize {
    probe
        .query_one(sql, &[])
        .await
        .expect("count the repositories' connections")
        .get::<_, i64>(0) as usize
}

/// The three repositories, one after the other and then in a crowd of 30 callers: one connection per pool after the sequential calls (the
/// directory pool for the cluster directory and the access port, the favourites' own for the favourites), at most the two pools' sizes (8 and 2) at the peak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_three_repositories_are_on_two_pools_of_the_configured_sizes() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    name_the_repositories_sessions(&mut built);
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2b-pool-probe",
    )
    .await
    .expect("a probe");
    let state = built.app.state.clone();
    assert_eq!(
        (
            repository_connections(&probe).await,
            favorites_connections(&probe).await
        ),
        (0, 0),
        "the start (and the fixture's seeding) left the repositories' pools without a connection"
    );
    let (cluster, user) = (uuid::Uuid::nil(), uuid::Uuid::nil());
    for _ in 0..4 {
        assert!(state.ports.clusters.owner(cluster).await.unwrap().is_none());
        assert!(
            state
                .ports
                .favorites
                .list(cluster)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            state
                .ports
                .cluster_access
                .owner(cluster)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .ports
                .cluster_access
                .member_role(cluster, user)
                .await
                .unwrap()
                .is_none()
        );
        // (the legacy table is not in the baseline: no grant, and no error)
        assert!(
            !state
                .ports
                .cluster_access
                .holds_grant(cluster, user)
                .await
                .unwrap()
        );
    }
    assert_eq!(
        (
            repository_connections(&probe).await,
            favorites_connections(&probe).await
        ),
        (1, 1),
        "twenty sequential calls, five kinds of them: ONE connection of the directory pool (four kinds) and ONE of the favourites' pool"
    );

    let mut jobs = Vec::new();
    for i in 0..30 {
        let state = state.clone();
        jobs.push(tokio::spawn(async move {
            for _ in 0..20 {
                match i % 5 {
                    0 => drop(state.ports.clusters.owner(cluster).await.unwrap()),
                    1 => drop(state.ports.favorites.list(cluster).await.unwrap()),
                    2 => drop(state.ports.cluster_access.owner(cluster).await.unwrap()),
                    3 => drop(
                        state
                            .ports
                            .cluster_access
                            .member_role(cluster, user)
                            .await
                            .unwrap(),
                    ),
                    _ => drop(
                        state
                            .ports
                            .cluster_access
                            .holds_grant(cluster, user)
                            .await
                            .unwrap(),
                    ),
                }
            }
        }));
    }
    let (mut peak, mut favorites_peak) = (0, 0);
    while !jobs.iter().all(|job| job.is_finished()) {
        peak = peak.max(repository_connections(&probe).await);
        favorites_peak = favorites_peak.max(favorites_connections(&probe).await);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for job in jobs {
        job.await.unwrap();
    }
    let after = repository_connections(&probe).await;
    let favorites_after = favorites_connections(&probe).await;
    peak = peak.max(after);
    favorites_peak = favorites_peak.max(favorites_after);
    assert!(
        (1..=crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE).contains(&after)
            && peak <= crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE,
        "{after} connections of the directory pool after the crowd, peak {peak}: at most REPOSITORY_POOL_MAX_SIZE for the cluster directory and the access port together"
    );
    assert!(
        (1..=crate::bootstrap::config::FAVORITES_POOL_MAX_SIZE).contains(&favorites_after)
            && favorites_peak <= crate::bootstrap::config::FAVORITES_POOL_MAX_SIZE,
        "{favorites_after} connections of the favourites' pool after the crowd, peak {favorites_peak}: at most 2"
    );
    eprintln!(
        "pg2b pool accounting (three repositories, two pools): after the start 0 + 0, after 20 sequential calls 1 + 1, peak under 30 callers {peak} + {favorites_peak}, after them {after} + {favorites_after}"
    );
}

/// A crowd of real requests: 8 callers for each of 5 routes that ask the access port (members, servers, rules, groups, my-role) at once (40
/// in flight), 10 rounds of them (400 requests). Every answer is a 200 (the directory pool serves them all: a helper holds a connection for the length of ONE
/// statement), and the repositories' pool never goes over its size while it runs.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_crowd_of_requests_through_the_access_helpers_holds_at_most_the_directory_pools_size_in_connections()
 {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    name_the_repositories_sessions(&mut built);
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2b-pool-probe",
    )
    .await
    .expect("a probe");
    let routes = [
        "/api/clusters/{cluster_id}/members",
        "/api/clusters/{cluster_id}/servers",
        "/api/clusters/{cluster_id}/alert-rules",
        "/api/clusters/{cluster_id}/alert-rule-groups",
        "/api/clusters/{cluster_id}/my-role",
    ];
    // one request of each route first: the sign-in of the viewer (the key set, the account) is warm before the crowd, so what the crowd
    // meets is the access reads and not the identity provider's stub under a loaded tier
    for route in routes {
        let warm = call(&built, Some(Who::Viewer), "GET", route, None).await;
        assert_eq!(warm.status, StatusCode::OK, "{route}: {}", warm.text());
    }
    let peak = Cell::new(0usize);
    let mut total = 0;
    let mut wrong = Vec::new();
    for _round in 0..10 {
        let mut requests = Vec::new();
        for route in routes {
            for _ in 0..8 {
                requests.push(call(&built, Some(Who::Viewer), "GET", route, None));
            }
        }
        total += requests.len();
        let sampler = async {
            loop {
                peak.set(peak.get().max(repository_connections(&probe).await));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let answers = tokio::select! {
            answers = futures_util::future::join_all(requests) => answers,
            () = sampler => unreachable!("the sampler never ends"),
        };
        wrong.extend(
            answers
                .iter()
                .filter(|r| r.status != StatusCode::OK)
                .map(|r| (r.status, r.text()))
                .take(3),
        );
    }
    assert!(
        wrong.is_empty(),
        "some of the {total} requests were not served: {wrong:?}"
    );
    let peak = peak.get().max(repository_connections(&probe).await);
    // VEZHA-29 S-RAW-11 (701.1; the property is unchanged): the sessions named `pg2b-repositories` are the directory pool AND the account
    // pool (both are built from that string, the business pool size here is 4): the ceiling was `REPOSITORY_POOL_MAX_SIZE` = 6 only because
    // 4 of the directory pool and 2 of the account pool happened to add up to it. With the account class at 4 it is 4 + 4: the two classes'
    // sizes under the business pool's own cap, which is what the line always meant.
    let ceiling = 4usize.min(crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE)
        + 4usize.min(crate::bootstrap::config::ACCOUNT_POOL_MAX_SIZE);
    assert!(
        peak <= ceiling,
        "{peak} connections of the repositories' pools under {total} requests: at most {ceiling} (the directory and the account classes)"
    );
    // none of these routes touches a favourite: the access reads are on the directory pool and the favourites' pool was never dialled
    assert_eq!(
        favorites_connections(&probe).await,
        0,
        "the access reads of {total} requests opened a connection of the FAVOURITES' pool"
    );
    eprintln!(
        "pg2b pool accounting (a crowd of {total} requests through the access helpers): peak {peak} repository connections, none of the favourites' pool"
    );
}

/// THE COST OF ONE POOL, measured at PG2b (PG2a QA F-5 extended) and removed at PG2c-1 (the bulkhead): the favourites WRITES that wait
/// for a table lock hold a connection of THEIR pool (two) for the `lock_timeout` (5 s). Six creates wait behind a `SHARE ROW EXCLUSIVE`
/// lock on `process_favorites` (two hold the two connections, four wait for one); a members list of a Viewer, which touches no
/// favourite, arrives behind them. At PG2b the access check of every cluster route asked the writers' pool and this read was answered
/// when a connection was free (about 4.4 s, the writers giving up) or by the pool's 503; now it asks the directory pool and is served
/// at once (this test asserted `took > 3 s` for the one pool: flipped, the same fixture and the same writers). The writes still end in
/// the pool's 503 or the lock's, never a 500.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn writers_that_wait_for_a_lock_do_not_delay_the_access_check_of_a_cluster_route() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    name_the_repositories_sessions(&mut built);
    let holder = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2b-lock-holder",
    )
    .await
    .expect("a probe");
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .expect("the table lock");
    let started = std::time::Instant::now();
    let creates = (0..6).map(|i| {
        let body = format!(
            r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"pg2b lock {i}","displayName":"pg2b"}}"#
        );
        let built = &built;
        async move {
            let response = call(
                built,
                Some(Who::Owner),
                "POST",
                "/api/clusters/{cluster_id}/process-favorites",
                Some(&body),
            )
            .await;
            (response.status, started.elapsed())
        }
    });
    let read = async {
        // behind the writers: they have taken their connections by now
        tokio::time::sleep(Duration::from_millis(600)).await;
        let asked = std::time::Instant::now();
        let response = call(
            &built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/members",
            None,
        )
        .await;
        (response, asked.elapsed())
    };
    let (writes, (read, took)) = tokio::join!(futures_util::future::join_all(creates), read);
    holder.batch_execute("ROLLBACK").await.expect("release");
    eprintln!(
        "pg2b pool cost: six creates {:?}, the members list of a Viewer behind them: {} after {took:?}",
        writes
            .iter()
            .map(|(status, at)| format!("{} at {at:.1?}", status.as_u16()))
            .collect::<Vec<_>>(),
        read.status
    );
    for (status, at) in &writes {
        assert_eq!(
            *status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a write that waited for the lock for 5 s is the 503 (PG2a)"
        );
        // (the two bounds one write waits through, a place and then the lock, with three times their sum as slack: a hang, not a
        // slower host; a ceiling of 12 s failed on a hosted runner at 13.0 s in the sixteen creates of `qa_pg2a`)
        let ceiling = (vezha_adapter_postgres::config::DEFAULT_ACQUIRE_TIMEOUT
            + vezha_adapter_postgres::TxOptions::default().lock_timeout)
            * 3;
        assert!(
            *at < ceiling,
            "the writes end by the lock bound and the acquire bound: {at:?} (ceiling {ceiling:?})"
        );
    }
    // PG2c-1, the bulkhead (PG2b QA F-1): the writers hold the FAVOURITES' pool (two of the six, the other four wait for a place there),
    // and the access check of a cluster route is on the directory pool, which no writer can hold: it is served at once. At PG2b, on ONE
    // pool of four, this read was served after 4.44 s (the writers gave the connections back) or met the pool's own 503.
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    assert!(
        took < Duration::from_secs(3),
        "the members list of a Viewer waited {took:?} behind writers of the favourites that wait for a lock"
    );
    // when the writers are gone the same read is served at once
    let again = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
}
