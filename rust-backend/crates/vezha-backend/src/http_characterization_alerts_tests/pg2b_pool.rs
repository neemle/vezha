//! VEZHA-35 PG2b: the connection counts of the repositories' pool, measured on the SERVER (`pg_stat_activity`), now that the access
//! helpers of every cluster route read through it (the third repository, `PgClusterAccess`, on the SAME pool as the favourites and the
//! cluster directory).
//!
//! The state's repositories are rebuilt through the composition root's own constructor on a connection string that names its sessions
//! (`application_name=pg2b-repositories`), so the server can tell the repositories' pool from the in-tree pool, whatever the latter does under
//! the same load.
//! What must hold, as at PG2a: no connection of its own at the start, one after a sequential caller of any of the three repositories, never
//! more than `REPOSITORY_POOL_MAX_SIZE` (4) for ALL of them together under a crowd, and the same under a crowd of real requests, each of
//! which asks the access port several times.

use std::cell::Cell;
use std::time::Duration;

use axum::http::StatusCode;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};

const REPOSITORY_CONNECTIONS: &str = "SELECT count(*)::bigint FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name = 'pg2b-repositories'";

/// The repositories of the state (the composition root's own constructor: one pool, lazy, at most four connections) on a connection
/// string whose sessions name themselves; the router is rebuilt over them.
fn name_the_repositories_sessions(built: &mut Built) {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let separator = if url.contains('?') { '&' } else { '?' };
    let ports = crate::bootstrap::config::open_pg_adapters(
        &format!("{url}{separator}application_name=pg2b-repositories"),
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

async fn repository_connections(probe: &tokio_postgres::Client) -> usize {
    probe
        .query_one(REPOSITORY_CONNECTIONS, &[])
        .await
        .expect("count the repositories' connections")
        .get::<_, i64>(0) as usize
}

/// The three repositories, one after the other and then in a crowd of 30 callers: one connection after the sequential calls, at most four
/// at the peak, whichever repository is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_three_repositories_share_one_pool_of_four_connections() {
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
        repository_connections(&probe).await,
        0,
        "the start (and the fixture's seeding) left the repositories' pool without a connection"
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
        repository_connections(&probe).await,
        1,
        "twenty sequential calls, five kinds of them: ONE connection of the repositories' pool"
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
    let mut peak = 0;
    while !jobs.iter().all(|job| job.is_finished()) {
        peak = peak.max(repository_connections(&probe).await);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for job in jobs {
        job.await.unwrap();
    }
    let after = repository_connections(&probe).await;
    peak = peak.max(after);
    assert!(
        (1..=crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE).contains(&after) && peak <= 4,
        "{after} connections of the repositories' pool after the crowd, peak {peak}: at most 4 for the three repositories together"
    );
    eprintln!(
        "pg2b pool accounting (three repositories): after the start 0, after 20 sequential calls 1, peak under 30 callers {peak}, after them {after}"
    );
}

/// A crowd of real requests: 8 callers for each of 5 routes that ask the access port (members, servers, rules, groups, my-role) at once (40
/// in flight), 10 rounds of them (400 requests). Every answer is a 200 (the pool of four serves them all: a helper holds a connection for the length of ONE
/// statement), and the repositories' pool never goes over four connections while it runs.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_crowd_of_requests_through_the_access_helpers_holds_at_most_four_repository_connections()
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
    assert!(
        peak <= crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE,
        "{peak} connections of the repositories' pool under {total} requests: at most 4"
    );
    eprintln!(
        "pg2b pool accounting (a crowd of {total} requests through the access helpers): peak {peak} repository connections"
    );
}

/// THE COST OF ONE POOL, measured (PG2a QA F-5 extended): the favourites WRITES that wait for a table lock hold a connection of the
/// repositories' pool for the `lock_timeout` (5 s), and the access check of EVERY cluster route now asks the same pool. Six creates wait
/// behind a `SHARE ROW EXCLUSIVE` lock on `process_favorites` (four hold the four connections, two wait for one); a members list of a
/// Viewer, which touches no favourite, arrives behind them. It is answered when a connection is free, which is when the writers give up
/// (about 5 s), or by the pool's 503 `Retry-After: 5` at its own 5 s acquire bound: never a hang, never a 500. Before PG2b that read took
/// its access check from the in-tree pool and was not delayed by a lock on another table at all. Printed, and bounded; the decision
/// whether the repositories' pool must be larger than four now that every cluster route asks it is the owner's (TESTING.md, PG2b).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn writers_that_wait_for_a_lock_delay_the_access_check_of_a_cluster_route_by_at_most_the_acquire_bound()
 {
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
        assert!(
            *at < Duration::from_secs(12),
            "the writes end by the lock bound and the acquire bound: {at:?}"
        );
    }
    assert!(
        read.status == StatusCode::OK || read.status == StatusCode::SERVICE_UNAVAILABLE,
        "served or the pool's 503, never a 500: {} {}",
        read.status,
        read.text()
    );
    if read.status == StatusCode::SERVICE_UNAVAILABLE {
        assert_eq!(read.header("retry-after"), Some("5"));
    }
    assert!(
        took > Duration::from_secs(3) && took < Duration::from_secs(6) + Duration::from_millis(500),
        "behind four writers that hold the pool for the lock bound (5 s): {took:?}"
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
