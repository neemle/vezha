//! VEZHA-35 PG2c-1: the bulkhead (PG2b QA F-1, the orchestrator's DECISION "ISO3"). The favourites repository has a pool of its own (two
//! connections), the cluster directory and the access port share another (four). A favourites WRITE that waits for a table lock holds
//! a connection of the pool it is on for the `lock_timeout`; on ONE pool of four that stopped the access read of every cluster route
//! (PG2b QA, section 6: one answer per 5 to 10 s), now it stops the favourites and nothing else.
//!
//! These tests were written FIRST and are red on the one-pool tree (`7a5f20c2`): the members list of a Viewer waits 4.4 s behind four
//! blocked creates, the favourites alone open four connections, the route that needs the in-tree pool only waits behind 24 members lists.
//! The long measurements (22 s of lock, 64 writers) are `qa_pg2b_pool` (`QA_PG2B_MEASURE=1`), whose acceptance assertions are in the
//! same commit as the bulkhead.

use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};

const SESSIONS: &str = "SELECT count(*)::bigint FROM pg_stat_activity \
     WHERE datname = current_database() AND backend_type = 'client backend' AND application_name = 'pg2c1-repositories'";

/// The repositories of the state (the composition root's own constructor, `open_pg_adapters`) on a connection string whose sessions name
/// themselves, so that the server can tell them from the in-tree pool's; the router is rebuilt over them.
fn name_the_repositories_sessions(built: &mut Built) {
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let separator = if url.contains('?') { '&' } else { '?' };
    let ports = crate::bootstrap::config::open_pg_adapters(
        &format!("{url}{separator}application_name=pg2c1-repositories"),
        10,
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

async fn sessions(probe: &tokio_postgres::Client) -> usize {
    probe
        .query_one(SESSIONS, &[])
        .await
        .expect("count the sessions")
        .get::<_, i64>(0) as usize
}

async fn lock_holder(built: &Built) -> tokio_postgres::Client {
    let holder = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2c1-lock-holder",
    )
    .await
    .expect("a holder");
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .expect("the table lock");
    holder
}

async fn warm(built: &Built, paths: &[&str]) {
    for path in paths {
        let response = call(built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{path}: {}",
            response.text()
        );
    }
}

fn create_body(tag: &str) -> String {
    format!(r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"pg2c1 {tag}","displayName":"x"}}"#)
}

/// Four favourite creates wait behind the table lock (each holds a connection of ITS pool for the 5 s `lock_timeout`); a Viewer's members
/// list and `my-role`, which touch no favourite, are asked 0.6 s after them and must be served at once, not after the writers give up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn writers_that_wait_for_a_lock_on_process_favorites_do_not_delay_the_access_reads_of_a_cluster_route()
 {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    name_the_repositories_sessions(&mut built);
    warm(
        &built,
        &[
            "/api/clusters/{cluster_id}/members",
            "/api/clusters/{cluster_id}/my-role",
            "/api/clusters",
        ],
    )
    .await;
    let holder = lock_holder(&built).await;
    let writers = (0..4).map(|w| {
        let built = &built;
        async move {
            let body = create_body(&format!("lock {w}"));
            let asked = Instant::now();
            let response = call(
                built,
                Some(Who::Owner),
                "POST",
                "/api/clusters/{cluster_id}/process-favorites",
                Some(&body),
            )
            .await;
            (response.status, asked.elapsed())
        }
    });
    let probes = async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut seen = Vec::new();
        for path in [
            "/api/clusters/{cluster_id}/members",
            "/api/clusters/{cluster_id}/my-role",
            "/api/clusters/{cluster_id}/members",
            "/api/clusters/{cluster_id}/my-role",
        ] {
            let asked = Instant::now();
            let response = call(&built, Some(Who::Viewer), "GET", path, None).await;
            seen.push((path, response.status, asked.elapsed()));
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        holder.batch_execute("ROLLBACK").await.expect("release");
        seen
    };
    let (writes, seen) = tokio::join!(futures_util::future::join_all(writers), probes);
    eprintln!("pg2c1 lock: reads {seen:?}; creates {writes:?}");
    for (path, status, took) in &seen {
        assert_eq!(*status, StatusCode::OK, "{path}");
        assert!(
            *took < Duration::from_secs(3),
            "{path} waited {took:?} behind writers of ANOTHER repository that wait for a table lock"
        );
    }
}

/// The favourites repository's connections: sixteen callers at once on it open at most TWO (its own pool), whatever the other
/// repositories do; the cluster directory and the access port together open at most the directory pool's size more (4 at PG2c-1, 8 since PG2c-1b), never the favourites' places.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_favourites_repository_holds_at_most_two_connections_and_the_others_at_most_the_directory_pools_size_more()
 {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    name_the_repositories_sessions(&mut built);
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "pg2c1-pool-probe",
    )
    .await
    .expect("a probe");
    let state = built.app.state.clone();
    assert_eq!(sessions(&probe).await, 0, "lazy: nothing at the start");
    let nil = uuid::Uuid::nil();

    // the favourites alone: a crowd of 16
    let mut jobs = Vec::new();
    for _ in 0..16 {
        let state = state.clone();
        jobs.push(tokio::spawn(async move {
            for _ in 0..30 {
                state.ports.favorites.list(nil).await.unwrap();
            }
        }));
    }
    let mut favourites_peak = 0;
    while !jobs.iter().all(|job| job.is_finished()) {
        favourites_peak = favourites_peak.max(sessions(&probe).await);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for job in jobs {
        job.await.unwrap();
    }
    favourites_peak = favourites_peak.max(sessions(&probe).await);
    assert!(
        favourites_peak <= 2,
        "the favourites alone: peak {favourites_peak} connections, the bulkhead gives them two"
    );

    // the directory and the access port: a crowd of 24, the directory pool's size at most on top of what the favourites hold
    let held = sessions(&probe).await;
    let mut jobs = Vec::new();
    for i in 0..24 {
        let state = state.clone();
        jobs.push(tokio::spawn(async move {
            for _ in 0..30 {
                match i % 3 {
                    0 => drop(state.ports.clusters.owner(nil).await.unwrap()),
                    1 => drop(state.ports.cluster_access.owner(nil).await.unwrap()),
                    _ => drop(
                        state
                            .ports
                            .cluster_access
                            .member_role(nil, nil)
                            .await
                            .unwrap(),
                    ),
                }
            }
        }));
    }
    let mut peak = 0;
    while !jobs.iter().all(|job| job.is_finished()) {
        peak = peak.max(sessions(&probe).await);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for job in jobs {
        job.await.unwrap();
    }
    peak = peak.max(sessions(&probe).await);
    eprintln!(
        "pg2c1 pools: favourites peak {favourites_peak}; held {held}; with the directory and the access port: peak {peak}"
    );
    assert!(
        peak <= held + crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE,
        "the directory and the access port: {peak} connections with {held} held by the favourites, at most the directory pool's size more"
    );
}

/// The cascade of PG2b QA Q3: the lock stays, four writers hold their pool, 24 Viewers ask the members list at once (each handler holds a
/// connection of the in-tree pool while it waits for the repositories) and a route that needs the in-tree pool only arrives behind them:
/// the 24 are served at once and the cluster list is not delayed by seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_crowd_of_members_lists_during_a_favourites_lock_does_not_delay_a_route_of_the_in_tree_pool()
 {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    name_the_repositories_sessions(&mut built);
    warm(
        &built,
        &["/api/clusters/{cluster_id}/members", "/api/clusters"],
    )
    .await;
    // THE CONTROL (PG2c-1 QA): the same crowd and the same cluster list with NO lock and no writers, first. 24 members lists at once
    // saturate the in-tree pool of four by themselves, and on a loaded host that is seconds: the first form of this test (absolute
    // bounds of 3 s and 2.5 s) failed at 4.04 s in the database tier of the QA, on a tree whose one-pool form takes 4.3 s, so an
    // absolute bound cannot tell the bulkhead from a busy host. The bulkhead is what the lock ADDS to the control (on the one-pool
    // tree the lists took 3.9 s more and the in-tree route 3.5 s more: red).
    let (control_crowd, control_unrelated) = members_crowd_and_the_cluster_list(&built).await;
    let control_slowest = control_crowd.iter().map(|(_, t)| *t).max().unwrap();
    let holder = lock_holder(&built).await;
    let creates = (0..4).map(|w| {
        let built = &built;
        async move {
            let body = create_body(&format!("cascade {w}"));
            call(
                built,
                Some(Who::Owner),
                "POST",
                "/api/clusters/{cluster_id}/process-favorites",
                Some(&body),
            )
            .await
            .status
        }
    });
    let work = async {
        let measured = members_crowd_and_the_cluster_list(&built).await;
        holder.batch_execute("ROLLBACK").await.expect("release");
        measured
    };
    let (_writes, (crowd, unrelated)) = tokio::join!(futures_util::future::join_all(creates), work);
    let slowest = crowd.iter().map(|(_, t)| *t).max().unwrap();
    eprintln!(
        "pg2c1 cascade: 24 members lists slowest {slowest:?} (control {control_slowest:?}); the cluster list {} after {:?} (control {:?})",
        unrelated.0, unrelated.1, control_unrelated.1
    );
    assert!(
        crowd.iter().all(|(s, _)| *s == StatusCode::OK),
        "all served"
    );
    assert!(
        control_crowd.iter().all(|(s, _)| *s == StatusCode::OK),
        "all served without the lock"
    );
    assert!(
        slowest < control_slowest + Duration::from_millis(2500),
        "the members lists waited {slowest:?} behind the writers of another repository, {control_slowest:?} without them"
    );
    assert_eq!(unrelated.0, StatusCode::OK);
    assert!(
        unrelated.1 < control_unrelated.1 + Duration::from_millis(2000),
        "a route of the in-tree pool waited {:?} behind them, {:?} without them",
        unrelated.1,
        control_unrelated.1
    );
}

/// 24 members lists of a Viewer at once (0.7 s after the call) and, at 1.5 s, the cluster list of the Owner: what each of them took.
async fn members_crowd_and_the_cluster_list(
    built: &Built,
) -> (Vec<(StatusCode, Duration)>, (StatusCode, Duration)) {
    let crowd = (0..24).map(|_| async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let asked = Instant::now();
        let response = call(
            built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/members",
            None,
        )
        .await;
        (response.status, asked.elapsed())
    });
    let unrelated = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let asked = Instant::now();
        let response = call(built, Some(Who::Owner), "GET", "/api/clusters", None).await;
        (response.status, asked.elapsed())
    };
    tokio::join!(futures_util::future::join_all(crowd), unrelated)
}
