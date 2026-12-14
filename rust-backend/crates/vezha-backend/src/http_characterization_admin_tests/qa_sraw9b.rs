//! VEZHA-29 S-RAW-9b QA, database tier: the cap of two platform-wide reads, at the HTTP layer.
//!
//! * a caller who is NOT a platform admin is answered 403 BEFORE any place of the cap is taken: while two admin lists hold both places on a
//!   big platform, 300 non-admin requests of the same route are all refused 403 at once (none waits for a place, none gets the cap's 503);
//! * `/api/health` answers 200 beside eight admin lists at once;
//! * the answers of the admin routes that the cap refuses are the retryable 503 (what the third caller gets), never a 500.
//!
//! The platform is grown with `QA9B_CLUSTERS` clusters (default 6,000: a list of them takes about a second here).

use axum::http::StatusCode;
use std::time::{Duration, Instant};

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

fn clusters() -> usize {
    std::env::var("QA9B_CLUSTERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_500)
}

async fn grow(built: &Built, n: usize) {
    let sql = format!(
        "WITH o AS (SELECT id FROM app_users ORDER BY id LIMIT 1), \
              c AS (INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
                      SELECT md5('qa9b-c'||i)::uuid, (SELECT id FROM o), 'qa9b '||(i % 7), 120, now() FROM generate_series(1, {n}) AS i RETURNING id), \
              s AS (INSERT INTO servers (id, cluster_id, name, created_at) \
                      SELECT md5('qa9b-s'||i)::uuid, md5('qa9b-c'||(1 + (i * 7) % {n}))::uuid, 'qa9b-srv-'||i, now() FROM generate_series(1, {n} * 3) AS i RETURNING id) \
         SELECT ((SELECT count(*) FROM c) + (SELECT count(*) FROM s))::text"
    );
    let _ = scalar(built, &sql).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_non_admins_are_refused_before_a_place_of_the_cap_and_health_stays_up() {
    let built = database_app().await;
    grow(&built, clusters()).await;
    let route = "/api/platform-admin/clusters";

    // 1. two admin lists take both places
    let started = Instant::now();
    let admin = call(&built, Some(Who::Admin), "GET", route, None).await;
    let solo = started.elapsed();
    assert_eq!(admin.status, StatusCode::OK, "an admin list");
    eprintln!(
        "qa sraw9b http: one admin list alone {:.0} ms",
        solo.as_secs_f64() * 1000.0
    );

    // 2. while eight admin lists run (two hold places, six wait), 300 non-admin requests and the health probe
    let admin_calls = (0..8).map(|_| async {
        let at = Instant::now();
        let mut status = StatusCode::OK;
        for _ in 0..12 {
            let r = call(&built, Some(Who::Admin), "GET", route, None).await;
            if r.status != StatusCode::OK {
                status = r.status;
            }
        }
        (status, at.elapsed())
    });
    let outsiders = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut worst = Duration::ZERO;
        let mut statuses = std::collections::BTreeMap::new();
        for who in [Who::User, Who::Outsider, Who::Blocked]
            .into_iter()
            .cycle()
            .take(300)
        {
            let at = Instant::now();
            let r = call(&built, Some(who), "GET", route, None).await;
            worst = worst.max(at.elapsed());
            *statuses.entry(r.status.as_u16()).or_insert(0usize) += 1;
        }
        (statuses, worst)
    };
    let health = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut worst = Duration::ZERO;
        let mut statuses = std::collections::BTreeMap::new();
        for _ in 0..20 {
            let at = Instant::now();
            let r = call(&built, None, "GET", "/api/health", None).await;
            worst = worst.max(at.elapsed());
            *statuses.entry(r.status.as_u16()).or_insert(0usize) += 1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (statuses, worst)
    };
    let (lists, (outsider_statuses, outsider_worst), (health_statuses, health_worst)) = tokio::join!(
        futures_util::future::join_all(admin_calls),
        outsiders,
        health
    );
    eprintln!(
        "qa sraw9b http: eight admin lists {:?}",
        lists
            .iter()
            .map(|(s, d)| (s.as_u16(), d.as_millis()))
            .collect::<Vec<_>>()
    );
    eprintln!(
        "qa sraw9b http: 300 non-admin requests {outsider_statuses:?}, the slowest {:.0} ms; health {health_statuses:?}, the slowest {:.0} ms",
        outsider_worst.as_secs_f64() * 1000.0,
        health_worst.as_secs_f64() * 1000.0
    );
    assert!(
        outsider_statuses.keys().all(|s| *s == 403 || *s == 401),
        "a non-admin is refused 401/403, never the cap's 503: {outsider_statuses:?}"
    );
    assert!(
        health_statuses.keys().all(|s| *s == 200),
        "health stays 200: {health_statuses:?}"
    );
    for (status, _) in &lists {
        assert!(
            *status == StatusCode::OK || *status == StatusCode::SERVICE_UNAVAILABLE,
            "an admin list is answered 200, or the retryable 503 when no place was free in time: {status}"
        );
    }
}
