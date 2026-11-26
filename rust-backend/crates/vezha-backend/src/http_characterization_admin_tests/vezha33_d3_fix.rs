//! VEZHA-33 wave B D3, QA-fix batch: the tests of F4 and F5.
//!
//! * F4 (the S1 QA note N2, unowned): a handler that needs a business connection AND a metrics
//!   connection must not hold the business one while it waits for the metrics one. At the
//!   production sizes of `business-api` (business pool 10, metrics pool 4) the metrics database is
//!   stalled (a lock a test session holds on the metrics tables, released by the test), 200 callers
//!   of the handler pile up behind the 4 metrics places, and 50 ordinary requests that need only
//!   the business pool must still be answered at once. With the old order the callers held the
//!   whole business pool of 10 while they waited and the ordinary requests were not answered at all
//!   (QA's measurement of the dashboard with a 50 ms metrics count: ordinary p50 2.48 s against
//!   2.2 ms). Nothing sleeps to order anything: the test waits until every caller is parked at a
//!   pool (the pools' own gauges), and a request that is not answered within `ANSWER_BOUND` fails.
//! * F5: the license, pause and ip-policy PUTs write the row they got back into the in-memory user
//!   entry again (the pre-D3 write-through), so the peer-admin guard of the F1 paths (it reads the
//!   entry after the database said "not an admin") answers as it did on `57785f71`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures_util::FutureExt;
use futures_util::future::{LocalBoxFuture, join_all};

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call,
    connect_postgres,
};
use crate::pg_pool::PoolConfig;

/// An ordinary request that finds the business pool free answers in milliseconds; this is the
/// bound a loaded host cannot reach by itself (the pool's acquire timeout of a test process is 60 s,
/// of production 5 s).
const ANSWER_BOUND: Duration = Duration::from_secs(4);
const ORDINARY_REQUESTS: usize = 50;
const CALLERS: usize = 200;

/// The seeded admin world with a metrics stand-in, whose two pools have the size of `business-api`
/// in production (`PoolConfig::default_max_size`; the metrics pool is the smaller of that and 4).
async fn production_sized_app() -> Built {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let business_url = built.app.db.as_ref().expect("a database").url().to_string();
    let metrics_url = built
        .app
        .metrics_db
        .as_ref()
        .expect("a metrics stand-in")
        .url()
        .to_string();
    let business_size = PoolConfig::default_max_size(crate::ServiceMode::BusinessApi);
    let metrics_size = business_size.min(4);
    assert_eq!(
        (business_size, metrics_size),
        (10, 4),
        "the production sizes of business-api"
    );
    let mut state = (*built.app.state).clone();
    state.business_db = Some(
        crate::PgPool::with_config(&business_url, "business", PoolConfig::new(business_size))
            .await
            .expect("the business pool"),
    );
    state.metrics_db = Some(
        crate::PgPool::with_config(&metrics_url, "metrics", PoolConfig::new(metrics_size))
            .await
            .expect("the metrics pool"),
    );
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
    built
}

/// `true` once every one of `callers` is parked at a pool (the gauges of the two pools: the four
/// places of the metrics pool are held, and the rest of the callers wait for the metrics pool or,
/// with the old order, for the business pool); the answer of the first poll that sees it.
async fn wait_until_the_callers_are_parked(built: &Built, callers: usize) {
    let business = built.app.state.business_db.as_ref().unwrap();
    let metrics = built.app.state.metrics_db.as_ref().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (b, m) = (business.stats(), metrics.stats());
        if m.in_use == m.max_size && m.waiters + b.waiters == callers - m.max_size {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the callers never parked: business {b:?}, metrics {m:?}"
        );
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 50 ordinary requests that need the business pool only; each is bounded by `ANSWER_BOUND`.
/// Returns the sorted times of the ones answered and how many were not answered in time.
async fn ordinary_requests(built: &Built) -> (Vec<Duration>, usize) {
    let business = built.app.state.business_db.as_ref().unwrap();
    let one = |_: usize| async move {
        let at = Instant::now();
        let answered = tokio::time::timeout(ANSWER_BOUND, async {
            let conn = business.get().await.map_err(|_| "pool 503")?;
            conn.query_one("SELECT 1", &[])
                .await
                .map_err(|_| "statement failed")?;
            Ok::<(), &str>(())
        })
        .await;
        (matches!(answered, Ok(Ok(()))), at.elapsed())
    };
    let results = join_all((0..ORDINARY_REQUESTS).map(one)).await;
    let missed = results.iter().filter(|(ok, _)| !ok).count();
    let mut times: Vec<Duration> = results
        .into_iter()
        .filter(|(ok, _)| *ok)
        .map(|(_, t)| t)
        .collect();
    times.sort();
    (times, missed)
}

/// Runs `callers` calls of `make` while the metrics tables are locked by another session, runs the
/// ordinary requests once every caller is parked, releases the lock and returns the callers'
/// answers with the ordinary requests' times. The lock is always released.
async fn under_a_stalled_metrics_database<'a>(
    built: &'a Built,
    callers: usize,
    make: impl Fn() -> LocalBoxFuture<'a, String>,
) -> (Vec<String>, Vec<Duration>, usize) {
    let holder = connect_postgres(
        built.app.metrics_db.as_ref().unwrap().url(),
        "d3fix-metrics-holder",
    )
    .await
    .expect("connect the lock holder");
    holder
        .batch_execute(
            "BEGIN; LOCK TABLE metric_samples, metric_samples_1m IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .expect("lock the metrics tables");
    let all = join_all((0..callers).map(|_| make()));
    let ordinary = async {
        wait_until_the_callers_are_parked(built, callers).await;
        let measured = ordinary_requests(built).await;
        holder
            .batch_execute("COMMIT")
            .await
            .expect("release the metrics tables");
        measured
    };
    let (answers, (times, missed)) = tokio::join!(all, ordinary);
    (answers, times, missed)
}

fn p50(times: &[Duration]) -> Duration {
    times
        .get(times.len() / 2)
        .copied()
        .unwrap_or(Duration::ZERO)
}

/// The five handlers that hold a business connection and a metrics one: the dashboard snapshot of
/// the admin socket (the function the socket calls), the two Prometheus routes, `metrics-range`
/// and `historical-metrics`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_handler_holds_a_business_connection_while_it_waits_for_a_metrics_one() {
    let built = production_sized_app().await;
    let state = built.app.state.clone();
    let owner = built.fixture.as_ref().unwrap().id("owner_user_id");
    let routes: Vec<(&str, String)> = vec![
        (
            "prometheus user",
            format!("/api/prometheus/user/{owner}?minutes=60"),
        ),
        (
            "prometheus server",
            "/api/prometheus/server/{server_id}?minutes=60".to_string(),
        ),
        (
            "metrics-range",
            "/api/clusters/{cluster_id}/servers/{server_id}/metrics-range".to_string(),
        ),
        (
            "historical-metrics",
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics?intervalMinutes=1"
                .to_string(),
        ),
    ];

    // every handler is measured; the failures are collected so one run names all of them
    let mut failures: Vec<String> = Vec::new();

    // the dashboard: 200 ticks beside 50 ordinary requests
    {
        let make = || -> LocalBoxFuture<'_, String> {
            let state = state.clone();
            async move {
                let snapshot = crate::build_admin_dashboard_snapshot(&state)
                    .await
                    .expect("the dashboard snapshot");
                serde_json::to_string(&snapshot).unwrap()
            }
            .boxed_local()
        };
        let baseline: serde_json::Value = serde_json::from_str(&make().await).unwrap();
        let started = Instant::now();
        let (answers, times, missed) =
            under_a_stalled_metrics_database(&built, CALLERS, make).await;
        eprintln!(
            "D3FIX F4 dashboard: {CALLERS} ticks, ordinary requests answered {} of {ORDINARY_REQUESTS} \
             (p50 {:?}, max {:?}), whole run {:?}",
            times.len(),
            p50(&times),
            times.last(),
            started.elapsed()
        );
        if missed != 0 {
            failures.push(format!(
                "the dashboard ticks held the business pool: {missed} of {ORDINARY_REQUESTS} \
                 ordinary requests were not answered within {ANSWER_BOUND:?}"
            ));
        }
        assert_eq!(answers.len(), CALLERS);
        // the answer is the one it was before the stall: the same counts, the same shape (the
        // online count reads a 120 s window and is left out of the comparison)
        for answer in &answers {
            let mut now: serde_json::Value = serde_json::from_str(answer).unwrap();
            let mut before = baseline.clone();
            for value in [&mut now, &mut before] {
                value.as_object_mut().unwrap().remove("onlineServers");
            }
            assert_eq!(now, before, "a dashboard tick answers what it answered");
        }
    }

    // the routes of the metrics side, as the platform admin (also a valid caller of each)
    for (label, path) in routes {
        let make = || -> LocalBoxFuture<'_, String> {
            let (built, path) = (&built, path.clone());
            async move {
                let answer = call(built, Some(Who::Admin), "GET", &path, None).await;
                assert_eq!(answer.status, StatusCode::OK, "{label}: {}", answer.text());
                answer.text()
            }
            .boxed_local()
        };
        let baseline = make().await;
        assert!(!baseline.is_empty(), "{label}");
        let started = Instant::now();
        let (answers, times, missed) = under_a_stalled_metrics_database(&built, 60, make).await;
        eprintln!(
            "D3FIX F4 {label}: 60 requests, ordinary requests answered {} of {ORDINARY_REQUESTS} \
             (p50 {:?}, max {:?}), whole run {:?}",
            times.len(),
            p50(&times),
            times.last(),
            started.elapsed()
        );
        if missed != 0 {
            failures.push(format!(
                "{label} held the business pool: {missed} of {ORDINARY_REQUESTS} ordinary \
                 requests were not answered within {ANSWER_BOUND:?}"
            ));
        }
        for answer in &answers {
            assert_eq!(
                answer, &baseline,
                "{label}: the answer is the one it was before the stall"
            );
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// F5: a platform admin demoted by SQL (what a second replica does) while the in-memory entry, made
/// at start-up, still says admin. A license, pause or ip-policy PUT on that user writes the row it
/// got back into the entry (as it did before D3), so the peer-admin guard of the block (which reads
/// the entry after the database said "not an admin") lets the block through: 204, the answer of
/// `57785f71` (QA's differential: the branch answered 403 `0x00080042`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_user_put_refreshes_the_entry_the_peer_admin_guard_reads() {
    assert_clean_environment();
    for (suffix, body, _, _) in super::USER_PUTS.into_iter().take(3) {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let second = built.fixture.as_ref().unwrap().id("second_admin_user_id");
        assert!(
            built
                .app
                .state
                .store
                .read()
                .await
                .users
                .get(&second)
                .is_some_and(|user| user.is_admin),
            "{suffix}: the entry made at start-up says admin"
        );
        built
            .exec_sql(
                "d3fix-demote",
                "UPDATE app_users SET is_admin = FALSE WHERE id = '{second_admin_user_id}'",
            )
            .await;
        let put = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &super::user_put_path(second, suffix),
            Some(body),
        )
        .await;
        assert_eq!(put.status, StatusCode::OK, "{suffix}: {}", put.text());
        assert!(
            built
                .app
                .state
                .store
                .read()
                .await
                .users
                .get(&second)
                .is_some_and(|user| !user.is_admin),
            "{suffix}: the entry is the row the PUT got back (no longer an admin)"
        );
        let block = call(
            &built,
            Some(Who::Admin),
            "POST",
            "/api/platform-admin/customers/{second_admin_user_id}/block",
            None,
        )
        .await;
        assert_eq!(
            block.status,
            StatusCode::NO_CONTENT,
            "{suffix}: the demoted user can be blocked: {}",
            block.text()
        );
    }
}
