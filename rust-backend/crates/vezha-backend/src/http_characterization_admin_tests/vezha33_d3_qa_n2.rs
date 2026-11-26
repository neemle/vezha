//! VEZHA-33 wave B D3, independent QA: the measurement of the S1 QA note N2 (unowned).
//!
//! `build_admin_dashboard_snapshot_db` holds its business connection while it waits for a metrics
//! one. At the production sizes of `business-api` (business pool 10, metrics pool 4) this measures
//! 200 dashboard ticks at once beside 50 ordinary business requests, with the metrics count taking
//! 0, 50 and 200 ms (the production query counts the samples of the last 120 s), once with the
//! business connection held across the metrics wait (the D3 code) and once with the metrics count
//! taken before the business connection (what a fix would do). It prints the latency of the
//! ordinary requests and how many of them were refused (a pool with no connection for 5 s answers
//! 503). Nothing is asserted but that every tick finished: it is a measurement, not a gate.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Env, SUITE, TestDirs, assert_clean_environment, build_database_app};
use crate::pg_pool::PoolConfig;

fn pct(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    sorted[(((sorted.len() - 1) as f64) * p).round() as usize]
}

async fn tick(
    business: &crate::PgPool,
    metrics: &crate::PgPool,
    metrics_sql: &str,
    held_across: bool,
) -> Result<(), String> {
    if held_across {
        let b = business.get().await.map_err(|_| "business 503")?;
        b.query_one("SELECT COUNT(*) FROM app_users", &[])
            .await
            .map_err(|e| e.to_string())?;
        let m = metrics.get().await.map_err(|_| "metrics 503")?;
        m.query_one(metrics_sql, &[])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        {
            let m = metrics.get().await.map_err(|_| "metrics 503")?;
            m.query_one(metrics_sql, &[])
                .await
                .map_err(|e| e.to_string())?;
        }
        let b = business.get().await.map_err(|_| "business 503")?;
        b.query_one("SELECT COUNT(*) FROM app_users", &[])
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn n2_measure_the_dashboard_holding_a_business_connection_while_it_waits_for_a_metrics_one() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().unwrap().url().to_string();
    for metrics_ms in [0u32, 50, 200] {
        for held_across in [true, false] {
            let business = Arc::new(
                crate::PgPool::with_config(&url, "business", PoolConfig::new(10))
                    .await
                    .expect("business pool"),
            );
            let metrics = Arc::new(
                crate::PgPool::with_config(&url, "metrics", PoolConfig::new(4))
                    .await
                    .expect("metrics pool"),
            );
            let metrics_sql = format!("SELECT pg_sleep({})", f64::from(metrics_ms) / 1000.0);
            let started = Instant::now();
            let mut dashboards = Vec::new();
            for _ in 0..200 {
                let (business, metrics, sql) =
                    (business.clone(), metrics.clone(), metrics_sql.clone());
                dashboards.push(tokio::spawn(async move {
                    let at = Instant::now();
                    let result = tick(&business, &metrics, &sql, held_across).await;
                    (result, at.elapsed())
                }));
            }
            let mut ordinary = Vec::new();
            for n in 0..50u64 {
                let business = business.clone();
                ordinary.push(tokio::spawn(async move {
                    // the ordinary requests come a little after the dashboards started queueing
                    tokio::time::sleep(Duration::from_millis(5 * (n % 10))).await;
                    let at = Instant::now();
                    let result: Result<(), String> = async {
                        let b = business
                            .get()
                            .await
                            .map_err(|_| "business 503".to_string())?;
                        b.query_one("SELECT 1", &[])
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(())
                    }
                    .await;
                    (result, at.elapsed())
                }));
            }
            let mut dash_times = Vec::new();
            let mut dash_failed = 0;
            for task in dashboards {
                let (result, took) = task.await.expect("a dashboard task");
                if result.is_err() {
                    dash_failed += 1;
                }
                dash_times.push(took);
            }
            let mut ord_times = Vec::new();
            let mut ord_failed = 0;
            for task in ordinary {
                let (result, took) = task.await.expect("an ordinary task");
                if result.is_err() {
                    ord_failed += 1;
                }
                ord_times.push(took);
            }
            dash_times.sort();
            ord_times.sort();
            eprintln!(
                "D3QA N2 metrics count {metrics_ms} ms, business conn {}: total {:?}; 200 dashboards: \
                 failed {dash_failed}, p50 {:?} p99 {:?} max {:?}; 50 ordinary requests: refused \
                 {ord_failed}, p50 {:?} p99 {:?} max {:?}",
                if held_across {
                    "HELD across the metrics wait (D3 code)"
                } else {
                    "taken after the metrics count (fix)"
                },
                started.elapsed(),
                pct(&dash_times, 0.5),
                pct(&dash_times, 0.99),
                dash_times.last().unwrap(),
                pct(&ord_times, 0.5),
                pct(&ord_times, 0.99),
                ord_times.last().unwrap(),
            );
        }
    }
}
