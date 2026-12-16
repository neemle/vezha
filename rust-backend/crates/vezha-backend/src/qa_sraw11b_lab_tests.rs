//! VEZHA-29 S-RAW-11b QA: the whole-request crowd lab, run by the QA on the OLD tree and on this one with the SAME file, and with a SAMPLER
//! that reads the sessions the running process really holds from the database (`pg_stat_activity` of the test database), so that the pool
//! sizes the lab runs are measured, not assumed: the peak is printed beside the latencies. Opt-in with `QB_LAB=1`; no assertion on a clock.
//!
//! `QB_CROWDS=200,1000`, `QB_ROUNDS=5`, `QB_SERIAL=1200`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

const USER: &str = "a1000000-0000-4000-8000-000000000001";

fn lab_enabled() -> bool {
    std::env::var("QB_LAB").is_ok()
}

fn env_list(name: &str, default: &[usize]) -> Vec<usize> {
    std::env::var(name)
        .ok()
        .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
        .unwrap_or_else(|| default.to_vec())
}

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn app_with_one_user() -> (Arc<TestApp>, String) {
    let db = TestDb::create().await.expect("create the test database");
    let url = db.url().to_string();
    let probe = connect_postgres(db.url(), "qb-lab")
        .await
        .expect("probe");
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{USER}', 'crowd@x.test', 'oidc:x', 'Crowd')"
        ))
        .await
        .expect("seed");
    (Arc::new(TestApp::with_database(db).await), url)
}

fn me_request(token: &str) -> TestRequest {
    TestRequest::new("GET", "/api/auth/me")
        .bearer(token)
        .client_ip(&next_client_ip())
}

fn percentile(sorted: &[u128], p: f64) -> u128 {
    sorted[(((sorted.len() - 1) as f64) * p) as usize]
}

/// Samples the number of sessions of the test database (other than the sampler) every few milliseconds until stopped; the peak is the
/// number of connections the process really opened.
fn sampler(url: String, stop: Arc<AtomicBool>, peak: Arc<AtomicUsize>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(probe) = connect_postgres(&url, "qb-sampler").await else {
            return;
        };
        while !stop.load(Ordering::SeqCst) {
            if let Ok(row) = probe
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
                    &[],
                )
                .await
            {
                let n: i64 = row.get(0);
                peak.fetch_max(n as usize, Ordering::SeqCst);
            }
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with QB_LAB=1"]
async fn qb_crowd_lab() {
    if !lab_enabled() {
        return;
    }
    let (app, url) = app_with_one_user().await;
    let token = app
        .stub
        .mint(&TokenSpec::user("crowd@x.test").sub(uuid::Uuid::parse_str(USER).unwrap()));
    for _ in 0..8 {
        let r = app.fetch(me_request(&token)).await;
        assert_eq!(r.status.as_u16(), 200);
    }
    let rounds = env_number("QB_ROUNDS", 5);
    for crowd in env_list("QB_CROWDS", &[200, 1000]) {
        let mut statuses: HashMap<u16, usize> = HashMap::new();
        let mut micros: Vec<u128> = Vec::new();
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicUsize::new(0));
        let watcher = sampler(url.clone(), stop.clone(), peak.clone());
        for _ in 0..rounds {
            let mut tasks = Vec::new();
            for _ in 0..crowd {
                let (app, token) = (app.clone(), token.clone());
                tasks.push(tokio::spawn(async move {
                    let at = std::time::Instant::now();
                    let r = app.fetch(me_request(&token)).await;
                    (r.status.as_u16(), at.elapsed().as_micros())
                }));
            }
            for t in tasks {
                let (s, us) = t.await.expect("a request");
                *statuses.entry(s).or_default() += 1;
                micros.push(us);
            }
        }
        stop.store(true, Ordering::SeqCst);
        let _ = watcher.await;
        micros.sort_unstable();
        let mut shown: Vec<_> = statuses.into_iter().collect();
        shown.sort();
        eprintln!(
            "QB-CROWD {crowd} x{rounds}: {shown:?} p50 {} us p95 {} us p99 {} us; sessions of the process at the peak {}",
            percentile(&micros, 0.5),
            percentile(&micros, 0.95),
            percentile(&micros, 0.99),
            peak.load(Ordering::SeqCst)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with QB_LAB=1"]
async fn qb_serial_lab() {
    if !lab_enabled() {
        return;
    }
    let (app, _url) = app_with_one_user().await;
    let token = app
        .stub
        .mint(&TokenSpec::user("crowd@x.test").sub(uuid::Uuid::parse_str(USER).unwrap()));
    for _ in 0..50 {
        let r = app.fetch(me_request(&token)).await;
        assert_eq!(r.status.as_u16(), 200);
    }
    let n = env_number("QB_SERIAL", 1200);
    let mut micros = Vec::with_capacity(n);
    for _ in 0..n {
        let at = std::time::Instant::now();
        let r = app.fetch(me_request(&token)).await;
        assert_eq!(r.status.as_u16(), 200);
        micros.push(at.elapsed().as_micros());
    }
    micros.sort_unstable();
    eprintln!(
        "QB-SERIAL {n}: p50 {} us p95 {} us p99 {} us",
        percentile(&micros, 0.5),
        percentile(&micros, 0.95),
        percentile(&micros, 0.99)
    );
}
