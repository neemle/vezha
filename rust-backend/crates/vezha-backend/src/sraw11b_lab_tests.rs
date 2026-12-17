//! VEZHA-29 S-RAW-11b: the labs of the whole authenticated request (F-4 of the S-RAW-11 QA), opt-in, database tier, NO assertion on a clock:
//! the numbers go to the record (`rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-11b`).
//!
//! The file uses nothing of the accounts port: the HTTP stack through `TestApp` (the production composition: the same pools, bounds and
//! plan-cache mode as the process), the stub of the identity provider and a probe connection. The identical file therefore compiles and
//! runs on the tree BEFORE the move (`run8-sraw13f`) and on this one, so that the two trees are measured by the same code, alternating,
//! on the same host.
//!
//! * `sraw11b_crowd_lab`: C simultaneous `GET /api/auth/me` (what the QA of S-RAW-11 measured: whole request, simultaneous crowd), R
//!   rounds per size; prints statuses, p50 / p95 / p99 / max, and the wall time of a round (throughput). `SRAW11B_CROWDS=50,200,1000`,
//!   `SRAW11B_ROUNDS=5`.
//! * `sraw11b_serial_lab`: ONE caller, request after request: the cost of the request without any queue (a request that costs more
//!   in-process shows here too), p50 / p95 over `SRAW11B_SERIAL=1500` requests.
//!
//! (The statements a request sends, counted on the wire, are `auth_f1_qa_compare_tests::db_statements_per_authenticated_request_are_counted_on_the_wire`.)
//!
//! Opt-in with `SRAW11B_LAB=1`.

use std::collections::HashMap;
use std::sync::Arc;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

const USER: &str = "a1000000-0000-4000-8000-000000000001";

fn lab_enabled() -> bool {
    std::env::var("SRAW11B_LAB").is_ok()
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

async fn app_with_one_user() -> Arc<TestApp> {
    let db = TestDb::create().await.expect("create the test database");
    let probe = connect_postgres(db.url(), "sraw11b-lab")
        .await
        .expect("probe");
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{USER}', 'crowd@x.test', 'oidc:x', 'Crowd')"
        ))
        .await
        .expect("seed");
    Arc::new(TestApp::with_database(db).await)
}

fn me_request(token: &str) -> TestRequest {
    TestRequest::new("GET", "/api/auth/me")
        .bearer(token)
        .client_ip(&next_client_ip())
}

fn percentile(sorted: &[u128], p: f64) -> u128 {
    sorted[(((sorted.len() - 1) as f64) * p) as usize]
}

/// The CPU time this process has used so far (user + system), in microseconds, from `/proc/self/stat` (Linux; the tick is 10 ms, so a lab
/// reads it over thousands of requests). `0` where it cannot be read. The labs print the CPU a request costs in THIS process (the
/// application side of the request, in a debug build): the typed path of the move is generic diesel code monomorphised at the opt-level of
/// the crate that uses it, and a lab through `cargo test` is not a release build.
fn process_cpu_micros() -> u128 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    // the fields after the `)` that closes the command name: state is field 3, utime 14 and stime 15 (1-based)
    let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let tick = |at: usize| {
        fields
            .get(at)
            .and_then(|v| v.parse::<u128>().ok())
            .unwrap_or(0)
    };
    (tick(11) + tick(12)) * 10_000
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with SRAW11B_LAB=1"]
async fn sraw11b_crowd_lab() {
    if !lab_enabled() {
        return;
    }
    let app = app_with_one_user().await;
    let token = app
        .stub
        .mint(&TokenSpec::user("crowd@x.test").sub(uuid::Uuid::parse_str(USER).unwrap()));
    for _ in 0..8 {
        let r = app.fetch(me_request(&token)).await;
        assert_eq!(r.status.as_u16(), 200);
    }
    let rounds = env_number("SRAW11B_ROUNDS", 5);
    for crowd in env_list("SRAW11B_CROWDS", &[50, 200, 1000]) {
        let mut statuses: HashMap<u16, usize> = HashMap::new();
        let mut micros: Vec<u128> = Vec::new();
        let mut walls: Vec<u128> = Vec::new();
        let cpu_before = process_cpu_micros();
        for _ in 0..rounds {
            let round = std::time::Instant::now();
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
            walls.push(round.elapsed().as_micros());
        }
        let cpu = process_cpu_micros() - cpu_before;
        micros.sort_unstable();
        walls.sort_unstable();
        let mut shown: Vec<_> = statuses.into_iter().collect();
        shown.sort();
        eprintln!(
            "SRAW11B-CROWD {crowd} x{rounds}: {shown:?} p50 {} us p95 {} us p99 {} us max {} us; round wall median {} us; process CPU {} us per request",
            percentile(&micros, 0.5),
            percentile(&micros, 0.95),
            percentile(&micros, 0.99),
            micros.last().unwrap(),
            walls[walls.len() / 2],
            cpu / (crowd * rounds) as u128
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md); opt in with SRAW11B_LAB=1"]
async fn sraw11b_serial_lab() {
    if !lab_enabled() {
        return;
    }
    let app = app_with_one_user().await;
    let token = app
        .stub
        .mint(&TokenSpec::user("crowd@x.test").sub(uuid::Uuid::parse_str(USER).unwrap()));
    for _ in 0..50 {
        let r = app.fetch(me_request(&token)).await;
        assert_eq!(r.status.as_u16(), 200);
    }
    let n = env_number("SRAW11B_SERIAL", 1500);
    let mut micros = Vec::with_capacity(n);
    let cpu_before = process_cpu_micros();
    for _ in 0..n {
        let at = std::time::Instant::now();
        let r = app.fetch(me_request(&token)).await;
        assert_eq!(r.status.as_u16(), 200);
        micros.push(at.elapsed().as_micros());
    }
    let cpu = process_cpu_micros() - cpu_before;
    micros.sort_unstable();
    eprintln!(
        "SRAW11B-SERIAL {n}: p50 {} us p95 {} us p99 {} us max {} us; process CPU {} us per request",
        percentile(&micros, 0.5),
        percentile(&micros, 0.95),
        percentile(&micros, 0.99),
        micros.last().unwrap(),
        cpu / n as u128
    );
}
