//! VEZHA-35 PG2c-3, database tier: the BURST measurement behind the acquire bound of the directory pool (PG2c-2 QA F-5, delegated to the
//! orchestrator: 2 s or 3 s).
//!
//! Since PG2c-2 the gate is asked before the in-tree connection is taken, and since PG2c-3 the account read of every authenticated
//! request is on the directory pool too: it is the FIRST queue a request meets (8 connections, a `lock_timeout` of 2 s, the acquire bound
//! under test), and a request makes up to five checkouts one after the other (the account, the cluster, the owner, the member row, the
//! grant). A burst that arrives at once (every browser tab of a restarted dashboard reconnects, a scrape, a deploy) queues there; a call
//! that waits longer than the bound is refused with a 503 to retry (`0x00090001` for a gate read, the family's `0x00010028` for the
//! account read), which is safe (a refusal is never a decision) but is the user's error page.
//!
//! The test fires `N` simultaneous requests of one member (the servers list: the account read, the cluster read and the role gate) at
//! the PRODUCTION pools (the in-tree pool of 10, the directory pool of 8, the production lock bound) for each acquire bound, and prints
//! how many were answered and how many refused, and the latencies. The numbers depend on the load of the host (the burst is CPU work on
//! a shared machine) and are printed with it. What the test ASSERTS does not depend on the load: every answer is the 200 or the
//! retryable 503 (never a 403 for a legitimate member, never a 500), the pool never opens more connections than its size, and the
//! same burst is served completely once it is over. `PG2C3_BURST_FULL=1` runs the whole matrix of TESTING.md (`## VEZHA-35 PG2c-3`);
//! without it a small burst of each bound runs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::pg2c1b_gate_failures::rewire_production_with_acquire;
use super::qa_pg2c1_bulk::SERIAL;
use super::{Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::characterization::status_code_text;

/// What the SIGN-IN (the account read of `GET /api/auth/me`) meets while a lock holds the member rows, with and without traffic on the
/// routes that read them. PG2c-3 put the account read on the directory pool, whose connections a gate read blocked behind the lock
/// holds for the pool's `lock_timeout` (2 s): a stream of gate requests during the lock took all eight of them and the sign-in waited in
/// the same queue (before PG2c-3 it was on the in-tree pool and was never behind a gate); the numbers of that measurement are in
/// `## VEZHA-35 PG2c-3`, section 7 (84 of 120 answered). PG2c-4 (F-4 of the PG2c-3 QA) gave the account standing a pool of its own:
/// the sign-in beside the gate requests is now answered every time, which `pg2c4_bulkhead` asserts on a WARMED account pool; this test
/// keeps its host-independent assertions (the numbers are printed: the lock is held for 6 s, 20 requests a second of each kind): only
/// the 200 and the retryable 503 are answered, the sign-in with no gate traffic is never refused (it reads `app_users`, which nobody
/// locks), and everything is served again when the lock is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_sign_in_while_the_member_rows_are_locked_is_refused_only_when_gate_requests_fill_the_pool()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    rewire_production_with_acquire(&mut built, 10, Duration::from_secs(15), None);
    let built = Arc::new(built);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let locker = crate::connect_postgres(&url, "pg2c3-locker")
        .await
        .expect("a probe");
    // warm
    for who in [Who::Viewer, Who::Owner] {
        let r = call(&built, Some(who), "GET", "/api/auth/me", None).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    for (label, with_gate_traffic) in [
        ("sign-in alone", false),
        ("sign-in beside gate requests", true),
    ] {
        locker
            .batch_execute("BEGIN; LOCK TABLE cluster_members IN ACCESS EXCLUSIVE MODE")
            .await
            .expect("lock the member rows");
        let end = Instant::now() + Duration::from_secs(6);
        let mut tasks = Vec::new();
        for kind in 0..(if with_gate_traffic { 2 } else { 1 }) {
            let built = built.clone();
            tasks.push(tokio::spawn(async move {
                let mut sent = Vec::new();
                let mut next = Instant::now();
                while Instant::now() < end {
                    next += Duration::from_millis(50);
                    let built = built.clone();
                    sent.push(tokio::spawn(async move {
                        let (who, path) = if kind == 0 {
                            (Who::Viewer, "/api/auth/me")
                        } else {
                            (Who::Viewer, "/api/clusters/{cluster_id}/members")
                        };
                        let asked = Instant::now();
                        let r = call(&built, Some(who), "GET", path, None).await;
                        (kind, r.status, status_code_text(&r).1, asked.elapsed())
                    }));
                    tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
                }
                let mut done = Vec::new();
                for s in sent {
                    done.push(s.await.expect("a request"));
                }
                done
            }));
        }
        let mut sign_in: BTreeMap<String, usize> = BTreeMap::new();
        let mut gate: BTreeMap<String, usize> = BTreeMap::new();
        let mut slowest = Duration::ZERO;
        for task in tasks {
            for (kind, status, code, took) in task.await.expect("a load task") {
                let kind_key = if status == StatusCode::OK {
                    "200".to_string()
                } else {
                    format!("{} {code}", status.as_u16())
                };
                if kind == 0 {
                    *sign_in.entry(kind_key.clone()).or_default() += 1;
                    slowest = slowest.max(took);
                } else {
                    *gate.entry(kind_key.clone()).or_default() += 1;
                }
                assert!(
                    kind_key == "200"
                        || kind_key == "503 0x00090001"
                        || kind_key == "503 0x00010028",
                    "{label}: only the 200 and the retryable 503 are answered, got `{kind_key}`"
                );
            }
        }
        eprintln!(
            "pg2c3 member-row lock | {label} | sign-in {sign_in:?} (slowest {slowest:?}) | gate requests {gate:?}"
        );
        if !with_gate_traffic {
            assert!(
                sign_in.keys().all(|k| k == "200"),
                "the sign-in reads `app_users`, which nobody locks: it is never refused when no gate request holds the pool: {sign_in:?}"
            );
        }
        locker
            .batch_execute("ROLLBACK")
            .await
            .expect("release the lock");
        // served again at once
        let r = call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{label}: after the lock: {}",
            r.text()
        );
        let r = call(
            &built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/members",
            None,
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{label}: after the lock: {}",
            r.text()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_burst_at_the_directory_pool_is_served_or_refused_with_the_retryable_503_and_never_decided_wrongly()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let full = std::env::var("PG2C3_BURST_FULL").is_ok_and(|v| v == "1");
    let (sizes, repeats): (&[usize], usize) = if full {
        (&[100, 300, 600, 1000], 3)
    } else {
        (&[150], 1)
    };
    for acquire in [Duration::from_secs(2), Duration::from_secs(3)] {
        let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        // the production pools: the in-tree pool as the test app has it (10), the directory pool of 8 with the production lock and
        // statement bounds and the acquire bound under test
        let repositories =
            rewire_production_with_acquire(&mut built, 10, Duration::from_secs(15), Some(acquire));
        let built = Arc::new(built);
        // warm: the member's account is provisioned, the pool's connections are open
        let warm = call(
            &built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/servers",
            None,
        )
        .await;
        assert_eq!(warm.status, StatusCode::OK, "{}", warm.text());
        for &n in sizes {
            for run in 0..repeats {
                let load = std::fs::read_to_string("/proc/loadavg")
                    .unwrap_or_default()
                    .split_whitespace()
                    .next()
                    .unwrap_or("?")
                    .to_string();
                let started = Instant::now();
                let mut tasks = Vec::with_capacity(n);
                for _ in 0..n {
                    let built = built.clone();
                    tasks.push(tokio::spawn(async move {
                        let asked = Instant::now();
                        let response = call(
                            &built,
                            Some(Who::Viewer),
                            "GET",
                            "/api/clusters/{cluster_id}/servers",
                            None,
                        )
                        .await;
                        let code = status_code_text(&response).1;
                        (response.status, code, asked.elapsed())
                    }));
                }
                let mut answers: BTreeMap<String, usize> = BTreeMap::new();
                let mut served: Vec<Duration> = Vec::new();
                let mut all: Vec<Duration> = Vec::new();
                for task in tasks {
                    let (status, code, took) = task.await.expect("a request");
                    all.push(took);
                    let kind = if status == StatusCode::OK {
                        served.push(took);
                        "200".to_string()
                    } else {
                        format!("{} {code}", status.as_u16())
                    };
                    *answers.entry(kind).or_default() += 1;
                }
                let wall = started.elapsed();
                all.sort();
                let at = |q: f64| all[((all.len() as f64 * q) as usize).min(all.len() - 1)];
                let refused: usize = answers
                    .iter()
                    .filter(|(kind, _)| kind.starts_with("503"))
                    .map(|(_, n)| n)
                    .sum();
                eprintln!(
                    "pg2c3 burst | acquire {:?} | n {n:4} run {run} | load {load} | served {} refused {refused} ({:.1} %) | p50 {:?} p95 {:?} max {:?} | wall {wall:?} | {answers:?}",
                    acquire,
                    served.len(),
                    100.0 * refused as f64 / n as f64,
                    at(0.5),
                    at(0.95),
                    at(1.0),
                );
                // what does not depend on the host: only the success and the retryable refusals, never a wrong decision
                for (kind, count) in &answers {
                    assert!(
                        kind == "200" || kind == "503 0x00090001" || kind == "503 0x00010028",
                        "a legitimate member got `{kind}` ({count} times) in a burst of {n} at an acquire bound of {acquire:?}: only the 200 and the retryable 503 are right"
                    );
                }
                assert!(
                    repositories.pool().stats().size <= 8,
                    "the directory pool never opens more than its eight connections"
                );
                // let the pools settle between bursts
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        // the same burst, once it is over: served completely (nothing is left held or condemned)
        for _ in 0..3 {
            let after = call(
                &built,
                Some(Who::Viewer),
                "GET",
                "/api/clusters/{cluster_id}/servers",
                None,
            )
            .await;
            assert_eq!(after.status, StatusCode::OK, "{}", after.text());
        }
    }
}
