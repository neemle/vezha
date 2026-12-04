//! VEZHA-35 PG2c-4 (the F-4 of the PG2c-3 QA), database tier: the sign-in beside a lock on the member rows, with the account standing on a
//! pool of its own. PG2c-3 measured (`pg2c3_burst`) that `LOCK TABLE cluster_members ACCESS EXCLUSIVE` held for 6 s with 20 sign-ins and 20
//! members-list requests a second left 84 of 120 sign-ins answered (99 in the QA's run): the gate reads that wait for the lock hold the
//! connections of the DIRECTORY pool for its `lock_timeout` and the account read, which was on the same pool, queued behind them. The
//! account standing is on its own pool now (2 connections, its own single-flight connect and hold-off), which no gate read can hold, and
//! the same stream of sign-ins is ANSWERED, every one, while every gate request is refused with the pool's 503.
//!
//! The account pool is WARMED before the lock (its two connections are open): the QA saw that a COLD lazy pool of two loses sign-ins when a
//! starved host fails its first connects (one failed connect arms the pool's hold-off for everybody on it), which is the host and not the
//! bulkhead; the property asserted is the one that does not depend on the host once the pool is open: no sign-in waits for, or is refused
//! with, the gate's queue. The numbers are printed.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::pg2c1b_gate_failures::rewire_production_with_acquire;
use super::qa_pg2c1_bulk::SERIAL;
use super::{Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::characterization::status_code_text;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_sign_in_is_answered_every_time_while_gate_requests_wait_for_a_lock_on_the_member_rows()
{
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production_with_acquire(&mut built, 10, Duration::from_secs(15), None);
    let built = Arc::new(built);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let locker = crate::connect_postgres(&url, "pg2c4-locker")
        .await
        .expect("a probe");
    // warm: the member's account is provisioned and BOTH connections of the account pool are open (two sign-ins at once)
    let warm = |built: Arc<crate::characterization::Built>| async move {
        call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None).await.status
    };
    assert_eq!(warm(built.clone()).await, StatusCode::OK);
    let (a, b) = tokio::join!(warm(built.clone()), warm(built.clone()));
    assert_eq!((a, b), (StatusCode::OK, StatusCode::OK));

    locker
        .batch_execute("BEGIN; LOCK TABLE cluster_members IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock the member rows");
    let end = Instant::now() + Duration::from_secs(6);
    let mut tasks = Vec::new();
    for kind in 0..2 {
        let built = built.clone();
        tasks.push(tokio::spawn(async move {
            let mut sent = Vec::new();
            let mut next = Instant::now();
            while Instant::now() < end {
                next += Duration::from_millis(50);
                let built = built.clone();
                sent.push(tokio::spawn(async move {
                    let path = if kind == 0 {
                        "/api/auth/me"
                    } else {
                        "/api/clusters/{cluster_id}/members"
                    };
                    let asked = Instant::now();
                    let r = call(&built, Some(Who::Viewer), "GET", path, None).await;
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
            let key = if status == StatusCode::OK {
                "200".to_string()
            } else {
                format!("{} {code}", status.as_u16())
            };
            if kind == 0 {
                *sign_in.entry(key).or_default() += 1;
                slowest = slowest.max(took);
            } else {
                // a gate request is the 200 (before the lock bites) or the pool's retryable 503, never a 500 or a 403 for a member
                assert!(
                    key == "200" || key == "503 0x00090001",
                    "a gate request beside the lock is answered 200 or 503 0x00090001, got `{key}`"
                );
                *gate.entry(key).or_default() += 1;
            }
        }
    }
    eprintln!(
        "pg2c4 member-row lock | sign-in {sign_in:?} (slowest {slowest:?}) | gate requests {gate:?} | directory pool {:?}, account pool {:?}",
        repositories.pool().stats(),
        repositories.account_pool().stats()
    );
    assert!(
        sign_in.keys().all(|k| k == "200"),
        "every sign-in is answered: the account read is on a pool of its own that no gate read holds: {sign_in:?}"
    );
    assert!(
        gate.keys().any(|k| k == "503 0x00090001"),
        "the gate requests ARE refused while the lock is held (the premise of the measurement): {gate:?}"
    );
    locker
        .batch_execute("ROLLBACK")
        .await
        .expect("release the lock");
    let r = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "after the lock: {}", r.text());
}
