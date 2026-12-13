//! VEZHA-35 PG2c-4 (the F-4 of the PG2c-3 QA), database tier: the sign-in beside a lock on the member rows, with the account standing on a
//! pool of its own. PG2c-3 measured (`pg2c3_burst`) that `LOCK TABLE cluster_members ACCESS EXCLUSIVE` held for 6 s with 20 sign-ins and 20
//! members-list requests a second left 84 of 120 sign-ins answered (99 in the QA's run): the gate reads that wait for the lock hold the
//! connections of the DIRECTORY pool for its `lock_timeout` and the account read, which was on the same pool, queued behind them. The
//! account standing is on its own pool now (2 connections, its own single-flight connect and hold-off), which no gate read can hold: the
//! same stream of sign-ins is answered while every gate request is refused with the pool's 503 (the numbers are in TESTING.md
//! `## VEZHA-35 PG2c-4`).
//!
//! The account pool is WARMED before the lock (its two connections are open). What this test ASSERTS is host-independent: the answers are
//! the 200 or a retryable 503 and never a 500 or a 403, the gate requests ARE refused while the lock is held (the premise), and the route
//! works again after it. The COUNT of sign-ins answered is printed and not asserted: the QA of PG2c-3 saw a starved host fail a connect
//! of a lazy account pool and arm its hold-off for everybody (and the first full run of this slice, at host load 38 to 40, a gate request
//! refused at the account read), which is the host's, not the bulkhead's.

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
async fn the_sign_in_beside_gate_requests_that_wait_for_a_lock_on_the_member_rows_is_the_200_or_the_familys_503()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories =
        rewire_production_with_acquire(&mut built, 10, Duration::from_secs(15), None);
    let built = Arc::new(built);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let locker = crate::connect_postgres(&url, "pg2c4-locker")
        .await
        .expect("a probe");
    // warm: the member's account is provisioned and BOTH connections of the account pool are open (two sign-ins at once)
    let warm = |built: Arc<crate::characterization::Built>| async move {
        call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None)
            .await
            .status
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
                // a gate request is the 200 (before the lock bites) or a retryable 503 (the pool's, or the family's of a starved host's
                // account read), never a 500 or a 403 for a member
                assert!(
                    key == "200" || key == "503 0x00090001" || key == "503 0x00010028",
                    "a gate request beside the lock is answered 200 or a retryable 503, got `{key}`"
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
    // A sign-in is the 200, or the FAMILY's 503 `0x00010028` of a failed account read (a starved host fails a connect or a recycle of
    // the account pool: the first full db run of this slice at host load 38 to 40 lost some, the QA's saw the same in PG2c-3); it is
    // never the pool's gate code, and never a 500. WHETHER one is refused is the host's: the count is printed, not asserted (the
    // property that does not depend on the host, a sign-in answered while the whole directory pool is held, is pinned by
    // `pg2c2_stall::a_stalled_directory_pool_refuses_the_gate_routes_serves_the_sign_in_...` and by the adapter's
    // `a_directory_pool_whose_connections_are_all_held_does_not_delay_the_account_read`).
    assert!(
        sign_in.keys().all(|k| k == "200" || k == "503 0x00010028"),
        "a sign-in beside the lock is the 200 or the family's 503, nothing else: {sign_in:?}"
    );
    assert!(
        gate.keys().any(|k| k == "503 0x00090001"),
        "the gate requests ARE refused while the lock is held (the premise of the measurement): {gate:?}"
    );
    locker
        .batch_execute("ROLLBACK")
        .await
        .expect("release the lock");
    // VEZHA-35 PG2c-5 (PG2c-4 QA T-5): the route works again once the lock is released, WHEN the pools have recovered. A starved host
    // (1.5 CPUs: a request right after the release met the 3 s hold-off of a directory pool the host had emptied, 1 run of 3) loses
    // connections to a failed connect and the pool then refuses for its hold-off: the first request after the release may be that
    // refusal. So the property is asserted as it is true: every answer before the first 200 is a RETRYABLE 503 (never a 500 or a 403),
    // and a 200 comes within the longest the pools may need: the hold-off of the directory pool (3 s), then its acquire bound (3 s) and
    // one connect (10 s) is 16 s; twice that is the bound of the wait, a margin over a host that is slow, not a speed claim.
    const RECOVERS_WITHIN: Duration = Duration::from_secs(32);
    let released = Instant::now();
    let mut refusals = Vec::new();
    loop {
        let r = call(
            &built,
            Some(Who::Viewer),
            "GET",
            "/api/clusters/{cluster_id}/members",
            None,
        )
        .await;
        if r.status == StatusCode::OK {
            break;
        }
        let (status, code, _) = status_code_text(&r);
        assert!(
            status == StatusCode::SERVICE_UNAVAILABLE
                && (code == "0x00090001" || code == "0x00010028"),
            "after the lock: only a retryable 503 may precede the 200, got {status} {code}: {}",
            r.text()
        );
        refusals.push(format!("{code} after {:?}", released.elapsed()));
        assert!(
            released.elapsed() < RECOVERS_WITHIN,
            "no 200 within {RECOVERS_WITHIN:?} of the release: {refusals:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    eprintln!(
        "pg2c4 member-row lock | after the release: 200 after {:?}, refusals before it {refusals:?}",
        released.elapsed()
    );
}
