//! VEZHA-29 S-RAW-11 QA: the access gate under the failures the developer's hammer does not make, written by the QA role. Database tier
//! (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`). The invariants, for every answer of every request in every scenario:
//!
//! * a VALID token of a live account: 200 for THAT account, or a refusal of the request (a 5xx); never a 401 / 403 (a failed read read as
//!   "no such user" or as a refusal of the person), never a 200 for another account;
//! * a BLOCKED account (a real instant): 403 or a 5xx; never a 200, never a 401 that hides the block;
//! * a NEW person's first sign-in: 200 or a 5xx; a failed read never provisions a second account, and no e-mail is stored twice.
//!
//! The failures: a table lock on `app_users` held by another session (every statement waits for it until the pool's `lock_timeout` ends it:
//! the pool answers 503 / the statement 500, nothing in between), and a killer that terminates OR cancels the sessions on a rotating schedule
//! of delays (1, 2, 3, 5, 7, 11, 19 ms: hostile orderings against the several statements of a request, none a multiple of another).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::StatusCode;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

const ALICE: &str = "a0000000-0000-4000-8000-0000000000a1";
const BLOCKED: &str = "a0000000-0000-4000-8000-0000000000b2";
const DELETED: &str = "a0000000-0000-4000-8000-0000000000c3";

async fn world() -> (Arc<TestApp>, tokio_postgres::Client, String) {
    let db = TestDb::create().await.expect("create the test database");
    let url = db.url().to_string();
    let probe = connect_postgres(&url, "qa-sraw11-gate-probe")
        .await
        .expect("probe");
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, blocked_at, deleted_at) VALUES \
               ('{ALICE}', 'alice@gate.test', 'oidc:x', 'Alice', NULL, NULL), \
               ('{BLOCKED}', 'blocked@gate.test', 'oidc:x', 'Blocked', now(), NULL), \
               ('{DELETED}', 'deleted@gate.test', 'oidc:x', 'Deleted', NULL, now())"
        ))
        .await
        .expect("seed");
    (Arc::new(TestApp::with_database(db).await), probe, url)
}

fn token(app: &TestApp, id: &str, email: &str) -> String {
    app.stub
        .mint(&TokenSpec::user(email).sub(uuid::Uuid::parse_str(id).unwrap()))
}

async fn get_me(app: &TestApp, token: &str) -> (StatusCode, String) {
    let response = app
        .fetch(
            TestRequest::new("GET", "/api/auth/me")
                .bearer(token)
                .client_ip(&next_client_ip()),
        )
        .await;
    (response.status, response.text())
}

fn check_valid(status: StatusCode, body: &str) {
    if status == StatusCode::OK {
        assert!(body.contains(ALICE), "a 200 for another account: {body}");
    } else {
        assert!(
            status.is_server_error(),
            "a valid token was answered {status} (a failed read read as a refusal of the person?): {body}"
        );
    }
}

fn check_blocked(status: StatusCode, body: &str) {
    assert!(
        status == StatusCode::FORBIDDEN || status.is_server_error(),
        "a blocked account was answered {status}: {body}"
    );
}

fn check_deleted(status: StatusCode, body: &str) {
    assert_ne!(
        status,
        StatusCode::OK,
        "a deleted account got a 200: {body}"
    );
}

/// A table lock on `app_users` held by another session: every read of the gate waits for it and is ended by the pool's bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_lock_on_the_accounts_table_refuses_the_request_and_never_lets_anyone_through_or_turns_the_right_one_away()
 {
    let (app, probe, url) = world().await;
    let (ok, blocked, deleted) = (
        token(&app, ALICE, "alice@gate.test"),
        token(&app, BLOCKED, "blocked@gate.test"),
        token(&app, DELETED, "deleted@gate.test"),
    );
    let newcomer = app
        .stub
        .mint(&TokenSpec::user("newcomer@gate.test").sub(uuid::Uuid::new_v4()));
    for (s, b) in [get_me(&app, &ok).await] {
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    let locker = connect_postgres(&url, "qa-sraw11-gate-locker")
        .await
        .expect("locker");
    locker
        .batch_execute("BEGIN; LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let mut calls = Vec::new();
    for round in 0..6 {
        for (which, t) in [
            ("ok", &ok),
            ("blocked", &blocked),
            ("deleted", &deleted),
            ("new", &newcomer),
        ] {
            let app = app.clone();
            let t = t.clone();
            calls.push(tokio::spawn(async move {
                let answer = get_me(&app, &t).await;
                (which, round, answer)
            }));
        }
    }
    for call in calls {
        let (which, _round, (status, body)) = call.await.expect("a call");
        match which {
            "ok" => {
                assert!(
                    status.is_server_error(),
                    "locked table, valid token: {status} {body}"
                );
                check_valid(status, &body);
            }
            "blocked" => {
                assert!(
                    status.is_server_error(),
                    "locked table, blocked token: {status} {body}"
                );
                check_blocked(status, &body);
            }
            "deleted" => {
                assert!(
                    status.is_server_error(),
                    "locked table, deleted token: {status} {body}"
                );
                check_deleted(status, &body);
            }
            _ => assert!(
                status.is_server_error(),
                "locked table, a newcomer: {status} {body}"
            ),
        }
    }
    locker.batch_execute("ROLLBACK").await.expect("unlock");
    let rows: i64 = probe
        .query_one("SELECT count(*) FROM app_users", &[])
        .await
        .expect("count")
        .get(0);
    assert_eq!(
        rows, 3,
        "a request that could not read the table provisioned an account"
    );
    // released: the valid one is served, the newcomer is provisioned ONCE
    let mut served = false;
    for _ in 0..40 {
        let (s, _) = get_me(&app, &ok).await;
        if s == StatusCode::OK {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(served, "the gate did not recover after the lock");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (app, t) = (app.clone(), newcomer.clone());
        tasks.push(tokio::spawn(async move { get_me(&app, &t).await }));
    }
    let mut ok_count = 0;
    for t in tasks {
        let (s, b) = t.await.unwrap();
        if s == StatusCode::OK {
            ok_count += 1;
        } else {
            assert!(s.is_server_error(), "{s} {b}");
        }
    }
    assert!(ok_count > 0, "the newcomer was never served");
    let rows: i64 = probe
        .query_one(
            "SELECT count(*) FROM app_users WHERE email = 'newcomer@gate.test'",
            &[],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(rows, 1, "one account for the newcomer");
}

/// A killer that terminates or cancels on a rotating schedule, against valid, blocked, deleted and new callers at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sessions_killed_or_cancelled_on_hostile_schedules_never_open_the_gate_or_close_it_on_the_right_person()
 {
    let (app, probe, url) = world().await;
    let (ok, blocked, deleted) = (
        token(&app, ALICE, "alice@gate.test"),
        token(&app, BLOCKED, "blocked@gate.test"),
        token(&app, DELETED, "deleted@gate.test"),
    );
    let probe_pid: i32 = probe
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("pid")
        .get(0);
    let (mut served, mut refused, mut provisioned_by_a_refused_call) = (0u32, 0u32, 0u32);
    for (mode, delay_ms) in [
        ("terminate", 1u64),
        ("cancel", 1),
        ("terminate", 2),
        ("cancel", 2),
        ("terminate", 3),
        ("cancel", 3),
        ("terminate", 5),
        ("cancel", 5),
        ("terminate", 7),
        ("cancel", 7),
        ("terminate", 11),
        ("terminate", 19),
        ("cancel", 11),
        ("cancel", 19),
    ] {
        let stop = Arc::new(AtomicBool::new(false));
        let killer = {
            let (stop, url) = (stop.clone(), url.clone());
            tokio::spawn(async move {
                let k = connect_postgres(&url, "qa-sraw11-gate-killer")
                    .await
                    .expect("killer");
                let own: i32 = k
                    .query_one("SELECT pg_backend_pid()", &[])
                    .await
                    .unwrap()
                    .get(0);
                let spared = vec![probe_pid, own];
                let sql = if mode == "terminate" {
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> ALL($1::int4[])"
                } else {
                    "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> ALL($1::int4[]) AND state = 'active'"
                };
                while !stop.load(Ordering::SeqCst) {
                    let _ = k.execute(sql, &[&spared]).await;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            })
        };
        let mut workers = Vec::new();
        for w in 0..6u32 {
            let (app, ok, blocked, deleted) =
                (app.clone(), ok.clone(), blocked.clone(), deleted.clone());
            workers.push(tokio::spawn(async move {
                let mut counts = (0u32, 0u32);
                let mut presented: Vec<String> = Vec::new();
                for round in 0..14u32 {
                    match (w + round) % 4 {
                        0 => {
                            let (s, b) = get_me(&app, &ok).await;
                            check_valid(s, &b);
                            if s == StatusCode::OK {
                                counts.0 += 1
                            } else {
                                counts.1 += 1
                            }
                        }
                        1 => {
                            let (s, b) = get_me(&app, &blocked).await;
                            check_blocked(s, &b);
                        }
                        2 => {
                            let (s, b) = get_me(&app, &deleted).await;
                            check_deleted(s, &b);
                        }
                        _ => {
                            let email = format!("new-{mode}-{delay_ms}-{w}-{round}@gate.test");
                            let t = app
                                .stub
                                .mint(&TokenSpec::user(&email).sub(uuid::Uuid::new_v4()));
                            let (s, b) = get_me(&app, &t).await;
                            assert!(
                                s == StatusCode::OK || s.is_server_error(),
                                "a first sign-in was answered {s}: {b}"
                            );
                            presented.push(email);
                        }
                    }
                }
                (counts, presented)
            }));
        }
        let mut presented_all: Vec<String> = Vec::new();
        for worker in workers {
            let ((s, r), presented) = worker.await.expect("no worker saw a wrong answer");
            served += s;
            refused += r;
            presented_all.extend(presented);
        }
        stop.store(true, Ordering::SeqCst);
        killer.await.expect("killer");
        // no e-mail stored twice (the unique index) and nothing for an e-mail that was never presented
        let dup: i64 = probe
            .query_one(
                "SELECT count(*) FROM (SELECT email FROM app_users GROUP BY email HAVING count(*) > 1) d",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(dup, 0, "{mode} {delay_ms}: an e-mail is stored twice");
        let stored: i64 = probe
            .query_one(
                &format!("SELECT count(*) FROM app_users WHERE email LIKE 'new-{mode}-{delay_ms}-%@gate.test'"),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if stored as usize > presented_all.len() {
            provisioned_by_a_refused_call += 1;
        }
    }
    assert_eq!(provisioned_by_a_refused_call, 0);
    assert!(
        refused > 0,
        "the sessions were never killed under a request: nothing proved ({served} served)"
    );
    // recovered
    let mut recovered = false;
    for _ in 0..40 {
        if get_me(&app, &ok).await.0 == StatusCode::OK {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(recovered, "no recovery after the attack");
    eprintln!("qa sraw11 gate hammer: {served} served, {refused} refused, no wrong answer");
}
