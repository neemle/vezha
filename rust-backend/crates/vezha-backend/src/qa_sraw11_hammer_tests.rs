//! VEZHA-29 S-RAW-11: the user lookup of every authenticated request is an ACCESS GATE: it is the first read of the request, and what it says
//! decides who the request is. The kill-the-session hammer (the PG2c-1b / PG2c-2 pattern) at the HTTP level: the sessions of EVERY pool of
//! the app are terminated every few milliseconds while eight callers ask `GET /api/auth/me` with the token of an account that is there. Every
//! answer is the true one (200, that account) or a refusal of the REQUEST (a 5xx): never a 200 for another account, never a 401 / 403 for a
//! valid token (a failed read read as "no such user" would provision a second account or refuse the right one), never a second account row.
//!
//! The same for the sign-in family under the same attack: an account that is BLOCKED is never let through by a failed read (the standing
//! check is the second read of the request, on the same class of pool): every answer for it is the 403 of the block or a 5xx, never a 200.
//! Database tier (`#[ignore]`d: it needs `VEZHA_TEST_DATABASE_URL`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::StatusCode;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_user_lookup_is_a_refusal_of_the_request_and_never_a_wrong_answer_or_a_pass() {
    let db = TestDb::create().await.expect("create the test database");
    let url = db.url().to_string();
    let probe = connect_postgres(&url, "sraw11-hammer-probe")
        .await
        .expect("connect the probe");
    let (alice, blocked) = (
        uuid::Uuid::parse_str("a0000000-0000-4000-8000-0000000000a1").unwrap(),
        uuid::Uuid::parse_str("a0000000-0000-4000-8000-0000000000b2").unwrap(),
    );
    probe
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, blocked_at) VALUES \
               ('{alice}', 'alice@hammer.test', 'oidc:x', 'Alice', NULL), \
               ('{blocked}', 'blocked@hammer.test', 'oidc:x', 'Blocked', now())"
        ))
        .await
        .expect("seed");
    let app = Arc::new(TestApp::with_database(db).await);
    let ok_token = app
        .stub
        .mint(&TokenSpec::user("alice@hammer.test").sub(alice));
    let blocked_token = app
        .stub
        .mint(&TokenSpec::user("blocked@hammer.test").sub(blocked));
    // the happy path first, before any attack: the lookup answers the true row (a hammer that ends with nothing served under load is not
    // what the test rests on: the recovery below is)
    for _ in 0..4 {
        let response = app
            .fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .bearer(&ok_token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        assert_eq!(response.json()["id"], serde_json::json!(alice.to_string()));
    }
    let stop = Arc::new(AtomicBool::new(false));
    // (the sessions of the test itself, the probe and the killer, are the ones the attack leaves alone: by pid, a connection of this
    // test has no application name to tell it by)
    let probe_pid: i32 = probe
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("the probe's pid")
        .get(0);
    let killer = {
        let stop = stop.clone();
        let url = url.clone();
        tokio::spawn(async move {
            let killer = connect_postgres(&url, "sraw11-hammer-killer")
                .await
                .expect("connect the killer");
            let spared = vec![
                probe_pid,
                killer
                    .query_one("SELECT pg_backend_pid()", &[])
                    .await
                    .expect("the killer's pid")
                    .get::<_, i32>(0),
            ];
            while !stop.load(Ordering::SeqCst) {
                killer
                    .execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                          WHERE datname = current_database() AND pid <> ALL($1::int4[])",
                        &[&spared],
                    )
                    .await
                    .expect("the attack goes on: the killer's own session is spared");
                tokio::time::sleep(Duration::from_millis(9)).await;
            }
        })
    };
    let mut workers = Vec::new();
    for worker in 0..8 {
        let (app, ok_token, blocked_token) = (app.clone(), ok_token.clone(), blocked_token.clone());
        workers.push(tokio::spawn(async move {
            let (mut served, mut refused, mut blocked_refused) = (0u32, 0u32, 0u32);
            for round in 0..60 {
                let (token, expect_blocked) = if (worker + round) % 4 == 0 {
                    (&blocked_token, true)
                } else {
                    (&ok_token, false)
                };
                let response = app
                    .fetch(
                        TestRequest::new("GET", "/api/auth/me")
                            .bearer(token)
                            .client_ip(&next_client_ip()),
                    )
                    .await;
                let status = response.status;
                if expect_blocked {
                    assert_ne!(
                        status,
                        StatusCode::OK,
                        "a blocked account was let through: {}",
                        response.text()
                    );
                    assert!(
                        status == StatusCode::FORBIDDEN || status.is_server_error(),
                        "a blocked account got {status}: {}",
                        response.text()
                    );
                    blocked_refused += 1;
                } else if status == StatusCode::OK {
                    assert_eq!(
                        response.json()["id"],
                        serde_json::json!(alice.to_string()),
                        "an answer that is not the true one"
                    );
                    served += 1;
                } else {
                    assert!(
                        status.is_server_error(),
                        "a valid token was refused with {status} (a failed read read as no such user?): {}",
                        response.text()
                    );
                    refused += 1;
                }
            }
            (served, refused, blocked_refused)
        }));
    }
    let (mut served, mut refused, mut blocked_refused) = (0, 0, 0);
    for worker in workers {
        let (s, r, b) = worker
            .await
            .expect("a worker never panics: no wrong answer was seen");
        served += s;
        refused += r;
        blocked_refused += b;
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.expect("the killer");
    assert!(
        refused > 0,
        "the sessions were never killed under a request: the hammer proved nothing ({served} served)"
    );
    // nothing was provisioned by a failed read: the two accounts are the only rows
    let rows: i64 = probe
        .query_one("SELECT count(*) FROM app_users", &[])
        .await
        .expect("count")
        .get(0);
    assert_eq!(rows, 2, "a failed lookup provisioned an account");
    eprintln!(
        "sraw11 hammer: {served} served, {refused} refused for the valid token, {blocked_refused} answers for the blocked one, no wrong answer, 2 rows"
    );
    // and when the attack is over the app answers again
    let mut recovered = false;
    for _ in 0..40 {
        let response = app
            .fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .bearer(&ok_token)
                    .client_ip(&next_client_ip()),
            )
            .await;
        if response.status == StatusCode::OK {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(recovered, "the app did not recover after the attack");
}
