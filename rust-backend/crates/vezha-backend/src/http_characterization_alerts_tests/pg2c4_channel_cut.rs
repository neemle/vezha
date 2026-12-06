//! VEZHA-35 PG2c-4 (the F-9 of the PG2c-3 QA), database tier: a connection cut under a READ of the channel store AFTER the gate is the
//! retryable 503 `0x00090001` with `Retry-After: 1`, with a REAL server cut at the exact moment (the pattern of
//! `qa_pg2c3qa_cut`, which does the same for the reads of the gates): the test holds `ACCESS EXCLUSIVE` on the channel tables, so the read
//! of the request waits for the lock on a session of the notification pool; when that session is seen waiting (`pg_stat_activity`:
//! `wait_event_type = 'Lock'`, its statement names a notification table) it is terminated (`pg_terminate_backend`), which the client sees
//! as a connection cut UNDER the read. The reads that stand after the gate: the list, one channel, the delivery history, and the read that
//! stands before an update, a delete and a test send (`require_may_modify_channel`). Before PG2c-4 every one of them answered the fixed 500.
//! Required answer: 503 `0x00090001` with `Retry-After: 1`, no body text of the failure, nothing written. (A WRITE cut the same way keeps
//! the fixed 500: the plain tier pins the mapping, `pg2c4_channel_read_tests`; a real write could not be made to wait on the lock the way
//! the reads are.)

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::pg2c1b_gate_failures::rewire_production;
use super::qa_pg2c1_bulk::SERIAL;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};
use crate::characterization::status_code_text;

const NO_CHANNEL: &str = "00000000-0000-0000-0000-00000000c0c0";

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_session_killed_under_a_read_of_the_channel_store_is_the_retryable_503() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 4, Duration::from_secs(15));
    let built = Arc::new(built);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "pg2c4-killer")
        .await
        .expect("a probe");
    let channels = "/api/clusters/{cluster_id}/notification-channels";
    let channel_body =
        r#"{"displayName":"qa","expectedVersion":1,"config":{"url":"http://127.0.0.1:9/x"}}"#;
    let cases: Vec<(&str, &str, String, Option<&str>)> = vec![
        ("channels list", "GET", channels.to_string(), None),
        (
            "channels get",
            "GET",
            format!("{channels}/{NO_CHANNEL}"),
            None,
        ),
        (
            "channels deliveries",
            "GET",
            format!("{channels}/{NO_CHANNEL}/deliveries"),
            None,
        ),
        (
            "channels update (the read before it)",
            "PUT",
            format!("{channels}/{NO_CHANNEL}"),
            Some(channel_body),
        ),
        (
            "channels delete (the read before it)",
            "DELETE",
            format!("{channels}/{NO_CHANNEL}"),
            None,
        ),
        (
            "channels test (the read before it)",
            "POST",
            format!("{channels}/{NO_CHANNEL}/test"),
            None,
        ),
        (
            "cluster deliveries (S7d-1)",
            "GET",
            "/api/clusters/{cluster_id}/notification-deliveries".to_string(),
            None,
        ),
    ];
    let tables = "SELECT (SELECT count(*) FROM notification_channels)::text || '/' || (SELECT count(*) FROM audit_log)::text \
                  || '/' || (SELECT count(*) FROM notification_deliveries)::text";
    let mut report = Vec::new();
    for (label, method, path, body) in &cases {
        // healthy first: a 4xx for the channel id that does not exist is fine, never a 5xx
        let healthy = call(&built, Some(Who::Owner), method, path, *body).await;
        assert!(
            healthy.status.as_u16() < 500,
            "{label}: healthy {}: {}",
            healthy.status,
            healthy.text()
        );
        let baseline = scalar(&built, tables).await;
        probe
            .batch_execute(
                "BEGIN; LOCK TABLE notification_channels, notification_deliveries IN ACCESS EXCLUSIVE MODE",
            )
            .await
            .expect("take the lock");
        let request = {
            let (built, path, body) = (built.clone(), path.clone(), body.map(str::to_string));
            let method = *method;
            tokio::spawn(async move {
                call(&built, Some(Who::Owner), method, &path, body.as_deref()).await
            })
        };
        let started = Instant::now();
        let mut killed = 0;
        while started.elapsed() < Duration::from_millis(3000) && killed == 0 {
            let rows = probe
                .query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()",
                    &[],
                )
                .await
                .expect("look for the waiting read");
            killed = rows.len();
            if killed == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        probe.batch_execute("ROLLBACK").await.expect("release");
        let response = request.await.expect("the request");
        assert!(
            killed >= 1,
            "{label}: no session was seen waiting for the lock on a notification table; the answer was {} {}",
            response.status,
            response.text()
        );
        let answer = status_code_text(&response);
        let text = response.text();
        report.push(format!(
            "{label}: killed {killed} -> {} {} retry-after {:?} after {:?}",
            answer.0,
            answer.1,
            response.header("retry-after"),
            started.elapsed()
        ));
        assert_eq!(
            (answer.0, answer.1.as_str(), response.header("retry-after")),
            (StatusCode::SERVICE_UNAVAILABLE, "0x00090001", Some("1")),
            "{label}: a connection cut under the read is the retryable 503: {text}"
        );
        for leak in ["terminat", "57P01", "administrator", "pg_", "FATAL"] {
            assert!(
                !text.contains(leak),
                "{label}: the body names the failure ({leak}): {text}"
            );
        }
        assert_eq!(
            scalar(&built, tables).await,
            baseline,
            "{label}: the failed request wrote"
        );
    }
    for line in &report {
        eprintln!("pg2c4 channel cut | {line}");
    }
}
