//! VEZHA-35 PG2c-3 QA (independent), database tier: F-2 with a REAL server cut at the exact moment, not a scripted port. For every one of
//! the reads F-2 names (the cluster read of the favourites' list and create, the cluster gate of EVERY channel route (seven), the
//! favourite's ownership read of the delete) the test holds `ACCESS EXCLUSIVE` on the table the read selects from, so the read of the
//! request waits for the lock on a session of the repositories' pool; when the session is seen waiting (`pg_stat_activity`:
//! `wait_event_type = 'Lock'`) it is terminated (`pg_terminate_backend`), which the client sees as a connection cut UNDER the read.
//! Required answer: 503 `0x00090001` with `Retry-After: 1` (the retryable failure of a read), no body text of the failure, and nothing
//! written. (A WRITE cut the same way keeps the fixed 500: the author's `pg1_favorites_port` matrix pins it with a scripted port; a real write could not be made to wait on the same lock in this review.)

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use uuid::Uuid;

use super::pg2c1b_gate_failures::rewire_production;
use super::qa_pg2c1_bulk::SERIAL;
use super::{
    Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};
use crate::characterization::status_code_text;

const NO_CHANNEL: &str = "00000000-0000-0000-0000-00000000c0c0";

/// `(label, method, path, body, caller, table to lock, application_name of the session that reads)`.
type Case = (
    String,
    &'static str,
    String,
    Option<String>,
    Who,
    &'static str,
    &'static str,
);

fn cases(favorite: &str) -> Vec<Case> {
    let channels = "/api/clusters/{cluster_id}/notification-channels";
    let channel_body = r#"{"kind":"Webhook","displayName":"qa","config":{"url":"http://127.0.0.1:9/x"},"minSeverity":"Warning","retry":{"maxAttempts":1,"backoffSeconds":1}}"#;
    let mut cases = vec![
        (
            "favourites list".to_string(),
            "GET",
            "/api/clusters/{cluster_id}/process-favorites".to_string(),
            None,
            Who::Owner,
            "clusters",
            "pg2c1b-dir",
        ),
        (
            "favourites create".to_string(),
            "POST",
            "/api/clusters/{cluster_id}/process-favorites".to_string(),
            Some(r#"{"clusterId":"{cluster_id}","cmdlinePattern":"qa cut pattern","displayName":"qa"}"#.to_string()),
            Who::Owner,
            "clusters",
            "pg2c1b-dir",
        ),
        (
            "favourites delete (the ownership read)".to_string(),
            "DELETE",
            format!("/api/clusters/{{cluster_id}}/process-favorites/{favorite}"),
            None,
            Who::Owner,
            "process_favorites",
            "pg2c1b-fav",
        ),
    ];
    for (label, method, path, body) in [
        ("channels list", "GET", channels.to_string(), None),
        (
            "channels create",
            "POST",
            channels.to_string(),
            Some(channel_body.to_string()),
        ),
        (
            "channels get",
            "GET",
            format!("{channels}/{NO_CHANNEL}"),
            None,
        ),
        (
            "channels update",
            "PUT",
            format!("{channels}/{NO_CHANNEL}"),
            Some(channel_body.to_string()),
        ),
        (
            "channels delete",
            "DELETE",
            format!("{channels}/{NO_CHANNEL}"),
            None,
        ),
        (
            "channels test",
            "POST",
            format!("{channels}/{NO_CHANNEL}/test"),
            None,
        ),
        (
            "channels deliveries",
            "GET",
            format!("{channels}/{NO_CHANNEL}/deliveries"),
            None,
        ),
    ] {
        cases.push((
            label.to_string(),
            method,
            path,
            body,
            Who::Owner,
            "clusters",
            "pg2c1b-dir",
        ));
    }
    cases
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_a_session_killed_under_each_gate_read_is_the_retryable_503() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 4, Duration::from_secs(15));
    let built = Arc::new(built);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "qa-pg2c3qa-killer")
        .await
        .expect("a probe");

    // a favourite of the owner for the delete's ownership read
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/process-favorites",
        Some(
            r#"{"clusterId":"{cluster_id}","cmdlinePattern":"qa first","displayName":"qa first"}"#,
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let favorite = serde_json::from_str::<serde_json::Value>(&created.text())
        .expect("json")
        .get("id")
        .and_then(|v| v.as_str())
        .expect("the favourite's id")
        .to_string();
    let tables = "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || (SELECT count(*) FROM audit_log)::text \
                  || '/' || (SELECT count(*) FROM notification_channels)::text";
    let before = scalar(&built, tables).await;

    let mut report = Vec::new();
    for (label, method, path, body, who, table, app) in cases(&favorite) {
        // healthy first: the route is what the label says (a 4xx for the channel ids that do not exist is fine, never a 5xx)
        let healthy = call(&built, Some(who), method, &path, body.as_deref()).await;
        assert!(
            healthy.status.as_u16() < 500,
            "{label}: healthy {}: {}",
            healthy.status,
            healthy.text()
        );
        // the healthy create/delete changed rows: re-read the baseline
        let baseline = scalar(&built, tables).await;
        probe
            .batch_execute(&format!(
                "BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
            ))
            .await
            .expect("take the lock");
        let request = {
            let (built, path, body) = (built.clone(), path.clone(), body.clone());
            tokio::spawn(
                async move { call(&built, Some(who), method, &path, body.as_deref()).await },
            )
        };
        let started = Instant::now();
        let mut killed = 0;
        while started.elapsed() < Duration::from_millis(1500) && killed == 0 {
            let rows = probe
                .query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE datname = current_database() AND application_name = $1 AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()",
                    &[&app],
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
            "{label}: no session of `{app}` was seen waiting for the lock on {table}; the answer was {} {}",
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
        eprintln!("qa pg2c3qa cut | {line}");
    }
    assert_ne!(before, "");
}

/// The watchdog's tick under killed sessions of the directory pool (every read of a tick, the account's included, is a call of the
/// access port now): for every kind of session and five callers (a member, a blocked and a deleted account, an outsider, a platform
/// admin) the verdict of a tick that ANSWERED is the verdict of the healthy tick, and a tick that could not be answered keeps the
/// session. Never an `End` for a healthy session (a hiccup must not close every open terminal), never a `Keep` that an answered tick
/// of a revoked one would not give. 20 s, 30 % of the pool's sessions killed every 150 ms (a harsher cadence, 50 % every 40 ms, kept
/// the pool in its hold-off after a killed connect and left 208 answered ticks of 1.47 million attempts).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c3qa_a_tick_under_killed_sessions_is_never_a_wrong_answered_verdict() {
    use crate::http::auth_support::AuthContext;
    use crate::http::ws_session::{SessionRecheck, session_tick_outcome_within};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let state = built.app.state.clone();
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let fixture = built.fixture.as_ref().expect("a fixture");
    let server = fixture.id("server_id");
    let mut sessions: Vec<(String, Uuid, SessionRecheck)> = Vec::new();
    for (name, key, admin) in [
        ("member", "user_id", false),
        ("blocked", "blocked_user_id", false),
        ("deleted", "deleted_user_id", false),
        ("outsider", "outsider_user_id", false),
        ("platform-admin", "platform_admin_user_id", true),
    ] {
        let user = fixture.id(key);
        let auth = AuthContext {
            user_id: user,
            is_admin: admin,
        };
        for (kind, recheck) in [
            ("platform-admin", SessionRecheck::PlatformAdmin),
            (
                "remote-control",
                SessionRecheck::RemoteControl {
                    server_id: server,
                    auth: auth.clone(),
                },
            ),
            (
                "server-access",
                SessionRecheck::ServerAccess {
                    server_id: server,
                    auth: auth.clone(),
                    full_command_lines: None,
                },
            ),
            (
                "admin-history",
                SessionRecheck::AdminHistory {
                    server_id: server,
                    auth: auth.clone(),
                },
            ),
        ] {
            sessions.push((format!("{name}/{kind}"), user, recheck));
        }
    }
    // the healthy verdicts
    let mut healthy = Vec::new();
    for (label, user, recheck) in &sessions {
        let outcome =
            session_tick_outcome_within(&state, *user, recheck, Duration::from_secs(10)).await;
        eprintln!("qa tick | healthy {label}: {outcome:?}");
        healthy.push(outcome);
    }
    let sessions = Arc::new(sessions);
    let healthy = Arc::new(healthy);
    let probe = crate::connect_postgres(&url, "qa-pg2c3qa-tick-killer")
        .await
        .expect("a probe");
    let stop = Arc::new(AtomicBool::new(false));
    let kills = Arc::new(AtomicUsize::new(0));
    let killer = {
        let (stop, kills) = (stop.clone(), kills.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                if let Ok(n) = probe
                    .execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() \
                         AND application_name IN ('pg2c1b-dir', 'pg2c1b-acct') AND pid <> pg_backend_pid() AND random() < 0.3",
                        &[],
                    )
                    .await
                {
                    kills.fetch_add(n as usize, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
    };
    let violations: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let answered = Arc::new(AtomicUsize::new(0));
    let unanswered = Arc::new(AtomicUsize::new(0));
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut workers = Vec::new();
    for w in 0..8usize {
        let (state, sessions, healthy, violations, answered, unanswered) = (
            state.clone(),
            sessions.clone(),
            healthy.clone(),
            violations.clone(),
            answered.clone(),
            unanswered.clone(),
        );
        workers.push(tokio::spawn(async move {
            let mut i = w;
            while Instant::now() < deadline {
                i += 7;
                let n = i % sessions.len();
                let (label, user, recheck) = &sessions[n];
                let outcome =
                    session_tick_outcome_within(&state, *user, recheck, Duration::from_secs(10))
                        .await;
                if outcome.answered {
                    answered.fetch_add(1, Ordering::SeqCst);
                    if outcome.verdict != healthy[n].verdict {
                        violations.lock().unwrap().push(format!(
                            "{label}: answered {outcome:?}, healthy {:?}",
                            healthy[n]
                        ));
                    }
                } else {
                    unanswered.fetch_add(1, Ordering::SeqCst);
                    if outcome.verdict != crate::http::ws_session::SessionVerdict::Keep {
                        violations
                            .lock()
                            .unwrap()
                            .push(format!("{label}: unanswered but {outcome:?}"));
                    }
                }
            }
        }));
    }
    for worker in workers {
        worker.await.expect("a worker");
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.expect("the killer");
    eprintln!(
        "qa tick hammer | {} sessions killed | {} ticks answered, {} not answerable",
        kills.load(Ordering::SeqCst),
        answered.load(Ordering::SeqCst),
        unanswered.load(Ordering::SeqCst)
    );
    let violations = violations.lock().unwrap();
    assert!(
        violations.is_empty(),
        "a wrong verdict under killed sessions: {:#?}",
        &violations[..violations.len().min(10)]
    );
    assert!(
        kills.load(Ordering::SeqCst) >= 10
            && unanswered.load(Ordering::SeqCst) >= 1
            && answered.load(Ordering::SeqCst) >= 50,
        "the hammer bit and left ticks that answered"
    );
}
