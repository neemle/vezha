//! VEZHA-35 PG2c-3, database tier: the F-2 of the PG2c-2 QA and the account read on the directory pool, on a REAL database.
//!
//! * **F-2** (`a_connection_cut_under_the_cluster_read_of_the_favourites_and_the_channels_is_the_retryable_503`): the cluster read the
//!   favourites list and create, the channels' cluster gate and the favourite's ownership read of the delete make BEFORE any side effect
//!   of the request is a READ: a connection cut under it (`RepoError::ConnectionLost`) is the retryable 503 `0x00090001` with
//!   `Retry-After: 1`, not the fixed 500 `0x00FF0002` (which a WRITE keeps: its outcome is unknown). Every other class keeps its
//!   status (the pool's 503 with 5 s for a refused checkout, a lock and a server out of resources, 1 s for a unit to run again, the
//!   fixed 500 with the route's text for the rest); nothing is written by a failed request.
//! * **fault injection** (`killed_connections_under_a_hammer_never_open_a_blocked_account_or_answer_a_500_for_a_read`): the sessions of
//!   the directory pool are killed (`pg_terminate_backend`) while workers hammer the routes that read through it (the sign-in's account
//!   read, the cluster read of the favourites and the channels, a role gate), for a legitimate member, an outsider, a blocked and a deleted
//!   account. Every answer is the right decision or the retryable failure of the request: a blocked or deleted account is NEVER let
//!   in (the read that cannot be answered refuses everybody), a member is never told "no access", and no read answers the fixed 500.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{ClusterDirectory, RepoError};

use super::pg2c1b_gate_failures::rewire_production;
use super::qa_pg2c1_bulk::SERIAL;
use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, scalar,
};
use crate::characterization::status_code_text;

/// A directory that fails every call with `error`.
struct FailingClusters {
    error: RepoError,
}

#[tonic::async_trait]
impl ClusterDirectory for FailingClusters {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(self.error.clone())
    }

    async fn server_owner(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_application::ServerOwner>, RepoError> {
        Err(self.error.clone())
    }
}

fn with_clusters(built: &mut Built, clusters: Arc<dyn ClusterDirectory>) {
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        clusters,
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

const SECRET: &str = "BOUND-VALUE-OR-SERVER-DETAIL";

/// `(label, method, path, body, caller)`: the routes whose first read is the cluster read of this finding.
const ROUTES: &[(&str, &str, &str, Option<&str>, Who)] = &[
    (
        "favourites list",
        "GET",
        "/api/clusters/{cluster_id}/process-favorites",
        None,
        Who::Owner,
    ),
    (
        "favourites create",
        "POST",
        "/api/clusters/{cluster_id}/process-favorites",
        Some(
            r#"{"clusterId":"{cluster_id}","cmdlinePattern":"pg2c3 f2 pattern","displayName":"f2"}"#,
        ),
        Who::Owner,
    ),
    (
        "channels list",
        "GET",
        "/api/clusters/{cluster_id}/notification-channels",
        None,
        Who::Owner,
    ),
    (
        "channels delete",
        "DELETE",
        "/api/clusters/{cluster_id}/notification-channels/00000000-0000-0000-0000-00000000f2f2",
        None,
        Who::Owner,
    ),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_cut_under_the_cluster_read_of_the_favourites_and_the_channels_is_the_retryable_503()
 {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let tables = "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || (SELECT count(*) FROM audit_log)::text \
                  || '/' || (SELECT count(*) FROM notification_channels)::text";
    let before = scalar(&built, tables).await;
    let real = built.app.state.ports.clusters.clone();
    let classes: Vec<(&str, RepoError, Option<&str>)> = vec![
        (
            "unavailable",
            RepoError::Unavailable(format!("pool exhausted {SECRET}")),
            Some("5"),
        ),
        ("overloaded", RepoError::Overloaded, Some("5")),
        ("lock not available", RepoError::LockNotAvailable, Some("5")),
        ("retryable", RepoError::Retryable, Some("1")),
        // F-2: the class of this finding
        ("connection lost", RepoError::ConnectionLost, Some("1")),
        ("timeout", RepoError::Timeout, None),
        (
            "internal",
            RepoError::Internal(format!("sqlstate 42703 {SECRET}")),
            None,
        ),
        (
            "not null",
            RepoError::NotNull {
                column: Some(SECRET.into()),
            },
            None,
        ),
        (
            "reference",
            RepoError::Reference {
                constraint: Some(SECRET.into()),
            },
            None,
        ),
        (
            "conflict",
            RepoError::Conflict {
                constraint: Some(SECRET.into()),
            },
            None,
        ),
    ];
    // healthy first: the routes mean what they say
    for &(label, method, path, body, who) in ROUTES {
        let healthy = call(&built, Some(who), method, path, body).await;
        assert!(
            healthy.status.as_u16() < 500,
            "{label}: healthy answer {}: {}",
            healthy.status,
            healthy.text()
        );
        // (the create made a row: the count below is taken after it)
    }
    let healthy_rows = scalar(&built, tables).await;
    assert_ne!(before, "", "(the tables were read)");
    for &(label, method, path, body, who) in ROUTES {
        for (name, error, retry_after) in &classes {
            with_clusters(
                &mut built,
                Arc::new(FailingClusters {
                    error: error.clone(),
                }),
            );
            let response = call(&built, Some(who), method, path, body).await;
            let answer = status_code_text(&response);
            let context = format!(
                "{label}, the cluster read fails ({name}): {}",
                response.text()
            );
            assert!(!response.text().contains(SECRET), "{context}");
            match retry_after {
                Some(seconds) => assert_eq!(
                    (answer.0, answer.1.as_str(), response.header("retry-after")),
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "0x00090001",
                        Some(*seconds)
                    ),
                    "{context}"
                ),
                None => {
                    assert_eq!(
                        (answer.0, answer.1.as_str(), answer.2.as_str()),
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "0x00FF0002",
                            "failed to load cluster"
                        ),
                        "{context}"
                    );
                    assert_eq!(response.header("retry-after"), None, "{context}");
                }
            }
        }
    }
    // nothing was written by any of the failed requests (the healthy create above wrote its row before the count)
    assert_eq!(scalar(&built, tables).await, healthy_rows);
    // and the real directory still serves the same routes
    with_clusters(&mut built, real);
    for &(label, method, path, body, who) in ROUTES {
        let again = call(&built, Some(who), method, path, body).await;
        assert!(
            again.status.as_u16() < 500,
            "{label} after the failures: {}",
            again.text()
        );
    }
}

/// The routes of the hammer: `(label, method, path, caller, may be let in)`.
const HAMMER: &[(&str, &str, &str, Who, bool)] = &[
    ("sign-in, member", "GET", "/api/auth/me", Who::Viewer, true),
    (
        "sign-in, blocked",
        "GET",
        "/api/auth/me",
        Who::Blocked,
        false,
    ),
    (
        "sign-in, deleted",
        "GET",
        "/api/auth/me",
        Who::Deleted,
        false,
    ),
    (
        "cluster list, member",
        "GET",
        "/api/clusters",
        Who::Viewer,
        true,
    ),
    (
        "cluster list, blocked",
        "GET",
        "/api/clusters",
        Who::Blocked,
        false,
    ),
    (
        "cluster list, deleted",
        "GET",
        "/api/clusters",
        Who::Deleted,
        false,
    ),
    (
        "favourites, member",
        "GET",
        "/api/clusters/{cluster_id}/process-favorites",
        Who::Viewer,
        true,
    ),
    (
        "favourites, outsider",
        "GET",
        "/api/clusters/{cluster_id}/process-favorites",
        Who::Outsider,
        false,
    ),
    (
        "channels, owner",
        "GET",
        "/api/clusters/{cluster_id}/notification-channels",
        Who::Owner,
        true,
    ),
    (
        "channels, member (a Viewer is no Manager)",
        "GET",
        "/api/clusters/{cluster_id}/notification-channels",
        Who::Viewer,
        false,
    ),
    (
        "members, member",
        "GET",
        "/api/clusters/{cluster_id}/members",
        Who::Viewer,
        true,
    ),
    (
        "members, outsider",
        "GET",
        "/api/clusters/{cluster_id}/members",
        Who::Outsider,
        false,
    ),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn killed_connections_under_a_hammer_never_open_a_blocked_account_or_answer_a_500_for_a_read()
{
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let built = Arc::new(built);
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "pg2c3-killer")
        .await
        .expect("a probe");
    // the healthy answers first: what each route says when nothing fails
    let mut healthy: Vec<StatusCode> = Vec::new();
    for &(label, method, path, who, may_pass) in HAMMER {
        let response = call(&built, Some(who), method, path, None).await;
        assert_eq!(
            response.status.is_success(),
            may_pass,
            "healthy {label}: {} {}",
            response.status,
            response.text()
        );
        healthy.push(response.status);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let kills = Arc::new(AtomicUsize::new(0));
    let killer = {
        let (stop, kills) = (stop.clone(), kills.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                if let Ok(n) = probe
                    .execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                         WHERE datname = current_database() AND application_name IN ('pg2c1b-dir', 'pg2c1b-acct') AND pid <> pg_backend_pid() AND random() < 0.3",
                        &[],
                    )
                    .await
                {
                    kills.fetch_add(n as usize, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        })
    };
    let counts: Arc<Mutex<BTreeMap<String, usize>>> = Arc::default();
    let violations: Arc<Mutex<Vec<String>>> = Arc::default();
    let deadline = Instant::now() + Duration::from_secs(20);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut workers = Vec::new();
    for w in 0..8usize {
        let (built, counts, violations, healthy) = (
            built.clone(),
            counts.clone(),
            violations.clone(),
            healthy.clone(),
        );
        workers.push(tokio::spawn(async move {
            let mut i = w;
            while Instant::now() < deadline {
                i += 1;
                let n = i % HAMMER.len();
                let (label, method, path, who, may_pass) = HAMMER[n];
                let response = call(&built, Some(who), method, path, None).await;
                let status = response.status;
                let code = status_code_text(&response).1;
                let kind = if status == healthy[n] {
                    "the healthy answer".to_string()
                } else if status == StatusCode::SERVICE_UNAVAILABLE {
                    format!("503 {code}")
                } else {
                    format!("{} {code}", status.as_u16())
                };
                // a wrong decision: a refused caller let in, a member refused with a 4xx, any 500 (a cut connection under a read is a 503)
                let wrong = (!may_pass && status.is_success())
                    || (may_pass && status.is_client_error())
                    || status.is_server_error() && status != StatusCode::SERVICE_UNAVAILABLE
                    || (status == StatusCode::SERVICE_UNAVAILABLE
                        && code != "0x00090001"
                        && code != "0x00010028");
                *counts
                    .lock()
                    .unwrap()
                    .entry(format!("{label}: {kind}"))
                    .or_default() += 1;
                if wrong {
                    violations
                        .lock()
                        .unwrap()
                        .push(format!("{label}: {status} {code} {}", response.text()));
                }
            }
        }));
    }
    for worker in workers {
        worker.await.expect("a worker");
    }
    stop.store(true, Ordering::SeqCst);
    killer.await.expect("the killer");
    let killed = kills.load(Ordering::SeqCst);
    eprintln!(
        "pg2c3 kill hammer (load at start {}): {killed} sessions of the directory pool killed",
        load.trim()
    );
    let mut answers = 0usize;
    for (kind, n) in counts.lock().unwrap().iter() {
        eprintln!("pg2c3 kill hammer | {kind}: {n}");
        answers += n;
    }
    eprintln!("pg2c3 kill hammer | {answers} answers");
    let violations = violations.lock().unwrap();
    assert!(
        violations.is_empty(),
        "a wrong decision or a fixed 500 for a read under killed connections: {:#?}",
        &violations[..violations.len().min(12)]
    );
    assert!(killed >= 5, "the hammer killed sessions ({killed})");
    assert!(answers >= 200, "the hammer made calls ({answers})");
}
