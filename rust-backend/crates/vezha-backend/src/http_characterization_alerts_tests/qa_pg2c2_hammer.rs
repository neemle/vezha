//! VEZHA-35 PG2c-2, independent QA, database tier: the kill hammer of PG2c-1b (`qa_killed_connections_under_a_hammer_never_change_a_decision`)
//! for the gates this slice moved behind the port.
//!
//! The sessions of the directory pool are killed (`pg_terminate_backend`, a connection reset in the middle of a read or between the two reads
//! of one gate: the tunnel gate reads the pause and then the licence) while eight workers hammer the licence gates, the licence ownership
//! gate, the customer read of an issued licence and the admin gate of the server routes on a REAL database. The answer of every call is
//! the right decision or the failure of the request (the retryable 503 of F-2 for a cut connection, the pool's 503, a gate's fixed 503 or
//! 500), NEVER the wrong decision: no paused or unlicensed server opened, no licensed server refused, no foreign licence attached, no
//! Viewer through the admin gate, no unknown server found, no refusal that names an existing thing as missing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use uuid::Uuid;

use super::pg2c1b_gate_failures::rewire_production;
use super::qa_pg2c1_bulk::SERIAL;
use super::{Env, SUITE, TestDirs, assert_clean_environment, build_database_app};
use crate::AppState;
use crate::http::access::{require_license_of_cluster_owner_db, require_server_cluster_admin_db};
use crate::http::api_error::ApiError;
use crate::http::auth_support::AuthContext;
use crate::http::licences::customer_of_server;
use crate::http::server_ops::{require_integrity_license, require_total_license};
use crate::http::ws::require_remote_session_allowed;

fn auth(user_id: Uuid, is_admin: bool) -> AuthContext {
    AuthContext { user_id, is_admin }
}

/// What the healthy answer to a case is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Want {
    Allowed,
    Refused(u16),
}

struct Case {
    what: &'static str,
    want: Want,
}

const CASES: &[Case] = &[
    Case {
        what: "tunnel gate, licensed server",
        want: Want::Allowed,
    },
    Case {
        what: "tunnel gate, paused server",
        want: Want::Refused(403),
    },
    Case {
        what: "tunnel gate, unknown server",
        want: Want::Refused(404),
    },
    Case {
        what: "tunnel gate, server with no licence",
        want: Want::Refused(403),
    },
    Case {
        what: "total gate, licensed server",
        want: Want::Allowed,
    },
    Case {
        what: "total gate, server with no licence",
        want: Want::Refused(403),
    },
    Case {
        what: "integrity gate, non-admin, licensed server",
        want: Want::Allowed,
    },
    Case {
        what: "integrity gate, non-admin, server with no licence",
        want: Want::Refused(403),
    },
    Case {
        what: "integrity gate, platform admin, server with no licence",
        want: Want::Allowed,
    },
    Case {
        what: "ownership gate, own licence",
        want: Want::Allowed,
    },
    Case {
        what: "ownership gate, foreign licence",
        want: Want::Refused(404),
    },
    Case {
        what: "ownership gate, unknown licence",
        want: Want::Refused(404),
    },
    Case {
        what: "customer of a licensed server",
        want: Want::Allowed,
    },
    Case {
        what: "customer of an unknown server",
        want: Want::Refused(404),
    },
    Case {
        what: "admin gate, cluster admin",
        want: Want::Allowed,
    },
    Case {
        what: "admin gate, viewer",
        want: Want::Refused(403),
    },
    Case {
        what: "admin gate, outsider",
        want: Want::Refused(403),
    },
    Case {
        what: "admin gate, admin through another cluster's path",
        want: Want::Refused(404),
    },
    Case {
        what: "admin gate, unknown server",
        want: Want::Refused(404),
    },
];

struct Ids {
    cluster: Uuid,
    other_cluster: Uuid,
    web: Uuid,
    paused: Uuid,
    other_server: Uuid,
    owner: Uuid,
    admin: Uuid,
    viewer: Uuid,
    outsider: Uuid,
    platform_admin: Uuid,
    spare_licence: Uuid,
    foreign_licence: Uuid,
}

async fn run(case: usize, state: &AppState, ids: &Ids) -> Result<(), ApiError> {
    let unknown = Uuid::from_u128(0xDEAD);
    match case {
        0 => require_remote_session_allowed(state, ids.web).await,
        1 => require_remote_session_allowed(state, ids.paused).await,
        2 => require_remote_session_allowed(state, unknown).await,
        // (the pause is asked first, so "no licence" needs an unpaused server without an assignment: the other cluster's)
        3 => require_remote_session_allowed(state, ids.unlicensed()).await,
        4 => require_total_license(state, ids.web).await,
        5 => require_total_license(state, ids.unlicensed()).await,
        6 => require_integrity_license(state, ids.web, &auth(ids.admin, false)).await,
        7 => require_integrity_license(state, ids.unlicensed(), &auth(ids.admin, false)).await,
        8 => {
            require_integrity_license(state, ids.unlicensed(), &auth(ids.platform_admin, true))
                .await
        }
        9 => {
            require_license_of_cluster_owner_db(
                state,
                ids.web,
                ids.spare_licence,
                &auth(ids.admin, false),
            )
            .await
        }
        10 => {
            require_license_of_cluster_owner_db(
                state,
                ids.web,
                ids.foreign_licence,
                &auth(ids.admin, false),
            )
            .await
        }
        11 => {
            require_license_of_cluster_owner_db(state, ids.web, unknown, &auth(ids.admin, false))
                .await
        }
        12 => customer_of_server(state, ids.web).await.map(|_| ()),
        13 => customer_of_server(state, unknown).await.map(|_| ()),
        14 => require_server_cluster_admin_db(
            state,
            Some(&ids.cluster.to_string()),
            ids.web,
            &auth(ids.admin, false),
        )
        .await
        .map(|_| ()),
        15 => require_server_cluster_admin_db(
            state,
            Some(&ids.cluster.to_string()),
            ids.web,
            &auth(ids.viewer, false),
        )
        .await
        .map(|_| ()),
        16 => require_server_cluster_admin_db(
            state,
            Some(&ids.cluster.to_string()),
            ids.web,
            &auth(ids.outsider, false),
        )
        .await
        .map(|_| ()),
        17 => require_server_cluster_admin_db(
            state,
            Some(&ids.other_cluster.to_string()),
            ids.web,
            &auth(ids.admin, false),
        )
        .await
        .map(|_| ()),
        _ => require_server_cluster_admin_db(
            state,
            Some(&ids.cluster.to_string()),
            unknown,
            &auth(ids.admin, false),
        )
        .await
        .map(|_| ()),
    }
}

impl Ids {
    /// An unpaused server that holds no licence: the one of the other cluster (the fixture assigns a licence to the web server only).
    fn unlicensed(&self) -> Uuid {
        self.other_server
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c2_killed_connections_under_a_hammer_never_change_a_licence_or_owner_decision() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "qa-pg2c2-killer")
        .await
        .expect("a probe");
    let fixture = built.fixture.as_ref().expect("a fixture");
    let ids = Arc::new(Ids {
        cluster: fixture.id("cluster_id"),
        other_cluster: fixture.id("other_cluster_id"),
        web: fixture.id("server_id"),
        paused: fixture.id("db_server_id"),
        other_server: fixture.id("other_server_id"),
        owner: fixture.id("owner_user_id"),
        admin: fixture.id("admin_user_id"),
        viewer: fixture.id("user_id"),
        outsider: fixture.id("outsider_user_id"),
        platform_admin: fixture.id("platform_admin_user_id"),
        spare_licence: fixture.id("spare_license_id"),
        foreign_licence: fixture.id("foreign_license_id"),
    });
    let _ = ids.owner;
    let state = built.app.state.clone();
    // the healthy answers first: the cases mean what they say
    for (i, case) in CASES.iter().enumerate() {
        let got = run(i, &state, &ids).await;
        match (case.want, &got) {
            (Want::Allowed, Ok(())) => {}
            (Want::Refused(status), Err(e)) if e.status.as_u16() == status => {}
            _ => panic!(
                "healthy case {i} ({}): wanted {:?}, got {got:?}",
                case.what, case.want
            ),
        }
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
                         WHERE datname = current_database() AND application_name = 'pg2c1b-dir' AND pid <> pg_backend_pid() AND random() < 0.25",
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
    let counts: Arc<std::sync::Mutex<std::collections::BTreeMap<String, usize>>> = Arc::default();
    let violations: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let deadline = Instant::now() + Duration::from_secs(25);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut workers = Vec::new();
    for w in 0..8usize {
        let (state, ids, counts, violations) = (
            state.clone(),
            ids.clone(),
            counts.clone(),
            violations.clone(),
        );
        workers.push(tokio::spawn(async move {
            let mut i = w;
            while Instant::now() < deadline {
                i += 1;
                let n = i % CASES.len();
                let case = &CASES[n];
                let verdict = run(n, &state, &ids).await;
                let (kind, wrong) = match (&verdict, case.want) {
                    (Ok(()), Want::Allowed) => ("allowed".to_string(), false),
                    (Ok(()), Want::Refused(_)) => ("allowed".to_string(), true),
                    (Err(e), want) if e.status == StatusCode::SERVICE_UNAVAILABLE => {
                        let _ = want;
                        (format!("503 {:#x}", e.code), false)
                    }
                    (Err(e), want) if e.status == StatusCode::INTERNAL_SERVER_ERROR => {
                        let _ = want;
                        (format!("500 {:#x}", e.code), false)
                    }
                    (Err(e), Want::Refused(status)) => (
                        format!("{}", e.status.as_u16()),
                        e.status.as_u16() != status,
                    ),
                    (Err(e), Want::Allowed) => (format!("{}", e.status.as_u16()), true),
                };
                *counts
                    .lock()
                    .unwrap()
                    .entry(format!("{}: {kind}", case.what))
                    .or_default() += 1;
                if wrong {
                    violations
                        .lock()
                        .unwrap()
                        .push(format!("{}: {verdict:?}", case.what));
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
        "qa pg2c2 kill hammer (load at start {}): {} sessions killed",
        load.trim(),
        kills.load(Ordering::SeqCst)
    );
    let mut decisions = 0usize;
    let mut failures = 0usize;
    for (k, v) in counts.lock().unwrap().iter() {
        eprintln!("  {k} x {v}");
        if k.contains(": 503") || k.contains(": 500") {
            failures += v;
        } else {
            decisions += v;
        }
    }
    eprintln!("qa pg2c2 kill hammer: {decisions} decisions, {failures} failures of the request");
    let violations: Vec<String> = violations.lock().unwrap().clone();
    assert!(
        decisions > 100,
        "only {decisions} decisions were made: the hammer proved little"
    );
    assert!(
        kills.load(Ordering::SeqCst) > 20,
        "the killer killed {} sessions",
        kills.load(Ordering::SeqCst)
    );
    assert!(
        violations.is_empty(),
        "{} wrong decisions, first: {:?}",
        violations.len(),
        &violations[..violations.len().min(8)]
    );
}

/// `GET /api/prometheus/server/{server_id}` (`get_prometheus_server_metrics`, one of the handlers this slice reordered: the gate before the
/// business connection) asks the server's Admin gate of every caller but the static Prometheus token. Plant h13 (the gate skipped for
/// everybody) survived every test of the db tier before this one: no test asked the route as a user without access.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pg2c2_the_prometheus_server_route_keeps_its_admin_gate_for_every_user() {
    use super::{Who, call};
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let path = "/api/prometheus/server/{server_id}?minutes=60";
    let mut seen = Vec::new();
    for (who, label, want) in [
        (Who::Admin, "platform admin", StatusCode::OK),
        (Who::Owner, "owner", StatusCode::OK),
        (Who::ClusterAdmin, "cluster Admin", StatusCode::OK),
        (Who::Manager, "Manager", StatusCode::FORBIDDEN),
        (Who::Viewer, "Viewer", StatusCode::FORBIDDEN),
        (Who::Outsider, "outsider", StatusCode::FORBIDDEN),
    ] {
        let response = call(&built, Some(who), "GET", path, None).await;
        seen.push(format!("{label}: {}", response.status.as_u16()));
        assert_eq!(
            response.status,
            want,
            "{label} on the Prometheus server route: {}",
            response.text()
        );
    }
    eprintln!("qa pg2c2 prometheus server route: {seen:?}");
}
