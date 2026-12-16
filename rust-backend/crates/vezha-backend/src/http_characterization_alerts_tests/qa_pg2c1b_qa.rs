//! VEZHA-35 PG2c-1b, independent QA, database tier: what the author's tests do not pin.
//!
//! * the three pools' server-side settings, read from a real server (`SHOW`): the lock bound is the directory pool's and nobody else's;
//! * a starved directory pool answers a crowd of requests with the pool's 503 within the acquire bound, all at once (not one after the
//!   other: the answers of a crowd are not queued);
//! * a hammer of gate calls while the sessions of the directory pool are killed (`pg_terminate_backend`, a connection reset in the middle
//!   of a read, between two reads of one gate): every answer is the right decision or the failure of the request, never the wrong
//!   decision (no member refused, no outsider admitted, no Viewer through the Admin gate, no unknown server found);
//! * a row the adapter cannot read (a NULL role) is the failure of the request, not a decision;
//! * the watchdog while the gate cannot read: what a revoked session does (the documented policy of VEZHA-214, observed).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::pg2c1b_gate_failures::rewire_production;
use super::qa_pg2c1_bulk::{SERIAL, holder};
use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::http::access::{
    has_cluster_membership, verify_server_access, verify_server_admin_access,
};
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{
    SESSION_TICK_TIMEOUT, SessionRecheck, SessionVerdict, UnansweredTicks,
    session_tick_outcome_within,
};

fn auth(user_id: uuid::Uuid) -> AuthContext {
    AuthContext {
        user_id,
        is_admin: false,
    }
}

async fn show(client: &tokio_postgres::Client, setting: &str) -> String {
    client
        .query_one(&format!("SHOW {setting}"), &[])
        .await
        .expect("SHOW")
        .get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_lock_timeout_is_the_directory_pools_and_nobodys_else() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let directory = crate::bootstrap::config::repository_pool_config(&url, 10).expect("config");
    let favorites = crate::bootstrap::config::favorites_pool_config(&url, 10).expect("config");
    assert_eq!(
        directory.max_size, 6,
        "the directory pool's size (PG2c-4: six, the account standing has two of the eight)"
    );
    assert_eq!(favorites.max_size, 2, "the favourites pool's size");
    // (3 s since VEZHA-35 PG2c-3, the F-5 of the PG2c-2 QA: `bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT`)
    assert_eq!(directory.acquire_timeout, Duration::from_secs(3));
    assert_eq!(
        favorites.acquire_timeout,
        Duration::from_secs(5),
        "the in-tree default"
    );
    let directory_conn = crate::connect_postgres(&directory.dial_string().unwrap(), "qa-dir")
        .await
        .expect("a directory connection");
    let favorites_conn = crate::connect_postgres(&favorites.dial_string().unwrap(), "qa-fav")
        .await
        .expect("a favourites connection");
    let in_tree = built
        .app
        .state
        .business_db
        .get()
        .await
        .expect("an in-tree connection");
    let mut seen = Vec::new();
    for (label, client) in [
        ("directory", &directory_conn),
        ("favourites", &favorites_conn),
        ("in-tree", &*in_tree),
    ] {
        seen.push(format!(
            "{label}: lock_timeout={} statement_timeout={}",
            show(client, "lock_timeout").await,
            show(client, "statement_timeout").await
        ));
    }
    eprintln!("qa pg2c1b settings: {}", seen.join(" | "));
    assert_eq!(
        seen,
        vec![
            "directory: lock_timeout=2s statement_timeout=15s",
            "favourites: lock_timeout=0 statement_timeout=15s",
            "in-tree: lock_timeout=0 statement_timeout=0",
        ]
    );
}

/// A starved directory pool (one connection, taken) answers a CROWD of gate requests at once: every one is the pool's 503 with
/// `Retry-After: 5`, each after about the acquire bound (2 s), the slowest well under the 8 s a four-checkout gate could have waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_starved_directory_pool_answers_a_crowd_with_503_within_the_acquire_bound() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production(&mut built, 1, Duration::from_secs(15));
    let built = Arc::new(built);
    // the baseline: the same 24 requests while the pool serves (the harness, the sign-in and the host's load are in this number)
    let baseline_started = Instant::now();
    let mut baseline = Vec::new();
    for n in 0..24usize {
        let built = built.clone();
        baseline.push(tokio::spawn(async move {
            let who = if n % 2 == 0 {
                Who::Viewer
            } else {
                Who::Outsider
            };
            let asked = Instant::now();
            let r = call(
                &built,
                Some(who),
                "GET",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                None,
            )
            .await;
            (r.status, asked.elapsed())
        }));
    }
    let mut baseline_slowest = Duration::ZERO;
    for task in baseline {
        let (_status, took) = task.await.expect("a request");
        baseline_slowest = baseline_slowest.max(took);
    }
    eprintln!(
        "qa pg2c1b starved pool: healthy baseline of the same 24 requests: slowest {baseline_slowest:?}, total {:?}",
        baseline_started.elapsed()
    );
    let held = repositories
        .pool()
        .get()
        .await
        .expect("the only connection");
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let started = Instant::now();
    let mut tasks = Vec::new();
    for n in 0..24usize {
        let built = built.clone();
        tasks.push(tokio::spawn(async move {
            let who = if n % 2 == 0 {
                Who::Viewer
            } else {
                Who::Outsider
            };
            let asked = Instant::now();
            let r = call(
                &built,
                Some(who),
                "GET",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                None,
            )
            .await;
            (
                r.status,
                r.header("retry-after").map(str::to_string),
                r.text().to_string(),
                asked.elapsed(),
            )
        }));
    }
    let mut slowest = Duration::ZERO;
    let mut fastest = Duration::from_secs(99);
    let mut bad = Vec::new();
    for task in tasks {
        let (status, retry_after, text, took) = task.await.expect("a request");
        slowest = slowest.max(took);
        fastest = fastest.min(took);
        // VEZHA-35 PG2c-3 put the account standing of the caller (the first read of every request) on the directory pool, so a starved pool
        // refused the request AT THE ACCOUNT READ with the family's 503 `0x00010028`, before any gate was reached, and this assertion was
        // changed to say so. VEZHA-35 PG2c-4 (F-4) gave the account standing a pool of its own that the starved directory pool does not
        // touch: the request passes the account read and is refused at the GATE with the pool's `0x00090001`, as it was before PG2c-3.
        if status != StatusCode::SERVICE_UNAVAILABLE
            || retry_after.as_deref() != Some("5")
            || !text.contains("0x00090001")
        {
            bad.push(format!("{status} {retry_after:?} {text} after {took:?}"));
        }
    }
    eprintln!(
        "qa pg2c1b starved pool, HTTP: 24 concurrent requests, fastest {fastest:?}, slowest {slowest:?}, total {:?}, load {} (the requests take an in-tree connection of {} before the directory pool's access check, so they queue in waves for the in-tree pool: R3)",
        started.elapsed(),
        load.trim(),
        built.app.state.business_db.stats().max_size,
    );
    assert!(bad.is_empty(), "not the pool's 503: {bad:?}");
    assert!(
        fastest >= Duration::from_millis(1800),
        "fastest {fastest:?}"
    );
    // the GATE alone, 24 callers at once, no in-tree connection held: every one is refused at the acquire bound, together
    let state = built.app.state.clone();
    let (cluster, viewer) = (
        built.fixture.as_ref().unwrap().id("cluster_id"),
        built.fixture.as_ref().unwrap().id("user_id"),
    );
    let gate_started = Instant::now();
    let mut gates = Vec::new();
    for _ in 0..24usize {
        let state = state.clone();
        gates.push(tokio::spawn(async move {
            let asked = Instant::now();
            let r = has_cluster_membership(&state, cluster, &auth(viewer)).await;
            (
                r.map(|_| ())
                    .map_err(|e| (e.status, e.code, e.retry_after_secs())),
                asked.elapsed(),
            )
        }));
    }
    let (mut gate_fastest, mut gate_slowest) = (Duration::from_secs(99), Duration::ZERO);
    for gate in gates {
        let (answer, took) = gate.await.expect("a gate call");
        assert_eq!(
            answer,
            Err((StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001, Some(5)))
        );
        gate_fastest = gate_fastest.min(took);
        gate_slowest = gate_slowest.max(took);
    }
    drop(held);
    eprintln!(
        "qa pg2c1b starved pool, gate alone: 24 concurrent membership calls, fastest {gate_fastest:?}, slowest {gate_slowest:?}, total {:?}",
        gate_started.elapsed()
    );
    assert!(
        gate_fastest >= Duration::from_millis(1800)
            && gate_slowest < Duration::from_millis(3500) + baseline_slowest,
        "the gate's refusals: fastest {gate_fastest:?}, slowest {gate_slowest:?}"
    );
}

/// A connection reset in the middle of a read, and between two reads of one gate: the sessions of the directory pool are killed every
/// few milliseconds while eight workers hammer the gates. The decision is the right one or the failure of the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_killed_connections_under_a_hammer_never_change_a_decision() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let probe = crate::connect_postgres(&url, "qa-killer")
        .await
        .expect("a probe");
    let fixture = built.fixture.as_ref().expect("a fixture");
    let (cluster, server) = (fixture.id("cluster_id"), fixture.id("server_id"));
    let (viewer, outsider, cluster_admin, manager, owner) = (
        fixture.id("user_id"),
        fixture.id("outsider_user_id"),
        fixture.id("admin_user_id"),
        fixture.id("manager_user_id"),
        fixture.id("owner_user_id"),
    );
    let state = built.app.state.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let kills = Arc::new(AtomicUsize::new(0));
    let killer = {
        let (stop, kills) = (stop.clone(), kills.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                if let Ok(n) = probe
                    .execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                         WHERE datname = current_database() AND application_name IN ('pg2c1b-dir', 'pg2c1b-acct') AND pid <> pg_backend_pid() AND random() < 0.25",
                        &[],
                    )
                    .await
                {
                    kills.fetch_add(n as usize, Ordering::SeqCst);
                }
                // (not faster than a connect and its verification: a session killed at once after its connect is a failed connect, which
                // puts the pool in its hold-off for seconds and every call is answered 503 without a read)
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
    };
    // (outcome kind) -> count
    let counts: Arc<std::sync::Mutex<std::collections::BTreeMap<String, usize>>> = Arc::default();
    let violations: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let deadline = Instant::now() + Duration::from_secs(20);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut workers = Vec::new();
    for w in 0..8usize {
        let (state, counts, violations) = (state.clone(), counts.clone(), violations.clone());
        workers.push(tokio::spawn(async move {
            let mut i = w;
            while Instant::now() < deadline {
                i += 1;
                let (what, verdict): (&str, Result<bool, crate::http::api_error::ApiError>) =
                    match i % 7 {
                        0 => (
                            "member-viewer in cluster (want true)",
                            has_cluster_membership(&state, cluster, &auth(viewer)).await,
                        ),
                        1 => (
                            "outsider in cluster (want false)",
                            has_cluster_membership(&state, cluster, &auth(outsider)).await,
                        ),
                        2 => (
                            "viewer through the Admin gate (want refused)",
                            verify_server_admin_access(&state, server, &auth(viewer))
                                .await
                                .map(|_| true),
                        ),
                        3 => (
                            "cluster Admin through the Admin gate (want allowed)",
                            verify_server_admin_access(&state, server, &auth(cluster_admin))
                                .await
                                .map(|_| true),
                        ),
                        4 => (
                            "unknown server (want 404)",
                            verify_server_access(
                                &state,
                                uuid::Uuid::from_u128(0xDEAD),
                                &auth(viewer),
                            )
                            .await
                            .map(|_| true),
                        ),
                        5 => (
                            "manager through the Admin gate (want refused)",
                            verify_server_admin_access(&state, server, &auth(manager))
                                .await
                                .map(|_| true),
                        ),
                        _ => (
                            "owner through the Admin gate (want allowed)",
                            verify_server_admin_access(&state, server, &auth(owner))
                                .await
                                .map(|_| true),
                        ),
                    };
                let want_true = what.contains("want true") || what.contains("want allowed");
                let want_refused = what.contains("want refused");
                let want_false = what.contains("want false");
                let want_404 = what.contains("want 404");
                let kind = match &verdict {
                    Ok(true) => "ok-true".to_string(),
                    Ok(false) => "ok-false".to_string(),
                    Err(e) => format!("{}", e.status.as_u16()),
                };
                let wrong = match &verdict {
                    Ok(true) => want_false || want_refused || want_404,
                    Ok(false) => want_true || want_404,
                    Err(e) if e.status == StatusCode::FORBIDDEN => {
                        want_true || want_404 || want_false
                    }
                    Err(e) if e.status == StatusCode::NOT_FOUND => !want_404,
                    Err(e) => {
                        !(e.status == StatusCode::SERVICE_UNAVAILABLE
                            || e.status == StatusCode::INTERNAL_SERVER_ERROR)
                    }
                };
                *counts
                    .lock()
                    .unwrap()
                    .entry(format!("{what}: {kind}"))
                    .or_default() += 1;
                if wrong {
                    violations
                        .lock()
                        .unwrap()
                        .push(format!("{what}: {verdict:?}"));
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
        "qa pg2c1b kill hammer (load at start {}): {} sessions killed",
        load.trim(),
        kills.load(Ordering::SeqCst)
    );
    for (k, v) in counts.lock().unwrap().iter() {
        eprintln!("  {k} x {v}");
    }
    // (a copy: the guard of a `std` mutex is not held across the awaits below)
    let violations: Vec<String> = violations.lock().unwrap().clone();
    let decisions: usize = counts
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| {
            k.ends_with("ok-true")
                || k.ends_with("ok-false")
                || k.ends_with(": 403")
                || k.ends_with(": 404")
        })
        .map(|(_, v)| *v)
        .sum();
    eprintln!(
        "qa pg2c1b kill hammer: {decisions} decisions were made (the rest were failures of the request)"
    );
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
    // no session of the pool is left in a transaction (a killed or dropped call must not hand a connection back inside one)
    let census = crate::connect_postgres(&url, "qa-census")
        .await
        .expect("a probe");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let in_transaction: i64 = census
        .query_one(
            "SELECT count(*)::bigint FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'pg2c1b-dir' \
             AND state LIKE 'idle in transaction%'",
            &[],
        )
        .await
        .expect("census")
        .get(0);
    assert_eq!(
        in_transaction, 0,
        "sessions of the directory pool left idle in a transaction"
    );
    // the pool recovers once the killer stops
    // (the pool may still be in its hold-off after a failed connect: a few seconds)
    let recovered = Instant::now();
    loop {
        match has_cluster_membership(&state, cluster, &auth(viewer)).await {
            Ok(member) => {
                assert!(member, "the member is let in again");
                break;
            }
            Err(error) => assert!(
                recovered.elapsed() < Duration::from_secs(15),
                "the pool did not serve again within 15 s: {error:?}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A row the adapter cannot read (a NULL role in a column that was NOT NULL) is the failure of the request, not a decision about the
/// caller, on the gate that stands on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_null_role_is_the_failure_of_the_request_never_a_decision() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let admin = crate::connect_postgres(&url, "qa-ddl")
        .await
        .expect("admin");
    let fixture = built.fixture.as_ref().expect("a fixture");
    let viewer = fixture.id("user_id");
    admin
        .batch_execute("ALTER TABLE cluster_members ALTER COLUMN role DROP NOT NULL")
        .await
        .expect("drop not null");
    admin
        .execute(
            "UPDATE cluster_members SET role = NULL WHERE user_id = $1",
            &[&viewer],
        )
        .await
        .expect("null the role");
    let mut seen = Vec::new();
    for (label, path) in [
        (
            "GET server",
            "/api/clusters/{cluster_id}/servers/{server_id}",
        ),
        ("GET members", "/api/clusters/{cluster_id}/members"),
        (
            "GET services",
            "/api/clusters/{cluster_id}/servers/{server_id}/services",
        ),
    ] {
        let r = call(&built, Some(Who::Viewer), "GET", path, None).await;
        seen.push((label, r.status, r.text().to_string()));
    }
    eprintln!("qa pg2c1b NULL role: {seen:?}");
    for (label, status, text) in &seen {
        assert!(
            matches!(
                *status,
                StatusCode::INTERNAL_SERVER_ERROR | StatusCode::SERVICE_UNAVAILABLE
            ),
            "{label}: a NULL role must be the failure of the request, got {status} {text}"
        );
        assert!(
            !text.contains("role"),
            "{label}: the answer names the column: {text}"
        );
    }
    let state = built.app.state.clone();
    let membership = has_cluster_membership(&state, fixture.id("cluster_id"), &auth(viewer)).await;
    assert!(
        membership.is_err(),
        "the membership helper must fail, got {membership:?}"
    );
}

/// The watchdog while the gate cannot read (the member rows are locked, the status read of the in-tree pool is fine): the session of a
/// REVOKED caller is kept by the tick (a failed read is not a refusal) and the tick says it was not answered; the unanswered ticks end
/// a non-administrator's session at the limit and never an administrator's (VEZHA-214, the owner's decision, observed here).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_watchdog_keeps_a_revoked_session_while_the_gate_cannot_read_and_ends_it_at_the_first_answer()
 {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built: Built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    let admin = crate::connect_postgres(&url, "qa-revoker")
        .await
        .expect("admin");
    let fixture = built.fixture.as_ref().expect("a fixture");
    let (server, viewer, cluster_admin) = (
        fixture.id("server_id"),
        fixture.id("user_id"),
        fixture.id("admin_user_id"),
    );
    let state = built.app.state.clone();
    let terminal = SessionRecheck::AdminHistory {
        server_id: server,
        auth: auth(cluster_admin),
    };
    let stream = SessionRecheck::ServerAccess {
        server_id: server,
        auth: auth(viewer),
        full_command_lines: None,
    };
    // healthy: both keep
    for (user, recheck) in [(cluster_admin, &terminal), (viewer, &stream)] {
        let o = session_tick_outcome_within(&state, user, recheck, SESSION_TICK_TIMEOUT).await;
        assert_eq!((o.verdict, o.answered), (SessionVerdict::Keep, true));
    }
    // both are revoked (their member rows deleted), then the member rows are locked: the read cannot be made
    admin
        .execute(
            "DELETE FROM cluster_members WHERE user_id = ANY($1)",
            &[&vec![viewer, cluster_admin]],
        )
        .await
        .expect("revoke");
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    let mut grace_stream = UnansweredTicks::default();
    let mut grace_terminal = UnansweredTicks::default();
    let limit = state.session_unanswered_tick_limit;
    let mut stream_ended_at = None;
    let mut terminal_ended_at = None;
    let started = Instant::now();
    for tick in 1..=(limit as usize + 2) {
        let o = session_tick_outcome_within(&state, viewer, &stream, SESSION_TICK_TIMEOUT).await;
        assert_eq!(
            (o.verdict, o.answered),
            (SessionVerdict::Keep, false),
            "tick {tick}: a failed read is not a refusal"
        );
        grace_stream.learn(&o);
        if grace_stream.after_tick(
            o,
            limit,
            stream.holds_admin_authority(grace_stream.admin_withdrawn),
        ) == SessionVerdict::End
            && stream_ended_at.is_none()
        {
            stream_ended_at = Some(tick);
        }
        let o = session_tick_outcome_within(&state, cluster_admin, &terminal, SESSION_TICK_TIMEOUT)
            .await;
        assert_eq!((o.verdict, o.answered), (SessionVerdict::Keep, false));
        grace_terminal.learn(&o);
        if grace_terminal.after_tick(
            o,
            limit,
            terminal.holds_admin_authority(grace_terminal.admin_withdrawn),
        ) == SessionVerdict::End
            && terminal_ended_at.is_none()
        {
            terminal_ended_at = Some(tick);
        }
    }
    eprintln!(
        "qa pg2c1b watchdog: limit {limit}; revoked Viewer's stream ended at unanswered tick {stream_ended_at:?}; revoked cluster Admin's history/terminal gate ended at {terminal_ended_at:?}; {:?} for {} ticks of each",
        started.elapsed(),
        limit as usize + 2
    );
    assert_eq!(
        stream_ended_at,
        Some(limit as usize),
        "a non-administrator's session ends at the limit"
    );
    assert_eq!(
        terminal_ended_at, None,
        "an administrator-level session is never ended by the count"
    );
    // the first answered tick ends both
    lock.batch_execute("ROLLBACK").await.expect("release");
    for (user, recheck) in [(cluster_admin, &terminal), (viewer, &stream)] {
        let o = session_tick_outcome_within(&state, user, recheck, SESSION_TICK_TIMEOUT).await;
        assert_eq!(
            (o.verdict, o.answered),
            (SessionVerdict::End, true),
            "the first answered tick ends a revoked session"
        );
    }
}

/// The stack's connection strings are .NET style (`Host=..;Port=..;Database=..;Username=..`): the two bounds reach the server through
/// that form too, not only through the URL the harness hands out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_dot_net_style_string_carries_both_bounds_to_the_server() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().expect("a database").url().to_string();
    // postgres://user@host:port/db
    let rest = url.strip_prefix("postgres://").expect("a postgres URL");
    let (user, rest) = rest.split_once('@').expect("user@host");
    let (hostport, database) = rest.split_once('/').expect("host/db");
    let (host, port) = hostport.split_once(':').expect("host:port");
    let database = database.split('?').next().unwrap();
    let net = format!("Host={host};Port={port};Database={database};Username={user};Password=x y");
    let directory = crate::bootstrap::config::repository_pool_config(&net, 10).expect("config");
    let favorites = crate::bootstrap::config::favorites_pool_config(&net, 10).expect("config");
    let dial = directory
        .dial_string()
        .expect("the directory pool's dial string");
    // the adapter dials the string `dial_string` gives it, in the driver's own key/value form (not `connect_postgres`, which reads the
    // stack's .NET form)
    async fn dial_raw(dial: &str) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(dial, tokio_postgres::NoTls)
            .await
            .expect("connect");
        tokio::spawn(connection);
        client
    }
    let directory_conn = dial_raw(&dial).await;
    let favorites_conn = dial_raw(&favorites.dial_string().unwrap()).await;
    assert_eq!(
        (
            show(&directory_conn, "lock_timeout").await,
            show(&directory_conn, "statement_timeout").await
        ),
        ("2s".to_string(), "15s".to_string()),
        "the directory pool, .NET-style string"
    );
    assert_eq!(
        (
            show(&favorites_conn, "lock_timeout").await,
            show(&favorites_conn, "statement_timeout").await
        ),
        ("0".to_string(), "15s".to_string()),
        "the favourites pool, .NET-style string"
    );
}

/// A MEASUREMENT of the coupling the pools were meant to cut (PG2c-1 R3, wider than the 13 callers of `require_server_cluster_admin_db`):
/// `GET server` takes a connection of the IN-TREE pool and then asks the DIRECTORY pool for the access check. With the directory pool
/// stalled, every such request holds an in-tree connection for the directory pool's acquire bound (2 s), so a route that never touches the
/// directory pool (`/api/auth/me`) waits for the in-tree pool. Printed, and asserted only that the stall ends and everything is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_stalled_directory_pool_holds_the_in_tree_pool_of_the_routes_that_wait_for_it() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let repositories = rewire_production(&mut built, 1, Duration::from_secs(15));
    let built = Arc::new(built);
    let in_tree_size = built.app.state.business_db.stats().max_size;
    let me = |built: Arc<Built>| async move {
        let asked = Instant::now();
        let r = call(&built, Some(Who::Viewer), "GET", "/api/auth/me", None).await;
        (r.status, asked.elapsed())
    };
    let (status, healthy) = me(built.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let held = repositories
        .pool()
        .get()
        .await
        .expect("the only connection of the directory pool");
    let mut waiting = Vec::new();
    for _ in 0..(in_tree_size * 3) {
        let built = built.clone();
        waiting.push(tokio::spawn(async move {
            let asked = Instant::now();
            let r = call(
                &built,
                Some(Who::Viewer),
                "GET",
                "/api/clusters/{cluster_id}/servers/{server_id}",
                None,
            )
            .await;
            (r.status, asked.elapsed())
        }));
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (status, stalled) = me(built.clone()).await;
    let mut slowest_waiting = Duration::ZERO;
    let mut statuses = std::collections::BTreeMap::<u16, usize>::new();
    for task in waiting {
        let (s, took) = task.await.expect("a request");
        slowest_waiting = slowest_waiting.max(took);
        *statuses.entry(s.as_u16()).or_default() += 1;
    }
    drop(held);
    eprintln!(
        "qa pg2c1b coupling: in-tree pool {in_tree_size}; /api/auth/me healthy {healthy:?}; while {} GET server requests wait for the stalled directory pool: {stalled:?} (status {status}); the waiting requests: slowest {slowest_waiting:?}, statuses {statuses:?}",
        in_tree_size * 3
    );
}

/// While the member rows are locked, NO route that stands on the gates allows a member or an outsider and none tells a MEMBER he has no
/// access (a 403 is a decision about the caller; the lock makes any decision impossible): every answer is the failure of the request (500,
/// 503) or a refusal that came before the gate (a malformed body, an unknown id). Every call is bounded (a route of the in-tree pool,
/// which has no statement bound, may wait for the lock: that is listed, not failed).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_no_route_allows_or_refuses_a_caller_while_the_member_rows_are_locked() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let base = "/api/clusters/{cluster_id}/servers/{server_id}";
    let routes: Vec<(&str, String)> = vec![
        ("GET", "/api/clusters/{cluster_id}/members".into()),
        ("GET", "/api/clusters/{cluster_id}/stats".into()),
        ("GET", "/api/clusters/{cluster_id}/audit".into()),
        ("GET", "/api/clusters/{cluster_id}/servers".into()),
        ("GET", "/api/clusters/{cluster_id}/alert-rules".into()),
        ("GET", "/api/clusters/{cluster_id}/invitations".into()),
        ("GET", "/api/clusters/{cluster_id}/process-favorites".into()),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/generate-otp".into(),
        ),
        ("GET", base.into()),
        ("PUT", base.into()),
        ("DELETE", base.into()),
        ("PUT", format!("{base}/pause")),
        ("POST", format!("{base}/upgrade")),
        ("POST", format!("{base}/reconnect-otp")),
        ("GET", format!("{base}/license-assignments")),
        ("POST", format!("{base}/license-assignments")),
        ("GET", format!("{base}/license-log")),
        ("GET", format!("{base}/metrics-range")),
        ("GET", format!("{base}/historical-metrics")),
        ("GET", format!("{base}/services")),
        ("POST", format!("{base}/services/nginx/restart")),
        ("GET", format!("{base}/docker/containers")),
        ("GET", format!("{base}/docker/containers/abc/logs")),
        ("POST", format!("{base}/docker/containers/abc/exec")),
        ("POST", format!("{base}/docker/images/prune")),
        ("GET", format!("{base}/integrity/watches")),
        ("POST", format!("{base}/integrity/watches")),
        (
            "DELETE",
            format!("{base}/integrity/watches/00000000-0000-0000-0000-000000000001"),
        ),
        ("POST", format!("{base}/web-stats/forensic-report")),
        (
            "GET",
            format!("{base}/web-stats/forensic-report/00000000-0000-0000-0000-000000000001"),
        ),
    ];
    // warm the sign-in of every caller before the lock (the first request provisions the user through the in-tree pool)
    for who in [Who::Viewer, Who::Manager, Who::ClusterAdmin, Who::Outsider] {
        call(&built, Some(who), "GET", "/api/auth/me", None).await;
    }
    let built = Arc::new(built);
    let lock = holder(&built, "cluster_members IN ACCESS EXCLUSIVE MODE").await;
    let mut violations = Vec::new();
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for (label, who, member) in [
        ("Viewer", Who::Viewer, true),
        ("Manager", Who::Manager, true),
        ("cluster Admin", Who::ClusterAdmin, true),
        ("outsider", Who::Outsider, false),
    ] {
        let mut calls = Vec::new();
        for (method, path) in &routes {
            let built = built.clone();
            let (method, path) = (method.to_string(), path.clone());
            calls.push(tokio::spawn(async move {
                let body = (method != "GET" && method != "DELETE").then_some("{}");
                let asked = Instant::now();
                let r = tokio::time::timeout(
                    Duration::from_secs(25),
                    call(&built, Some(who), &method, &path, body),
                )
                .await;
                (
                    method,
                    path,
                    r.map(|r| (r.status, r.text().to_string())),
                    asked.elapsed(),
                )
            }));
        }
        for call_task in calls {
            let (method, path, answer, took) = call_task.await.expect("a call");
            match answer {
                Err(_) => {
                    *tally
                        .entry(format!(
                            "{label}: no answer in 25 s (the in-tree pool waits for the lock)"
                        ))
                        .or_default() += 1;
                }
                Ok((status, text)) => {
                    *tally
                        .entry(format!("{label}: {}", status.as_u16()))
                        .or_default() += 1;
                    let bad = status.is_success() || (member && status == StatusCode::FORBIDDEN);
                    if bad {
                        violations.push(format!(
                            "{label} {method} {path}: {status} {} after {took:?}",
                            &text[..text.len().min(160)]
                        ));
                    }
                }
            }
        }
    }
    lock.batch_execute("ROLLBACK").await.expect("release");
    eprintln!("qa pg2c1b route sweep under a lock on cluster_members: {tally:?}");
    assert!(
        violations.is_empty(),
        "{} routes decided about a caller while the member rows were locked:\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// The accounting of the TESTING.md of PG2c-1b, from the code and from a real server: the production defaults add up (a business-api
/// replica 10 + 8 + 2 = 20; one container per mode 31 + 10 = 41), and a replica built the way the process builds its state never
/// holds more than its in-tree pool + 8 + 2 connections on the server, whatever it is asked (the in-tree pool is 4 in a test process:
/// `TEST_POOL_MAX_SIZE`; the ceiling is met under a crowd of all three kinds, not exceeded).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_replica_holds_at_most_its_three_pools_connections_under_a_crowd_of_every_kind() {
    use crate::ServiceMode::{
        AlertEvaluator, AuditExport, BusinessApi, DbMigrator, Enrollment, Ingress, LiveView,
        Notifications,
    };
    // the production accounting, from the constants
    let defaults: Vec<usize> = [
        BusinessApi,
        Ingress,
        Enrollment,
        Notifications,
        AlertEvaluator,
        LiveView,
        AuditExport,
        DbMigrator,
    ]
    .into_iter()
    .map(crate::pg_pool::PoolConfig::default_max_size)
    .collect();
    // (VEZHA-35 PG2c-4: the directory pool is six and the account standing has two of the eight: the totals are the same numbers)
    let (directory, account, favorites) = (
        crate::bootstrap::config::REPOSITORY_POOL_MAX_SIZE,
        crate::bootstrap::config::ACCOUNT_POOL_MAX_SIZE,
        crate::bootstrap::config::FAVORITES_POOL_MAX_SIZE,
    );
    assert_eq!(
        defaults[0]
            + defaults[0].min(directory)
            + defaults[0].min(account)
            + defaults[0].min(favorites),
        // (VEZHA-29 S-RAW-11b, 701.1: derived from `PINNED_ACCOUNT_POOL` (6); it was typed 22 and 43 by S-RAW-11 for an account class of 4,
        // and 20 and 41 for 2)
        10 + 6 + crate::sraw13b_tests::PINNED_ACCOUNT_POOL + 2,
        "a business-api replica: in-tree 10 + 6 + the account class + 2"
    );
    assert_eq!(
        defaults.iter().sum::<usize>()
            + defaults[0].min(directory)
            + defaults[0].min(account)
            + defaults[0].min(favorites),
        31 + 6 + crate::sraw13b_tests::PINNED_ACCOUNT_POOL + 2,
        "one container per mode"
    );

    let _serial = SERIAL.lock().await;
    let db = crate::pg_test_harness::TestDb::create_empty()
        .await
        .expect("a database");
    let probe = crate::connect_postgres(db.url(), "qa-acct-probe")
        .await
        .expect("a probe");
    let server_side = || async {
        probe
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity WHERE datname = current_database() \
                 AND backend_type = 'client backend' AND pid <> pg_backend_pid() AND application_name <> 'qa-acct-lock'",
                &[],
            )
            .await
            .expect("count")
            .get::<_, i64>(0) as usize
    };
    let mut cfg = crate::AppConfig::from_lookup(&|key: &str| match key {
        "OIDC_ISSUER_URL" => Some("http://idp.test/realms/vz/".to_string()),
        "OIDC_CLIENT_ID" => Some("vezha".to_string()),
        "KEYCLOAK_ADMIN" => Some("admin".to_string()),
        _ => None,
    })
    .expect("a config");
    cfg.business_db_url = Some(db.url().to_string());
    let state = crate::build_app_state_from(
        cfg,
        std::path::PathBuf::from("."),
        crate::grpc_modes::AgentHub::new(),
    )
    .await
    .expect("a state");
    let in_tree = state.business_db.stats().max_size;
    let at_start = server_side().await;
    let nil = uuid::Uuid::nil();
    // (the two repository pools are capped by the in-tree pool's size, `DB_POOL_MAX_SIZE` makes all three smaller together: in a test process
    // the in-tree pool is 4, so the ceiling is 4 + 4 + 2 = 10; in production 10 + 8 + 2 = 20)
    let ceiling = in_tree + in_tree.min(directory) + in_tree.min(account) + in_tree.min(favorites);
    // Rounds of a crowd of the three kinds. A pool opens a connection only when a call finds none idle, one connect at a time, and
    // keeps what it opened (no idle timeout): so each round holds the tables the directory pool and the favourites pool read locked
    // for 1.9 s (their lock bound is 2 s; the in-tree pool has none and is held by a sleeping statement instead), every call of the
    // crowd takes a connection of its own, and the pools grow round by round until they are full. Sampled every 5 ms.
    let lock = crate::connect_postgres(db.url(), "qa-acct-lock")
        .await
        .expect("a lock holder");
    lock.batch_execute("SET application_name = 'qa-acct-lock'")
        .await
        .expect("the name");
    let (mut peak, mut over, mut rounds) = (0usize, 0usize, 0usize);
    while rounds < 8 && peak < ceiling {
        rounds += 1;
        lock.batch_execute(
            "BEGIN; LOCK TABLE clusters IN ACCESS EXCLUSIVE MODE; LOCK TABLE cluster_members IN ACCESS EXCLUSIVE MODE; \
             LOCK TABLE process_favorites IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .expect("the locks");
        let mut jobs = Vec::new();
        for i in 0..96usize {
            let state = state.clone();
            jobs.push(tokio::spawn(async move {
                // 8 sleepers on the in-tree pool (four wait one wave of 1.9 s, inside its 5 s bound), 40 directory reads, 8 account reads
                // (PG2c-4: the account pool of its own), 40 favourites
                match i {
                    0..8 => {
                        if let Ok(conn) = state.business_db.get().await {
                            let _ = conn.query("SELECT pg_sleep(1.9)", &[]).await;
                        }
                    }
                    8..48 => {
                        let _ = state.ports.cluster_access.owner(nil).await;
                    }
                    48..56 => {
                        let _ = state.ports.cluster_access.account_standing(nil).await;
                    }
                    _ => {
                        let _ = state.ports.favorites.list(nil).await;
                    }
                }
            }));
        }
        let released = Instant::now() + Duration::from_millis(1900);
        let mut released_already = false;
        while !jobs.iter().all(|job| job.is_finished()) {
            let n = server_side().await;
            peak = peak.max(n);
            if n > ceiling {
                over += 1;
            }
            if !released_already && Instant::now() >= released {
                lock.batch_execute("ROLLBACK").await.expect("release");
                released_already = true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if !released_already {
            lock.batch_execute("ROLLBACK").await.expect("release");
        }
        for job in jobs {
            job.await.expect("a job");
        }
    }
    let after = server_side().await;
    eprintln!(
        "qa pg2c1b accounting: in-tree pool {in_tree}, directory {directory}, favourites {favorites}: ceiling {ceiling}; on the server after the start {at_start}, peak {peak} after {rounds} round(s) of the crowd, samples above the ceiling {over}, after it {after}"
    );
    assert_eq!(
        over, 0,
        "the replica held more than {ceiling} connections at {over} samples (peak {peak})"
    );
    assert_eq!(
        peak, ceiling,
        "the crowd did not fill the three pools to their sizes in {rounds} rounds: the measurement proved nothing"
    );
    assert!(after <= ceiling, "{after} connections after the crowd");
}

/// The gate of the routes that still hold an in-tree connection (`require_server_cluster_admin_db`: 11 call sites) reads the server's
/// cluster on the directory pool: when that read FAILS (a lock on the `servers` table, here) the answer is the failure of the request,
/// the pool's 503 with `Retry-After`, not the 404 "server not found" of a server that is not there (found by the plant `q22` of the
/// PG2c-1b QA, which no test of the tip killed: a failed read mapped to "no such server" for a cluster Admin).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_failed_server_read_of_the_admin_gate_is_a_503_never_a_404() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let _repositories = rewire_production(&mut built, 10, Duration::from_secs(5));
    let base = "/api/clusters/{cluster_id}/servers/{server_id}";
    let routes = [
        ("PUT", format!("{base}/pause")),
        ("GET", format!("{base}/license-assignments")),
        ("GET", format!("{base}/license-log")),
    ];
    // warm: the sign-in of the caller, and the healthy answers (a cluster Admin is let through the gate)
    for (method, path) in &routes {
        let body = (*method == "PUT").then_some(r#"{"platformPaused":false}"#);
        let healthy = call(&built, Some(Who::ClusterAdmin), method, path, body).await;
        assert_ne!(
            healthy.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path} while healthy: {}",
            healthy.text()
        );
        assert_ne!(
            healthy.status,
            StatusCode::NOT_FOUND,
            "{method} {path} while healthy: {}",
            healthy.text()
        );
    }
    let lock = holder(&built, "servers IN ACCESS EXCLUSIVE MODE").await;
    let mut seen = Vec::new();
    for (method, path) in &routes {
        let body = (*method == "PUT").then_some(r#"{"platformPaused":false}"#);
        let asked = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(20),
            call(&built, Some(Who::ClusterAdmin), method, path, body),
        )
        .await;
        let took = asked.elapsed();
        match response {
            Err(_) => seen.push(format!("{method} {path}: no answer in 20 s")),
            Ok(response) => {
                if response.status != StatusCode::SERVICE_UNAVAILABLE
                    || response.header("retry-after") != Some("5")
                {
                    seen.push(format!(
                        "{method} {path}: {} {} after {took:?}",
                        response.status,
                        response.text()
                    ));
                }
            }
        }
    }
    lock.batch_execute("ROLLBACK").await.expect("release");
    assert!(
        seen.is_empty(),
        "a failed server read of the admin gate must be the pool's 503 with Retry-After: 5:\n{}",
        seen.join("\n")
    );
}
