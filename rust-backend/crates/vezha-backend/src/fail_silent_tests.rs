//! The fail-silent paths of the auth family (VEZHA-214), in the plain tier (a fake database, no
//! server, every `cargo test`):
//!
//! * the terminal audit rows (open, close, typed command) used to be written only
//!   `if let Ok(db) = pool.get().await`: a pool that could not connect dropped them without a
//!   trace, and a failed insert only warned. Both are now COUNTED and logged at ERROR, never
//!   fail the session, and never carry the row's content (the typed command line);
//! * `require_total_license` turned a failed level lookup into "Free" and answered a 403 that
//!   says the license is missing: it answers a 503 now;
//! * `/metrics` keeps serving the last gauges on a database error and says so (`vezha_db_up`);
//! * the static scrape token is compared in constant time.
//!
//! The database tier (the same paths against the real Postgres through the fault endpoint, and
//! the `/metrics` route) is in `auth_db_outage_tests`.

use super::auth_db_outage_tests::capture_warnings;
use super::db_fault_harness::FaultyPostgres;
use super::http_harness::TestApp;
use super::*;

/// A line of a typed command that must never reach a log: it stands for a secret typed at a
/// prompt (the terminal audit stores whatever is typed, see VEZHA-138).
const SECRET: &str = "hunter2-typed-at-a-sudo-prompt";

fn failures() -> u64 {
    metrics::audit_write_failures().get()
}

async fn wait_until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.all_connections_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection did not close");
}

async fn cut_pool(fake: &FaultyPostgres) -> PgPool {
    let pool = PgPool::new(fake.url(), "fail-silent-test").await.unwrap();
    fake.cut();
    wait_until_closed(&pool).await;
    assert!(
        pool.get().await.is_err(),
        "premise: the pool cannot get a client"
    );
    pool
}

/// The audit port over a pool of the Postgres adapter that dials `fake` (VEZHA-29 S-RAW-13: the rows go through the port now; the
/// fault stays the fake database's).
fn connected_port(fake: &FaultyPostgres) -> Arc<dyn vezha_application::AuditLog> {
    let mut config =
        vezha_adapter_postgres::PgConfig::new(fake.url(), 1).expect("a usable connection string");
    config.acquire_timeout = StdDuration::from_secs(3);
    config.connect_timeout = StdDuration::from_secs(3);
    config.reconnect_backoff = StdDuration::ZERO;
    Arc::new(vezha_adapter_postgres::PgAuditLog::new(
        vezha_adapter_postgres::PgPool::build(&config).expect("a lazy pool"),
    ))
}

/// The same port when the database no longer takes connections: the premise is asserted (the port itself refuses a write).
async fn refused_port(fake: &FaultyPostgres) -> Arc<dyn vezha_application::AuditLog> {
    fake.refuse_new_connections();
    let port = connected_port(fake);
    let probe = vezha_application::AuditEntry {
        cluster_id: Uuid::new_v4(),
        actor_id: Uuid::new_v4(),
        action: "Probe".to_string(),
        resource_type: "Server".to_string(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    };
    assert!(
        port.append(&probe).await.is_err(),
        "premise: the port cannot get a connection"
    );
    port
}

/// The terminal rows used to vanish when the pool had no connection. Now each is counted and
/// logged at ERROR with the action, the cause and the running total, and the caller just
/// returns (the session goes on); the metadata (the typed line) is nowhere in the log.
#[tokio::test]
async fn a_terminal_row_that_cannot_get_a_connection_is_counted_and_logged_without_content() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = refused_port(&fake).await;
    let (log, _guard) = capture_warnings();
    let before = failures();
    for action in ["TerminalOpen", "TerminalCommand", "TerminalClose"] {
        let metadata = serde_json::json!({"command": SECRET, "user_email": "op@vezha.test"});
        write_audit_log_on_pool(
            &*pool,
            Uuid::new_v4(),
            Uuid::new_v4(),
            action,
            "Server",
            Some(Uuid::new_v4()),
            Some(&metadata.to_string()),
            Some("192.0.2.1"),
        )
        .await;
    }
    assert!(
        failures() >= before + 3,
        "each of the three rows was counted ({before} -> {})",
        failures()
    );
    let log = log.text();
    for action in ["TerminalOpen", "TerminalCommand", "TerminalClose"] {
        assert!(
            log.lines().any(|line| line.contains("ERROR")
                && line.contains(action)
                && line.contains("audit row NOT written")
                && line.contains("no database connection")
                && line.contains("0x00090001")
                && line.contains("failures_total=")),
            "{action} is logged at ERROR with its cause and the count: {log}"
        );
    }
    assert!(
        !log.contains(SECRET) && !log.contains("op@vezha.test") && !log.contains("192.0.2.1"),
        "no content of the row in the log: {log}"
    );
}

/// A connected pool whose INSERT fails: counted and logged at ERROR as well, no content, nothing raised.
/// (VEZHA-29 S-RAW-13: the failing statement is the port's own failing statement, a store with a planted failure of the insert, the
/// double of the application crate: the adapter's connections run setup statements, so the fake database that answers every query with an
/// error cannot be CONNECTED through it any more, which is the test above; the real database's failing insert, a planted trigger, is the
/// database tier's, `http_characterization_streaming_tests`.)
#[tokio::test]
async fn a_terminal_row_whose_insert_fails_is_counted_and_logged_without_content() {
    use vezha_application::testing::{AuditFixture, InMemoryAuditLog, ManualClock};
    let store = Arc::new(InMemoryAuditLog::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))));
    store.set_inserts_fail(true).await;
    let pool: Arc<dyn vezha_application::AuditLog> = store;
    let (log, _guard) = capture_warnings();
    let before = failures();
    let metadata = serde_json::json!({"command": SECRET}).to_string();
    write_audit_log_on_pool(
        &*pool,
        Uuid::new_v4(),
        Uuid::new_v4(),
        "TerminalCommand",
        "Server",
        Some(Uuid::new_v4()),
        Some(&metadata),
        None,
    )
    .await;
    assert!(failures() > before, "the failed insert is counted");
    let log = log.text();
    assert!(
        log.lines().any(|line| line.contains("ERROR")
            && line.contains("TerminalCommand")
            && line.contains("insert failed")
            && line.contains("failures_total=")),
        "{log}"
    );
    assert!(!log.contains(SECRET), "no content in the log: {log}");
}

/// The typed-command writer is a spawned task: with a pool that cannot connect it counts and
/// logs, the terminal's state is untouched and keeps taking lines (the session is not failed).
#[tokio::test]
async fn a_typed_line_that_cannot_be_audited_does_not_touch_the_session() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = refused_port(&fake).await;
    let (log, _guard) = capture_warnings();
    let before = failures();
    let mut audit = TerminalAuditCtx {
        pool: Some(pool),
        cluster_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        server_id: Uuid::new_v4(),
        ip: None,
        user_email: "op@vezha.test".to_string(),
        cmd_buf: String::new(),
        cmd_over: Default::default(),
        in_escape: false,
        writer: None,
        input: Default::default(),
    };
    // two separate frames and a two-line block in a third: every row is counted by the session's
    // writer task (VEZHA-156: one task per session; it counts each row, it never skips a batch)
    for _ in 0..2 {
        audit.feed(format!("echo {SECRET}\r").as_bytes());
    }
    audit.feed(format!("echo {SECRET}\recho {SECRET}\r").as_bytes());
    // the end of the session waits for the queue, so the counts are in when it returns
    audit.finish().await;
    assert!(
        failures() >= before + 4,
        "every one of the four lines was counted ({before} -> {})",
        failures()
    );
    // the counter is process-wide (other tests move it); the log of THIS test (a current-thread
    // runtime: the writer task logs on this thread) holds exactly one ERROR line per row
    let logged = log
        .text()
        .lines()
        .filter(|line| {
            line.contains("ERROR")
                && line.contains("TerminalCommand")
                && line.contains("audit row NOT written")
        })
        .count();
    assert_eq!(logged, 4, "one logged failure per row: {}", log.text());
    assert!(audit.cmd_buf.is_empty(), "the terminal's buffer is its own");
    audit.feed(b"ls");
    assert_eq!(audit.cmd_buf.trim(), "ls", "the session keeps taking lines");
    assert!(!log.text().contains(SECRET), "no content in the log");
}

/// A database that takes the INSERT of a command row and never answers it (VEZHA-156): the end of
/// the session must not wait for ever for the writer task (the handler would hang, and the
/// TerminalClose row after it would never be written). `finish_within` stops the writer at its
/// bound, counts the loss and logs it (without content); the lines typed after the stall are
/// not an unbounded memory sink either, because the queue ends with the session.
#[tokio::test]
async fn the_end_of_a_session_does_not_wait_for_ever_for_a_stalled_audit_writer() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = connected_port(&fake);
    let (log, _guard) = capture_warnings();
    let before = failures();
    let mut audit = TerminalAuditCtx {
        pool: Some(pool),
        cluster_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        server_id: Uuid::new_v4(),
        ip: None,
        user_email: "op@vezha.test".to_string(),
        cmd_buf: String::new(),
        cmd_over: Default::default(),
        in_escape: false,
        writer: None,
        input: Default::default(),
    };
    audit.feed(format!("echo {SECRET}\rpwd\r").as_bytes());
    let started = Instant::now();
    audit.finish_within(StdDuration::from_millis(300)).await;
    assert!(
        started.elapsed() < StdDuration::from_secs(10),
        "the drain is bounded, it took {:?}",
        started.elapsed()
    );
    assert!(failures() > before, "the dropped queue is counted");
    let log = log.text();
    assert!(
        log.lines().any(|line| line.contains("ERROR")
            && line.contains("TerminalCommand")
            && line.contains("audit row NOT written")
            && line.contains("not written in time")),
        "{log}"
    );
    assert!(!log.contains(SECRET), "no content in the log: {log}");
    assert!(audit.writer.is_none(), "the writer is gone");
}

/// The three terminal rows and the server-write rows all go through the counting helper; a
/// source check, because nothing in a run would notice one of them going back to
/// `if let Ok(db) = pool.get()`.
#[test]
fn every_terminal_audit_site_uses_the_counting_helper() {
    let main = crate::source_corpus::MAIN.replace("\r\n", "\n");
    for action in [
        "\"TerminalOpen\"",
        "\"TerminalClose\"",
        "\"TerminalCommand\"",
    ] {
        let at = main
            .find(&format!("{action},\n"))
            .unwrap_or_else(|| panic!("{action} is written somewhere"));
        let before = &main[at.saturating_sub(260)..at];
        assert!(
            before.contains("write_audit_log_on_pool("),
            "{action} must be written through write_audit_log_on_pool: {before}"
        );
    }
    assert!(
        !main.contains("if let Ok(db) = pool.get().await {\n                write_audit_log("),
        "no `if let Ok(db) = pool.get()` around write_audit_log any more"
    );
}

// ---------------------------------------------------------------------------
// require_total_license
// ---------------------------------------------------------------------------

fn state_with(pool: PgPool, base: &AppState) -> AppState {
    let mut state = base.clone();
    state.business_db = pool;
    state
}

/// A license level that cannot be READ is not Free: a pool that cannot connect and a lookup that
/// fails both answer the 503 of the outage contract (the first with the pool's code, the second
/// with the license code), never the 403 `0x000D0032` that tells a licensed user the license is
/// missing. The body says nothing of the database.
#[tokio::test]
async fn a_license_level_that_cannot_be_read_answers_503_not_free() {
    use vezha_application::{ClusterAccess, ClusterOwner, Ports, RepoError};
    // VEZHA-35 PG2c-2: the gate reads the licence through the access port (the directory pool), not the in-tree pool this test used to
    // put a faulty server behind; the failing lookup is now the port's failing statement (the same `Internal` class a statement that
    // the server refuses is), and the pool that cannot connect is the unconnected app's own repositories. What it pins is unchanged.
    struct FailingLicences;
    #[tonic::async_trait]
    impl ClusterAccess for FailingLicences {
        async fn owner(&self, _c: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
        async fn member_role(&self, _c: Uuid, _u: Uuid) -> Result<Option<String>, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
        async fn holds_grant(&self, _c: Uuid, _u: Uuid) -> Result<bool, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
        async fn server_cluster(&self, _s: Uuid) -> Result<Option<Uuid>, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
        async fn server_paused(&self, _s: Uuid) -> Result<Option<bool>, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
        async fn server_licences(
            &self,
            _s: Uuid,
        ) -> Result<Option<vezha_domain::policy::LicenceFacts>, RepoError> {
            Err(RepoError::Internal("sqlstate XX000".into()))
        }
        async fn licence_of_server_owner(
            &self,
            _s: Uuid,
            _l: Uuid,
        ) -> Result<Option<bool>, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
        async fn account_standing(
            &self,
            _u: Uuid,
        ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
            Err(RepoError::Internal("not read by this gate".into()))
        }
    }
    let app = TestApp::unconnected().await;
    let server = Uuid::new_v4();

    let mut failing = (*app.state).clone();
    failing.ports = Arc::new(Ports {
        cluster_access: Arc::new(FailingLicences),
        ..(*failing.ports).clone()
    });
    let state = failing;
    let err = require_total_license(&state, server)
        .await
        .expect_err("a failing lookup must not pass, nor be Free");
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.code, 0x000D_0047);
    assert_eq!(err.message, "license level temporarily unavailable");
    assert_ne!(
        err.code, 0x000D_0032,
        "not the Free / missing-license answer"
    );
    let response = err.into_response();
    assert_eq!(
        response.headers().get("retry-after").map(|v| v.as_bytes()),
        Some(&b"5"[..])
    );

    // no connection: the repositories of the unconnected app could not be dialled, which is the pool's own refusal
    let err = require_total_license(&app.state, server)
        .await
        .expect_err("no connection");
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.code, 0x0009_0001);
}

// ---------------------------------------------------------------------------
// the static scrape token
// ---------------------------------------------------------------------------

/// The comparison of the static `PROMETHEUS_BEARER_TOKEN`: equal passes; an empty configured
/// token matches nothing (not even an empty presented one); a token that differs in the first
/// byte, the last byte, or length does not. (`constant_time_eq` itself is tested in
/// `enrolment_otp_tests`; that `require_prometheus_auth` goes through this function is pinned
/// below.)
#[test]
fn the_static_scrape_token_is_compared_with_the_helper() {
    assert!(is_static_prometheus_token("s3cr3t-scrape", "s3cr3t-scrape"));
    assert!(
        !is_static_prometheus_token("", ""),
        "an empty token matches nothing"
    );
    assert!(!is_static_prometheus_token("", "anything"));
    assert!(!is_static_prometheus_token("s3cr3t-scrape", ""));
    assert!(
        !is_static_prometheus_token("s3cr3t-scrape", "s3cr3t-scrapE"),
        "last byte"
    );
    assert!(
        !is_static_prometheus_token("s3cr3t-scrape", "x3cr3t-scrape"),
        "first byte"
    );
    assert!(
        !is_static_prometheus_token("s3cr3t-scrape", "s3cr3t-scrap"),
        "shorter"
    );
    assert!(
        !is_static_prometheus_token("s3cr3t-scrape", "s3cr3t-scrape!"),
        "longer"
    );
}

/// The route's auth goes through that function, and the helper it uses is `constant_time_eq`:
/// the plain `==` on the token is gone. A source check (a timing difference could not be
/// observed on a loopback test, as for the enrolment code).
#[test]
fn the_scrape_auth_does_not_compare_the_token_with_a_plain_equals() {
    let main = crate::source_corpus::MAIN.replace("\r\n", "\n");
    let start = main
        .find("async fn require_prometheus_auth(")
        .expect("require_prometheus_auth exists");
    let end = start + main[start..].find("\n}\n").expect("end of the function");
    let body = &main[start..end];
    assert!(
        body.contains("is_static_prometheus_token(&static_token, token)"),
        "{body}"
    );
    assert!(
        !body.contains("token == static_token") && !body.contains("static_token =="),
        "no plain == on the token: {body}"
    );
    let helper_start = main
        .find("fn is_static_prometheus_token(")
        .expect("the helper exists");
    let helper = &main[helper_start..helper_start + 300];
    assert!(helper.contains("constant_time_eq("), "{helper}");
}

// ---------------------------------------------------------------------------
// /metrics staleness
// ---------------------------------------------------------------------------

/// A scrape that cannot read the database (the pool cannot connect, or the statement fails)
/// keeps the last gauges under their own names and says `vezha_db_up 0`; the first failure is
/// logged once and a second scrape of the same outage is not logged again.
#[tokio::test]
async fn a_scrape_that_cannot_read_the_database_serves_the_last_gauges_and_says_so() {
    for cut in [true, false] {
        let fake = FaultyPostgres::answering_every_query_with_an_error().await;
        let pool = if cut {
            cut_pool(&fake).await
        } else {
            PgPool::new(fake.url(), "metrics-test").await.unwrap()
        };
        let app = TestApp::unconnected().await;
        let state = state_with(pool, &app.state);
        // the values of an earlier, healthy scrape
        state.metrics.total_servers.set(7);
        state.metrics.total_clusters.set(3);
        state.metrics.total_users.set(11);
        assert!(
            state.metrics.encode().contains("vezha_db_up 1"),
            "no failure seen yet"
        );
        let (log, _guard) = capture_warnings();
        refresh_db_gauges(&state).await;
        refresh_db_gauges(&state).await;
        let body = state.metrics.encode();
        assert!(body.contains("vezha_db_up 0"), "cut={cut}: stale: {body}");
        for kept in [
            "vezha_total_servers 7",
            "vezha_total_clusters 3",
            "vezha_total_users 11",
            "vezha_connected_agents",
        ] {
            assert!(
                body.contains(kept),
                "cut={cut}: {kept} is still served: {body}"
            );
        }
        assert_eq!(
            log.text()
                .lines()
                .filter(|line| line.contains("WARN") && line.contains("vezha_db_up 0"))
                .count(),
            1,
            "cut={cut}: one warning for the outage, not one per scrape: {}",
            log.text()
        );
    }
}
