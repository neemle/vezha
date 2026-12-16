//! What the unauthenticated gRPC paths answer when the business database cannot be reached
//! (VEZHA-182).
//!
//! `GrpcRuntimeState::db()` is the first thing every Enrollment method (`JoinWithOtp`,
//! `ReconnectWithOtp`, `MintCert`) and the AgentControl handshake do with the database. It used to
//! put the `Debug` text of the pool's error into the gRPC status (`ApiError { status: 500, code:
//! 589825, message: ".." }`): the shape of an internal type, an internal error code and the inner
//! message, to a caller that has not authenticated. The answer is now the fixed text
//! `[0x000C0001] database unavailable` (the code and the meaning are kept, the gRPC code stays
//! `Internal`) and the error goes to the server log.
//!
//! This module is a child of `grpc_modes` so that it can reach `db()`, `ca()` and the bootstrap
//! token without widening any production visibility. The plain tier runs all of it: a pool whose
//! connection is dead and whose reconnect is refused (`FaultyPostgres::cut`, the VEZHA-96 harness)
//! stands for a database that is down, and the REAL Enrollment and ingress servers answer over
//! loopback.

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use crate::fake_agent::{Enrollment, Ingress, default_hello, hello_message};
use crate::http_harness::TestApp;
use tracing::Instrument;

/// The only text the caller may see when the pool cannot hand out a connection.
const FIXED: &str = "[0x000C0001] database unavailable";

/// Fragments of an internal error; none may reach the caller.
const FORBIDDEN: &[&str] = &[
    "ApiError",
    "status:",
    "StatusCode",
    "code:",
    "589825",
    "message:",
    "temporarily",
    "reconnect",
    "host",
    "port",
    "tokio_postgres",
    "Connection refused",
    "Error {",
    "127.0.0.1",
    "{",
    "}",
];

fn assert_fixed(status: &Status, what: &str) {
    assert_eq!(status.code(), Code::Internal, "{what}: the gRPC code");
    assert_eq!(status.message(), FIXED, "{what}: the text, exactly");
    for needle in FORBIDDEN {
        assert!(
            !status.message().contains(needle),
            "{what}: `{needle}` leaked into {:?}",
            status.message()
        );
    }
    assert!(
        !is_transient_closed(status),
        "{what}: a database that is down is not the transient `Closed` the join retries once"
    );
}

/// A pool whose connection is dead and whose reconnect is refused: what the code sees when the
/// database is down. The endpoint must be kept alive (it is dropped with the returned value).
async fn dead_pool() -> (FaultyPostgres, PgPool) {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha182").await.unwrap();
    fake.cut();
    for _ in 0..500 {
        if pool.all_connections_closed() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert!(
        pool.get().await.is_err(),
        "premise: the pool cannot hand out a client"
    );
    (fake, pool)
}

fn runtime_over(app: &TestApp, pool: PgPool) -> Arc<GrpcRuntimeState> {
    let runtime = crate::bootstrap::config::open_agent_runtime(&pool.conn_str, 4)
        .expect("the agent runtime over the pool's database");
    Arc::new(
        GrpcRuntimeState::new(
            pool,
            app.state.agent_hub.clone(),
            None,
            crate::redis_stub::disabled_cache(),
            None,
        )
        // (VEZHA-29 S-RAW-7: the CA is the agent runtime's, the one of the app under test)
        .with_agent_runtime(runtime),
    )
}

/// `db()` itself, and `ca()` which goes through it: the fixed text, nothing of the pool error.
#[tokio::test]
async fn db_answers_the_fixed_text_when_the_pool_cannot_connect() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let runtime = runtime_over(&app, pool);

    let Err(status) = runtime.db().await else {
        panic!("a pool that cannot connect must not hand out a client");
    };
    assert_fixed(&status, "db()");

    let Err(status) = runtime.ca().await else {
        panic!("the CA needs the database");
    };
    assert_fixed(&status, "ca()");
}

/// The three Enrollment methods over the REAL server, as an unauthenticated agent calls them. A
/// valid-looking request reaches the database on every one of them; every answer is the fixed text.
#[tokio::test]
async fn every_enrollment_method_answers_the_fixed_text_when_the_database_is_down() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let enrollment = Enrollment::start_with_pool(&app.state, pool).await;
    let client = enrollment.client().await;

    let status = client
        .join_with_otp(grpc::JoinWithOtpRequest {
            otp: "123456".to_string(),
            cluster_id: Uuid::new_v4().to_string(),
            hostname: "joiner-01".to_string(),
            os: "linux".to_string(),
            os_version: "6.1".to_string(),
            arch: "x86_64".to_string(),
        })
        .await
        .expect_err("JoinWithOtp needs the database");
    assert_fixed(&status, "JoinWithOtp");

    let status = client
        .reconnect_with_otp(grpc::ReconnectWithOtpRequest {
            server_id: Uuid::new_v4().to_string(),
            reconnect_otp: "123456".to_string(),
        })
        .await
        .expect_err("ReconnectWithOtp needs the database");
    assert_fixed(&status, "ReconnectWithOtp");

    // MintCert takes the bootstrap token with its first statement (VEZHA-168), so it needs a token
    // of the form the issue makes; the database is down, so none can be issued, and the take is
    // the first thing that fails.
    let token = unissued_bootstrap_token();
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token,
            ..Default::default()
        })
        .await
        .expect_err("MintCert needs the database");
    assert_fixed(&status, "MintCert");
}

/// The AgentControl handshake over the REAL ingress server: the first thing it does with a valid
/// Hello is the admission lookup.
#[tokio::test]
async fn the_agent_handshake_answers_the_fixed_text_when_the_database_is_down() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let mut state = (*app.state).clone();
    state.business_db = pool;
    let ingress = Ingress::start(&state).await;

    let hello = hello_message(default_hello(Uuid::new_v4()));
    let status = match ingress.open_stream(Some(hello), &[]).await {
        Ok(_) => panic!("the handshake needs the database"),
        Err(status) => status,
    };
    assert_fixed(&status, "AgentStream");
}

/// The failure must not become invisible: the answer is fixed, so the error is what the operator
/// has. A span with a marker of its own tells this test's line from any other test's (the logger
/// is process-wide, see `enrolment_otp_tests::capture_warnings`).
#[tokio::test]
async fn the_failure_is_logged_on_the_server() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::unconnected().await;
    let runtime = runtime_over(&app, pool);
    let marker = Uuid::new_v4();

    let answer = async { runtime.db().await.err() }
        .instrument(tracing::error_span!("vezha182_probe", %marker))
        .await
        .expect("db() fails");
    assert_fixed(&answer, "db()");

    let mine: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&marker.to_string()))
        .map(str::to_string)
        .collect();
    // the pool logs its own cause (`database reconnect failed`) in the same span; `db()` adds
    // the line this ticket is about, once
    assert!(
        mine.iter()
            .any(|line| line.contains("database reconnect failed")),
        "the pool's own line: {mine:?}"
    );
    let ours: Vec<&String> = mine
        .iter()
        .filter(|line| line.contains("business database unavailable"))
        .collect();
    assert_eq!(ours.len(), 1, "exactly one line from db(): {mine:?}");
    let line = ours[0];
    assert!(line.contains("ERROR"), "an operator-visible level: {line}");
    // the line is the message and the pool's error, nothing else: no other field (a connection
    // string, a host) can be added to it unnoticed (QA of VEZHA-182)
    assert!(
        line.ends_with(
            "grpc: business database unavailable err=ApiError { status: 503, code: 589825, \
             message: \"database temporarily unavailable\" }"
        ),
        "the error itself (the pool's, which logs its own cause as well), and nothing else: {line}"
    );
}

/// The operator's side of the same outage (TL review of VEZHA-182): the pool's own line used to
/// carry only the top-level context (`failed to connect to reconnect database`), so the cause (a
/// refused connection, a refused password) was never in the log. It is now the whole chain
/// (`{e:#}`). The chain of a connect error holds the driver's and the server's messages and never
/// the connection string, so a connection string WITH a password (both accepted spellings) is the
/// subject here: the cause must be in the line, the password and the string must not.
#[tokio::test]
async fn the_reconnect_failure_logs_the_cause_and_never_the_connection_string() {
    const PASSWORD: &str = "S3cr3tPw_TL182";
    let log = crate::enrolment_otp_tests::capture_warnings();
    let (_fake, dead) = dead_pool().await;
    // a port nobody listens on: bound, then released
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let strings = [
        format!("postgres://vezha_tl182:{PASSWORD}@127.0.0.1:{port}/tl182db"),
        format!(
            "Host=127.0.0.1;Port={port};Database=tl182db;Username=vezha_tl182;Password={PASSWORD}"
        ),
    ];
    for conn_str in strings {
        let pool = dead.with_connection_string(conn_str.clone());
        let marker = Uuid::new_v4();
        let error = async {
            let Err(error) = pool.get().await else {
                panic!("the reconnect is refused");
            };
            pool.force_reconnect().await;
            error
        }
        .instrument(tracing::error_span!("vezha182_probe", %marker))
        .await;
        // what the caller gets from the pool is unchanged (the fixed `ApiError` this module pins)
        assert!(
            format!("{error:?}").contains("database temporarily unavailable"),
            "{error:?}"
        );
        let mine: Vec<String> = log
            .text()
            .lines()
            .filter(|line| line.contains(&marker.to_string()))
            .map(str::to_string)
            .collect();
        for (message, level) in [
            ("database reconnect failed", "ERROR"),
            ("database force-reconnect failed", "WARN"),
        ] {
            let line = mine
                .iter()
                .find(|line| line.contains(message))
                .unwrap_or_else(|| panic!("`{message}` is logged: {mine:?}"));
            assert!(line.contains(level), "{message} at {level}: {line}");
            assert!(
                line.contains("failed to connect to reconnect database")
                    || line.contains("failed to connect to force-reconnect database"),
                "the context: {line}"
            );
            assert!(
                line.contains("error connecting to server"),
                "the cause (the driver's connect error) is in the chain: {line}"
            );
        }
        for line in &mine {
            assert!(
                !line.contains(PASSWORD),
                "the password is in the log: {line}"
            );
            assert!(
                !line.contains(&conn_str) && !line.contains("postgres://"),
                "the connection string is in the log: {line}"
            );
        }
    }
}

/// A sibling site: a live connection whose statements fail. `db_status` already answers a fixed
/// text and logs the database error; this pins both. A failing statement is not a lost connection,
/// so it is never retried (VEZHA-231; the retry decision no longer reads the text).
#[tokio::test]
async fn a_failing_statement_answers_a_fixed_text_and_logs_the_database_error() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha182-live").await.unwrap();
    let marker = Uuid::new_v4();
    let status = async {
        let err = pool
            .get()
            .await
            .unwrap()
            .query_opt("SELECT 1", &[])
            .await
            .expect_err("every statement fails");
        db_status(err)
    }
    .instrument(tracing::error_span!("vezha182_probe", %marker))
    .await;
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(status.message(), "[0x000C000D] database operation failed");
    assert!(
        !is_transient_closed(&status),
        "a failing statement is not a closed connection: the join does not retry it"
    );
    assert!(!status.message().contains("fault-endpoint-secret"));
    let mine: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&marker.to_string()))
        .map(str::to_string)
        .collect();
    assert!(
        mine.len() == 1 && mine[0].contains("fault-endpoint-secret"),
        "the database error is in the log, once: {mine:?}"
    );

    // and over the real server: the same fixed text
    let app = TestApp::unconnected().await;
    let enrollment = Enrollment::start_with_pool(&app.state, pool).await;
    let status = enrollment
        .client()
        .await
        .join_with_otp(grpc::JoinWithOtpRequest {
            otp: "123456".to_string(),
            cluster_id: Uuid::new_v4().to_string(),
            ..Default::default()
        })
        .await
        .expect_err("the statement fails");
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(status.message(), "[0x000C000D] database operation failed");
}

/// VEZHA-239 (the email-logging family, residual of its QA): the log of a failed statement never
/// carries the DETAIL of the database's error. A unique violation on an email column sends
/// `Key (email)=(person@x) already exists` as its detail; the fake server answers with a message,
/// a SQLSTATE, a constraint name and also the failing row, a hint and a context. `db_status`
/// (gRPC) and `db_error` (HTTP) log the severity, message, SQLSTATE and constraint name, on one
/// line, and nothing else of the error; the answers stay the fixed texts. The `Debug` form of the
/// same error (what both used to log with `?err`) carries all of them.
#[tokio::test]
async fn a_failed_statement_is_logged_without_the_detail_of_the_database_error() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha239-tl").await.unwrap();
    let marker = Uuid::new_v4();
    let (status, api) = async {
        let guard = pool.get().await.unwrap();
        let client: &tokio_postgres::Client = &guard;
        let first = client
            .query_opt("SELECT 1", &[])
            .await
            .expect_err("every statement fails");
        let second = client
            .query_opt("SELECT 1", &[])
            .await
            .expect_err("every statement fails");
        let debug = format!("{first:?}");
        for part in [
            "fault-detail-secret-row",
            "fault-hint-secret",
            "fault-where-secret",
        ] {
            assert!(
                debug.contains(part),
                "premise: the Debug form carries {part}"
            );
        }
        (
            db_status(first),
            crate::db_error("failed to test the log of a database error", second),
        )
    }
    .instrument(tracing::error_span!("vezha239_tl_probe", %marker))
    .await;
    assert_eq!(status.message(), "[0x000C000D] database operation failed");
    assert_eq!(api.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(api.code, 0x00FF0002);
    assert_eq!(api.message, "failed to test the log of a database error");
    let mine: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&marker.to_string()))
        .map(str::to_string)
        .collect();
    assert_eq!(mine.len(), 2, "one line per failure: {mine:?}");
    for line in mine {
        for kept in [
            "fault-endpoint-secret",
            "SQLSTATE 57014",
            "constraint fault_check_name",
        ] {
            assert!(
                line.contains(kept),
                "the diagnostic `{kept}` is lost: {line}"
            );
        }
        for leaked in [
            "fault-detail-secret-row",
            "424242",
            "Failing row",
            "fault-hint-secret",
            "fault-where-secret",
        ] {
            assert!(!line.contains(leaked), "`{leaked}` reached the log: {line}");
        }
    }
}

/// The CA initialisation site (`[0x000C0010]`, behind `db()`): a live connection whose statements
/// fail. MintCert would fail earlier on this endpoint (the server lookup), so `ca()` is called
/// directly. The answer is its own fixed text; the database error stays in the log (QA of VEZHA-182:
/// the first version of these tests said no behaviour test can reach this site).
#[tokio::test]
async fn a_failing_ca_initialisation_answers_a_fixed_text_and_logs_the_error() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha182-ca").await.unwrap();
    let app = TestApp::unconnected().await;
    // (VEZHA-29 S-RAW-7: the CA is the agent runtime's; a live connection whose statements all fail is a runtime whose calls all fail with a
    // statement error: the adapter's own connect would not survive an endpoint that answers every statement with an error)
    let failing = Arc::new(vezha_application::testing::InMemoryAgentRuntime::new(
        Arc::new(vezha_application::testing::ManualClock::at_unix(
            1_798_761_600,
        )),
    ));
    failing.fail_with(Some(vezha_application::RepoError::Internal(
        "SQLSTATE 57014, constraint fault_check_name".to_string(),
    )));
    let runtime = Arc::new(
        (*runtime_over(&app, pool))
            .clone()
            .with_agent_runtime(failing),
    );
    let marker = Uuid::new_v4();

    let status = async { runtime.ca().await.err() }
        .instrument(tracing::error_span!("vezha182_probe", %marker))
        .await
        .expect("every statement fails, so the CA cannot be initialised");
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(status.message(), "[0x000C0010] CA initialisation failed");
    assert!(!status.message().contains("fault-endpoint-secret"));
    assert!(
        !is_transient_closed(&status),
        "the join does not retry on this text"
    );
    let mine: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&marker.to_string()))
        .map(str::to_string)
        .collect();
    assert!(
        mine.len() == 1
            && mine[0].contains("ERROR")
            && mine[0].contains("ensure_ca_credentials failed"),
        "the failure is logged once, at ERROR: {mine:?}"
    );
}

// ---------------------------------------------------------------------------
// source pins
// ---------------------------------------------------------------------------

/// The production code of the gRPC module tree (`grpc_modes.rs` and its production child modules, each up to its
/// first test module), without the comment lines. What the cut here used to stitch together by hand (the
/// code that precedes the first test module and whatever is added after the last one) is guarded by
/// `no_file_of_the_grpc_modes_tree_declares_a_test_module_above_production_code`: production code never
/// follows a test module.
fn production_source() -> String {
    crate::source_corpus::GRPC_MODES_PRODUCTION
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

// The source scan that stood here (a text scan of every `Status::<constructor>(..)` call of the
// production modules, with an allow-list) is gone (VEZHA-253): `clippy::disallowed_methods` in
// `rust-backend/clippy.toml` denies the constructors of `tonic::Status`, and the only call left,
// `crate::fixed_status::fixed(code, &'static str)`, takes a `&'static str`, so a text built from
// an error or a value does not compile. `parse_uuid`'s allowed call is a plain literal now.

/// `db()` itself: no interpolation, one fixed literal, and the error is logged where it is
/// handled.
#[test]
fn db_is_a_fixed_text_and_a_log_line() {
    let source = production_source();
    let start = source
        .find("async fn db(&self)")
        .expect("GrpcRuntimeState::db exists");
    let end = source[start..].find("\n    }\n").expect("db() ends") + start;
    let body = &source[start..end];
    assert!(
        body.contains("fixed(Code::Internal, \"[0x000C0001] database unavailable\")"),
        "the fixed text: {body}"
    );
    assert!(
        body.contains("error!("),
        "the error is logged where it is handled: {body}"
    );
    assert!(
        !body.contains("format!"),
        "nothing is interpolated into the answer: {body}"
    );
}
