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
        if pool.client.read().await.is_closed() {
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
    Arc::new(GrpcRuntimeState::new(
        pool,
        app.state.agent_hub.clone(),
        None,
        None,
        None,
    ))
}

/// `db()` itself, and `ca()` which goes through it: the fixed text, nothing of the pool error.
#[tokio::test]
async fn db_answers_the_fixed_text_when_the_pool_cannot_connect() {
    let (_fake, pool) = dead_pool().await;
    let app = TestApp::in_memory().await;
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
    let app = TestApp::in_memory().await;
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

    // MintCert checks the bootstrap token before it touches the database, so it needs a token
    // that is valid: one this process issued (the server of the test shares the runtime).
    let token = enrollment
        .runtime()
        .issue_bootstrap_token(Uuid::new_v4())
        .await;
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token,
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
    let app = TestApp::in_memory().await;
    let mut state = (*app.state).clone();
    state.business_db = Some(pool);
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
    let app = TestApp::in_memory().await;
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
    assert!(
        line.contains("database temporarily unavailable"),
        "the error itself (the pool's, which logs its own cause as well): {line}"
    );
}

/// A sibling site: a live connection whose statements fail. `db_status` already answers a fixed
/// text and logs the database error; this pins both (the text also feeds `is_transient_closed`,
/// which decides the one retry of the join).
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
        is_transient_closed(&status),
        "the join retries on this text"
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

    // and over the real server: the retry ends in the same fixed text
    let app = TestApp::in_memory().await;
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

// ---------------------------------------------------------------------------
// source pins
// ---------------------------------------------------------------------------

const GRPC_MODES_SOURCE: &str = include_str!("../grpc_modes.rs");

/// The production part of `grpc_modes.rs` (what precedes its first test module), without the
/// comment lines.
fn production_source() -> String {
    let end = GRPC_MODES_SOURCE
        .find("#[cfg(test)]\nmod ip_resolution_tests {")
        .expect("the test module marker exists");
    GRPC_MODES_SOURCE[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The constructors of `tonic::Status` that build an error answer.
const STATUS_CONSTRUCTORS: &[&str] = &[
    "new",
    "cancelled",
    "unknown",
    "invalid_argument",
    "deadline_exceeded",
    "not_found",
    "already_exists",
    "permission_denied",
    "resource_exhausted",
    "failed_precondition",
    "aborted",
    "out_of_range",
    "unimplemented",
    "internal",
    "unavailable",
    "data_loss",
    "unauthenticated",
];

/// The text between the parenthesis that opens `s` (`s` starts with it) and its mate; string
/// literals are skipped, so a parenthesis inside a message does not count.
fn balanced(s: &str) -> Option<&str> {
    let mut depth = 0_usize;
    let mut in_literal = false;
    let mut escaped = false;
    for (at, c) in s.char_indices() {
        if in_literal {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_literal = false;
            }
            continue;
        }
        match c {
            '"' => in_literal = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[1..at]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Every `Status::<constructor>(..)` in `source` whose argument is anything but one plain string
/// literal: a `format!` that interpolates something, an error turned into text, a variable. The
/// argument text is returned.
fn dynamic_status_arguments(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("Status::") {
        let after = &rest[at + "Status::".len()..];
        let name_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let (name, tail) = after.split_at(name_len);
        rest = tail;
        if !STATUS_CONSTRUCTORS.contains(&name) || !tail.starts_with('(') {
            continue;
        }
        let Some(arguments) = balanced(tail) else {
            continue;
        };
        let arguments = arguments.trim().trim_end_matches(',').trim();
        let plain_literal = arguments.starts_with('"')
            && arguments.ends_with('"')
            && !arguments[1..arguments.len() - 1].contains(['"', '{']);
        // `Status::new(Code::X, "literal")` carries the code first
        let plain_with_code = name == "new"
            && arguments
                .split_once(',')
                .is_some_and(|(_, text)| text.trim().starts_with('"') && !text.contains('{'));
        if !plain_literal && !plain_with_code {
            found.push(arguments.to_string());
        }
    }
    found
}

/// Answers whose text is built from a value on purpose, and why that is safe or not this ticket's:
/// * `0x000C000C` (`parse_uuid`): interpolates the NAME of a request field, a constant of the code,
///   never a value of the request or an error;
/// * `0x000C0007` (`read_first_message`): the decode error of the first message, a nested `Debug`
///   of the tonic status. It is VEZHA-176's (error leaks in the hello path), not fixed here; delete
///   this entry when that ticket lands.
const ALLOWED_DYNAMIC: &[&str] = &["0x000C000C", "0x000C0007"];

#[test]
fn no_status_of_the_grpc_paths_carries_an_error_or_a_value() {
    let source = production_source();
    let offending: Vec<String> = dynamic_status_arguments(&source)
        .into_iter()
        .filter(|argument| !ALLOWED_DYNAMIC.iter().any(|code| argument.contains(code)))
        .collect();
    assert!(
        offending.is_empty(),
        "an answer to an unauthenticated or agent caller must be a fixed text; log the error \
         instead (db_status is the pattern): {offending:#?}"
    );
    // the scan must see the places it is about (a regex that matches nothing passes everything)
    let all = dynamic_status_arguments(&source);
    assert!(
        all.iter().any(|argument| argument.contains("0x000C000C")),
        "the scan finds parse_uuid: {all:#?}"
    );
}

/// The scan itself, against text that does and does not need to be caught.
#[test]
fn the_scan_catches_what_it_is_for() {
    let bad = [
        r#"Status::internal(format!("[0x000C0001] database unavailable: {e:?}"))"#,
        r#"Status::internal(format!("x {e}"))"#,
        r#"Status::unavailable(format!("x {}", err))"#,
        r#"Status::internal(e.to_string())"#,
        r#"Status::failed_precondition(message)"#,
        r#"Status::new(Code::Internal, format!("x {e}"))"#,
        // a parenthesis inside the literal must not end the scan early
        r#"Status::unknown(format!("(x {e:?})"))"#,
    ];
    for text in bad {
        assert_eq!(
            dynamic_status_arguments(text).len(),
            1,
            "must be caught: {text}"
        );
    }
    let good = [
        r#"Status::internal("[0x000C0001] database unavailable")"#,
        r#"Status::not_found("[0x000C0002] Invalid or expired OTP")"#,
        r#"Status::new(Code::Internal, "fixed")"#,
        "Status::internal(\n    \"[0x000C000B] two (lines)\",\n)",
        "fn db_status(err: tokio_postgres::Error) -> Status {",
    ];
    for text in good {
        assert!(
            dynamic_status_arguments(text).is_empty(),
            "must pass: {text}"
        );
    }
}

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
        body.contains("Status::internal(\"[0x000C0001] database unavailable\")"),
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
