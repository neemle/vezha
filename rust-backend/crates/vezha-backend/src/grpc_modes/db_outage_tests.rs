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
        let pool = PgPool {
            conn_str: conn_str.clone(),
            client: dead.client.clone(),
            health: dead.health.clone(),
        };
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
    let app = TestApp::in_memory().await;
    let runtime = runtime_over(&app, pool);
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

const GRPC_MODES_SOURCE: &str = include_str!("../grpc_modes.rs");

/// The production part of `grpc_modes.rs` (what precedes its first test module, and whatever is
/// added after the last one), without the comment lines.
fn production_source() -> String {
    let end = GRPC_MODES_SOURCE
        .find("#[cfg(test)]\nmod ip_resolution_tests {")
        .expect("the test module marker exists");
    let resume_marker = "#[cfg(test)]\nmod db_outage_tests;";
    let resume = GRPC_MODES_SOURCE
        .find(resume_marker)
        .expect("the declaration of this module exists")
        + resume_marker.len();
    assert!(
        resume > end,
        "this module is declared after the test module"
    );
    format!(
        "{}\n{}",
        &GRPC_MODES_SOURCE[..end],
        &GRPC_MODES_SOURCE[resume..]
    )
    .lines()
    .filter(|line| !line.trim_start().starts_with("//"))
    .collect::<Vec<_>>()
    .join("\n")
}

/// The constructors of `tonic::Status` that build an error answer (`from_error`, `with_details`
/// and the like take the text, or the whole error, of the caller too).
const STATUS_CONSTRUCTORS: &[&str] = &[
    "from_error",
    "with_details",
    "with_details_and_metadata",
    "with_metadata",
    "from_header_map",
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

/// The text between the parenthesis that opens `s` (`s` starts with it) and its mate; string and
/// character literals are skipped, so a parenthesis or a quote inside one does not count.
fn balanced(s: &str) -> Option<&str> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut depth = 0_usize;
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        match c {
            '"' => {
                // a string literal: up to the closing quote (an escaped quote does not close it)
                i += 1;
                while i < chars.len() && chars[i].1 != '"' {
                    if chars[i].1 == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            '\'' => {
                if chars.get(i + 1).is_some_and(|&(_, next)| next == '\\') {
                    // an escaped character literal: '\n', '\'', '\u{..}'
                    i += 3;
                    while i < chars.len() && chars[i].1 != '\'' {
                        i += 1;
                    }
                } else if chars.get(i + 2).is_some_and(|&(_, close)| close == '\'') {
                    // a plain one: 'x', '"', '('  (a lifetime has no closing quote)
                    i += 2;
                }
            }
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&s[1..at]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `text` is exactly one string literal with nothing to interpolate in it.
fn is_plain_literal(text: &str) -> bool {
    let text = text.trim().trim_end_matches(',').trim();
    text.len() >= 2
        && text.starts_with('"')
        && text.ends_with('"')
        && !text[1..text.len() - 1].contains(['"', '{'])
}

/// Every use of a `Status` constructor in `source` whose text is anything but one plain string
/// literal: a `format!` that interpolates something, an error turned into text, a variable, a
/// concatenation, the constructor handed to `map_err` as a function (`.map_err(Status::internal)`),
/// `Status::from_error(e)`. The argument text (or a description) is returned.
fn dynamic_status_arguments(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("Status::") {
        let after = &rest[at + "Status::".len()..];
        // `ServerStatus::new(..)` is another type
        let own_type = !rest[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let name_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let (name, tail) = after.split_at(name_len);
        rest = tail;
        if !own_type || !STATUS_CONSTRUCTORS.contains(&name) {
            continue;
        }
        if !tail.starts_with('(') {
            found.push(format!("Status::{name} used as a function"));
            continue;
        }
        let Some(arguments) = balanced(tail) else {
            // a scan that cannot read a call must not pass it
            found.push(format!("Status::{name}( .. not readable by the scan"));
            continue;
        };
        let arguments = arguments.trim().trim_end_matches(',').trim();
        // `Status::new(Code::X, "literal")` carries the code first
        let plain_with_code = name == "new"
            && arguments
                .split_once(',')
                .is_some_and(|(_, text)| is_plain_literal(text));
        if !is_plain_literal(arguments) && !plain_with_code {
            found.push(arguments.to_string());
        }
    }
    found
}

/// Answers whose text is built from a value on purpose, EXACTLY as the call is written (whitespace
/// ignored: a longer or different text is not allowed), and why that is safe or not this ticket's:
/// * `0x000C000C` (`parse_uuid`): interpolates the NAME of a request field, a constant of the code,
///   never a value of the request or an error.
///
/// (`0x000C0007`, the decode error of the first message, a nested `Debug` of the tonic status, was
/// the second entry until VEZHA-176: it is now one fixed text, see `hello_refusal_tests`.)
const ALLOWED_DYNAMIC: &[&str] = &[r#"format!("[0x000C000C] invalid {field_name}")"#];

fn without_whitespace(text: &str) -> String {
    text.split_whitespace().collect()
}

/// The dynamic arguments of `source` that are not on the allow-list.
fn offending_arguments(source: &str) -> Vec<String> {
    dynamic_status_arguments(source)
        .into_iter()
        .filter(|argument| {
            !ALLOWED_DYNAMIC
                .iter()
                .any(|allowed| without_whitespace(allowed) == without_whitespace(argument))
        })
        .collect()
}

#[test]
fn no_status_of_the_grpc_paths_carries_an_error_or_a_value() {
    let source = production_source();
    let offending = offending_arguments(&source);
    assert!(
        offending.is_empty(),
        "an answer to an unauthenticated or agent caller must be a fixed text; log the error \
         instead (db_status is the pattern). If the text MUST name a value (a validation error \
         naming a request field, say) and no error, secret or request value can reach it, add \
         the call EXACTLY as written to ALLOWED_DYNAMIC in this file with a comment saying why \
         it is safe, raise the count asserted below, and get the entry reviewed: {offending:#?}"
    );
    assert!(
        !source.contains("Status as "),
        "an alias of `Status` hides its constructors from the scan"
    );
    // the scan must see the places it is about (a regex that matches nothing passes everything)
    let all = dynamic_status_arguments(&source);
    assert!(
        all.iter().any(|argument| argument.contains("0x000C000C")),
        "the scan finds parse_uuid: {all:#?}"
    );
    // an entry whose call is gone is stale (VEZHA-176 removed the `0x000C0007` one): the test
    // fails until the entry is deleted, so an allowance never outlives the code it was for
    for allowed in ALLOWED_DYNAMIC {
        assert!(
            all.iter()
                .any(|argument| without_whitespace(argument) == without_whitespace(allowed)),
            "ALLOWED_DYNAMIC has an entry no call in the production source matches any more; \
             delete it and lower the count below: {allowed}"
        );
    }
    assert_eq!(
        ALLOWED_DYNAMIC.len(),
        1,
        "a new entry needs a review: what can reach the text, and who is the caller (the count \
         is raised in the same commit that adds the entry)"
    );
}

/// The same rule for every other production module of the crate (the modules `main.rs` declares
/// without `#[cfg(test)]`): none of them builds a `tonic::Status` from a value, and a new module is
/// picked up by the declaration in `main.rs`. Nothing is allowed there.
#[test]
fn no_other_production_module_builds_a_status_from_a_value() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let main = std::fs::read_to_string(src.join("main.rs")).expect("main.rs is readable");
    let lines: Vec<&str> = main.lines().collect();
    let mut scanned = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(name) = line
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'))
        else {
            continue;
        };
        if name == "grpc_modes" || (at > 0 && lines[at - 1].trim() == "#[cfg(test)]") {
            continue;
        }
        let text = std::fs::read_to_string(src.join(format!("{name}.rs")))
            .unwrap_or_else(|err| panic!("module {name} is readable: {err}"));
        let offending = dynamic_status_arguments(&text);
        assert!(
            offending.is_empty(),
            "{name}.rs builds a tonic Status from a value: {offending:#?}"
        );
        assert!(
            !text.contains("Status as "),
            "{name}.rs aliases `Status`, which hides its constructors from the scan"
        );
        scanned.push(name);
    }
    scanned.push("main");
    let offending = dynamic_status_arguments(&main);
    assert!(
        offending.is_empty(),
        "main.rs builds a tonic Status from a value: {offending:#?}"
    );
    assert!(
        scanned.len() >= 6 && scanned.contains(&"ca") && scanned.contains(&"notify"),
        "the scan must see the production modules: {scanned:?}"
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
        // QA of VEZHA-182: forms the first version of the scan did not see
        r#"Status::new(Code::Internal, "x".to_owned() + &e.to_string())"#,
        r#"Status::internal("x".to_owned() + &e.to_string())"#,
        r#"x.map_err(|e| e.to_string()).map_err(Status::internal)"#,
        r#"x.map_err(Status::from_error)"#,
        r#"Status::from_error(Box::new(e))"#,
        r#"Status::with_details(Code::Internal, e.to_string(), bytes)"#,
        // a quote character literal must not hide the rest of the call
        r#"Status::internal(format!("x {}", e.to_string().replace('"', "")))"#,
        r#"Status::internal(format!("x {}", e.to_string().replace('(', "")))"#,
        r#"Status::internal(format!("x {}", e.to_string().replace('\'', "")))"#,
        // a call the scan cannot read is a failure, not a pass
        r#"Status::internal(format!("x {e}")"#,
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
        r#"Status::new(Code::Internal, "a, b")"#,
        "Status::internal(\n    \"[0x000C000B] two (lines)\",\n)",
        "fn db_status(err: tokio_postgres::Error) -> Status {",
        // the lifetime of a reference is not a character literal
        "fn f<'a>(x: &'a str) -> Status { Status::internal(\"fixed\") }",
        "status.code() == Code::Internal",
        // another type whose name ends in Status
        "ServerStatus::new(e.to_string())",
    ];
    for text in good {
        assert!(
            dynamic_status_arguments(text).is_empty(),
            "must pass: {text}"
        );
    }
    // the allow-list is the one call as it is written, nothing around it
    assert!(
        offending_arguments(
            r#"Status::invalid_argument(format!("[0x000C000C] invalid {field_name}"))"#
        )
        .is_empty()
    );
    for widened in [
        // the call VEZHA-176 removed (the decode error of the first message) is caught again
        r#"Status::internal(format!("[0x000C0007] failed to read first message: {e}"))"#,
        r#"Status::internal(format!("[0x000C0007] failed to read first message: {e:?} {dsn}"))"#,
        r#"Status::invalid_argument(format!("[0x000C000C] invalid {field_name}: {e}"))"#,
        r#"Status::internal(format!("[0x000C0007] x {e}"))"#,
    ] {
        assert_eq!(
            offending_arguments(widened).len(),
            1,
            "an allow-listed code does not allow another text: {widened}"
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
