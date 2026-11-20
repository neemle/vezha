//! When the enrolment path runs a step again (VEZHA-231).
//!
//! `JoinWithOtp` and `ReconnectWithOtp` used to run the WHOLE request again whenever it failed with
//! `is_transient_closed`, which matched the fixed text of `db_status`, i.e. ANY database error. A
//! failure after `create_server_record` (the redeem's DELETE refused, a statement that errors) made
//! the retry validate the same code again and create a SECOND server, and a retry after a counted
//! right code took a second attempt. Now the class is decided at the source (`db_status`, where the
//! driver's error is typed: a closed or reset connection or not), travels as the marker
//! `LostConnection` in the status's in-process `source`, and only the code check is run again, once.
//!
//! This module is the plain tier (no database): the classifier against real driver errors, the
//! retry policy with a counting step, and a pin on where the retry sits. The DB tier
//! (`grpc_ingress_tests.rs`) proves the whole thing against a real database with planted faults.

use super::*;
use crate::PgPool;
use crate::db_fault_harness::FaultyPostgres;
use std::sync::atomic::{AtomicUsize, Ordering};

const FIXED: &str = "[0x000C000D] database operation failed";

/// A pool whose connection was closed by the (fake) database, and the error a statement on that
/// connection gets: the driver's own `Closed`. The endpoint is kept alive with the pool.
async fn closed_connection() -> (FaultyPostgres, PgPool, tokio_postgres::Error) {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha231").await.unwrap();
    fake.cut();
    for _ in 0..500 {
        if pool.client.read().await.is_closed() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    let err = pool
        .client
        .read()
        .await
        .query_opt("SELECT 1", &[])
        .await
        .expect_err("a closed connection answers with an error");
    (fake, pool, err)
}

/// The error of a statement the database refused (SQLSTATE 57014 from the fake): the connection is
/// fine, the statement failed.
async fn statement_error() -> tokio_postgres::Error {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha231-statement").await.unwrap();
    let err = pool
        .get()
        .await
        .unwrap()
        .query_opt("SELECT 1", &[])
        .await
        .expect_err("every statement fails");
    assert!(err.as_db_error().is_some(), "premise: a server error");
    err
}

/// The response headers a status becomes on the wire (what the caller can see).
fn wire_headers(status: Status) -> Vec<String> {
    let response = status.into_http();
    let mut names: Vec<String> = response
        .headers()
        .iter()
        .map(|(name, value)| format!("{name}={}", String::from_utf8_lossy(value.as_bytes())))
        .filter(|line| !line.starts_with("date="))
        .collect();
    names.sort();
    names
}

/// A closed connection is told apart where the error is typed, the client-visible text is the one
/// fixed text of VEZHA-182, and nothing of the class is on the wire.
#[tokio::test]
async fn a_closed_connection_is_marked_at_the_source_and_nothing_of_it_is_client_visible() {
    let (_fake, _pool, closed) = closed_connection().await;
    assert!(closed.is_closed(), "premise: the driver's Closed error");
    let closed = db_status(closed);
    assert!(is_transient_closed(&closed));
    assert!(
        is_transient_closed(&closed.clone()),
        "the marker survives a clone"
    );

    let other = db_status(statement_error().await);
    assert!(!is_transient_closed(&other));

    for status in [&closed, &other] {
        assert_eq!(status.code(), Code::Internal);
        assert_eq!(status.message(), FIXED, "the VEZHA-182 text, unchanged");
        assert!(status.details().is_empty());
        assert!(status.metadata().is_empty());
    }
    assert_eq!(
        wire_headers(closed),
        wire_headers(other),
        "on the wire the two cannot be told apart"
    );
}

/// What is NOT a lost connection: a statement the server refused, the fixed text alone (the text
/// no longer decides), a marker on another gRPC code, the pool's own refusal.
#[tokio::test]
async fn a_statement_error_the_bare_text_and_a_pool_refusal_are_not_a_closed_connection() {
    let status = db_status(statement_error().await);
    assert!(
        !is_transient_closed(&status),
        "a statement error (57014) is not a closed connection"
    );

    // the text of `db_status` without the marker used to be the whole test
    assert!(!is_transient_closed(&Status::internal(FIXED)));

    // the marker only counts on the code `db_status` uses
    let mut wrong_code = Status::not_found("[0x000C000A] Cluster not found");
    wrong_code.set_source(Arc::new(LostConnection));
    assert!(!is_transient_closed(&wrong_code));

    // the pool that cannot reconnect (the database is down) answers `db()`'s own text, which
    // is neither retried nor marked
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "vezha231-down").await.unwrap();
    fake.cut();
    for _ in 0..500 {
        if pool.client.read().await.is_closed() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    let app = crate::http_harness::TestApp::in_memory().await;
    let runtime = GrpcRuntimeState::new(pool, app.state.agent_hub.clone(), None, None, None);
    let Err(refused) = runtime.db().await else {
        panic!("a pool that cannot connect hands out no client");
    };
    assert!(!is_transient_closed(&refused));
}

/// Errors of a connection that is reset, dropped or cut short are classified from the real driver
/// error of a failed connect; a refused connection (nobody listens) is not.
#[tokio::test]
async fn a_reset_or_dropped_connection_is_lost_and_a_refused_one_is_not() {
    // accepted and closed at once, with the startup message unread: the client sees a reset, a
    // broken pipe or an end of stream, whichever the operating system chooses
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    fake.cut();
    let Err(dropped) = tokio_postgres::connect(fake.url(), tokio_postgres::NoTls).await else {
        panic!("a server that drops the connection cannot be connected to");
    };
    assert!(
        is_lost_connection(&dropped),
        "a connection dropped by the peer is lost: {dropped:?} / {:?}",
        std::error::Error::source(&dropped)
    );
    assert!(is_transient_closed(&db_status(dropped)));

    // nobody listens: the connect is refused, the database is not there, nothing was lost
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let Err(refused) = tokio_postgres::connect(
        &format!("postgres://postgres@127.0.0.1:{port}/nobody"),
        tokio_postgres::NoTls,
    )
    .await
    else {
        panic!("nobody listens on that port");
    };
    assert!(
        !is_lost_connection(&refused),
        "a refused connect is not a lost connection: {refused:?} / {:?}",
        std::error::Error::source(&refused)
    );
    assert!(!is_transient_closed(&db_status(refused)));
}

/// An error that wraps another one (as the driver's does an `io::Error`).
#[derive(Debug)]
struct Wrapping(Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for Wrapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("wrapping")
    }
}

impl std::error::Error for Wrapping {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

/// The source-chain walk: the I/O kinds of a lost connection anywhere in the chain, and no other.
#[test]
fn the_source_chain_walk_knows_the_io_kinds_of_a_lost_connection() {
    use std::io::{Error, ErrorKind};
    for kind in [
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::BrokenPipe,
        ErrorKind::UnexpectedEof,
    ] {
        let direct = Error::from(kind);
        assert!(caused_by_reset_connection(&direct), "{kind:?}");
        let nested = Wrapping(Box::new(Wrapping(Box::new(Error::from(kind)))));
        assert!(caused_by_reset_connection(&nested), "{kind:?}, nested");
    }
    for kind in [
        ErrorKind::NotFound,
        ErrorKind::ConnectionRefused,
        ErrorKind::TimedOut,
        ErrorKind::PermissionDenied,
        ErrorKind::InvalidData,
        ErrorKind::AddrInUse,
        ErrorKind::Other,
    ] {
        assert!(!caused_by_reset_connection(&Error::from(kind)), "{kind:?}");
        let nested = Wrapping(Box::new(Error::from(kind)));
        assert!(
            !caused_by_reset_connection(&nested),
            "{kind:?}, nested in a wrapper"
        );
    }
    let no_io = Wrapping(Box::new(std::fmt::Error));
    assert!(!caused_by_reset_connection(&no_io));
}

/// The SQLSTATEs with which the server ends a session are a lost connection; every other server
/// error is not (a constraint, a raised exception, a timeout, a protocol violation).
#[test]
fn the_server_announced_session_ends_are_lost_connections_and_no_other_sqlstate_is() {
    use tokio_postgres::error::SqlState;
    for code in [
        SqlState::ADMIN_SHUTDOWN,
        SqlState::CRASH_SHUTDOWN,
        SqlState::CONNECTION_DOES_NOT_EXIST,
        SqlState::CONNECTION_FAILURE,
    ] {
        assert!(is_connection_loss_sqlstate(&code), "{}", code.code());
    }
    for code in [
        SqlState::FOREIGN_KEY_VIOLATION,
        SqlState::UNIQUE_VIOLATION,
        SqlState::NOT_NULL_VIOLATION,
        SqlState::CHECK_VIOLATION,
        SqlState::RAISE_EXCEPTION,
        SqlState::QUERY_CANCELED,
        SqlState::UNDEFINED_TABLE,
        SqlState::UNDEFINED_COLUMN,
        SqlState::LOCK_NOT_AVAILABLE,
        SqlState::T_R_DEADLOCK_DETECTED,
        SqlState::PROTOCOL_VIOLATION,
        SqlState::INSUFFICIENT_PRIVILEGE,
        SqlState::DISK_FULL,
    ] {
        assert!(!is_connection_loss_sqlstate(&code), "{}", code.code());
    }
}

/// The retry policy with a counting step: a closed connection is run again once (after one
/// reconnect), a second closed connection is the answer, and nothing else is run again.
#[tokio::test]
async fn a_step_is_run_again_once_after_a_closed_connection_and_never_otherwise() {
    let (fake, pool, closed) = closed_connection().await;
    let closed = db_status(closed);
    let statement = db_status(statement_error().await);
    let pool_refusal = Status::internal("[0x000C0001] database unavailable");
    let not_found = Status::not_found("[0x000C0002] Invalid or expired OTP");

    // outcomes[n] is the answer of the n-th run of the step
    async fn run(pool: &PgPool, outcomes: &[Result<u32, Status>]) -> (Result<u32, Status>, usize) {
        let calls = AtomicUsize::new(0);
        let answer = retry_once_if_closed(pool, "test", || {
            let at = calls.fetch_add(1, Ordering::SeqCst);
            let outcome = outcomes
                .get(at)
                .unwrap_or_else(|| panic!("run {at} of the step was not expected"))
                .clone();
            async move { outcome }
        })
        .await;
        (answer, calls.load(Ordering::SeqCst))
    }

    // fine the first time: one run, no reconnect
    let before = fake.accepted();
    let (answer, calls) = run(&pool, &[Ok(7)]).await;
    assert_eq!((answer.unwrap(), calls), (7, 1));
    assert_eq!(fake.accepted(), before, "no reconnect");

    // closed, then fine: two runs, ONE reconnect
    let before = fake.accepted();
    let (answer, calls) = run(&pool, &[Err(closed.clone()), Ok(7)]).await;
    assert_eq!((answer.unwrap(), calls), (7, 2));
    assert_eq!(
        fake.accepted(),
        before + 1,
        "one reconnect between the runs"
    );

    // closed twice: two runs, the second failure is the answer (no third run: the step panics
    // on an unexpected run)
    let (answer, calls) = run(&pool, &[Err(closed.clone()), Err(closed.clone())]).await;
    assert_eq!(calls, 2);
    assert!(is_transient_closed(&answer.unwrap_err()));

    // every other failure: one run, no reconnect
    for (what, status) in [
        ("a statement error", statement),
        ("the pool's refusal", pool_refusal),
        ("a refused code", not_found),
    ] {
        let before = fake.accepted();
        let (answer, calls) = run(&pool, &[Err(status.clone())]).await;
        assert_eq!(calls, 1, "{what} is not run again");
        assert_eq!(answer.unwrap_err().message(), status.message(), "{what}");
        assert_eq!(fake.accepted(), before, "{what}: no reconnect");
    }
}

// ---------------------------------------------------------------------------
// source pin
// ---------------------------------------------------------------------------

const GRPC_MODES_SOURCE: &str = include_str!("../grpc_modes.rs");

/// The production part of `grpc_modes.rs` (what precedes its first test module), without the
/// comment lines.
fn production() -> String {
    let end = GRPC_MODES_SOURCE
        .find("#[cfg(test)]\nmod ip_resolution_tests {")
        .expect("the test module marker exists");
    GRPC_MODES_SOURCE[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of `source` from `start` up to `end` (both must exist).
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` exists"));
    let to = source[from..]
        .find(end)
        .unwrap_or_else(|| panic!("`{end}` follows `{start}`"))
        + from;
    &source[from..to]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("`{needle}` is in the body: {body}"))
}

/// Where the retry sits: around the code check of each method, BEFORE anything that writes, and
/// nowhere else (the handlers do not retry the request as a whole, and the pool is force-
/// reconnected in one place).
#[test]
fn the_retry_wraps_the_code_check_and_nothing_that_writes() {
    let source = production();

    let join = between(
        &source,
        "async fn do_join_with_otp(",
        "async fn do_reconnect_with_otp(",
    );
    assert_eq!(join.matches("retry_once_if_closed(").count(), 1, "{join}");
    let retry = position(join, "retry_once_if_closed(");
    for later in [
        "fetch_cluster_info(",
        "create_server_record(",
        "consume_join_otp(",
    ] {
        assert!(
            retry < position(join, later),
            "the retry is before `{later}`, never around or after it"
        );
    }
    assert!(
        position(join, "create_server_record(") < position(join, "consume_join_otp("),
        "the order of the redeem"
    );

    let reconnect = between(
        &source,
        "async fn do_reconnect_with_otp(",
        "#[tonic::async_trait]\nimpl grpc::enrollment_server::Enrollment for",
    );
    assert_eq!(
        reconnect.matches("retry_once_if_closed(").count(),
        1,
        "{reconnect}"
    );
    let retry = position(reconnect, "retry_once_if_closed(");
    for later in ["ensure_server_exists(", "consume_reconnect_otp("] {
        assert!(
            retry < position(reconnect, later),
            "the retry is before `{later}`"
        );
    }

    let handlers = between(
        &source,
        "impl grpc::enrollment_server::Enrollment for EnrollmentGrpcService",
        "async fn mint_cert(",
    );
    for banned in [
        "is_transient_closed",
        "retry_once_if_closed",
        "force_reconnect",
    ] {
        assert!(
            !handlers.contains(banned),
            "the handlers do not retry the whole request (`{banned}`): {handlers}"
        );
    }

    assert_eq!(
        source.matches("force_reconnect(").count(),
        1,
        "the pool is force-reconnected by the one retry helper only"
    );
    assert_eq!(
        source.matches("is_transient_closed(").count(),
        2,
        "its definition and the one retry helper"
    );
    assert_eq!(
        source.matches("retry_once_if_closed(").count(),
        2,
        "the two code checks"
    );
    assert_eq!(
        source
            .matches("\"[0x000C000D] database operation failed\"")
            .count(),
        1,
        "the text is built in `db_status` alone"
    );
}
