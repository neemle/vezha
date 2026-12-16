use super::*;

/// `refusal` is the whole answer text (`[0x000C000C] invalid <field>`): it names the request FIELD,
/// a constant of the call site, never the value (VEZHA-253: the text is a `&'static str`, so a
/// value cannot be interpolated into it).
pub(super) fn parse_uuid(value: &str, refusal: &'static str) -> Result<Uuid, Status> {
    Uuid::parse_str(value).map_err(|_| fixed(Code::InvalidArgument, refusal))
}

pub(super) fn to_prost_timestamp(timestamp: Timestamp) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: datetime::unix_secs(timestamp),
        nanos: datetime::subsec_nanos(timestamp) as i32,
    }
}

pub(super) fn non_empty_or(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_string()
    } else {
        value
    }
}

pub(super) fn parse_env_i32(key: &str, default_value: i32) -> i32 {
    std::env::var(key)
        .ok()
        .and_then(|raw| raw.trim().parse::<i32>().ok())
        .filter(|parsed| *parsed > 0)
        .unwrap_or(default_value)
}

/// The one text of every database failure an unauthenticated peer is told (VEZHA-182), the only place it is spelled: `db_status` (the driver's
/// error) and `port_status` (the agent runtime port's) both build it from here.
const DATABASE_OPERATION_FAILED: &str = "[0x000C000D] database operation failed";

pub(super) fn db_status(err: tokio_postgres::Error) -> Status {
    error!(error = %crate::error_chain(&err), "grpc database operation failed");
    let mut status = fixed(Code::Internal, DATABASE_OPERATION_FAILED);
    // The class is decided HERE, where the driver's error is still typed (VEZHA-231). The text
    // is one fixed text for every database failure (VEZHA-182) and says nothing about the class;
    // the marker travels in the status's in-process `source`, which tonic never puts on the wire.
    if is_lost_connection(&err) {
        status.set_source(Arc::new(LostConnection));
    }
    status
}

/// The answer to a failed call of the AGENT RUNTIME port (VEZHA-29 S-RAW-7), the counterpart of [`db_status`] for the port: the same fixed
/// texts an unauthenticated peer was always told (VEZHA-182), the cause in the server log. No connection could be had (the pool is held
/// off, full, the database is down) is `[0x000C0001] database unavailable`, logged at most once per 10 s with the count held back (as
/// `GrpcRuntimeState::db` did); every other failure is `[0x000C000D] database operation failed`, and a connection cut under the statement
/// carries the [`LostConnection`] marker, so `retry_once_if_closed` still sees what it always saw.
pub(super) fn port_status(err: vezha_application::RepoError) -> Status {
    use vezha_application::RepoError as Failure;
    // (a test process asks for every line: the gate of a process is shared by all its tests; the interval itself is the product's)
    static UNAVAILABLE_LOG: crate::log_gate::IntervalGate =
        crate::log_gate::IntervalGate::new(if cfg!(test) {
            StdDuration::ZERO
        } else {
            StdDuration::from_secs(10)
        });
    match err {
        Failure::Unavailable(_) | Failure::Overloaded => {
            match UNAVAILABLE_LOG.due(std::time::Instant::now()) {
                Some(0) => error!(%err, "grpc: business database unavailable"),
                Some(held_back) => error!(%err, held_back, "grpc: business database unavailable"),
                None => {}
            }
            fixed(Code::Internal, "[0x000C0001] database unavailable")
        }
        other => {
            error!(error = %other, "grpc database operation failed");
            let mut status = fixed(Code::Internal, DATABASE_OPERATION_FAILED);
            if matches!(other, Failure::ConnectionLost) {
                status.set_source(Arc::new(LostConnection));
            }
            status
        }
    }
}

/// The class of a database failure that is a connection that was closed or reset, as opposed to
/// a statement, constraint or any other database error (VEZHA-231). Carried by the status as its
/// `source`; never serialised, so nothing of it is client-visible.
#[derive(Debug)]
pub(super) struct LostConnection;

impl std::fmt::Display for LostConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the database connection was closed or reset")
    }
}

impl std::error::Error for LostConnection {}

/// Whether `err` says the connection itself is gone: the driver's own "closed" error, a
/// connection reset, broken or cut short in the error's source chain, or the server announcing
/// that it is ending the session (an administrator's termination, a crash, a lost connection).
/// Anything else (a constraint, a statement that errors, a timeout, a missing relation, a
/// refused connect) is NOT one: it would fail the same way again, or has already had its effect.
pub(super) fn is_lost_connection(err: &tokio_postgres::Error) -> bool {
    err.is_closed()
        || err.code().is_some_and(is_connection_loss_sqlstate)
        || caused_by_reset_connection(err)
}

/// The SQLSTATEs with which the server itself ends a session: `57P01` admin_shutdown (what
/// `pg_terminate_backend` and a server stop send), `57P02` crash_shutdown, `08003`
/// connection_does_not_exist and `08006` connection_failure. Not the rest of class 57 (`57014`
/// query_canceled is a statement timeout) and not `08P01` (a protocol violation).
pub(super) fn is_connection_loss_sqlstate(code: &tokio_postgres::error::SqlState) -> bool {
    use tokio_postgres::error::SqlState;
    [
        SqlState::ADMIN_SHUTDOWN,
        SqlState::CRASH_SHUTDOWN,
        SqlState::CONNECTION_DOES_NOT_EXIST,
        SqlState::CONNECTION_FAILURE,
    ]
    .contains(code)
}

/// An I/O error of the kind of a reset, aborted, broken or cut-short connection anywhere in the
/// source chain of `err` (the error itself included).
pub(super) fn caused_by_reset_connection(err: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind;
    let mut current = Some(err);
    while let Some(cause) = current {
        let reset = cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            )
        });
        if reset {
            return true;
        }
        current = cause.source();
    }
    false
}

/// Detect a database failure that was a closed or reset connection (see [`db_status`]): the
/// ONLY failure after which `retry_once_if_closed` runs a step again. Decided by the marker
/// `db_status` put on the status, never by its text.
pub(super) fn is_transient_closed(status: &Status) -> bool {
    status.code() == Code::Internal
        && std::error::Error::source(status).is_some_and(|cause| cause.is::<LostConnection>())
}

/// Runs `step`; when it fails because the database connection was closed or reset
/// ([`is_transient_closed`]), reconnects the pool and runs it ONCE more. Any other failure, and
/// the second failure of a closed connection, is returned as it is.
///
/// Only a step that is safe to run twice may go through here: the first run may or may not have
/// reached the database. The enrolment code check is (one statement that takes the attempt);
/// creating a server record is not (VEZHA-231).
pub(super) async fn retry_once_if_closed<T, F, Fut>(
    pool: &crate::PgPool,
    what: &str,
    mut step: F,
) -> Result<T, Status>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Status>>,
{
    match step().await {
        Err(status) if is_transient_closed(&status) => {
            warn!(
                what,
                "database connection was closed, retrying this step once"
            );
            pool.force_reconnect_as(crate::CallerClass::Unauthenticated)
                .await;
            step().await
        }
        other => other,
    }
}

pub(super) fn is_undefined_column(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .map(|db_err| db_err.code() == &tokio_postgres::error::SqlState::UNDEFINED_COLUMN)
        .unwrap_or(false)
}

#[cfg(test)]
mod qa_g1e_util_target_tests;
