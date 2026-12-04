use crate::*;
use vezha_domain::validation;

/// An error and its causes as one log line, with a database error reduced to what is safe to log.
/// The `Debug` form of a `tokio_postgres::Error` carries the server's `DETAIL`, `HINT` and `WHERE`,
/// and the detail of a constraint failure holds the failing row or key (`Key (email)=(p@x) already
/// exists`, `Failing row contains (..., 123456, ...)`): an address or a one-time code in the log.
/// A `DbError` is therefore written as its severity, message, SQLSTATE and (when there is one)
/// constraint NAME, on one line, and never its detail, hint, context, column or datatype. No log
/// line may use `?err` for a database error: `db_error` and `db_status` use this (VEZHA-239, from
/// the VEZHA-229 TL branch's shared helper).
pub(crate) fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = Vec::new();
    let mut current = Some(err);
    while let Some(cause) = current {
        parts.push(
            match cause.downcast_ref::<tokio_postgres::error::DbError>() {
                Some(db) => {
                    let mut text = format!("{}: {}", db.severity(), db.message());
                    match db.constraint() {
                        Some(constraint) => text.push_str(&format!(
                            " (SQLSTATE {}, constraint {constraint})",
                            db.code().code()
                        )),
                        None => text.push_str(&format!(" (SQLSTATE {})", db.code().code())),
                    }
                    // one line: a message of a RAISE in a trigger may hold a line break
                    text.replace(['\r', '\n'], " ")
                }
                // one line as well: no cause of a chain may split a log line in two
                None => cause.to_string().replace(['\r', '\n'], " "),
            },
        );
        current = cause.source();
    }
    parts.join(": ")
}

pub(crate) fn db_error(message: &str, err: tokio_postgres::Error) -> ApiError {
    // never the Debug form of the error: it carries the DETAIL (the failing row or key); the
    // response text is the fixed `message` (VEZHA-182, VEZHA-239)
    error!(error = %error_chain(&err), "{message}");
    ApiError::internal(0x00FF0002, message)
}

/// The `Retry-After` (seconds) of the 503 for a unit of work the database asks to be run again (`RepoError::Retryable`: SQLSTATE
/// 40001, a serialization failure, or 40P01, a deadlock victim; the whole unit was rolled back, nothing was written). The conflict
/// is over as soon as the competing transaction ends, which is a matter of milliseconds: one second is the least `Retry-After`
/// can say (it is whole seconds) and the right order. The other 503s of this function carry the platform's
/// [`SERVICE_UNAVAILABLE_RETRY_AFTER_SECS`] (5 s: the pool's hold-off bound, and the `lock_timeout` of a write, which is 5 s too:
/// a lock that could not be had in 5 s is held by something that is not about to finish).
pub(crate) const RETRYABLE_RETRY_AFTER_SECS: u64 = 1;

/// The answer to a failed call of a persistence PORT (VEZHA-35 PG1, PG2a), the counterpart of [`db_error`] for the repositories.
///
/// A call that could not run NOW, and may be repeated later, is the pool's 503 (code `0x00090001`, "database temporarily
/// unavailable", the one code of this kind) with a `Retry-After`:
///
/// | the port's error | the cause | status | `Retry-After` |
/// |---|---|---|---|
/// | `Unavailable` | no connection could be had (pool full, a reconnect failed a moment ago or just now, held off), or the server is out of connections, memory or disk (SQLSTATE class 53: 53100, 53200, 53300, 53400) | 503 | 5 s |
/// | `LockNotAvailable` | a lock could not be taken in `lock_timeout` (5 s, SQLSTATE 55P03) | 503 | 5 s |
/// | `Retryable` | a serialization failure or a deadlock victim (40001, 40P01), the unit was rolled back | 503 | 1 s |
/// | every other | the statement failed (`Timeout` 57014, `ConnectionLost` whose outcome is unknown, a constraint, a syntax or a data error, a bug) | 500 `0x00FF0002` | none |
///
/// The first row is what the routes answered before they moved onto a repository; the second and the third (PG1 QA F-4, F-5) used
/// to be the fixed 500 (the first one after 5.0 s of waiting for the lock: the old code waited 7.3 s and then created the row).
/// The 500 carries the route's own `message`, which is all a caller ever sees. The error's text goes to the log: a `RepoError`
/// holds the SQLSTATE, a constraint or column NAME and the driver's error kind, never a bound value or the server's detail (the
/// adapter builds it from the SQLSTATE and tests that no secret reaches it), so it may be logged as it is.
pub(crate) fn repo_api_error(message: &str, err: vezha_application::RepoError) -> ApiError {
    repo_api_error_gated_with(
        message,
        err,
        &OVERLOADED_LOG_GATE,
        &BUSY_LOG_GATE,
        Instant::now(),
    )
}

/// [`repo_api_error`] for a READ that comes before every side effect of its request (the reads of the gates: the cluster, the owner,
/// the member row, the grant, the licence, the pause), VEZHA-35 PG2c-2, PG2c-1b QA F-2. The one difference is the class a WRITE keeps
/// as it is: a connection that was CUT under the statement (`ConnectionLost`: a failover, a restart, a backend that was killed) is the
/// fixed 500 for a write, because its outcome is unknown and a retry might do it twice; for a read nothing was written by it and
/// nothing before it, so the request is told to come back: the retryable 503 (`Retry-After: 1`, the class of a serialization failure:
/// the next connection of the pool is a fresh one within a second or two). Every other class is [`repo_api_error`]'s. A statement that
/// ended by the bound (`Timeout`) stays the 500: the same read would wait the same bound again.
pub(crate) fn repo_read_api_error(message: &str, err: vezha_application::RepoError) -> ApiError {
    repo_read_api_error_gated(message, err, &BUSY_LOG_GATE, Instant::now())
}

/// [`repo_read_api_error`] with the gate and the clock of its warning given (the seam of the tests).
pub(crate) fn repo_read_api_error_gated(
    message: &str,
    err: vezha_application::RepoError,
    busy_gate: &crate::log_gate::IntervalGate,
    now: Instant,
) -> ApiError {
    if matches!(err, vezha_application::RepoError::ConnectionLost) {
        if let Some(held_back) = busy_gate.due(now) {
            warn!(error = %err, held_back, "{message}: the connection was lost under a read, the answer is a 503 to retry");
        }
        return ApiError::pool_unavailable().with_retry_after(RETRYABLE_RETRY_AFTER_SECS);
    }
    repo_api_error_gated_with(message, err, &OVERLOADED_LOG_GATE, busy_gate, now)
}

/// At most one warning in this long PER PROCESS about reads that failed in a way the caller can retry (a lock that could not be taken,
/// a unit the server asked to run again, a connection cut under a read): VEZHA-35 PG2c-2, PG2c-1b QA F-5: before, every failed
/// request wrote its own line, and a lock held on the member rows for a minute wrote one per refused request. The gate says how many
/// lines it held back, so the volume is still known. In this crate's tests the interval is zero (the tests that read the log
/// capture assert their line, and the gate of a process is shared by all of them): the limit itself is tested through the seam, with
/// a gate and a clock of the test's own.
pub(crate) const BUSY_LOG_INTERVAL: StdDuration = StdDuration::from_secs(10);

/// The gate of that warning.
pub(crate) static BUSY_LOG_GATE: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(if cfg!(test) {
        StdDuration::ZERO
    } else {
        BUSY_LOG_INTERVAL
    });

/// At most one "the database is out of resources" warning per this long per process (PG2a QA F-3; the other warnings of the
/// platform's gates are 10 s to 10 min, the telemetry one is 30 s).
pub(crate) const OVERLOADED_LOG_INTERVAL: StdDuration = StdDuration::from_secs(30);

/// The gate of that warning: one per process, so a full disk that fails every request is one line per 30 s, with the count held back.
static OVERLOADED_LOG_GATE: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(OVERLOADED_LOG_INTERVAL);

/// [`repo_api_error`] with the gate and the clock of the class-53 warning given (the seam of the tests: the production gate is one per
/// process, shared by every test that runs in it).
///
/// A server that is out of connections, memory or disk (SQLSTATE class 53 at statement time, the port's `Overloaded`) is the one
/// "unavailable" an operator must SEE, so it is a `warn` (before PG2b it was the `debug` of every other no-connection cause, and a full
/// disk said nothing at the default level); the pool's own refusals (full, held off, connect failed) are expected noise and stay at
/// `debug`. The answer is the same 503 with `Retry-After: 5` either way.
#[cfg(test)]
pub(crate) fn repo_api_error_gated(
    message: &str,
    err: vezha_application::RepoError,
    overloaded_gate: &crate::log_gate::IntervalGate,
    now: Instant,
) -> ApiError {
    // (a gate that never limits: the seam of the tests that predate PG2c-2 asks for every line, as before)
    let unlimited = crate::log_gate::IntervalGate::new(StdDuration::ZERO);
    repo_api_error_gated_with(message, err, overloaded_gate, &unlimited, now)
}

/// [`repo_api_error_gated`] with the gate of the warnings about a lock and a unit to run again given too (PG2c-2, PG2c-1b QA F-5).
pub(crate) fn repo_api_error_gated_with(
    message: &str,
    err: vezha_application::RepoError,
    overloaded_gate: &crate::log_gate::IntervalGate,
    busy_gate: &crate::log_gate::IntervalGate,
    now: Instant,
) -> ApiError {
    use vezha_application::RepoError as Failure;
    match err {
        Failure::Unavailable(_) => {
            tracing::debug!(error = %err, "{message}: no database connection");
            ApiError::pool_unavailable()
        }
        Failure::Overloaded => {
            if let Some(held_back) = overloaded_gate.due(now) {
                warn!(error = %err, held_back, "{message}: the database server is out of resources (connections, memory or disk), the answer is a 503");
            }
            ApiError::pool_unavailable()
        }
        Failure::LockNotAvailable => {
            if let Some(held_back) = busy_gate.due(now) {
                warn!(error = %err, held_back, "{message}: the database is busy (a lock could not be taken), the answer is a 503");
            }
            ApiError::pool_unavailable()
                .with_retry_after(super::api_error::SERVICE_UNAVAILABLE_RETRY_AFTER_SECS)
        }
        Failure::Retryable => {
            if let Some(held_back) = busy_gate.due(now) {
                warn!(error = %err, held_back, "{message}: the database asked for the unit of work to be run again, the answer is a 503");
            }
            ApiError::pool_unavailable().with_retry_after(RETRYABLE_RETRY_AFTER_SECS)
        }
        other => {
            error!(error = %other, "{message}");
            ApiError::internal(0x00FF0002, message)
        }
    }
}

pub(crate) fn is_unique_violation(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::UNIQUE_VIOLATION)
}

/// SQLSTATE 23503. Like [`is_unique_violation`] it reads the SQLSTATE only; no other database
/// error is ever read as a refusal of the caller (they all stay the 500 of [`db_error`]).
pub(crate) fn is_foreign_key_violation(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::FOREIGN_KEY_VIOLATION)
}

/// The name of the constraint a failed statement violated, when the server named one.
pub(crate) fn violated_constraint(err: &tokio_postgres::Error) -> Option<&str> {
    err.as_db_error().and_then(|e| e.constraint())
}

/// The foreign key of `licenses.customer_id` (the name PostgreSQL gives the inline
/// `REFERENCES app_users(id)` of `BUSINESS_SCHEMA_SQL`). The table has a second foreign key
/// (`created_by_user_id`, the calling admin); only a violation of THIS one means the customer is
/// unknown, a violation of the other is the server's own inconsistency and stays a 500.
pub(crate) const LICENSES_CUSTOMER_FK: &str = "licenses_customer_id_fkey";

/// The refusal of the issue statement that the validation before it cannot see: a start date
/// before the first date Postgres can store (4714 BC; the supported range of the dates is wider)
/// is the 400 of any other start date that is not valid, the route's own code and text, not a
/// 500 (VEZHA-79). The statement is one, so nothing was written. The end date is never earlier
/// than the start date (refused before), so a date out of range is always the start date.
pub(crate) fn issue_license_error(err: tokio_postgres::Error) -> ApiError {
    if err.code() == Some(&SqlState::DATETIME_FIELD_OVERFLOW) {
        return ApiError::bad_request(0x00080035, "invalid start_date");
    }
    db_error("failed to issue license", err)
}

/// VEZHA-92: `POST licenses` for a customer that does not exist (SQLSTATE 23503 on
/// [`LICENSES_CUSTOMER_FK`]) is the 400 the sibling `POST geo-blocks/by-user` already gives an
/// unknown user in the body (an id in the body, not in the path: the path routes answer 404),
/// with a fixed text that echoes neither the id nor the constraint. Every other database error
/// is the 500 of [`db_error`], untouched.
pub(crate) fn license_insert_error(err: tokio_postgres::Error) -> ApiError {
    if is_foreign_key_violation(&err) && violated_constraint(&err) == Some(LICENSES_CUSTOMER_FK) {
        return ApiError::bad_request(0x00080092, "customer for license was not found");
    }
    // a start date before the first date Postgres can store (4714 BC; the supported range of the
    // dates is wider): the 400 of any other start date that is not valid, one fixed text, not a
    // 500 (VEZHA-79 QA). The end date is never earlier than the start date, so it cannot be the
    // cause.
    if err.code() == Some(&SqlState::DATETIME_FIELD_OVERFLOW) {
        return ApiError::bad_request(0x0008002C, "invalid start_date");
    }
    db_error("failed to create license", err)
}

/// VEZHA-92: a geo block that already exists (SQLSTATE 23505: the unique index of
/// `global_geo_blocks`, or the per-user one) is a 409 with one fixed text for both routes; the
/// INSERT of the per-user route answers the same through `ON CONFLICT DO NOTHING`
/// ([`geo_block_exists`]). Every other database error is the 500 of [`db_error`], untouched.
pub(crate) fn geo_block_insert_error(message: &str, err: tokio_postgres::Error) -> ApiError {
    if is_unique_violation(&err) {
        return geo_block_exists();
    }
    db_error(message, err)
}

pub(crate) fn geo_block_exists() -> ApiError {
    ApiError::conflict(0x00080093, "geo block already exists")
}

pub(crate) fn is_undefined_table(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::UNDEFINED_TABLE)
}

/// Escape special LIKE/ILIKE pattern characters so user input is treated as literal text.
pub(crate) fn escape_like(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Equality of two secrets without an early exit on the first differing byte (the lengths are
/// compared first: they are not secret). Used for the emailed channel code (VEZHA-102) and,
/// through `crate::constant_time_eq`, for the join and reconnect codes of `grpc_modes`
/// (VEZHA-165).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn parse_rfc3339_to_max_age(s: &str) -> Option<i64> {
    let dt = datetime::parse_rfc3339(s)?;
    let secs = datetime::unix_secs(dt) - datetime::unix_now();
    if secs <= 0 { None } else { Some(secs) }
}

pub(crate) fn find_invalid_chart_ids(selected_charts: &[String]) -> Vec<String> {
    selected_charts
        .iter()
        .filter(|chart_id| !VALID_CHART_IDS.contains(&chart_id.as_str()))
        .cloned()
        .collect()
}

pub(crate) fn deserialize_selected_charts(raw_json: Option<&str>) -> Option<Vec<String>> {
    let json = raw_json?.trim();
    if json.is_empty() {
        return None;
    }

    serde_json::from_str::<Vec<String>>(json).ok()
}

/// VEZHA-92: the 400 `0x00080094` for a geo code `is_valid_geo_code` refuses; a fixed text
/// that does not echo the code. The rule is `vezha_domain::validation::validate_geo_code` (VEZHA-34 D4); the
/// answer is the mapping of `ApiError::from(ValidationError)`.
pub(crate) fn validate_geo_code(level: &str, code: &str) -> Result<(), ApiError> {
    validation::validate_geo_code(level, code).map_err(ApiError::from)
}

pub(crate) fn parse_uuid(value: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(value)
        .map_err(|_| ApiError::bad_request(codes::ERR_INVALID_UUID, "invalid uuid"))
}

pub(crate) fn parse_optional_datetime(input: Option<&str>) -> Result<Option<Timestamp>, ApiError> {
    if let Some(value) = input {
        let parsed = datetime::parse_rfc3339(value)
            .ok_or_else(|| ApiError::bad_request(0x00FF0007, "invalid RFC3339 datetime"))?;

        return Ok(Some(parsed));
    }

    Ok(None)
}

pub(crate) fn generate_numeric_otp() -> String {
    let value: u32 = rand::random_range(100_000..1_000_000);
    format!("{value:06}")
}

pub(crate) const VALID_CHART_IDS: [&str; 14] = [
    "cpu",
    "cpu_cores",
    "cpu_iowait",
    "mem",
    "mem_pct",
    "net",
    "net_ifaces",
    "disk_throughput",
    "disk_iops",
    "fs",
    "fs_pct",
    "fs_mounts",
    "ssl",
    "license",
];
