use crate::*;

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

pub(crate) fn is_valid_cluster_role(role: &str) -> bool {
    matches!(role, "Viewer" | "Manager" | "Admin")
}

pub(crate) fn is_valid_ingest_mode(mode: &str) -> bool {
    matches!(mode, "Active" | "Ignore")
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

pub(crate) fn is_valid_geo_level(level: &str) -> bool {
    matches!(level, "Continent" | "Country" | "Region" | "City")
}

/// The seven continent codes of the GeoIP database (`continent.code`) and of the admin UI.
pub(crate) const GEO_CONTINENT_CODES: [&str; 7] = ["AF", "AN", "AS", "EU", "NA", "OC", "SA"];

/// Longest city name accepted (characters). A city is matched by its exact English name.
pub(crate) const GEO_CITY_MAX_CHARS: usize = 128;

/// Whether `code` can ever match what the ingress reads from the GeoIP database
/// (`vezha_domain::policy::matches_geo`, an EXACT, case-sensitive string comparison, so a code is refused
/// rather than normalised: a lower-case `de` is not stored as `DE` behind the caller's back).
/// By level: a continent is one of the seven two-letter codes; a country is two upper-case ASCII
/// letters (ISO 3166-1 alpha-2); a region is the subdivision code of ISO 3166-2, one to three
/// upper-case ASCII letters or digits; a city is its English name: 1 to
/// [`GEO_CITY_MAX_CHARS`] characters, no control character, no space at either end. The level is
/// checked by the caller first.
pub(crate) fn is_valid_geo_code(level: &str, code: &str) -> bool {
    let upper_alnum = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    match level {
        "Continent" => GEO_CONTINENT_CODES.contains(&code),
        "Country" => code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase()),
        "Region" => (1..=3).contains(&code.len()) && code.chars().all(upper_alnum),
        "City" => {
            !code.is_empty()
                && code.chars().count() <= GEO_CITY_MAX_CHARS
                && !code.chars().any(char::is_control)
                && code.trim() == code
        }
        _ => false,
    }
}

/// VEZHA-92: the 400 `0x00080094` for a geo code [`is_valid_geo_code`] refuses; a fixed text
/// that does not echo the code.
pub(crate) fn validate_geo_code(level: &str, code: &str) -> Result<(), ApiError> {
    if is_valid_geo_code(level, code) {
        return Ok(());
    }
    Err(ApiError::bad_request(0x00080094, "invalid geo block code"))
}

/// The levels the admin API accepts (`create_license`, `update_user_license`): decided by the
/// ONE level parser the resolver uses (VEZHA-162), so a spelling accepted here is always a
/// level the ingress and the gates understand. The set is unchanged: `Total`, `Level360`,
/// `Level720`, `Free`.
pub(crate) fn is_valid_license_level(level: &str) -> bool {
    licence_resolver::parse_level_text(level).is_some_and(|t| t.admin_api)
}

pub(crate) fn is_valid_ip_policy(policy: &str) -> bool {
    matches!(policy, "Allow" | "Deny")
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

pub(crate) fn is_valid_global_block_type(bt: &str) -> bool {
    matches!(bt, "Ingress" | "Total")
}
