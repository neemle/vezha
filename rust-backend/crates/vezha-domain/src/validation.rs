//! The simple input rules of the business API, pure (VEZHA-34 D4): the closed spellings (ingest mode, geo level, IP policy,
//! global block type), the geo code of a level, the container id, the service name and `tail` of the docker and service
//! routes (VEZHA-196), the watch path, the snapshot stamp and the report id of the integrity routes (VEZHA-128).
//!
//! Every rule is a function of the text it is given. A rule that REFUSES returns a [`ValidationError`], a plain enum: what the
//! refusal looks like on the wire (the status, the error code, the message) is the HTTP layer's, which maps each variant to the
//! same `ApiError` the handlers always answered (the table is in `rust-backend/TESTING.md`, "VEZHA-34 D4"). The bodies are the
//! ones that stood in `http/support.rs` and `http/server_ops.rs`; only the error type changed.

use crate::integrity_input;

/// Why a simple input rule refused its text. One variant per distinct answer of the handlers (one error code each); the
/// variants carry nothing: the old answers never echoed what the caller sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    /// `validate_geo_code`: the code cannot match what the ingress reads from the GeoIP database at that level.
    GeoCode,
    /// `validate_container_id`: outside `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`.
    ContainerId,
    /// `validate_service_name`: outside the unit-name charset.
    ServiceName,
    /// `validate_log_tail`: not a whole number from 0 to [`MAX_LOG_TAIL`].
    LogTail,
    /// `validate_watch_path`: the empty path.
    WatchPathEmpty,
    /// `validate_watch_path`: more than 4096 bytes.
    WatchPathTooLong,
    /// `validate_watch_path`: a control character (NUL and newline included).
    WatchPathIllegalByte,
    /// `validate_watch_path`: neither `/...` nor a drive (`X:...`).
    WatchPathNotAbsolute,
    /// `validate_watch_path`: the whole filesystem, however it is spelled.
    WatchPathIsFilesystemRoot,
    /// `validate_snapshot_ts`: not `baseline` and not 16 bytes.
    SnapshotStampWrongLength,
    /// `validate_snapshot_ts`: 16 bytes, but not a stamp of a date and time that exist.
    SnapshotStampNotCanonical,
    /// `validate_report_id`: empty or longer than 64 bytes.
    ReportIdLength,
    /// `validate_report_id`: a byte that is not an ASCII letter, digit or `-`.
    ReportIdCharset,
}

pub fn is_valid_ingest_mode(mode: &str) -> bool {
    matches!(mode, "Active" | "Ignore")
}

pub fn is_valid_geo_level(level: &str) -> bool {
    matches!(level, "Continent" | "Country" | "Region" | "City")
}

/// The seven continent codes of the GeoIP database (`continent.code`) and of the admin UI.
pub const GEO_CONTINENT_CODES: [&str; 7] = ["AF", "AN", "AS", "EU", "NA", "OC", "SA"];

/// Longest city name accepted (characters). A city is matched by its exact English name.
pub const GEO_CITY_MAX_CHARS: usize = 128;

/// Whether `code` can ever match what the ingress reads from the GeoIP database
/// (`policy::matches_geo`, an EXACT, case-sensitive string comparison, so a code is refused
/// rather than normalised: a lower-case `de` is not stored as `DE` behind the caller's back).
/// By level: a continent is one of the seven two-letter codes; a country is two upper-case ASCII
/// letters (ISO 3166-1 alpha-2); a region is the subdivision code of ISO 3166-2, one to three
/// upper-case ASCII letters or digits; a city is its English name: 1 to
/// [`GEO_CITY_MAX_CHARS`] characters, no control character, no space at either end. The level is
/// checked by the caller first.
pub fn is_valid_geo_code(level: &str, code: &str) -> bool {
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

/// VEZHA-92: the refusal of a geo code [`is_valid_geo_code`] refuses (the HTTP layer's 400 `0x00080094`, a fixed text that
/// does not echo the code).
pub fn validate_geo_code(level: &str, code: &str) -> Result<(), ValidationError> {
    if is_valid_geo_code(level, code) {
        return Ok(());
    }
    Err(ValidationError::GeoCode)
}

pub fn is_valid_ip_policy(policy: &str) -> bool {
    matches!(policy, "Allow" | "Deny")
}

pub fn is_valid_global_block_type(bt: &str) -> bool {
    matches!(bt, "Ingress" | "Total")
}

// ───── Docker and service parameters (VEZHA-196) ─────
//
// The container id, the service name and `tail` come out of the URL (percent-decoded by the
// router) and are handed to the agent as command parameters. The agent builds the Docker API
// path `/containers/{id}/{action}` from the id and the `docker exec` command line from it, so a
// `/`, `?` or `#` in it adds a path segment or a query (`web/json?x=` reads the container's
// environment, `web/archive?path=/etc/hostname&x=` a file, `web/pause?x=` turns a restart into a
// pause) and a leading `-` is an option. These checks run AFTER the role and membership check of
// each route (a caller who may not use the route is still told 403 / 404, never what a valid id
// looks like) and BEFORE anything is sent to the agent, over the local stream or the NATS relay
// alike. The agent checks the container id again (`agent/src/process/docker_input.rs`): the two
// crates share no code, so the rule is written twice and both test the same table.

pub const MAX_CONTAINER_ID_LEN: usize = 128;

pub const MAX_SERVICE_NAME_LEN: usize = 256;

/// The most log lines one read may ask for: ten times the default of 1000, and what the UI asks
/// for is the default. The read comes back as ONE command result (one gRPC message, one JSON
/// body), so it has to stay bounded; a `u32::MAX` would ask the host for the whole log.
pub const MAX_LOG_TAIL: u32 = 10_000;

pub const DEFAULT_LOG_TAIL: u32 = 1000;

/// `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`, byte by byte (no `$` that also matches before a
/// trailing newline, no Unicode classes). A 64-hex container id and a name both pass.
pub fn is_valid_container_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CONTAINER_ID_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// `^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,255}$`: the characters of a systemd unit name
/// (`systemd.unit(5)`: ASCII letters, digits, `:`, `-`, `_`, `.`, `\` and `@` for an instance;
/// `getty@tty1.service`, `systemd-fsck@dev-disk-by\x2duuid-1234.service`) and of a launchd label
/// (`com.apple.metadata.mds`), without `/`, whitespace, `;`, `?`, `%`, `$`, quotes or control
/// characters, and not starting with `-` (an option of the tool that would be handed the name).
pub fn is_valid_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SERVICE_NAME_LEN
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// `tail` as the agent will be told it: a whole number written with ASCII digits only (no sign,
/// no space, no fraction, no exponent) from 0 to [`MAX_LOG_TAIL`]. `None` is a missing parameter
/// and means [`DEFAULT_LOG_TAIL`]; leading zeros are accepted and dropped.
pub fn parse_log_tail(raw: Option<&str>) -> Option<u32> {
    let Some(raw) = raw else {
        return Some(DEFAULT_LOG_TAIL);
    };
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok().filter(|n| *n <= MAX_LOG_TAIL)
}

pub fn validate_container_id(id: &str) -> Result<(), ValidationError> {
    if is_valid_container_id(id) {
        Ok(())
    } else {
        Err(ValidationError::ContainerId)
    }
}

pub fn validate_service_name(name: &str) -> Result<(), ValidationError> {
    if is_valid_service_name(name) {
        Ok(())
    } else {
        Err(ValidationError::ServiceName)
    }
}

pub fn validate_log_tail(raw: Option<&str>) -> Result<u32, ValidationError> {
    parse_log_tail(raw).ok_or(ValidationError::LogTail)
}

// ───── Integrity input (VEZHA-128) ─────

/// Basic shape check on the watched directory path before we hand it to
/// the agent. Deeper validation (exists, readable, not root, ...) lives
/// in the agent — it's the only side that can actually see the FS.
pub fn validate_watch_path(path: &str) -> Result<(), ValidationError> {
    if path.is_empty() {
        return Err(ValidationError::WatchPathEmpty);
    }
    if path.len() > 4096 {
        return Err(ValidationError::WatchPathTooLong);
    }
    // NUL and newline always were refused; every other control character is too (VEZHA-128 QA):
    // the agent writes the path to its log lines and its store
    if integrity_input::has_control_character(path) {
        return Err(ValidationError::WatchPathIllegalByte);
    }
    if !(path.starts_with('/') || (path.len() >= 3 && path.as_bytes()[1] == b':')) {
        return Err(ValidationError::WatchPathNotAbsolute);
    }
    // the whole filesystem is no watch root, however it is spelled (VEZHA-128)
    if integrity_input::is_filesystem_root(path) {
        return Err(ValidationError::WatchPathIsFilesystemRoot);
    }
    Ok(())
}

/// Snapshot timestamps are either the literal `"baseline"` or an ISO-8601
/// basic-UTC stamp like `20260422T040000Z`, exactly as the agent writes it
/// (`integrity_input::snapshot_stamp`, VEZHA-128). Reject anything else before
/// forwarding to the agent.
pub fn validate_snapshot_ts(ts: &str) -> Result<(), ValidationError> {
    match integrity_input::snapshot_stamp(ts) {
        Ok(()) => Ok(()),
        Err(integrity_input::StampRefusal::WrongLength) => {
            Err(ValidationError::SnapshotStampWrongLength)
        }
        Err(integrity_input::StampRefusal::NotCanonical) => {
            Err(ValidationError::SnapshotStampNotCanonical)
        }
    }
}

/// Guard against path-ish or otherwise malicious report IDs before we ship
/// them down to the agent. Real IDs come from `Uuid::new_v4().to_string()`.
pub fn validate_report_id(s: &str) -> Result<(), ValidationError> {
    if s.is_empty() || s.len() > 64 {
        return Err(ValidationError::ReportIdLength);
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(ValidationError::ReportIdCharset);
    }
    Ok(())
}
