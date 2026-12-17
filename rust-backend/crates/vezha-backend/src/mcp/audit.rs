//! The audit of an MCP call (VEZHA-25 A3): metadata only, fail closed.
//!
//! One `audit_log` row per call, `actor_type = 'McpToken'`, `actor_id` = the user the token acts as,
//! action `McpCall`, resource the server (or the cluster when a call names none). The metadata is
//! built from a TYPED record ([`CallRecord`]) that has no field for file content or command output: a
//! secret the call read cannot reach the row because there is nowhere to put it (the only free text is
//! the path, bounded and cleaned, which is a name and not content; `sha256` and `bytes` let an owner
//! prove what a client received without the platform keeping it). `reason` is a `&'static str`, so
//! only a compile-time word can be stored there.
//!
//! TWO PHASES, FAIL CLOSED on the first (QA-A3-14). A call that is PERFORMED has one row, written in
//! two steps: [`begin_call`] writes the INTENT row BEFORE the call (status `started`: who, which tool,
//! which path; no bytes, no digest, nothing the call has not done yet) and returns a [`Permit`]; when it
//! cannot be written the call is not performed and the caller answers "unavailable"
//! (`ERR_MCP_AUDIT_UNAVAILABLE`); [`finish_call`] records the OUTCOME by id AFTER the call (`ok`,
//! `denied` or `error`, a reason word, `bytes`, `sha256`, the duration). The outcome is BEST EFFORT: a
//! failing finish never fails or undoes the call that was performed (the client gets its result), it is
//! counted and logged without content (`record_audit_write_failure`, the pipeline's own gauge of a gap)
//! and the row stays `started`. A `started` row that nobody finished (the process stopped, the request
//! was cancelled, the finish failed) is shown as `unknown` by the audit read once it is older than
//! [`STARTED_UNKNOWN_AFTER_SECS`]: the owner reads "the call was started and its end was not recorded".
//! [`audited`] is the thin helper of the simple case (begin, run, finish). An MCP call that cannot be
//! recorded is not performed; the truth of what it returned is recorded only as far as it can be.
//!
//! Denied and rate-limited calls perform nothing, so their row is not a safety matter, but a flood
//! must not fill the table: [`DenialCoalescer`] lets one row per token per minute through and carries
//! the number of the ones it held back in the next row's `coalesced`.
//!
//! Retention of these rows is 180 days (decision Q8, `audit_retention`): every action starting with
//! `Mcp` (this module's `McpCall` and the administration actions of A4) is kept longer than the
//! global 30 days.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use vezha_application::McpStore;
use vezha_application::mcp_store::{AdminAuditRow, AuditRow};

use super::authz::Granted;

/// The action of an MCP tool call.
pub(crate) const ACTION_CALL: &str = "McpCall";
/// The longest path stored in a row, in characters.
pub(crate) const PATH_MAX_CHARS: usize = 1024;
/// The longest tool name stored.
pub(crate) const TOOL_MAX_CHARS: usize = 64;

/// A `started` row older than this many seconds (5 minutes) is shown as `unknown` by the audit read:
/// a call that is still running is `started`, one whose end was never recorded is `unknown`. The stored
/// row is not changed; the read decides by the age of the row (the database's clock).
pub(crate) const STARTED_UNKNOWN_AFTER_SECS: i64 = 300;

/// The status a row of a call carries. `Started` is the intent row of [`begin_call`]; the others are what
/// a finished call (or a call refused before it ran) ends as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ok,
    Denied,
    Error,
    Started,
    /// Refused by the per-cluster daily ceiling (A5, TL-A3-02): written through the coalescer like a denial.
    Limited,
}

impl Outcome {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Denied => "denied",
            Outcome::Error => "error",
            Outcome::Started => "started",
            Outcome::Limited => "limited",
        }
    }
}

/// How a performed call ended: the statuses [`finish_call`] can record (never `started`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    Ok,
    Denied,
    Error,
}

impl Settled {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Settled::Ok => "ok",
            Settled::Denied => "denied",
            Settled::Error => "error",
        }
    }
}

/// What [`finish_call`] records of a call that ended. There is NO field for content: only the status,
/// a stable reason word (`error_code`: the denial's or the agent's `mcp_fs_<code>`, a `&'static str`),
/// how many bytes were returned and their SHA-256 (hex, cut to 64 characters), the duration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallOutcome {
    pub(crate) status: Settled,
    pub(crate) error_code: Option<&'static str>,
    pub(crate) bytes: Option<u64>,
    pub(crate) sha256: Option<String>,
    pub(crate) duration_ms: u64,
}

impl CallOutcome {
    /// A call that returned `bytes` whose SHA-256 is `sha256`.
    #[cfg_attr(not(test), allow(dead_code))] // the tests build outcomes with it; the tools build the struct from a `Done`
    pub(crate) fn ok(bytes: u64, sha256: String) -> Self {
        Self {
            status: Settled::Ok,
            error_code: None,
            bytes: Some(bytes),
            sha256: Some(sha256),
            duration_ms: 0,
        }
    }

    /// A call that failed with the stable reason word `code`.
    #[cfg_attr(not(test), allow(dead_code))] // as `ok`
    pub(crate) fn error(code: &'static str) -> Self {
        Self {
            status: Settled::Error,
            error_code: Some(code),
            bytes: None,
            sha256: None,
            duration_ms: 0,
        }
    }
}

/// The id of the intent row [`begin_call`] wrote: what [`finish_call`] needs. Nothing else can make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CallId(Uuid);

impl CallId {
    pub(crate) fn row_id(self) -> Uuid {
        self.0
    }
}

/// Did [`finish_call`] record the outcome? `Unrecorded`: it could not, the row stays `started`, and the
/// call it describes stands (the caller hands its result to the client all the same).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finished {
    Recorded,
    Unrecorded,
}

/// What the row records of a call. There is NO field for content.
#[derive(Clone, Debug)]
pub(crate) struct CallRecord<'a> {
    pub(crate) cluster_id: Uuid,
    /// The user the token acts as (`audit_log.actor_id`).
    pub(crate) minting_user: Uuid,
    pub(crate) token_id: Uuid,
    pub(crate) token_name: &'a str,
    /// The server the call names; `None` for a call that names none (`list_servers`).
    pub(crate) server_id: Option<Uuid>,
    pub(crate) tool: &'a str,
    pub(crate) outcome: Outcome,
    /// A stable reason word (`Denial::reason`, or an agent's `mcp_fs_<code>`), never free text.
    pub(crate) reason: Option<&'static str>,
    pub(crate) path: Option<&'a str>,
    pub(crate) offset: Option<u64>,
    pub(crate) length: Option<u64>,
    /// How many bytes were returned, and the SHA-256 (hex) of those bytes.
    pub(crate) bytes: Option<u64>,
    pub(crate) sha256: Option<&'a str>,
    pub(crate) duration_ms: u64,
    /// How many denied calls of this token were held back by [`DenialCoalescer`] since its last row.
    pub(crate) coalesced: u32,
    pub(crate) ip: Option<&'a str>,
}

/// A text as it is stored (a path, a tool name, a token name): the characters of
/// [`super::token::is_unsafe_char`] (control characters, a newline in a path is a log-forging attempt;
/// bidi overrides, line and paragraph separators, zero-width characters: QA-A3-08) become `?`, and at
/// most `max_chars` characters are kept ([`PATH_MAX_CHARS`] for a path).
pub(crate) fn clean_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| {
            if super::token::is_unsafe_char(c) {
                '?'
            } else {
                c
            }
        })
        .take(max_chars)
        .collect()
}

/// The address of a caller as it is stored (`audit_log.ip`, `mcp_tokens.last_used_ip`): ONLY text that
/// parses as an IP address, written the canonical way (so at most 45 characters, no NUL, no blank, no
/// port, no zone); anything else is `None` and the row gets NULL (QA-A3-15). A NUL in the text of an
/// address would make every audit insert fail, and the audit is fail closed: a client able to choose
/// the text could switch its own (or a shared address's) access off.
pub(crate) fn clean_ip(raw: &str) -> Option<String> {
    raw.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// The first 6 bytes (12 hex characters) of the SHA-256 of a path: the fingerprint the agent logs
/// (`path_fp`), so a row and an agent log line can be matched without either carrying the other's data.
pub(crate) fn path_fingerprint(path: &str) -> String {
    hex::encode(&Sha256::digest(path.as_bytes())[..6])
}

/// What a call ASKED for, which both the final row and the intent row carry: the token, the tool, the
/// path with its fingerprint, the offset and the length (the status is the caller's).
fn request_metadata(record: &CallRecord<'_>, status: &str) -> serde_json::Map<String, Value> {
    let mut meta = serde_json::Map::new();
    meta.insert("tokenId".into(), json!(record.token_id.to_string()));
    meta.insert(
        "tokenName".into(),
        json!(clean_text(record.token_name, super::token::NAME_MAX_CHARS)),
    );
    meta.insert(
        "tool".into(),
        json!(clean_text(record.tool, TOOL_MAX_CHARS)),
    );
    meta.insert("status".into(), json!(status));
    if let Some(path) = record.path {
        meta.insert("path".into(), json!(clean_text(path, PATH_MAX_CHARS)));
        meta.insert("pathFp".into(), json!(path_fingerprint(path)));
    }
    for (key, value) in [("offset", record.offset), ("length", record.length)] {
        if let Some(value) = value {
            meta.insert(key.into(), json!(value));
        }
    }
    meta
}

/// The metadata of a FINAL row (a denied call, or a call whose whole story is known), as the JSON text
/// stored.
pub(crate) fn metadata_json(record: &CallRecord<'_>) -> String {
    let mut meta = request_metadata(record, record.outcome.as_str());
    if let Some(reason) = record.reason {
        meta.insert("reason".into(), json!(reason));
    }
    if let Some(bytes) = record.bytes {
        meta.insert("bytes".into(), json!(bytes));
    }
    if let Some(sha256) = record.sha256 {
        meta.insert("sha256".into(), json!(clean_text(sha256, 64)));
    }
    meta.insert("durationMs".into(), json!(record.duration_ms));
    if record.coalesced > 0 {
        meta.insert("coalesced".into(), json!(record.coalesced));
    }
    Value::Object(meta).to_string()
}

/// The metadata of an INTENT row: what the call asked for and the status `started`; no outcome, no bytes,
/// no digest, no duration, whatever the record says of them (the call has not run).
pub(crate) fn intent_metadata_json(record: &CallRecord<'_>) -> String {
    Value::Object(request_metadata(record, Outcome::Started.as_str())).to_string()
}

/// The part of the metadata [`finish_call`] merges into the intent row: the status, the reason word, the
/// bytes, the digest and the duration.
pub(crate) fn outcome_metadata_json(outcome: &CallOutcome) -> String {
    let mut meta = serde_json::Map::new();
    meta.insert("status".into(), json!(outcome.status.as_str()));
    if let Some(code) = outcome.error_code {
        meta.insert("reason".into(), json!(code));
    }
    if let Some(bytes) = outcome.bytes {
        meta.insert("bytes".into(), json!(bytes));
    }
    if let Some(sha256) = &outcome.sha256 {
        meta.insert("sha256".into(), json!(clean_text(sha256, 64)));
    }
    meta.insert("durationMs".into(), json!(outcome.duration_ms));
    Value::Object(meta).to_string()
}

/// The status the audit READ shows for a row: a `started` row older than
/// [`STARTED_UNKNOWN_AFTER_SECS`] is `unknown` (nobody recorded how the call ended); every other status
/// is shown as stored.
pub(crate) fn display_status(stored: &str, age_secs: i64) -> &str {
    if stored == Outcome::Started.as_str() && age_secs >= STARTED_UNKNOWN_AFTER_SECS {
        "unknown"
    } else {
        stored
    }
}

/// The audit row could not be written; the call must not be performed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditFailed {
    /// The database's own error text (never the row's content).
    pub(crate) cause: String,
}

impl AuditFailed {
    pub(crate) fn into_api_error(self) -> crate::ApiError {
        crate::ApiError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            code: crate::codes::ERR_MCP_AUDIT_UNAVAILABLE,
            message: "the call could not be recorded and was not performed".to_string(),
            retry_after: None,
        }
    }
}

/// Inserts one row with `metadata` (already built), whatever its status; the failure is counted and
/// logged with the action and the cause (`record_audit_write_failure`, the pipeline's own gauge of a
/// gap), never with the row. The `ip` is cleaned here ([`clean_ip`]), so no caller can store a text.
async fn insert_row(
    store: &dyn McpStore,
    record: &CallRecord<'_>,
    metadata: &str,
) -> Result<Uuid, AuditFailed> {
    let (resource_type, resource_id) = match record.server_id {
        Some(server) => ("Server", Some(server)),
        None => ("Cluster", Some(record.cluster_id)),
    };
    let ip = record.ip.and_then(clean_ip);
    store
        .insert_audit_row(&AuditRow {
            cluster_id: record.cluster_id,
            actor_id: record.minting_user,
            action: ACTION_CALL,
            resource_type,
            resource_id,
            // the status the metadata carries (`metadata_json` and `intent_metadata_json` say the same word)
            status: record.outcome.as_str(),
            metadata_json: metadata,
            ip: ip.as_deref(),
        })
        .await
        .inspect(|_| {
            crate::metrics::mcp_audit_rows_written().inc();
        })
        .map_err(|err| {
            let cause = err.to_string();
            crate::record_audit_write_failure(ACTION_CALL, &format!("insert failed: {cause}"));
            AuditFailed { cause }
        })
}

/// Writes the FINAL row of `record` in one statement: the row of a call that performed nothing (a denied
/// or rate-limited one, which is not a safety matter), whose status is already known. `Err` when the
/// insert failed.
pub(crate) async fn write(
    store: &dyn McpStore,
    record: &CallRecord<'_>,
) -> Result<(), AuditFailed> {
    let metadata = metadata_json(record);
    insert_row(store, record, &metadata).await.map(|_| ())
}

/// What a performed call ASKS for (the part the caller chooses; who is asking comes from the
/// [`Granted`], never from the caller): the tool, the path, the offset and the length, and the address
/// the request came from (stored only when it parses, [`clean_ip`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct CallRequest<'a> {
    pub(crate) tool: &'a str,
    pub(crate) path: Option<&'a str>,
    pub(crate) offset: Option<u64>,
    pub(crate) length: Option<u64>,
    pub(crate) ip: Option<&'a str>,
}

/// The licence to perform ONE call (TL-A3-01): it exists only after the INTENT row of the call was
/// written (the fail-closed write of [`begin_call`]) for a call that was authorised (it borrows the
/// [`Granted`] that `authz::decide` made). Its fields are private and [`begin_call`] is the only place
/// that builds one, so code that has no `Permit` cannot perform a call: the executor of a tool (the
/// function that sends the command to the agent) takes `&Permit`, and reads the server, the roots and the
/// level from [`Permit::granted`]. It is not `Clone` and [`finish_call`] consumes it: one call, one
/// intent row, one outcome.
#[derive(Debug)]
pub(crate) struct Permit<'g> {
    granted: &'g Granted,
    id: CallId,
}

impl<'g> Permit<'g> {
    /// What the rules allowed (the server, the roots, the level).
    pub(crate) fn granted(&self) -> &'g Granted {
        self.granted
    }

    /// The row the intent was written to.
    #[cfg_attr(not(test), allow(dead_code))] // read by the tests; `finish_call` takes the id from the permit itself
    pub(crate) fn call_id(&self) -> CallId {
        self.id
    }
}

/// Phase one of a performed call: writes the INTENT row (status `started`, what the call asked for and
/// nothing it has not done yet) and returns the [`Permit`]. FAIL CLOSED: `Err` means the call must not be
/// performed (the caller answers `ERR_MCP_AUDIT_UNAVAILABLE`, [`AuditFailed::into_api_error`]); there is
/// no `Permit`, so no executor can be called. The row is `INSERT ... RETURNING id`; the actor, the token
/// and the server come from the [`Granted`].
pub(crate) async fn begin_call<'g>(
    store: &dyn McpStore,
    granted: &'g Granted,
    request: &CallRequest<'_>,
) -> Result<Permit<'g>, AuditFailed> {
    let record = CallRecord {
        cluster_id: granted.cluster_id(),
        minting_user: granted.minting_user(),
        token_id: granted.token_id(),
        token_name: granted.token_name(),
        server_id: Some(granted.server_id()),
        tool: request.tool,
        outcome: Outcome::Started,
        reason: None,
        path: request.path,
        offset: request.offset,
        length: request.length,
        bytes: None,
        sha256: None,
        duration_ms: 0,
        coalesced: 0,
        ip: request.ip,
    };
    let metadata = intent_metadata_json(&record);
    let id = insert_row(store, &record, &metadata).await?;
    Ok(Permit {
        granted,
        id: CallId(id),
    })
}

/// Phase two of a performed call: records how it ended on the intent row of `permit` (status, reason
/// word, bytes, digest, duration), once (only a row still `started` changes). BEST EFFORT: the call has
/// been performed and its result stands whatever this returns; a failure (the database is down, the row
/// is gone, the row was finished already) is counted and logged without content and the row stays
/// `started` ([`Finished::Unrecorded`]). Consumes the permit.
pub(crate) async fn finish_call(
    store: &dyn McpStore,
    permit: Permit<'_>,
    outcome: &CallOutcome,
) -> Finished {
    let patch = outcome_metadata_json(outcome);
    let failed = |cause: &str| {
        crate::record_audit_write_failure(ACTION_CALL, &format!("finish failed: {cause}"));
        Finished::Unrecorded
    };
    match store
        .finish_audit_row(permit.id.row_id(), outcome.status.as_str(), &patch)
        .await
    {
        Ok(1) => Finished::Recorded,
        Ok(_) => failed("the started row was not found"),
        Err(err) => failed(&err.to_string()),
    }
}

/// The simple case of a performed call, begin then run then finish, on a given `begin` and `finish`
/// (split from [`audited`] so that the order and the two failure rules are plain-tier testable):
///
/// * `begin` fails: `perform` is NOT called (nothing of the call, not even its future, exists) and the
///   failure is returned;
/// * `begin` succeeds: `perform` runs with the `&Permit` and gives the value and its [`CallOutcome`]; the
///   duration is measured here; `finish` records it; whatever `finish` answers the value is returned (a
///   failing finish never fails or undoes the call).
#[cfg_attr(not(test), allow(dead_code))] // the plain-tier tests drive it; the tools run their own steps (task, re-check) between begin and finish
pub(crate) async fn audited_with<'g, T>(
    begin: impl Future<Output = Result<Permit<'g>, AuditFailed>>,
    perform: impl AsyncFnOnce(&Permit<'g>) -> (T, CallOutcome),
    finish: impl AsyncFnOnce(Permit<'g>, CallOutcome) -> Finished,
) -> Result<T, AuditFailed> {
    let permit = begin.await?;
    let started = Instant::now();
    let (value, mut outcome) = perform(&permit).await;
    outcome.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let _ = finish(permit, outcome).await;
    Ok(value)
}

/// [`begin_call`], `perform`, [`finish_call`] on the connection `client`: the thin helper for the simple
/// case where one closure does the call (it receives the `&Permit`, the only way to one) and says how it
/// ended. The row is written before, the call runs only when it was, and its outcome is recorded after
/// it, best effort.
#[cfg_attr(not(test), allow(dead_code))] // the database-tier tests of the lifecycle use it; see `audited_with`
pub(crate) async fn audited<'g, T>(
    store: &dyn McpStore,
    granted: &'g Granted,
    request: &CallRequest<'_>,
    perform: impl AsyncFnOnce(&Permit<'g>) -> (T, CallOutcome),
) -> Result<T, AuditFailed> {
    audited_with(
        begin_call(store, granted, request),
        perform,
        async |permit, outcome| finish_call(store, permit, &outcome).await,
    )
    .await
}

/// The actions of the administration (slice A4). All start with `Mcp`, so the retention keeps their rows
/// 180 days (decision Q8); each is a normal `User` row: the actor is the signed-in person.
pub(crate) const ACTION_TOKEN_CREATE: &str = "McpTokenCreate";
pub(crate) const ACTION_TOKEN_REVOKE: &str = "McpTokenRevoke";
pub(crate) const ACTION_REVOKE_ALL: &str = "McpRevokeAll";
pub(crate) const ACTION_MODE_SET: &str = "McpServerModeSet";
pub(crate) const ACTION_ROOTS_SET: &str = "McpRootsSet";

/// What the row of an administrative action records. `metadata` is built by the caller from ids, names
/// and counts; a token is never in it (the caller has the plain token only to show it once).
pub(crate) struct AdminRecord<'a> {
    pub(crate) cluster_id: Uuid,
    /// The signed-in person (`audit_log.actor_id`).
    pub(crate) actor: Uuid,
    pub(crate) action: &'static str,
    pub(crate) resource_type: &'static str,
    pub(crate) resource_id: Option<Uuid>,
    pub(crate) metadata: Value,
    pub(crate) ip: Option<&'a str>,
}

impl AdminRecord<'_> {
    /// The row as the store takes it: the row of an administrative action is written by the unit of the store that makes the change
    /// ([`McpStore::mint_token`] and the others take it), in the SAME transaction, so the row and the change commit together or not at
    /// all. A row that cannot be written is the unit's [`vezha_application::mcp_store::Step::Audit`]: FAIL CLOSED, see
    /// [`admin_audit_failed`].
    pub(crate) fn to_row(&self) -> AdminAuditRow {
        AdminAuditRow {
            cluster_id: self.cluster_id,
            actor_id: self.actor,
            action: self.action.to_string(),
            resource_type: self.resource_type.to_string(),
            resource_id: self.resource_id,
            metadata_json: self.metadata.to_string(),
            ip: self.ip.map(str::to_string),
        }
    }
}

/// The audit row of an administrative action could not be written (`error` is the store's, which holds no row content): counted and
/// logged by the pipeline's own gauge, never with the row, and the action is not performed (`AuditFailed::into_api_error`, 503).
pub(crate) fn admin_audit_failed(
    action: &str,
    error: &vezha_application::RepoError,
) -> AuditFailed {
    let cause = error.to_string();
    crate::http::audit::record_audit_write_failure(action, &format!("insert failed: {cause}"));
    AuditFailed { cause }
}

/// One row per token per minute for DENIED calls; the rest are counted (see the module comment).
#[derive(Debug, Default)]
pub(crate) struct DenialCoalescer {
    seen: Mutex<HashMap<Uuid, (Instant, u32)>>,
}

const COALESCE_WINDOW: Duration = Duration::from_secs(60);
/// Most tokens remembered (a hard bound, QA-A3-06): past it the entries older than a window go, and when
/// every one is younger the oldest is dropped.
const COALESCE_MAX_TOKENS: usize = 10_000;

impl DenialCoalescer {
    /// A denied call of `token` at `now`: `Some(n)` means "write a row, and `n` calls were held back
    /// since the last one", `None` means "do not write, it was counted".
    pub(crate) fn on_denied(&self, token: Uuid, now: Instant) -> Option<u32> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= COALESCE_MAX_TOKENS && !seen.contains_key(&token) {
            seen.retain(|_, (at, _)| now.saturating_duration_since(*at) < COALESCE_WINDOW);
            if seen.len() >= COALESCE_MAX_TOKENS
                && let Some(oldest) = seen
                    .iter()
                    .min_by_key(|(_, (at, _))| *at)
                    .map(|(id, _)| *id)
            {
                seen.remove(&oldest);
            }
        }
        match seen.get_mut(&token) {
            Some((at, held)) if now.saturating_duration_since(*at) < COALESCE_WINDOW => {
                *held = held.saturating_add(1);
                None
            }
            Some((at, held)) => {
                let carried = *held;
                *at = now;
                *held = 0;
                Some(carried)
            }
            None => {
                seen.insert(token, (now, 0));
                Some(0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record<'a>() -> CallRecord<'a> {
        CallRecord {
            cluster_id: Uuid::from_u128(1),
            minting_user: Uuid::from_u128(2),
            token_id: Uuid::from_u128(3),
            token_name: "ci bot",
            server_id: Some(Uuid::from_u128(4)),
            tool: "read_file",
            outcome: Outcome::Ok,
            reason: None,
            path: Some("/var/log/app.log"),
            offset: Some(0),
            length: Some(4096),
            bytes: Some(1200),
            sha256: Some("ab12"),
            duration_ms: 7,
            coalesced: 0,
            ip: None,
        }
    }

    #[test]
    fn the_metadata_has_the_documented_fields_and_nothing_else() {
        let meta: Value = serde_json::from_str(&metadata_json(&record())).unwrap();
        let mut keys: Vec<&str> = meta
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "bytes",
                "durationMs",
                "length",
                "offset",
                "path",
                "pathFp",
                "sha256",
                "status",
                "tokenId",
                "tokenName",
                "tool"
            ]
        );
        assert_eq!(meta["status"], "ok");
        assert_eq!(meta["pathFp"], path_fingerprint("/var/log/app.log"));
        assert_eq!(meta["pathFp"].as_str().unwrap().len(), 12);
    }

    #[test]
    fn a_denied_row_carries_the_reason_and_the_count_of_the_held_back_calls() {
        let mut denied = record();
        denied.outcome = Outcome::Denied;
        denied.reason = Some("token_expired");
        denied.bytes = None;
        denied.sha256 = None;
        denied.coalesced = 7;
        let meta: Value = serde_json::from_str(&metadata_json(&denied)).unwrap();
        assert_eq!(meta["status"], "denied");
        assert_eq!(meta["reason"], "token_expired");
        assert_eq!(meta["coalesced"], 7);
        assert!(meta.get("bytes").is_none() && meta.get("sha256").is_none());
    }

    #[test]
    fn a_path_is_bounded_and_a_control_character_cannot_forge_a_line() {
        let long = "a".repeat(5000);
        let mut rec = record();
        rec.path = Some(&long);
        let meta: Value = serde_json::from_str(&metadata_json(&rec)).unwrap();
        assert_eq!(
            meta["path"].as_str().unwrap().chars().count(),
            PATH_MAX_CHARS
        );
        assert_eq!(clean_text("a\nb\r\u{0}c", 64), "a?b??c");
        assert_eq!(clean_text("日本語のパス", 3), "日本語");
    }

    #[test]
    fn the_record_has_no_field_that_could_hold_content() {
        // the struct is the whole of what a row can say: this pins its fields, so a `content`,
        // `output` or `text` field cannot be added without this test (and a reviewer) noticing
        let source = include_str!("audit.rs").replace("\r\n", "\n");
        let body = source
            .split("pub(crate) struct CallRecord<'a> {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("the CallRecord struct");
        let fields: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub(crate) "))
            .filter_map(|line| line.split(':').next())
            .collect();
        assert_eq!(
            fields,
            [
                "cluster_id",
                "minting_user",
                "token_id",
                "token_name",
                "server_id",
                "tool",
                "outcome",
                "reason",
                "path",
                "offset",
                "length",
                "bytes",
                "sha256",
                "duration_ms",
                "coalesced",
                "ip"
            ]
        );
    }

    fn permit_of(granted: &Granted, row: u128) -> Permit<'_> {
        Permit {
            granted,
            id: CallId(Uuid::from_u128(row)),
        }
    }

    #[tokio::test]
    async fn a_failed_insert_means_the_call_is_not_performed() {
        let performed = std::sync::atomic::AtomicBool::new(false);
        let finished = std::sync::atomic::AtomicBool::new(false);
        let failing = async {
            Err(AuditFailed {
                cause: "planted".to_string(),
            })
        };
        let result: Result<u8, AuditFailed> = audited_with(
            failing,
            async |_permit: &Permit<'_>| {
                performed.store(true, std::sync::atomic::Ordering::SeqCst);
                (1u8, CallOutcome::ok(1, "00".to_string()))
            },
            async |_, _| {
                finished.store(true, std::sync::atomic::Ordering::SeqCst);
                Finished::Recorded
            },
        )
        .await;
        assert_eq!(
            result,
            Err(AuditFailed {
                cause: "planted".to_string()
            })
        );
        assert!(
            !performed.load(std::sync::atomic::Ordering::SeqCst),
            "the action ran although its audit row was not written"
        );
        assert!(
            !finished.load(std::sync::atomic::Ordering::SeqCst),
            "an outcome was recorded for a call that never started"
        );
    }

    #[tokio::test]
    async fn the_call_runs_between_the_intent_and_the_outcome_and_a_failing_outcome_does_not_undo_it()
     {
        let granted = Granted::for_tests(Uuid::from_u128(3), Uuid::from_u128(4));
        let order = std::sync::Mutex::new(Vec::new());
        let seen = std::sync::Mutex::new(None);
        let ok: Result<u8, AuditFailed> = audited_with(
            async {
                order.lock().unwrap().push("begin");
                Ok(permit_of(&granted, 77))
            },
            async |permit: &Permit<'_>| {
                order.lock().unwrap().push("perform");
                // the executor reads what it needs from the permit
                assert_eq!(permit.granted().server_id(), Uuid::from_u128(4));
                (9u8, CallOutcome::ok(42, "ab".to_string()))
            },
            async |permit, outcome| {
                order.lock().unwrap().push("finish");
                *seen.lock().unwrap() = Some((permit.call_id(), outcome));
                Finished::Recorded
            },
        )
        .await;
        assert_eq!(ok, Ok(9));
        assert_eq!(*order.lock().unwrap(), ["begin", "perform", "finish"]);
        let (got, outcome) = seen.lock().unwrap().take().expect("the finish ran");
        assert_eq!(
            got,
            CallId(Uuid::from_u128(77)),
            "the outcome goes to the row the intent wrote"
        );
        assert_eq!(outcome.status, Settled::Ok);
        assert_eq!(
            (outcome.bytes, outcome.sha256.as_deref()),
            (Some(42), Some("ab"))
        );
        // a finish that cannot be written: the value of the call is returned all the same
        let failing_finish: Result<u8, AuditFailed> = audited_with(
            async { Ok(permit_of(&granted, 78)) },
            async |_: &Permit<'_>| (5u8, CallOutcome::error("mcp_fs_not_found")),
            async |_, outcome| {
                assert_eq!(outcome.status, Settled::Error);
                assert_eq!(outcome.error_code, Some("mcp_fs_not_found"));
                Finished::Unrecorded
            },
        )
        .await;
        assert_eq!(failing_finish, Ok(5), "the call stands");
    }

    #[test]
    fn a_permit_is_built_in_one_place_only_and_cannot_be_copied() {
        // TL-A3-01: `Permit { .. }` is written ONLY by `begin_call` (and the test helper above); the
        // fields are private to this module, so no other file can write it at all
        let own_source = include_str!("audit.rs").replace("\r\n", "\n");
        let production = own_source.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(
            production.matches("Permit {\n").count(),
            1,
            "begin_call is the only place that builds a Permit"
        );
        assert!(production.contains(
            "pub(crate) struct Permit<'g> {\n    granted: &'g Granted,\n    id: CallId,\n}"
        ));
        // not Clone, not Copy: one call, one outcome
        let derive_line = production
            .split("pub(crate) struct Permit<'g>")
            .next()
            .unwrap()
            .lines()
            .last()
            .unwrap();
        assert!(
            !derive_line.contains("Clone") && !derive_line.contains("Copy"),
            "{derive_line}"
        );
        // and the other half: `Granted` has only private fields and one constructor, `decide`
        let authz = include_str!("authz.rs").replace("\r\n", "\n");
        let granted = authz
            .split("pub(crate) struct Granted {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap();
        assert!(!granted.contains("pub"), "{granted}");
        assert_eq!(
            authz.matches("Ok(Granted {").count(),
            1,
            "`decide` is the only place that builds a Granted"
        );
    }

    #[test]
    fn the_intent_row_says_started_and_nothing_the_call_has_not_done() {
        // the record claims a result; the intent row must not carry it
        let meta: Value = serde_json::from_str(&intent_metadata_json(&record())).unwrap();
        let mut keys: Vec<&str> = meta
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "length",
                "offset",
                "path",
                "pathFp",
                "status",
                "tokenId",
                "tokenName",
                "tool"
            ]
        );
        assert_eq!(meta["status"], "started");
    }

    #[test]
    fn the_outcome_patch_has_the_status_the_reason_the_bytes_the_digest_and_the_duration() {
        let mut done = CallOutcome::ok(1200, "ab12".to_string());
        done.duration_ms = 7;
        let meta: Value = serde_json::from_str(&outcome_metadata_json(&done)).unwrap();
        assert_eq!(
            meta,
            serde_json::json!({"status": "ok", "bytes": 1200, "sha256": "ab12", "durationMs": 7})
        );
        let failed: Value =
            serde_json::from_str(&outcome_metadata_json(&CallOutcome::error("mcp_fs_io"))).unwrap();
        assert_eq!(
            failed,
            serde_json::json!({"status": "error", "reason": "mcp_fs_io", "durationMs": 0})
        );
        // a digest is bounded like in a final row
        let long = CallOutcome::ok(1, "f".repeat(500));
        let meta: Value = serde_json::from_str(&outcome_metadata_json(&long)).unwrap();
        assert_eq!(meta["sha256"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn the_outcome_has_no_field_that_could_hold_content() {
        let source = include_str!("audit.rs").replace("\r\n", "\n");
        let body = source
            .split("pub(crate) struct CallOutcome {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("the CallOutcome struct");
        let fields: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub(crate) "))
            .filter_map(|line| line.split(':').next())
            .collect();
        assert_eq!(
            fields,
            ["status", "error_code", "bytes", "sha256", "duration_ms"]
        );
    }

    #[test]
    fn a_started_row_is_unknown_once_it_is_older_than_the_bound() {
        assert_eq!(STARTED_UNKNOWN_AFTER_SECS, 300);
        assert_eq!(display_status("started", 0), "started");
        assert_eq!(display_status("started", 299), "started");
        assert_eq!(display_status("started", 300), "unknown");
        assert_eq!(display_status("started", 86_400), "unknown");
        for settled in ["ok", "denied", "error", "unknown"] {
            assert_eq!(display_status(settled, 86_400), settled);
        }
    }

    #[test]
    fn bidi_separators_and_zero_width_characters_are_replaced_in_a_text() {
        for tricky in [
            "\u{202E}cba",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{200B}b",
            "\u{FEFF}x",
            "a\u{2066}b\u{2069}",
        ] {
            let cleaned = clean_text(tricky, 64);
            assert!(
                !cleaned.chars().any(super::super::token::is_unsafe_char),
                "{tricky:?}"
            );
            assert_eq!(cleaned.chars().count(), tricky.chars().count());
            assert!(cleaned.contains('?'), "{tricky:?}");
        }
        // ordinary text, accents and CJK are untouched
        assert_eq!(
            clean_text("/srv/données/日本語.log", 64),
            "/srv/données/日本語.log"
        );
    }

    #[test]
    fn an_address_is_stored_only_when_it_is_one() {
        assert_eq!(clean_ip("203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(clean_ip("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(
            clean_ip("2001:0db8:0000:0000:0000:0000:0000:0001").as_deref(),
            Some("2001:db8::1"),
            "written the canonical way"
        );
        for not_an_address in [
            "",
            " 203.0.113.9",
            "203.0.113.9\0",
            "203.0.113.9:443",
            "203.0.113.9, 10.0.0.1",
            "fe80::1%eth0",
            "localhost",
            "999.1.1.1",
            "'; DROP TABLE audit_log; --",
            &"9".repeat(2 * 1024 * 1024),
        ] {
            assert_eq!(clean_ip(not_an_address), None, "{not_an_address:?}");
        }
    }

    #[test]
    fn denied_calls_are_coalesced_per_token_per_minute() {
        let t0 = Instant::now();
        let coalescer = DenialCoalescer::default();
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(coalescer.on_denied(a, t0), Some(0));
        assert_eq!(coalescer.on_denied(a, t0 + Duration::from_secs(1)), None);
        assert_eq!(coalescer.on_denied(a, t0 + Duration::from_secs(30)), None);
        // another token has its own minute
        assert_eq!(
            coalescer.on_denied(b, t0 + Duration::from_secs(30)),
            Some(0)
        );
        // the next minute writes a row and says how many were held back
        assert_eq!(
            coalescer.on_denied(a, t0 + Duration::from_secs(61)),
            Some(2)
        );
        assert_eq!(coalescer.on_denied(a, t0 + Duration::from_secs(62)), None);
    }
}
