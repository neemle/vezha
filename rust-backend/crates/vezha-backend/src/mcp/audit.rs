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
//! FAIL CLOSED (the opposite of the terminal's audit, which is counted and logged and never fails the
//! session): [`audited`] writes the row FIRST and calls the action only when the write succeeded; when
//! it failed the action is never called and the caller answers "unavailable" (`ERR_MCP_AUDIT_UNAVAILABLE`).
//! A failure is also counted and logged by the existing `record_audit_write_failure`, so an operator
//! sees a gap in the trail. An MCP call that cannot be recorded is not performed.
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
use tokio_postgres::Client;
use uuid::Uuid;

use super::repo;

/// The action of an MCP tool call.
pub(crate) const ACTION_CALL: &str = "McpCall";
/// The longest path stored in a row, in characters.
pub(crate) const PATH_MAX_CHARS: usize = 1024;
/// The longest tool name stored.
pub(crate) const TOOL_MAX_CHARS: usize = 64;

/// How a call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ok,
    Denied,
    Error,
    /// The row of a call that is PERFORMED, as it is written before the call (A5): the call has
    /// started and its outcome is not known yet. [`finish`] replaces it with `ok` or `error`; a row
    /// that stays `started` is a call whose end nobody recorded (the process stopped), which an owner
    /// reads as "outcome unknown".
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

/// A path as it is stored: control characters (a newline in a path is a log-forging attempt) become
/// `?`, and at most [`PATH_MAX_CHARS`] characters are kept.
pub(crate) fn clean_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(max_chars)
        .collect()
}

/// The first 6 bytes (12 hex characters) of the SHA-256 of a path: the fingerprint the agent logs
/// (`path_fp`), so a row and an agent log line can be matched without either carrying the other's data.
pub(crate) fn path_fingerprint(path: &str) -> String {
    hex::encode(&Sha256::digest(path.as_bytes())[..6])
}

/// The metadata of a row, as the JSON text stored.
pub(crate) fn metadata_json(record: &CallRecord<'_>) -> String {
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
    meta.insert("status".into(), json!(record.outcome.as_str()));
    if let Some(reason) = record.reason {
        meta.insert("reason".into(), json!(reason));
    }
    if let Some(path) = record.path {
        meta.insert("path".into(), json!(clean_text(path, PATH_MAX_CHARS)));
        meta.insert("pathFp".into(), json!(path_fingerprint(path)));
    }
    for (key, value) in [
        ("offset", record.offset),
        ("length", record.length),
        ("bytes", record.bytes),
    ] {
        if let Some(value) = value {
            meta.insert(key.into(), json!(value));
        }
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

/// Writes the row of `record`. `Err` when the insert failed; the failure is counted and logged with
/// the action and the cause (`record_audit_write_failure`, the pipeline's own gauge of a gap), never
/// with the row.
pub(crate) async fn write(client: &Client, record: &CallRecord<'_>) -> Result<(), AuditFailed> {
    let (resource_type, resource_id) = match record.server_id {
        Some(server) => ("Server", Some(server)),
        None => ("Cluster", Some(record.cluster_id)),
    };
    let metadata = metadata_json(record);
    repo::insert_audit_row(
        client,
        &repo::AuditRow {
            cluster_id: record.cluster_id,
            actor_id: record.minting_user,
            action: ACTION_CALL,
            resource_type,
            resource_id,
            metadata_json: &metadata,
            ip: record.ip,
        },
    )
    .await
    .map(|_| {
        crate::metrics::mcp_audit_rows_written().inc();
    })
    .map_err(|err| {
        let cause = crate::error_chain(&err);
        crate::record_audit_write_failure(ACTION_CALL, &format!("insert failed: {cause}"));
        AuditFailed { cause }
    })
}

/// The first half of the ONE row of a performed call (A5): the row, written with the outcome
/// [`Outcome::Started`] BEFORE the call, so that a call whose row cannot be written is never sent. The
/// id comes back for [`finish`], which gives the row its outcome, `bytes` and `sha256` once they are
/// known. Fail closed like [`write`]: a failed insert is counted and logged and the caller does not
/// perform the call.
pub(crate) async fn write_started(
    client: &Client,
    record: &CallRecord<'_>,
) -> Result<Uuid, AuditFailed> {
    let (resource_type, resource_id) = match record.server_id {
        Some(server) => ("Server", Some(server)),
        None => ("Cluster", Some(record.cluster_id)),
    };
    let metadata = metadata_json(record);
    repo::insert_audit_row_returning_id(
        client,
        &repo::AuditRow {
            cluster_id: record.cluster_id,
            actor_id: record.minting_user,
            action: ACTION_CALL,
            resource_type,
            resource_id,
            metadata_json: &metadata,
            ip: record.ip,
        },
    )
    .await
    .map(|id| {
        crate::metrics::mcp_audit_rows_written().inc();
        id
    })
    .map_err(|err| {
        let cause = crate::error_chain(&err);
        crate::record_audit_write_failure(ACTION_CALL, &format!("insert failed: {cause}"));
        AuditFailed { cause }
    })
}

/// The second half of the row of a performed call: the final metadata (`ok` or `error`, the reason,
/// `bytes`, `sha256`, the duration) replaces the `started` one. When it cannot be written the caller
/// is counted and logged and the row stays `started` (the call stands: see `tools::finish_row`).
pub(crate) async fn finish(
    client: &Client,
    id: Uuid,
    record: &CallRecord<'_>,
) -> Result<(), AuditFailed> {
    let metadata = metadata_json(record);
    let failed = |cause: String| {
        crate::record_audit_write_failure(ACTION_CALL, &format!("finish failed: {cause}"));
        AuditFailed { cause }
    };
    match repo::update_audit_metadata(client, id, &metadata).await {
        Ok(1) => Ok(()),
        Ok(_) => Err(failed("the started row was not found".to_string())),
        Err(err) => Err(failed(crate::error_chain(&err))),
    }
}

/// Records first, performs second: runs `insert` (the write of the row) and, ONLY when it succeeded,
/// `perform`. When the insert failed `perform` is not called at all and the failure is returned.
/// `perform` is a closure so that nothing of the call (not even its future) exists until the row does.
pub(crate) async fn audited<T, Fut>(
    insert: impl Future<Output = Result<(), AuditFailed>>,
    perform: impl FnOnce() -> Fut,
) -> Result<T, AuditFailed>
where
    Fut: Future<Output = T>,
{
    insert.await?;
    Ok(perform().await)
}

/// One row per token per minute for DENIED calls; the rest are counted (see the module comment).
#[derive(Debug, Default)]
pub(crate) struct DenialCoalescer {
    seen: Mutex<HashMap<Uuid, (Instant, u32)>>,
}

const COALESCE_WINDOW: Duration = Duration::from_secs(60);
/// Most tokens remembered; past it the entries older than a window go.
const COALESCE_MAX_TOKENS: usize = 10_000;

impl DenialCoalescer {
    /// A denied call of `token` at `now`: `Some(n)` means "write a row, and `n` calls were held back
    /// since the last one", `None` means "do not write, it was counted".
    pub(crate) fn on_denied(&self, token: Uuid, now: Instant) -> Option<u32> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= COALESCE_MAX_TOKENS && !seen.contains_key(&token) {
            seen.retain(|_, (at, _)| now.saturating_duration_since(*at) < COALESCE_WINDOW);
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
        let source = include_str!("audit.rs");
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

    #[tokio::test]
    async fn a_failed_insert_means_the_call_is_not_performed() {
        let performed = std::sync::atomic::AtomicBool::new(false);
        let failing = async {
            Err(AuditFailed {
                cause: "planted".to_string(),
            })
        };
        let result: Result<u8, AuditFailed> = audited(failing, || async {
            performed.store(true, std::sync::atomic::Ordering::SeqCst);
            1u8
        })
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
        // and when the insert succeeds the action runs once, after it
        let order = std::sync::Mutex::new(Vec::new());
        let ok: Result<u8, AuditFailed> = audited(
            async {
                order.lock().unwrap().push("insert");
                Ok(())
            },
            || async {
                order.lock().unwrap().push("perform");
                9u8
            },
        )
        .await;
        assert_eq!(ok, Ok(9));
        assert_eq!(*order.lock().unwrap(), ["insert", "perform"]);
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
