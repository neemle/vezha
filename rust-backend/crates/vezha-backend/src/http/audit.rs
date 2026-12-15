// VEZHA-37: the audit read (slice H6). VEZHA-29 S-RAW-13: the statements of this file moved behind the `AuditLog` port of the application
// crate (`PgAuditLog` of the Postgres adapter); what stays here is what the routes DECIDE: the gates, the paging window, the way an MCP
// row is shown, and what a lost audit row costs (a count and an ERROR line, never a failed request).

use crate::*;
use vezha_application::audit_log::{AuditEntry, AuditLog, AuditWindow, PageStep};
use vezha_domain::access::cluster_role_rank;

/// The cluster audit log: Owner and Admin only (VEZHA-138). Its rows carry what
/// the typed-line audit of the terminal recorded, a password typed at a `sudo`
/// prompt included (the backend cannot tell an unechoed line from a command),
/// so the read-only roles must not read it. Membership is checked first, so an
/// outsider keeps the "cluster access denied" 403 of every cluster route; the
/// role is then checked BEFORE the audit table is touched. Platform admins and
/// grant holders rank as Owner (`get_caller_cluster_role_db`).
pub(crate) async fn get_audit_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the gates first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree
    // pool is held while they wait)
    let owner_id = cluster_owner_for_route(&state, cluster_id, "failed to load cluster for audit")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00070001, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00070002, "cluster access denied"));
    }
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .unwrap_or(u8::MAX);
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00070005,
            "Admin or Owner role required to read the audit log",
        ));
    }

    let window = pagination::page_window_u32(
        query.page,
        query.page_size,
        50,
        pagination::LIST_MAX_PAGE_SIZE,
    );
    let (page, page_size) = (window.page_u32(), window.page_size_u32());
    let from = parse_optional_datetime(query.from.as_deref())?;
    let to = parse_optional_datetime(query.to.as_deref())?;

    // the count and the page, on the audit port (a store that has no audit table answers an empty page, as the route always did); the
    // text of a failed step is the one the route always had for that step
    let read = state
        .ports
        .audit_log
        .page(
            cluster_id,
            &AuditWindow { from, to },
            window.page_size,
            window.offset,
        )
        .await
        .map_err(|failure| {
            // VEZHA-29 S-RAW-13d (QC-F5 of the S-RAW-13c QA): a reader that found the audit read busy is told so, not that the database
            // is down: the pages of the audit read run one at a time (`AUDIT_PAGE_CONCURRENCY`) and this one waited for its place in vain
            if failure.step == PageStep::Busy {
                tracing::debug!(error = %failure, "the audit read is busy, the answer is a 503 to retry");
                return ApiError::audit_read_busy();
            }
            let message = match failure.step {
                PageStep::Busy | PageStep::Connect | PageStep::Rows => {
                    "failed to list audit entries"
                }
                PageStep::Exists => "failed to inspect database schema",
                PageStep::Count => "failed to count audit entries",
            };
            repo_read_api_error(message, failure.error)
        })?;
    let total = read.total.clamp(0, i64::from(u32::MAX)) as u32;

    let items = read
        .items
        .iter()
        .map(|row| {
            let mut metadata = serde_json::from_str::<serde_json::Value>(&row.metadata_text)
                .unwrap_or(serde_json::Value::Null);
            let actor_type = Some(row.actor_type.clone());
            // VEZHA-25 A3 (QA-A3-14): the intent row of an MCP call is `started` until its outcome is
            // recorded; one that nobody finished within the bound is shown as `unknown` (the stored row
            // is not changed)
            if actor_type.as_deref() == Some("McpToken") {
                show_unfinished_call_as_unknown(&mut metadata, row.age_secs);
            }
            // VEZHA-25 A3 (decision Q8): a row of an MCP token shows the TOKEN's name as its actor, never
            // the e-mail of the human the token acts as (its `actor_id` is that human's id)
            let token_actor = (actor_type.as_deref() == Some("McpToken"))
                .then(|| mcp_token_actor_label(&metadata));
            let actor_id = row.actor_id.to_string();
            serde_json::json!({
                "id": row.id.to_string(),
                "actorType": actor_type,
                "actorId": token_actor.as_deref().or(row.actor_email.as_deref())
                    .unwrap_or(actor_id.as_str()),
                "action": row.action,
                "resourceType": Some(row.resource_type.as_str()),
                "resourceId": row.resource_id.map(|id| id.to_string()),
                "metadata": metadata,
                "ip": row.ip,
                "createdAt": to_rfc3339(row.created_at),
            })
        })
        .collect();

    let response = AuditResponse {
        total,
        page,
        page_size,
        items,
    };
    Ok(Json(response))
}

/// The status an MCP call row is SHOWN with: `started` while the call may still be running, `unknown`
/// once the row is older than `mcp::audit::STARTED_UNKNOWN_AFTER_SECS` and still `started` (the end of
/// the call was never recorded); every other status as stored.
pub(crate) fn show_unfinished_call_as_unknown(metadata: &mut serde_json::Value, age_secs: i64) {
    let shown = metadata
        .get("status")
        .and_then(serde_json::Value::as_str)
        .map(|stored| crate::mcp::audit::display_status(stored, age_secs).to_string());
    if let (Some(shown), Some(object)) = (shown, metadata.as_object_mut()) {
        object.insert("status".to_string(), serde_json::Value::String(shown));
    }
}

/// The actor shown for a row of an MCP token: `MCP token: <name>` (the name the minting owner chose,
/// stored in the row's metadata, bounded to 64 characters), or `MCP token` when the row has none.
pub(crate) fn mcp_token_actor_label(metadata: &serde_json::Value) -> String {
    match metadata
        .get("tokenName")
        .and_then(serde_json::Value::as_str)
    {
        Some(name) if !name.is_empty() => format!("MCP token: {name}"),
        _ => "MCP token".to_string(),
    }
}

/// Writes one audit row through the audit port. The write is FAIL-OPEN for the caller and never silent: a row that could not be written
/// is counted and logged ([`record_audit_write_failure`]) and the action the user asked for is not failed by it (the policy of every
/// caller since VEZHA-142 / VEZHA-214: the typed lines and the sessions of the platform are evidence of a past action, and losing the
/// row must not undo or block it). The row is written ONCE: there is no retry here (a retry after an answer lost on the way back would
/// be a second row).
///
/// **The wait for the answer is bounded (VEZHA-29 S-RAW-13c, QF-2 of the S-RAW-13b QA).** The session paths write the `TerminalClose` row
/// BEFORE they release the socket, so a write that is never answered would hold a user's session: a write issued into a network black
/// hole within the verify window of its connection waited for the kernel's `tcp_user_timeout` (30 s; the kernel's 15 minutes where an
/// operator's connection string removes the guard). The adapter now gives up on a statement that is not answered within the write bound
/// (S-RAW-13d, QC-F3 of the S-RAW-13c QA: `AUDIT_WRITE_BOUND`, 3 s, measured; it was the pool's statement bound plus a grace, 15.1 s on the
/// audit pool, which held a session end 15 s and 20 s with typed lines queued behind it, and the pool's bound is still the cap of the
/// write bound), throws that connection away (it is never handed out again) and answers
/// `ConnectionLost`; this function counts it like every other lost row (`record_audit_write_failure`: the count, one ERROR line, the
/// action still done). There is NO retry-once instead: where the answer is what was lost the statement had run, and the S-RAW-13b QA
/// measured a DUPLICATE row at 27 of 27 server-to-client cut positions with one; a bounded loss that is counted is the policy, a second
/// row in an audit log is not.
///
/// **Known limit, judged and kept (VEZHA-29 S-RAW-13b, QF-7 of the S-RAW-13 QA; the same on the tree before the move):** the write runs in
/// the future of the caller. A request that is DROPPED (the client went away) while its row is being written leaves the row absent and
/// nothing counted, because a dropped future runs no more code. The window is the checkout of a connection and the one statement: the
/// sweep of `qa_sraw13_cancel_sweep` (the future dropped after its n-th poll) finds the row absent for polls 1 to 3 and the call complete
/// at poll 4 on a pool whose connection is still to be opened, never a row twice, the pool serving the next call (the tree before the
/// move: absent at poll 1, PRESENT at poll 2 because the statement had been sent, complete at poll 3; S-RAW-2c's window removes the
/// verifying round trip of a hot connection, which is the one await the QA counted that the old path never had). Detaching the write (a
/// spawned task) would close the window, at a price this move does not make: a stalled database would then hold the audit pool's
/// connection to the statement bound (15 s) for every dropped request instead of releasing it at the drop. Recorded as a hardening for
/// the owner.
pub(crate) async fn write_audit_log(
    audit: &dyn AuditLog,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) {
    let entry = AuditEntry {
        cluster_id,
        actor_id,
        action: action.to_string(),
        resource_type: resource_type.to_string(),
        resource_id,
        metadata_json: metadata_json.map(str::to_string),
        ip: ip.map(str::to_string),
    };
    if let Err(e) = audit.append(&entry).await {
        // a refusal to give a connection is told apart from a statement that failed (the two causes an operator reads differently), and
        // keeps the words and the code the logs and the alerts already name (the platform's one "no connection" code, 0x00090001);
        // `RepoError`'s text holds the SQLSTATE and the driver's error kind, never a bound value
        if e.is_unavailable() {
            let cause = format!(
                "no database connection (code 0x{:08X})",
                crate::http::api_error::ERR_POOL_UNAVAILABLE
            );
            record_audit_write_unavailable(action, &cause);
        } else {
            record_audit_write_failure(action, &format!("insert failed: {e}"));
        }
    }
}

/// [`record_audit_write_failure`] for a row lost because the audit pool gave no connection (VEZHA-29 S-RAW-13b, QF-2 of the S-RAW-13 QA):
/// the same count and the same ERROR line (same words, same fields, still one line per row), with the running count of THIS cause
/// (`unavailable_total`) and `metrics::audit_write_pool_unavailable` beside it, so that a pool that is too small for its load shows as a rate
/// of its own and not as a statement that failed. Content-free like its sibling.
pub(crate) fn record_audit_write_unavailable(action: &str, cause: &str) {
    record_audit_write_unavailable_gated(&AUDIT_LOSS_LOG_GATE, Instant::now(), action, cause);
}

/// At most one ERROR line per KIND of lost audit row in this long (VEZHA-29 S-RAW-13c, QF-6 of the S-RAW-13b QA): a pool-exhaustion storm
/// of 1,000 rows a second was 1,000 lines a second. The counters stay EXACT (every lost row is counted, see
/// [`record_audit_write_failure`]); the line that gets through carries `held_back`, the rows of its kind whose lines were swallowed since
/// the previous one, and the running totals, so the volume is still known and a rate is the difference of two lines. 10 s, the interval of
/// the platform's other warnings about a database that fails its callers (`BUSY_LOG_INTERVAL`: "the other warnings of the platform's gates
/// are 10 s to 10 min"). In this crate's tests the interval is zero (the tests that read the log capture assert their line, and the gate
/// of a process is shared by all of them): the limit itself is tested through the seam, with a gate and a clock of the test's own.
pub(crate) const AUDIT_LOSS_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// The kinds of lost row that have a line of their own per interval: a statement that failed, and a pool that gave no connection (the two
/// causes an operator reads differently, QF-2 of the S-RAW-13 QA).
pub(crate) const AUDIT_LOSS_KINDS: usize = 2;

/// The gate of those lines: one window per kind, per process.
pub(crate) static AUDIT_LOSS_LOG_GATE: crate::log_gate::KeyedGate<&'static str> =
    crate::log_gate::KeyedGate::new(
        if cfg!(test) {
            std::time::Duration::ZERO
        } else {
            AUDIT_LOSS_LOG_INTERVAL
        },
        AUDIT_LOSS_KINDS,
    );

/// [`record_audit_write_unavailable`] with the gate and the clock given (the seam of the tests). The count is made BEFORE the gate is asked.
pub(crate) fn record_audit_write_unavailable_gated(
    gate: &crate::log_gate::KeyedGate<&'static str>,
    now: Instant,
    action: &str,
    cause: &str,
) {
    let unavailable = metrics::audit_write_pool_unavailable().inc() + 1;
    let total = metrics::audit_write_failures().inc() + 1;
    if let Some(held_back) = gate.due("unavailable", now) {
        error!(%action, %cause, failures_total = total, unavailable_total = unavailable, held_back, "audit row NOT written");
    }
}

/// An audit row that could not be written (VEZHA-214): counted (`metrics::audit_write_failures`,
/// the running total is in the line) and logged at ERROR, so a gap in the audit trail is
/// visible to an operator instead of silent. Never fails the request or the session that asked
/// for the row, and never carries the row's content (the metadata of a terminal row is the
/// typed command line): only the action, the cause and the count. `cause` must not hold
/// content either: it is the pool's message or the database's own error text.
///
/// The ERROR line is rate limited per kind ([`AUDIT_LOSS_LOG_INTERVAL`]); the COUNT never is.
pub(crate) fn record_audit_write_failure(action: &str, cause: &str) {
    record_audit_write_failure_gated(&AUDIT_LOSS_LOG_GATE, Instant::now(), action, cause);
}

/// [`record_audit_write_failure`] with the gate and the clock given (the seam of the tests).
pub(crate) fn record_audit_write_failure_gated(
    gate: &crate::log_gate::KeyedGate<&'static str>,
    now: Instant,
    action: &str,
    cause: &str,
) {
    let total = metrics::audit_write_failures().inc() + 1;
    if let Some(held_back) = gate.due("failed", now) {
        error!(%action, %cause, failures_total = total, held_back, "audit row NOT written");
    }
}

/// [`write_audit_log`] under the name the callers of the pool-holding spelling have (the three terminal rows: open, close, typed
/// command; the rows of the remote actions): they used to be written only `if let Ok(db) = pool.get().await`, so a pool that could not
/// connect dropped them without a trace. A connection that cannot be had is recorded like a failed insert (see
/// [`record_audit_write_failure`]); the session is never failed by either. The pool is the port's now; the name stays because the
/// source-pin tests of VEZHA-138 / VEZHA-214 read the call sites by it.
pub(crate) async fn write_audit_log_on_pool(
    audit: &dyn AuditLog,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) {
    write_audit_log(
        audit,
        cluster_id,
        actor_id,
        action,
        resource_type,
        resource_id,
        metadata_json,
        ip,
    )
    .await;
}
