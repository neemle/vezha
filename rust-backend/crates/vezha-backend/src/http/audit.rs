// VEZHA-37: the audit read (slice H6).

use crate::*;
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

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
             FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster for audit", err))?;
    let Some(cluster_row) = cluster_row else {
        return Err(ApiError::not_found(0x00070001, "cluster not found"));
    };
    let cluster = cluster_from_row(&cluster_row);

    let has_access = has_cluster_access_db(client, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00070002, "cluster access denied"));
    }
    let caller_rank = get_caller_cluster_role_db(client, cluster.id, &auth)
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

    if !table_exists(client, "audit_log").await? {
        let response = AuditResponse {
            total: 0,
            page,
            page_size,
            items: Vec::new(),
        };
        return Ok(Json(response));
    }

    let total_row = client
        .query_one(
            "SELECT COUNT(*)::BIGINT AS total \
             FROM audit_log \
             WHERE cluster_id = $1 \
             AND ($2::TIMESTAMPTZ IS NULL OR created_at >= $2) \
             AND ($3::TIMESTAMPTZ IS NULL OR created_at <= $3)",
            &[&cluster_id, &from, &to],
        )
        .await
        .map_err(|err| db_error("failed to count audit entries", err))?;
    let total_count = total_row.get::<_, i64>("total");
    let total = total_count.clamp(0, i64::from(u32::MAX)) as u32;
    let (limit, offset) = (window.page_size, window.offset);

    let rows = client
        .query(
            "SELECT a.id::TEXT AS id, a.actor_type, a.actor_id::TEXT AS actor_id, \
             a.action, a.resource_type, a.resource_id::TEXT AS resource_id, \
             COALESCE(a.metadata::TEXT, '{}') AS metadata, a.ip, a.created_at, \
             EXTRACT(EPOCH FROM (now() - a.created_at))::BIGINT AS age_secs, \
             u.email AS actor_email \
             FROM audit_log a \
             LEFT JOIN app_users u ON u.id = a.actor_id \
             WHERE a.cluster_id = $1 \
             AND ($2::TIMESTAMPTZ IS NULL OR a.created_at >= $2) \
             AND ($3::TIMESTAMPTZ IS NULL OR a.created_at <= $3) \
             ORDER BY a.created_at DESC \
             LIMIT $4 OFFSET $5",
            &[&cluster_id, &from, &to, &limit, &offset],
        )
        .await
        .map_err(|err| db_error("failed to list audit entries", err))?;

    let items = rows
        .iter()
        .map(|row| {
            let metadata_raw: String = row.get("metadata");
            let mut metadata = serde_json::from_str::<serde_json::Value>(&metadata_raw)
                .unwrap_or(serde_json::Value::Null);
            let actor_type = row.get::<_, Option<String>>("actor_type");
            // VEZHA-25 A3 (QA-A3-14): the intent row of an MCP call is `started` until its outcome is
            // recorded; one that nobody finished within the bound is shown as `unknown` (the stored row
            // is not changed)
            if actor_type.as_deref() == Some("McpToken") {
                show_unfinished_call_as_unknown(&mut metadata, row.get::<_, i64>("age_secs"));
            }
            // VEZHA-25 A3 (decision Q8): a row of an MCP token shows the TOKEN's name as its actor, never
            // the e-mail of the human the token acts as (its `actor_id` is that human's id)
            let token_actor = (actor_type.as_deref() == Some("McpToken"))
                .then(|| mcp_token_actor_label(&metadata));
            let actor_email: Option<String> = row.try_get("actor_email").ok().flatten();
            serde_json::json!({
                "id": row.get::<_, String>("id"),
                "actorType": actor_type,
                "actorId": token_actor.as_deref().or(actor_email.as_deref())
                    .unwrap_or_else(|| row.get::<_, Option<&str>>("actor_id").unwrap_or("—")),
                "action": row.get::<_, String>("action"),
                "resourceType": row.get::<_, Option<String>>("resource_type"),
                "resourceId": row.get::<_, Option<String>>("resource_id"),
                "metadata": metadata,
                "ip": row.get::<_, Option<String>>("ip"),
                "createdAt": to_rfc3339(row.get::<_, Timestamp>("created_at")),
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

pub(crate) async fn write_audit_log(
    db: &tokio_postgres::Client,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) {
    let result = exec_audit_insert(
        db,
        cluster_id,
        actor_id,
        action,
        resource_type,
        resource_id,
        metadata_json,
        ip,
    )
    .await;

    if let Err(e) = result {
        record_audit_write_failure(action, &format!("insert failed: {e}"));
    }
}

/// An audit row that could not be written (VEZHA-214): counted (`metrics::audit_write_failures`,
/// the running total is in the line) and logged at ERROR, so a gap in the audit trail is
/// visible to an operator instead of silent. Never fails the request or the session that asked
/// for the row, and never carries the row's content (the metadata of a terminal row is the
/// typed command line): only the action, the cause and the count. `cause` must not hold
/// content either: it is the pool's message or the database's own error text.
pub(crate) fn record_audit_write_failure(action: &str, cause: &str) {
    let total = metrics::audit_write_failures().inc() + 1;
    error!(%action, %cause, failures_total = total, "audit row NOT written");
}

/// `write_audit_log` on a connection of `pool`: the three terminal rows (open, close, typed
/// command) used to be written only `if let Ok(db) = pool.get().await`, so a pool that could
/// not connect dropped them without a trace. Now that failure is recorded like a failed
/// insert (see [`record_audit_write_failure`]); the session is never failed by either.
pub(crate) async fn write_audit_log_on_pool(
    pool: &PgPool,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) {
    match pool.get().await {
        Ok(db) => {
            write_audit_log(
                &db,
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
        Err(e) => record_audit_write_failure(
            action,
            &format!("no database connection (code 0x{:08X})", e.code),
        ),
    }
}

pub(crate) async fn exec_audit_insert(
    db: &tokio_postgres::Client,
    cluster_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    metadata_json: Option<&str>,
    ip: Option<&str>,
) -> Result<u64, tokio_postgres::Error> {
    // Convert metadata_json string to Option<String> to avoid JSONB cast issues with NULL &str
    let metadata_str: Option<String> = metadata_json.map(|s| s.to_string());
    let ip_str: Option<String> = ip.map(|s| s.to_string());
    db.execute(
        "INSERT INTO audit_log \
             (id, cluster_id, actor_id, action, resource_type, \
              resource_id, metadata, ip) \
         VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, \
                 CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ELSE NULL END, $7)",
        &[
            &cluster_id,
            &actor_id,
            &(action.to_string()),
            &(resource_type.to_string()),
            &resource_id,
            &metadata_str,
            &ip_str,
        ],
    )
    .await
}
