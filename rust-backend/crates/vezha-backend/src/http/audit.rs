// VEZHA-37: the audit read (slice H6).

use crate::*;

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
            let metadata = serde_json::from_str::<serde_json::Value>(&metadata_raw)
                .unwrap_or(serde_json::Value::Null);
            let actor_email: Option<String> = row.try_get("actor_email").ok().flatten();
            serde_json::json!({
                "id": row.get::<_, String>("id"),
                "actorType": row.get::<_, Option<String>>("actor_type"),
                "actorId": actor_email.as_deref()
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
