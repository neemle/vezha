// VEZHA-37: clusters, members and invitations (slice H4).

use crate::*;
use vezha_domain::access::{cluster_role_rank, is_valid_cluster_role};
use vezha_domain::entities::Cluster;

pub(crate) async fn create_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateClusterRequest>,
) -> Result<(StatusCode, Json<ClusterResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster = Cluster {
        id: Uuid::new_v4(),
        owner_id: auth.user_id,
        name: payload.name,
        offline_threshold_seconds: payload.offline_threshold_seconds.unwrap_or(120),
        metric_window_config_json: None,
        selected_charts_json: None,
        enabled_collectors_json: None,
        created_at: datetime::now(),
    };

    ensure_legacy_user_row(client, state.ports.accounts.as_ref(), auth.user_id).await?;
    client
        .execute(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &cluster.id,
                &cluster.owner_id,
                &cluster.name,
                &cluster.offline_threshold_seconds,
                &cluster.created_at,
            ],
        )
        .await
        .map_err(|err| db_error("failed to create cluster", err))?;

    let response = cluster_to_response(&cluster);
    Ok((StatusCode::CREATED, Json(response)))
}

pub(crate) async fn list_clusters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ClusterListQuery>,
) -> Result<Json<Vec<ClusterResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let search_term = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(escape_like);

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = match client
        .query(
            concat!(
                "SELECT DISTINCT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                    c.metric_window_config_json, c.selected_charts_json, c.created_at \
             FROM clusters c \
             LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $1 \
             LEFT JOIN cluster_access_grants cag ON cag.cluster_id = c.id AND cag.user_id = $1 \
             WHERE (c.owner_id = $1 OR cm.user_id IS NOT NULL \
                OR cag.user_id IS NOT NULL) \
                AND ($2::TEXT IS NULL OR c.name ILIKE '%' || $2 || '%') \
                AND ",
                owner_standing::cluster_visible_to_members_sql!("$3"),
                " ORDER BY c.created_at ASC"
            ),
            &[&auth.user_id, &search_term, &auth.is_admin],
        )
        .await
    {
        Ok(rows) => rows,
        Err(err) if is_undefined_table(&err) => client
            .query(
                concat!(
                    "SELECT DISTINCT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                        c.metric_window_config_json, c.selected_charts_json, c.created_at \
                 FROM clusters c \
                 LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $1 \
                 WHERE (c.owner_id = $1 OR cm.user_id IS NOT NULL) \
                 AND ($2::TEXT IS NULL OR c.name ILIKE '%' || $2 || '%') \
                 AND ",
                    owner_standing::cluster_visible_to_members_sql!("$3"),
                    " ORDER BY c.created_at ASC"
                ),
                &[&auth.user_id, &search_term, &auth.is_admin],
            )
            .await
            .map_err(|fallback_err| db_error("failed to list clusters", fallback_err))?,
        Err(err) => return Err(db_error("failed to list clusters", err)),
    };

    let clusters = rows
        .iter()
        .map(cluster_from_row)
        .map(|cluster| cluster_to_response(&cluster))
        .collect();
    Ok(Json(clusters))
}

pub(crate) async fn get_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<ClusterResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = match client
        .query_opt(
            concat!(
                "SELECT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                    c.metric_window_config_json, c.selected_charts_json, c.created_at \
             FROM clusters c \
             LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $2 \
             LEFT JOIN cluster_access_grants cag ON cag.cluster_id = c.id AND cag.user_id = $2 \
             WHERE c.id = $1 AND \
                 ($3::BOOLEAN OR c.owner_id = $2 OR cm.user_id IS NOT NULL OR cag.user_id IS NOT NULL) \
                 AND ",
                owner_standing::cluster_visible_to_members_sql!("$3")
            ),
            &[&cluster_id, &auth.user_id, &auth.is_admin],
        )
        .await
    {
        Ok(row) => row,
        Err(err) if is_undefined_table(&err) => client
            .query_opt(
                concat!(
                    "SELECT c.id, c.owner_id, c.name, c.offline_threshold_seconds, \
                        c.metric_window_config_json, c.selected_charts_json, c.created_at \
                 FROM clusters c \
                 LEFT JOIN cluster_members cm ON cm.cluster_id = c.id AND cm.user_id = $2 \
                 WHERE c.id = $1 AND ($3::BOOLEAN OR c.owner_id = $2 OR cm.user_id IS NOT NULL) \
                 AND ",
                    owner_standing::cluster_visible_to_members_sql!("$3")
                ),
                &[&cluster_id, &auth.user_id, &auth.is_admin],
            )
            .await
            .map_err(|fallback_err| db_error("failed to load cluster", fallback_err))?,
        Err(err) => return Err(db_error("failed to load cluster", err)),
    };

    let cluster = row.ok_or_else(|| ApiError::forbidden(0x00020001, "cluster access denied"))?;
    let cluster = cluster_from_row(&cluster);
    Ok(Json(cluster_to_response(&cluster)))
}

pub(crate) async fn update_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<UpdateClusterRequest>,
) -> Result<Json<ClusterResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let UpdateClusterRequest {
        name,
        offline_threshold_seconds,
        metric_window_config_json,
        selected_charts,
        enabled_collectors,
    } = payload;
    let invalid_chart_ids = selected_charts
        .as_deref()
        .map(find_invalid_chart_ids)
        .unwrap_or_default();
    if !invalid_chart_ids.is_empty() {
        return Err(ApiError::bad_request(
            0x00020004,
            format!("Invalid chart ids: {}", invalid_chart_ids.join(", ")),
        ));
    }
    let selected_charts_json = selected_charts
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|err| {
            ApiError::internal(
                0x00020005,
                format!("failed to serialize selected charts: {err}"),
            )
        })?;
    let enabled_collectors_json = enabled_collectors
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|err| {
            ApiError::internal(
                0x00020006,
                format!("failed to serialize enabled collectors: {err}"),
            )
        })?;

    // the cluster's owner and the access gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait)
    let owner_id = cluster_owner_for_route(&state, cluster_id, "failed to load cluster owner")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020007, "cluster not found"))?;

    if owner_id != auth.user_id && !auth.is_admin {
        // Check if user is a cluster-level Admin member (VEZHA-81: not of a deleted
        // owner's cluster: the answer below is the non-member's)
        let owner_hides_cluster = cluster_hidden_from_caller_db(&state, cluster_id, &auth).await?;
        let is_cluster_admin = !owner_hides_cluster
            && state
                .ports
                .cluster_access
                .member_role(cluster_id, auth.user_id)
                .await
                .map_err(|e| repo_read_api_error("failed to check cluster membership", e))?
                .is_some_and(|role| role == "Admin");
        if !is_cluster_admin {
            return Err(refuse_role(
                &auth,
                GateResource::Cluster(cluster_id),
                "Admin",
                "unknown",
                0x00020008,
                "cluster update denied",
            ));
        }
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_one(
            "UPDATE clusters \
             SET name = COALESCE($2, name), \
                 offline_threshold_seconds = COALESCE($3, offline_threshold_seconds), \
                 metric_window_config_json = COALESCE($4, metric_window_config_json), \
                 selected_charts_json = COALESCE($5, selected_charts_json), \
                 enabled_collectors_json = COALESCE($6, enabled_collectors_json) \
             WHERE id = $1 \
             RETURNING id, owner_id, name, offline_threshold_seconds, \
                       metric_window_config_json, selected_charts_json, \
                       enabled_collectors_json, created_at",
            &[
                &cluster_id,
                &name,
                &offline_threshold_seconds,
                &metric_window_config_json,
                &selected_charts_json,
                &enabled_collectors_json,
            ],
        )
        .await
        .map_err(|err| db_error("failed to update cluster", err))?;

    let cluster = cluster_from_row(&row);
    Ok(Json(cluster_to_response(&cluster)))
}

/// The one statement of `delete_cluster` (VEZHA-68). `otps` is polymorphic (`otp_type`,
/// `subject_id`: no foreign key can point at two tables), so the cluster's `cluster_join` code
/// is removed explicitly, in the same statement as the cluster's row: an error in either step
/// undoes the other. Everything else of the cluster goes by foreign-key cascade, as before. No
/// `BEGIN`: the pool's one connection is shared by every task (the precedent is
/// `ISSUE_LICENSE_SQL`).
pub(crate) const DELETE_CLUSTER_SQL: &str = "WITH dead_otps AS ( \
       DELETE FROM otps WHERE otp_type = 'cluster_join' AND subject_id = $1 RETURNING 1 \
     ) \
     DELETE FROM clusters WHERE id = $1";

pub(crate) async fn delete_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the owner check first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool is held while
    // it waits)
    let owner_id = cluster_owner_for_route(
        &state,
        cluster_id,
        "failed to load cluster owner for delete",
    )
    .await?
    .ok_or_else(|| ApiError::not_found(0x0002000B, "cluster not found"))?;
    if owner_id != auth.user_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Owner",
            "unknown",
            0x0002000C,
            "cluster delete denied",
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let has_server = client
        .query_opt(
            "SELECT 1 FROM servers WHERE cluster_id = $1 LIMIT 1",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to check cluster servers for delete", err))?
        .is_some();
    if has_server {
        return Err(ApiError::conflict(
            0x0002000D,
            "Cannot delete cluster with existing servers. Remove all servers first.",
        ));
    }

    // ONE statement: the cluster's join code of the unified `otps` table goes with its row
    // (VEZHA-68), all or nothing (see `DELETE_CLUSTER_SQL`)
    client
        .execute(DELETE_CLUSTER_SQL, &[&cluster_id])
        .await
        .map_err(|err| db_error("failed to delete cluster", err))?;
    // the cluster's rules and groups went with it (ON DELETE CASCADE): drop its cache entry (VEZHA-114 QA)
    // (VEZHA-33 S1, step (f): the connection is given back before the NATS publish)
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats().as_ref(), cluster_id).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn add_cluster_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<AddClusterMemberRequest>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    if !is_valid_cluster_role(&payload.role) {
        return Err(ApiError::bad_request(0x00020011, "invalid cluster role"));
    }

    let requested_rank = cluster_role_rank(&payload.role);

    // the role gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool is held while
    // it waits)
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020012, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020013,
            "cluster membership change denied",
        ));
    }
    if requested_rank < caller_rank {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:grant_not_above_own",
            role_label(Some(caller_rank)),
            0x00020014,
            "cannot grant role higher than own",
        ));
    }

    let pool = &state.business_db;
    let mut conn = pool.get().await?;
    let email = payload.email.trim().to_lowercase();
    // VEZHA-33 D2 (handoff item 12): the lookup of the person and the insert of the member or the
    // invitation are one transaction. Two requests that add the same address to the same
    // cluster need no lock of their own (VEZHA-33 D2 QA-fix: the advisory lock that was here
    // closed nothing): the unique constraints of `cluster_members` and of
    // `idx_cluster_invitations_cluster_email` make the second insert wait for the first
    // transaction and then lose with the usual conflict.
    let tx = conn
        .begin()
        .await
        .map_err(|e| db_error("failed to add cluster member", e))?;
    let member_row = tx
        .query_opt("SELECT id FROM app_users WHERE email = $1", &[&email])
        .await
        .map_err(|e| db_error("failed to load member user", e))?;

    if let Some(row) = member_row {
        let member_id: Uuid = row.get("id");
        let insert = tx
            .execute(
                "INSERT INTO cluster_members \
                 (cluster_id, user_id, role) VALUES ($1, $2, $3)",
                &[&cluster_id, &member_id, &payload.role],
            )
            .await;
        return match insert {
            Ok(_) => {
                tx.commit()
                    .await
                    .map_err(|e| db_error("failed to add cluster member", e))?;
                Ok(StatusCode::OK.into_response())
            }
            Err(err) if is_unique_violation(&err) => {
                let _ = tx.rollback().await;
                Err(ApiError::conflict(0x00020015, "member already exists"))
            }
            Err(err) => Err(db_error("failed to add cluster member", err)),
        };
    }

    // User doesn't exist — create invitation
    let inv_id = Uuid::new_v4();
    let insert = tx
        .execute(
            "INSERT INTO cluster_invitations \
             (id, cluster_id, email, role, invited_by_user_id) \
             VALUES ($1, $2, $3, $4, $5)",
            &[&inv_id, &cluster_id, &email, &payload.role, &auth.user_id],
        )
        .await;
    match insert {
        Ok(_) => {
            tx.commit()
                .await
                .map_err(|e| db_error("failed to create invitation", e))?;
            Ok(Json(serde_json::json!({ "invited": true })).into_response())
        }
        Err(err) if is_unique_violation(&err) => {
            let _ = tx.rollback().await;
            Err(ApiError::conflict(
                0x00020016,
                "invitation already pending for this email",
            ))
        }
        Err(err) => Err(db_error("failed to create invitation", err)),
    }
}

/// The owner of the cluster a membership change (remove a member, change a role) is about, read AFTER the caller's role was resolved:
/// the cluster is there (that role came from it). A cluster deleted between the two reads is the fixed 500 `failed to load cluster
/// owner` (what the `query_one` of this read made of "no row" before PG2b), not a 404: the request had already passed the cluster's
/// own 404.
pub(crate) async fn cluster_owner_for_membership_change(
    state: &AppState,
    cluster_id: Uuid,
) -> Result<Uuid, ApiError> {
    state
        .ports
        .clusters
        .owner(cluster_id)
        .await
        .map_err(|e| repo_read_api_error("failed to load cluster owner", e))?
        .ok_or_else(|| {
            error!("failed to load cluster owner: the cluster was deleted while the request was running");
            ApiError::internal(0x00FF0002, "failed to load cluster owner")
        })
}

pub(crate) async fn remove_cluster_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, user_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let user_id = parse_uuid(&user_id)?;

    // the gates first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool is held while they
    // wait)
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x0002001C, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x0002001D,
            "cluster membership change denied",
        ));
    }

    // Check if target is the owner
    let owner_id = cluster_owner_for_membership_change(&state, cluster_id).await?;
    if user_id == owner_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:owner_is_not_removable",
            role_label(Some(caller_rank)),
            0x0002001E,
            "owner cannot be removed",
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    // Check target role — cannot remove equal or higher role
    let target_row = client
        .query_opt(
            "SELECT role FROM cluster_members \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &user_id],
        )
        .await
        .map_err(|e| db_error("failed to load target member role", e))?;
    let target_row =
        target_row.ok_or_else(|| ApiError::not_found(0x0002001F, "cluster member not found"))?;
    let target_role: String = target_row.get("role");
    let target_rank = cluster_role_rank(&target_role);
    if target_rank <= caller_rank && user_id != auth.user_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:target_below_caller",
            role_label(Some(caller_rank)),
            0x00020020,
            "cannot remove member with equal or higher role",
        ));
    }

    client
        .execute(
            "DELETE FROM cluster_members \
             WHERE cluster_id = $1 AND user_id = $2",
            &[&cluster_id, &user_id],
        )
        .await
        .map_err(|e| db_error("failed to remove cluster member", e))?;

    Ok(StatusCode::NO_CONTENT)
}

// ── TASK-028-D: Update member role ──────────────────────────────

pub(crate) async fn update_member_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, user_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateClusterMemberRequest>,
) -> Result<Json<ClusterMemberResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let user_id = parse_uuid(&user_id)?;

    if !is_valid_cluster_role(&payload.role) {
        return Err(ApiError::bad_request(0x00020027, "invalid cluster role"));
    }
    let new_rank = cluster_role_rank(&payload.role);

    // the gates first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020028, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020029,
            "cluster membership change denied",
        ));
    }

    // Cannot change the owner's role
    let owner_id = cluster_owner_for_membership_change(&state, cluster_id).await?;
    if user_id == owner_id {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:owner_role_is_fixed",
            role_label(Some(caller_rank)),
            0x0002002A,
            "cannot change owner role",
        ));
    }

    // Cannot assign role higher than own
    if new_rank < caller_rank {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:grant_not_above_own",
            role_label(Some(caller_rank)),
            0x0002002B,
            "cannot assign role higher than own",
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE cluster_members SET role = $3 \
             WHERE cluster_id = $1 AND user_id = $2 \
             RETURNING user_id",
            &[&cluster_id, &user_id, &payload.role],
        )
        .await
        .map_err(|e| db_error("failed to update member role", e))?
        .ok_or_else(|| ApiError::not_found(0x0002002C, "cluster member not found"))?;
    let member_id: Uuid = row.get("user_id");

    let user = load_user_by_id(state.ports.accounts.as_ref(), member_id)
        .await?
        .ok_or_else(|| ApiError::internal(0x0002002D, "member user missing"))?;

    Ok(Json(ClusterMemberResponse {
        user_id: user.id.to_string(),
        email: user.email,
        name: user.name,
        role: payload.role,
        created_at: to_rfc3339(user.created_at),
    }))
}

/// The unified `otps` row of a reconnect code (VEZHA-33 D2 QA-fix, finding 3). It is written only
/// while the server row still exists: `otps` is polymorphic and has no foreign key, so a mint
/// overtaken by the server delete would leave an orphan row. `FOR KEY SHARE` is the lock a foreign
/// key takes; `delete_server` locks the server row first (`LOCK_SERVER_ROW_SQL`), so the delete
/// either finished before this statement (nothing is written) or waits for it and then sweeps the
/// row it wrote. One statement, so a failure of it (VEZHA-229) is still logged and never fails the
/// mint.
pub(crate) const RECONNECT_OTP_UNIFIED_UPSERT_SQL: &str = "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
     SELECT 'server_reconnect', $1::uuid, $2::text, $3::timestamptz \
     WHERE EXISTS (SELECT 1 FROM servers WHERE id = $1::uuid FOR KEY SHARE) \
     ON CONFLICT (otp_type, subject_id) DO UPDATE \
     SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0";

/// The unified `otps` row of a join code, written only while the cluster row exists (finding 3).
/// No row lock: the cluster delete is one statement without a transaction, and a lock here could
/// meet it in the opposite order (the delete holds the join row of `otps`, waits for the cluster
/// row), so this closes the "delete finished first" case only.
pub(crate) const JOIN_OTP_UNIFIED_UPSERT_SQL: &str = "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
     SELECT 'cluster_join', $1::uuid, $2::text, $3::timestamptz \
     WHERE EXISTS (SELECT 1 FROM clusters WHERE id = $1::uuid) \
     ON CONFLICT (otp_type, subject_id) DO UPDATE \
     SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0";

/// The legacy `cluster_join_otps` row of a join code, written with the guess count back at zero
/// (VEZHA-165), and the expiry of the row it replaced (VEZHA-208 E-UX1). The CTE reads the table as
/// the statement began, so the previous expiry is the one of the code this mint overwrote, or NULL
/// when the cluster had none (a redeemed code is deleted, so a spent code is not "previous"). No row
/// lock: the answer is advice for the operator, the upsert alone decides which code is current.
pub(crate) const JOIN_OTP_UPSERT_SQL: &str = "WITH previous AS ( \
       SELECT expires_at FROM cluster_join_otps WHERE cluster_id = $1 \
     ), written AS ( \
       INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ($1, $2, $3) \
       ON CONFLICT (cluster_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL \
       RETURNING cluster_id \
     ) \
     SELECT (SELECT expires_at FROM previous) AS previous_expires_at, \
            (SELECT count(*) FROM written) AS written";

/// The expiry of the join code a mint voided, `None` when it voided nothing that was alive: no row
/// before, or a row that had already expired (an expired code is dead whatever the mint does, so
/// reporting it as "replaced" would cry wolf).
pub(crate) fn voided_join_code_expiry(
    previous_expires_at: Option<Timestamp>,
    now: Timestamp,
) -> Option<Timestamp> {
    previous_expires_at.filter(|expires_at| *expires_at > now)
}

pub(crate) async fn generate_join_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<OtpResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the gates first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree
    // pool is held while they wait)
    let owner_id =
        cluster_owner_for_route(&state, cluster_id, "failed to load cluster for join OTP")
            .await?
            .ok_or_else(|| ApiError::not_found(0x0003000B, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0003000C, "cluster access denied"));
    }
    // VEZHA-197: membership is not enough to enrol a server (see `OTP_MINT_MIN_ROLE`);
    // checked before any code is generated or stored.
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth).await?;
    if !caller_may_mint_otp(caller_rank) {
        return Err(otp_role_denied(
            &auth,
            GateResource::Cluster(cluster_id),
            caller_rank,
            0x0003002A,
            "generate a server join OTP",
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let otp = enrolment_code::generate();
    let expires_at = datetime::plus_minutes(datetime::now(), 10);
    // Write to legacy table for backwards compat with grpc_modes.rs. A new code starts
    // with no guesses taken (VEZHA-165): without `attempts = 0` a code minted over a
    // locked one would stay locked. The same statement reads the code it replaces (VEZHA-208
    // E-UX1): a cluster holds ONE outstanding join code, so a second mint voids the first, and
    // the answer says so (the old code's expiry, never the old code).
    let previous_expires_at: Option<Timestamp> = client
        .query_one(JOIN_OTP_UPSERT_SQL, &[&cluster_id, &otp, &expires_at])
        .await
        .map_err(|err| db_error("failed to persist cluster join OTP", err))?
        .get("previous_expires_at");
    let voided = voided_join_code_expiry(previous_expires_at, datetime::now());
    // Write to unified otps table (enrolment reads only the legacy table; the count is
    // reset here too so the two rows never disagree). VEZHA-229: the row is only read back
    // by the start-up hydration, so a failure does not fail the mint (the legacy row, which
    // enrolment reads, is stored), but it is no longer swallowed: the warning names the
    // cluster and the database's error, never the code.
    if let Err(e) = client
        .execute(
            JOIN_OTP_UNIFIED_UPSERT_SQL,
            &[&cluster_id, &otp, &expires_at],
        )
        .await
    {
        warn!(error = %error_chain(&e), %cluster_id, "failed to store the unified otps row of a join code; the code in cluster_join_otps, which enrolment reads, is stored");
    }

    // VEZHA-226: a SUCCESSFUL mint of a code that enrols a server is a sensitive allowed
    // action like the exec / VNC / container / integrity rows (VEZHA-211, VEZHA-217): one
    // row with the ids and never the code. A refusal is only logged (`refuse_role`).
    // (VEZHA-29 S-RAW-13: the row goes through the audit port, on a pool of its own; the connection of the in-tree pool that wrote the
    // code is given back first, so the route never holds one pool's connection while it waits for the other's)
    drop(_pool_guard);
    write_audit_log(
        state.ports.audit_log.as_ref(),
        cluster_id,
        auth.user_id,
        "JoinOtpGenerate",
        "Cluster",
        Some(cluster_id),
        None,
        extract_client_ip(&headers).as_deref(),
    )
    .await;

    Ok(Json(OtpResponse {
        otp,
        expires_at: to_rfc3339(expires_at),
        replaced_previous: Some(voided.is_some()),
        previous_expires_at: voided.map(to_rfc3339),
        server_id: None,
    }))
}

pub(crate) async fn generate_reconnect_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<OtpResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // the server's cluster, the path check, the cluster's maker and the gates first, all on the directory pool (VEZHA-35 PG2c-2,
    // PG2c-1b QA F-1: no connection of the in-tree pool is held while they wait). The server row was read whole for its cluster
    // alone; the port reads that column.
    let server_cluster = state
        .ports
        .cluster_access
        .server_cluster(server_id)
        .await
        .map_err(|e| repo_read_api_error("failed to load server for reconnect OTP", e))?
        .ok_or_else(|| ApiError::not_found(0x0003000F, "server not found"))?;
    // VEZHA-145: a path whose cluster is not the server's answers as an unknown server.
    if !path_cluster_owns_server(&cluster_id, server_cluster) {
        return Err(ApiError::not_found(0x0003000F, "server not found"));
    }

    let owner_id = cluster_owner_for_route(
        &state,
        server_cluster,
        "failed to load cluster for reconnect OTP",
    )
    .await?
    .ok_or_else(|| ApiError::not_found(0x00030010, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, server_cluster, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030011, "server access denied"));
    }
    // VEZHA-197: a reconnect code lets an agent take the server record over and rotate
    // its identity secret (see `OTP_MINT_MIN_ROLE`). The role is the caller's role in the
    // cluster of the SERVER (`server_cluster`, read from the server row), never the path's
    // {cluster_id}, which must be the server's own (VEZHA-145). Checked before any code is generated.
    let caller_rank = get_caller_cluster_role_db(&state, server_cluster, &auth).await?;
    if !caller_may_mint_otp(caller_rank) {
        return Err(otp_role_denied(
            &auth,
            GateResource::Server(server_id),
            caller_rank,
            0x0003002C,
            "generate a server reconnect OTP",
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let otp = enrolment_code::generate();
    let expires_at = datetime::plus_minutes(datetime::now(), 10);
    // Write to legacy table for backwards compat with grpc_modes.rs; a new code starts
    // with no guesses taken (VEZHA-165), as on the join route.
    client
        .execute(
            "INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (server_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL",
            &[&server_id, &otp, &expires_at],
        )
        .await
        .map_err(|err| db_error("failed to persist reconnect OTP", err))?;
    // Write to unified otps table (see the join route, VEZHA-229: logged, never swallowed)
    if let Err(e) = client
        .execute(
            RECONNECT_OTP_UNIFIED_UPSERT_SQL,
            &[&server_id, &otp, &expires_at],
        )
        .await
    {
        warn!(error = %error_chain(&e), %server_id, "failed to store the unified otps row of a reconnect code; the code in server_reconnect_otps, which enrolment reads, is stored");
    }

    // VEZHA-226: see `generate_join_otp`; the row is under the cluster of the SERVER.
    drop(_pool_guard);
    write_audit_log(
        state.ports.audit_log.as_ref(),
        server_cluster,
        auth.user_id,
        "ReconnectOtpGenerate",
        "Server",
        Some(server_id),
        None,
        extract_client_ip(&headers).as_deref(),
    )
    .await;

    Ok(Json(OtpResponse {
        otp,
        expires_at: to_rfc3339(expires_at),
        replaced_previous: None,
        previous_expires_at: None,
        // VEZHA-208 E-UX3 (Q2): the card of the page is chosen by this field; without it a reconnect code
        // was drawn as a join code with a command the enrolment refused
        server_id: Some(server_id.to_string()),
    }))
}

// ── TASK-029-A: Cluster membership parity ────────────────────────

pub(crate) async fn get_cluster_my_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<ClusterMyRoleResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // (PG2b: the owner, the owner's standing and the member row are read through the clusters and the access ports; the route holds no
    // connection of the in-tree pool)
    let owner_id = cluster_owner_for_route(&state, cluster_id, "failed to load cluster")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020035, "cluster not found"))?;

    // VEZHA-81: a deleted owner's cluster answers as to a non-member
    if cluster_hidden_from_caller_db(&state, cluster_id, &auth).await? {
        return Err(ApiError::forbidden(
            codes::ERR_CLUSTER_ACCESS_DENIED,
            "cluster access denied",
        ));
    }
    if owner_id == auth.user_id {
        return Ok(Json(ClusterMyRoleResponse {
            role: Some("Owner".to_string()),
            is_platform_admin: auth.is_admin,
        }));
    }
    let role = state
        .ports
        .cluster_access
        .member_role(cluster_id, auth.user_id)
        .await
        .map_err(|e| repo_read_api_error("failed to load member role", e))?;
    if role.is_none() && !auth.is_admin {
        return Err(ApiError::forbidden(
            codes::ERR_CLUSTER_ACCESS_DENIED,
            "cluster access denied",
        ));
    }
    Ok(Json(ClusterMyRoleResponse {
        role,
        is_platform_admin: auth.is_admin,
    }))
}

pub(crate) async fn list_cluster_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ClusterMemberResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the access gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait)
    let owner_id = cluster_owner_for_route(&state, cluster_id, "failed to load cluster")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020039, "cluster not found"))?;
    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0002003A, "cluster access denied"));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let mut members = Vec::new();
    let owner = load_user_by_id(state.ports.accounts.as_ref(), owner_id).await?;
    if let Some(owner) = owner {
        members.push(ClusterMemberResponse {
            user_id: owner.id.to_string(),
            email: owner.email,
            name: owner.name,
            role: "Owner".to_string(),
            created_at: to_rfc3339(owner.created_at),
        });
    }
    let rows = client
        .query(
            "SELECT cm.user_id, cm.role, u.email, u.name, u.created_at \
             FROM cluster_members cm \
             JOIN app_users u ON u.id = cm.user_id \
             WHERE cm.cluster_id = $1 \
             ORDER BY u.name ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list cluster members", e))?;
    for row in &rows {
        members.push(ClusterMemberResponse {
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            email: row.get("email"),
            name: row.get("name"),
            role: row.get("role"),
            created_at: to_rfc3339(row.get("created_at")),
        });
    }
    Ok(Json(members))
}

pub(crate) async fn list_cluster_invitations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ClusterInvitationResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the role gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x0002003D, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x0002003E,
            "admin access required",
        ));
    }

    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, cluster_id, email, role, invited_by_user_id, created_at \
             FROM cluster_invitations WHERE cluster_id = $1 \
             ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list invitations", e))?;

    let invitations = rows
        .iter()
        .map(|row| ClusterInvitationResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            email: row.get("email"),
            role: row.get("role"),
            invited_by_user_id: row.get::<_, Uuid>("invited_by_user_id").to_string(),
            created_at: to_rfc3339(row.get("created_at")),
        })
        .collect();
    Ok(Json(invitations))
}

pub(crate) async fn update_cluster_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, invitation_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateClusterInvitationRequest>,
) -> Result<Json<ClusterInvitationResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let invitation_id = parse_uuid(&invitation_id)?;

    if !is_valid_cluster_role(&payload.role) {
        return Err(ApiError::bad_request(0x0002003F, "invalid cluster role"));
    }

    // the gates first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool is held while they
    // wait)
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020041, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020042,
            "admin access required",
        ));
    }
    let new_rank = cluster_role_rank(&payload.role);
    if new_rank < caller_rank {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "rule:grant_not_above_own",
            role_label(Some(caller_rank)),
            0x00020043,
            "cannot assign role higher than own",
        ));
    }

    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE cluster_invitations SET role = $3 \
             WHERE id = $1 AND cluster_id = $2 \
             RETURNING id, cluster_id, email, role, invited_by_user_id, created_at",
            &[&invitation_id, &cluster_id, &payload.role],
        )
        .await
        .map_err(|e| db_error("failed to update invitation", e))?
        .ok_or_else(|| ApiError::not_found(0x00020044, "invitation not found"))?;

    Ok(Json(ClusterInvitationResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
        email: row.get("email"),
        role: row.get("role"),
        invited_by_user_id: row.get::<_, Uuid>("invited_by_user_id").to_string(),
        created_at: to_rfc3339(row.get("created_at")),
    }))
}

pub(crate) async fn cancel_cluster_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, invitation_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let invitation_id = parse_uuid(&invitation_id)?;

    // the role gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth)
        .await?
        .ok_or_else(|| ApiError::not_found(0x00020046, "cluster not found"))?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00020047,
            "admin access required",
        ));
    }

    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let removed = client
        .execute(
            "DELETE FROM cluster_invitations WHERE id = $1 AND cluster_id = $2",
            &[&invitation_id, &cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to cancel invitation", e))?;
    if removed == 0 {
        return Err(ApiError::not_found(0x00020048, "invitation not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// VEZHA-75: the servers of cluster `$1` that count as online with offline threshold `$2`
/// (seconds): not platform-paused and seen (`servers.last_seen_at`, written by the agent hello and
/// by the presence refresh of a live stream, in whichever process holds the stream) within the
/// threshold.
pub(crate) const ONLINE_SERVERS_SQL: &str = "SELECT COUNT(*)::BIGINT AS online_servers FROM servers \
     WHERE cluster_id = $1 AND NOT platform_paused \
     AND last_seen_at > NOW() - make_interval(secs => $2)";

pub(crate) async fn get_cluster_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<ClusterStatsResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // The cluster row (its offline threshold is needed below) is read on a connection that goes back BEFORE the access gate (VEZHA-35
    // PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool is held while the gate waits for the directory pool); the counts take
    // one after it.
    let cluster = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        let cluster_row = read_client
            .query_opt(
                "SELECT id, owner_id, name, offline_threshold_seconds, created_at \
                 FROM clusters WHERE id = $1",
                &[&cluster_id],
            )
            .await
            .map_err(|err| db_error("failed to load cluster for stats", err))?;
        let Some(cluster_row) = cluster_row else {
            return Err(ApiError::not_found(0x0004001C, "cluster not found"));
        };
        cluster_from_row(&cluster_row)
    };

    let has_access = has_cluster_access_db(&state, cluster.id, cluster.owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0004001D, "cluster access denied"));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let stats_row = client
        .query_one(
            "SELECT \
                 (SELECT COUNT(*) FROM servers WHERE cluster_id = $1)::BIGINT AS total_servers, \
                 (SELECT COUNT(*) FROM incidents WHERE cluster_id = $1 \
                  AND ended_at IS NULL AND acknowledged_at IS NULL)::BIGINT \
                  AS unacknowledged_incidents, \
                 (SELECT COUNT(*) FROM incidents WHERE cluster_id = $1 \
                  AND ended_at IS NULL)::BIGINT \
                  AS active_incidents",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to load cluster stats", err))?;

    // VEZHA-75: `onlineServers` has ONE definition that looks neither at the metrics database nor
    // at THIS process's agent hub: online = not platform-paused AND `servers.last_seen_at` newer
    // than the cluster's own `offline_threshold_seconds` (what the old fallback used; the agent
    // hello and the presence refresh of the stream, every 30 s, keep the column fresh). The hub is
    // per process: in production the agents connect to the ingress mode while this route is served
    // by the business API, whose hub is empty, so a hub check counted 0 for every cluster.
    let online_row = client
        .query_one(
            ONLINE_SERVERS_SQL,
            &[&cluster_id, &f64::from(cluster.offline_threshold_seconds)],
        )
        .await
        .map_err(|err| db_error("failed to count online servers", err))?;
    let online_count: i64 = online_row.get("online_servers");

    Ok(Json(ClusterStatsResponse {
        total_servers: stats_row.get("total_servers"),
        online_servers: online_count,
        unacknowledged_incidents: stats_row.get("unacknowledged_incidents"),
        active_incidents: stats_row.get("active_incidents"),
    }))
}
