// VEZHA-37: servers, cluster role, pause and delete (slice H8).

use crate::*;
use vezha_domain::validation::is_valid_ingest_mode;

pub(crate) async fn list_servers_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ServerResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the access gate first, both on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait)
    let owner_id =
        cluster_owner_for_route(&state, cluster_id, "failed to load cluster for server list")
            .await?
            .ok_or_else(|| ApiError::not_found(0x00030001, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030002, "cluster access denied"));
    }

    // E-UX2 (F-6): the owner's standing is the cluster's: read it once for the whole list, on the directory
    // pool and BEFORE the connection of the in-tree pool is taken (PG2c-1b QA F-1)
    let owner_runs_agents = owner_may_run_agents_via_port(&state, cluster_id).await;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT * FROM servers WHERE cluster_id = $1 ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to list servers", err))?;

    let mut servers = Vec::new();
    for row in &rows {
        let server = server_from_row(row);
        let mut resp = server_to_response(&server);
        apply_licence_state(&mut resp, client, &server, owner_runs_agents).await;
        servers.push(resp);
    }
    Ok(Json(servers))
}

pub(crate) async fn get_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<ServerResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // the server's cluster, the path check, the cluster's maker and the access gate first, all on the directory pool (VEZHA-35 PG2c-2,
    // PG2c-1b QA F-1: no connection of the in-tree pool is held while they wait); the row itself is read on the connection that
    // follows. The answers are the ones of the order before (the row first): an unknown server, a path that is not its cluster, a
    // cluster that is not there, a caller without access.
    let server_cluster = state
        .ports
        .cluster_access
        .server_cluster(server_id)
        .await
        .map_err(|e| repo_read_api_error("failed to load server", e))?
        .ok_or_else(|| ApiError::not_found(0x00030005, "server not found"))?;
    // VEZHA-145: a path whose cluster is not the server's answers as an unknown server.
    if !path_cluster_owns_server(&cluster_id, server_cluster) {
        return Err(ApiError::not_found(0x00030005, "server not found"));
    }
    let owner_id = cluster_owner_for_route(&state, server_cluster, "failed to load server cluster")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00030006, "server cluster not found"))?;

    let has_access = has_cluster_access_db(&state, server_cluster, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030007, "server access denied"));
    }

    // E-UX2 (F-6): the owner's standing, on the directory pool, before the in-tree connection is taken
    let owner_runs_agents = owner_may_run_agents_via_port(&state, server_cluster).await;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let server_row = client
        .query_opt("SELECT * FROM servers WHERE id = $1", &[&server_id])
        .await
        .map_err(|err| db_error("failed to load server", err))?;
    // (deleted between the gate and the read: the unknown server it always was)
    let Some(server_row) = server_row else {
        return Err(ApiError::not_found(0x00030005, "server not found"));
    };
    let server = server_from_row(&server_row);

    let mut resp = server_response_db(client, &server, owner_runs_agents).await;
    // VEZHA-33 D2 QA-fix: the connection goes back BEFORE the Redis read of the telemetry sample.
    drop(_pool_guard);
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
}

// ── TASK-029-B: Server CRUD parity ──────────────────────────────

pub(crate) async fn update_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateServerRequest>,
) -> Result<Json<ServerResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    if let Some(ref mode) = payload.ingest_mode {
        if !is_valid_ingest_mode(mode) {
            return Err(ApiError::bad_request(0x00030015, "invalid ingest mode"));
        }
    }

    // VEZHA-169: a name or alias an admin types is bounded and cleaned like the text an agent
    // sends (control and bidi characters dropped, cut at 253 bytes on a character boundary): it
    // is never rejected, so a client that sent a plain name sees no change.
    let mut payload = payload;
    payload.name = payload
        .name
        .map(|n| sanitize_label_text(&n, SERVER_LABEL_MAX_BYTES));
    // Normalize empty alias (also one that is empty once cleaned) to None
    let alias_value: Option<Option<String>> = payload.alias.take().map(|a| {
        let clean = sanitize_label_text(&a, SERVER_LABEL_MAX_BYTES);
        if clean.is_empty() { None } else { Some(clean) }
    });

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1): no connection of the in-tree pool is held while it waits for the directory pool
    let server_cluster =
        require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;
    // E-UX2 (F-6): the owner's standing, on the directory pool, before the in-tree connection is taken
    let owner_runs_agents = owner_may_run_agents_via_port(&state, server_cluster).await;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    // Build nullable alias for SQL
    let alias_param: Option<&str> = match &alias_value {
        Some(Some(a)) => Some(a.as_str()),
        Some(None) => None, // explicit null
        None => None,       // no change
    };
    let set_alias_null = matches!(&alias_value, Some(None));

    let sql = if set_alias_null {
        "UPDATE servers SET \
             name = COALESCE($2, name), \
             ingest_mode = COALESCE($3, ingest_mode), \
             alias = NULL \
         WHERE id = $1 \
         RETURNING id, cluster_id, name, hostname, os, pinned_ip, \
                   platform_paused, ingest_mode, alias, ip_stick_mode, created_at, \
                   agent_version, arch, last_ip, last_seen_at, has_gui"
    } else {
        "UPDATE servers SET \
             name = COALESCE($2, name), \
             ingest_mode = COALESCE($3, ingest_mode), \
             alias = COALESCE($4, alias) \
         WHERE id = $1 \
         RETURNING id, cluster_id, name, hostname, os, pinned_ip, \
                   platform_paused, ingest_mode, alias, ip_stick_mode, created_at, \
                   agent_version, arch, last_ip, last_seen_at, has_gui"
    };

    // The set-null statement has three placeholders (id, name, ingest_mode): passing the
    // alias as a fourth parameter made the driver refuse it and the call answered 500
    // (VEZHA-169), so an empty alias never cleared.
    let updated = if set_alias_null {
        client
            .query_opt(sql, &[&server_id, &payload.name, &payload.ingest_mode])
            .await
    } else {
        client
            .query_opt(
                sql,
                &[
                    &server_id,
                    &payload.name,
                    &payload.ingest_mode,
                    &alias_param,
                ],
            )
            .await
    }
    .map_err(|e| db_error("failed to update server", e))?;
    // VEZHA-33 D2 QA-fix (finding 5): a row deleted between the role check and the update is the
    // same uniform not-found the role check gives, not a 500 ("no rows").
    let Some(updated) = updated else {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    };
    let server = server_from_row(&updated);
    // VEZHA-71: the answer is the one `get_server` gives (the connection goes back before the
    // Redis read of the telemetry sample, VEZHA-33 D2 QA-fix).
    let mut resp = server_response_db(client, &server, owner_runs_agents).await;
    drop(_pool_guard);
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
}

pub(crate) async fn pause_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<PauseServerRequest>,
) -> Result<Json<ServerResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let server_cluster =
        require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;
    // E-UX2 (F-6): the owner's standing, on the directory pool, before the in-tree connection is taken
    let owner_runs_agents = owner_may_run_agents_via_port(&state, server_cluster).await;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE servers SET platform_paused = $2 WHERE id = $1 \
             RETURNING id, cluster_id, name, hostname, os, pinned_ip, \
                       platform_paused, ingest_mode, alias, ip_stick_mode, created_at, \
                       agent_version, arch, last_ip, last_seen_at, has_gui",
            &[&server_id, &payload.platform_paused],
        )
        .await
        .map_err(|e| db_error("failed to pause server", e))?;
    // VEZHA-33 D2 QA-fix (finding 5): a row deleted between the role check and the update is the
    // same uniform not-found the role check gives, not a 500 ("no rows").
    let Some(row) = row else {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    };
    let server = server_from_row(&row);
    // VEZHA-71: the answer is the one `get_server` gives (the connection goes back before the
    // Redis read of the telemetry sample, VEZHA-33 D2 QA-fix).
    let mut resp = server_response_db(client, &server, owner_runs_agents).await;
    drop(_pool_guard);
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
}

/// The one statement of `delete_server` (VEZHA-68), the dependents in the order the handler
/// always used: the events of the server's incidents, the incidents, the server's
/// `server_reconnect` code of the unified `otps` table (polymorphic, no foreign key can reach
/// it), then the server's row. An error in any step undoes the others, so a failure leaves
/// nothing deleted. No `BEGIN`: the pool's one connection is shared by every task (the
/// precedent is `ISSUE_LICENSE_SQL`). The rest of the server (its licence assignments, its
/// per-table reconnect code, the incident snapshots) goes by foreign-key cascade, as before.
pub(crate) const DELETE_SERVER_SQL: &str = "WITH dead_events AS ( \
       DELETE FROM incident_events \
       WHERE incident_id IN (SELECT id FROM incidents WHERE server_id = $1) RETURNING 1 \
     ), dead_incidents AS ( \
       DELETE FROM incidents WHERE server_id = $1 RETURNING 1 \
     ), dead_otps AS ( \
       DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1 RETURNING 1 \
     ) \
     DELETE FROM servers WHERE id = $1";

/// The first statement of the server delete's transaction (VEZHA-33 D2 QA-fix): takes the row lock
/// that a reconnect mint's `FOR KEY SHARE` waits on (see `generate_reconnect_otp`).
pub(crate) const LOCK_SERVER_ROW_SQL: &str = "SELECT 1 FROM servers WHERE id = $1 FOR UPDATE";

/// Is the legacy `enrollment_otps` table there? Only a database created by the retired .NET
/// migrations (`InitialCreate`) has it: this repository's schema script never creates it. The
/// probe keeps the statement below from ever naming a table that is missing (VEZHA-68 TL).
pub(crate) const LEGACY_ENROLLMENT_OTPS_PROBE_SQL: &str =
    "SELECT to_regclass('enrollment_otps') IS NOT NULL";

/// `enrollment_otps.server_id` is a plain foreign key to `servers` (no ON DELETE action), so a
/// leftover row would fail the server's delete: the row goes first, as in the handler before
/// VEZHA-68. (`server_certificates.server_id` cascades; `enrollment_otps.cluster_id` cascades.)
pub(crate) const LEGACY_ENROLLMENT_OTPS_DELETE_SQL: &str =
    "DELETE FROM enrollment_otps WHERE server_id = $1";

/// Best effort and OUTSIDE the one statement of `DELETE_SERVER_SQL` (a missing table cannot be
/// part of it), but INSIDE the transaction of the server delete (VEZHA-33 D2, handoff item 8): when
/// the statement that follows fails, the legacy row it removed comes back with the rollback. On a
/// database without the legacy table nothing runs but the probe; an error of the delete is
/// logged and ignored (it runs in a savepoint, so it does not end the transaction), like the old
/// handler's ignored deletes.
pub(crate) async fn delete_legacy_enrollment_otps(tx: &mut pg_pool::Tx<'_>, server_id: Uuid) {
    let present = match tx.query_one(LEGACY_ENROLLMENT_OTPS_PROBE_SQL, &[]).await {
        Ok(row) => row.get::<_, bool>(0),
        Err(err) => {
            warn!(error = %err, "legacy enrollment_otps probe failed; skipping its cleanup");
            return;
        }
    };
    if !present {
        return;
    }
    if let Err(err) = tx
        .best_effort(LEGACY_ENROLLMENT_OTPS_DELETE_SQL, &[&server_id])
        .await
    {
        warn!(error = %err, %server_id, "legacy enrollment_otps cleanup failed");
    }
}

pub(crate) async fn delete_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;
    let pool = &state.business_db;
    let mut conn = pool.get().await?;

    let mut tx = conn
        .begin()
        .await
        .map_err(|e| db_error("failed to delete server", e))?;
    // a database built by the retired .NET migrations may still hold the legacy table that
    // blocks the server's row (best effort, before the one statement, as it always was; inside
    // the transaction, so a failing statement below gives the row back: VEZHA-33 D2)
    delete_legacy_enrollment_otps(&mut tx, server_id).await;

    // VEZHA-33 D2 QA-fix (finding 3): lock the server's row FIRST (the lock a reconnect mint's
    // `FOR KEY SHARE` conflicts with). A mint that holds the row finishes before the statement
    // below takes its snapshot, so its unified `otps` row is swept with the server; a mint that
    // comes after finds no row and writes nothing. No lock order is reversed: the mint takes
    // the server row, then its own `otps` row; this transaction takes the server row before any
    // `otps` row. A missing row (a concurrent delete won) is not an error here: the statement
    // below deletes nothing and the answer stays 204, as it always was.
    tx.query(LOCK_SERVER_ROW_SQL, &[&server_id])
        .await
        .map_err(|e| db_error("failed to delete server", e))?;

    // ONE statement (VEZHA-68): all or nothing (see `DELETE_SERVER_SQL`)
    tx.execute(DELETE_SERVER_SQL, &[&server_id])
        .await
        .map_err(|e| db_error("failed to delete server", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to delete server", e))?;

    Ok(StatusCode::NO_CONTENT)
}
