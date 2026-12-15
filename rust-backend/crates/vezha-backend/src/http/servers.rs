// VEZHA-37: servers, cluster role, pause and delete (slice H8).
//
// VEZHA-29 S-RAW-7: the statements of this file are the `ServerRegistry` port (`vezha-application/src/server_registry.rs`, the adapter
// `vezha-adapter-postgres/src/server_registry.rs`): the list, one server, the update, the pause and the delete. The routes hold no
// connection of the in-tree pool and no SQL: every read and write is a call of `state.ports.server_registry`, and the licence of the
// answer comes through the access port.

use crate::*;
use vezha_application::{AliasChange, ServerUpdate};
use vezha_domain::validation::is_valid_ingest_mode;

pub(crate) async fn list_servers_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ServerResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the access gate first, both on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let owner_id =
        cluster_owner_for_route(&state, cluster_id, "failed to load cluster for server list")
            .await?
            .ok_or_else(|| ApiError::not_found(0x00030001, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00030002, "cluster access denied"));
    }

    // E-UX2 (F-6): the owner's standing is the cluster's: read it once for the whole list, on the directory pool
    let owner_runs_agents = owner_may_run_agents_via_port(&state, cluster_id).await;
    let rows = state
        .ports
        .server_registry
        .list_by_cluster(cluster_id)
        .await
        .map_err(|err| repo_read_api_error("failed to list servers", err))?;

    let mut servers = Vec::new();
    for server in &rows {
        let mut resp = server_to_response(server);
        apply_licence_state(&mut resp, &state, server, owner_runs_agents).await;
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
    // PG2c-1b QA F-1); the row itself is read next. The answers are the ones of the order before (the row first): an unknown server, a
    // path that is not its cluster, a cluster that is not there, a caller without access.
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

    // E-UX2 (F-6): the owner's standing, on the directory pool
    let owner_runs_agents = owner_may_run_agents_via_port(&state, server_cluster).await;
    let server = state
        .ports
        .server_registry
        .get(server_id)
        .await
        .map_err(|err| repo_read_api_error("failed to load server", err))?;
    // (deleted between the gate and the read: the unknown server it always was)
    let Some(server) = server else {
        return Err(ApiError::not_found(0x00030005, "server not found"));
    };

    let mut resp = server_response_db(&state, &server, owner_runs_agents).await;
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

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let server_cluster =
        require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;
    // E-UX2 (F-6): the owner's standing, on the directory pool
    let owner_runs_agents = owner_may_run_agents_via_port(&state, server_cluster).await;

    // what happens to the alias: explicit null (an empty text) clears it, a text sets it, no field leaves it (VEZHA-169: the statement that
    // clears the alias has no alias parameter, which is why the port names the three cases)
    let alias = match alias_value {
        Some(Some(alias)) => AliasChange::Set(alias),
        Some(None) => AliasChange::Clear,
        None => AliasChange::Keep,
    };
    let updated = state
        .ports
        .server_registry
        .update(
            server_id,
            ServerUpdate {
                name: payload.name,
                ingest_mode: payload.ingest_mode,
                alias,
            },
        )
        .await
        .map_err(|e| repo_api_error("failed to update server", e))?;
    // VEZHA-33 D2 QA-fix (finding 5): a row deleted between the role check and the update is the
    // same uniform not-found the role check gives, not a 500 ("no rows").
    let Some(server) = updated else {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    };
    // VEZHA-71: the answer is the one `get_server` gives.
    let mut resp = server_response_db(&state, &server, owner_runs_agents).await;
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
    // E-UX2 (F-6): the owner's standing, on the directory pool
    let owner_runs_agents = owner_may_run_agents_via_port(&state, server_cluster).await;
    let row = state
        .ports
        .server_registry
        .set_platform_paused(server_id, payload.platform_paused)
        .await
        .map_err(|e| repo_api_error("failed to pause server", e))?;
    // VEZHA-33 D2 QA-fix (finding 5): a row deleted between the role check and the update is the
    // same uniform not-found the role check gives, not a 500 ("no rows").
    let Some(server) = row else {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    };
    // VEZHA-71: the answer is the one `get_server` gives.
    let mut resp = server_response_db(&state, &server, owner_runs_agents).await;
    enrich_web_discovery(&mut resp, &state, server.id).await;
    Ok(Json(resp))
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

    // ONE named unit of the port (VEZHA-68, VEZHA-33 D2 QA-fix, VEZHA-29 S-RAW-7), all or nothing: the legacy row of a table of a
    // database built by the retired .NET migrations (best effort, inside the transaction, so a failing step gives it back), the lock of the
    // server's row FIRST (the lock a reconnect mint's `FOR KEY SHARE` conflicts with: a mint that holds the row finishes before the
    // deletes, so its unified `otps` row is swept with the server; one that comes after finds no row and writes nothing), then the events
    // of the server's incidents, the incidents, the server's `server_reconnect` code and the server's row. A missing row (a concurrent
    // delete won) is not an error: nothing is deleted and the answer stays 204, as it always was. The rest of the server (its licence
    // assignments, its per-table reconnect code, the incident snapshots) goes by foreign-key cascade, as before.
    state
        .ports
        .server_registry
        .delete(server_id)
        .await
        .map_err(|e| repo_api_error("failed to delete server", e))?;

    Ok(StatusCode::NO_CONTENT)
}
