// VEZHA-37: server operations, integrity and upgrades (slice H9).

use crate::*;
use vezha_domain::integrity_input;
use vezha_domain::licensing::{LicenceLookup, TotalGateRefusal, decide_total_gate};
use vezha_domain::validation::{self, MAX_CONTAINER_ID_LEN, MAX_SERVICE_NAME_LEN};

use crate::http::agent_answer::gateway_error_answer;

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

/// A container id or name outside `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$` (Docker's own charset).
pub(crate) const ERR_INVALID_CONTAINER_ID: u64 = 0x00030027;

/// A service name outside the unit-name charset ([`is_valid_service_name`]).
pub(crate) const ERR_INVALID_SERVICE_NAME: u64 = 0x00030028;

/// A `tail` that is not a whole number from 0 to `MAX_LOG_TAIL`.
pub(crate) const ERR_INVALID_LOG_TAIL: u64 = 0x00030029;

// The rules (`is_valid_container_id`, `is_valid_service_name`, `parse_log_tail` and the limits) moved into
// `vezha_domain::validation` (VEZHA-34 D4); the three functions below decide with them and answer the 400 the handlers
// always sent (`ApiError::from(ValidationError)`, `http/api_error.rs`).

pub(crate) fn validate_container_id(id: &str) -> Result<(), ApiError> {
    validation::validate_container_id(id).map_err(ApiError::from)
}

pub(crate) fn validate_service_name(name: &str) -> Result<(), ApiError> {
    validation::validate_service_name(name).map_err(ApiError::from)
}

pub(crate) fn validate_log_tail(raw: Option<&str>) -> Result<u32, ApiError> {
    validation::validate_log_tail(raw).map_err(ApiError::from)
}

// ───── Services REST ─────

/// The latest telemetry sample of a server: the one the agent connected to THIS node sent last (the agent directory), else the one an
/// agent on another node left in the cache ([`read_telemetry_sample`], the one rule of the stream and of these routes).
pub(crate) async fn get_telemetry_sample(
    state: &AppState,
    server_id: Uuid,
) -> Option<proto::v1::TelemetrySample> {
    read_telemetry_sample(&*state.ports.agent_directory, &state.ports.cache, server_id).await
}

pub(crate) async fn list_services(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<Vec<ServiceInfoDto>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_access(&state, server_id, &auth).await?;
    let sample = get_telemetry_sample(&state, server_id).await;
    let services = match sample {
        Some(s) => s.services.iter().map(convert_service_info).collect(),
        None => Vec::new(),
    };
    Ok(Json(services))
}

/// Service start / stop / restart is not implemented by the agent (VEZHA-198): the three routes
/// answer a fixed 501. Set to `false` when the agent implements it (with a unit-name whitelist).
pub(crate) const SERVICE_CONTROL_NOT_IMPLEMENTED: bool = true;

pub(crate) async fn control_service(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, service_name, action)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Starting or stopping a service changes the host: Manager or higher (VEZHA-137).
    let cluster_id = verify_server_manager_access(&state, server_id, &auth).await?;
    // After the role (a caller below Manager is refused first) and before the name is used for
    // anything, even the comparison below (VEZHA-196).
    validate_service_name(&service_name)?;
    if is_agent_service(&state, server_id, &service_name).await {
        return Err(ApiError::forbidden(
            0x0003001F,
            "Cannot control agent service",
        ));
    }
    let (cmd_type, audit_action) = match action.as_str() {
        "start" => (10, "ServiceStart"),
        "stop" => (11, "ServiceStop"),
        "restart" => (1, "ServiceRestart"),
        _ => {
            return Err(ApiError::bad_request(
                0x00030020,
                "Invalid action; use start, stop, or restart",
            ));
        }
    };
    // The agent has no arm for commands 1 / 10 / 11 (agent/src/grpc/stream.rs falls through, no
    // CommandResult), so a call waited 30 s and answered 504. Answer at once, after the role
    // and input gates above (a Viewer still gets 403, an anonymous caller 401, a bad name or
    // action 400) and BEFORE anything is sent to the agent (VEZHA-198). To restore the agent
    // round trip once the agent implements service control: set the flag to false (the lines
    // below are the previous behaviour, kept).
    if SERVICE_CONTROL_NOT_IMPLEMENTED {
        let _ = (cmd_type, audit_action);
        return Err(ApiError::not_implemented(
            codes::ERR_SERVICE_CONTROL_NOT_IMPLEMENTED,
            "service control is not implemented by the agent",
        ));
    }
    let audited_name = audit_service_name(&service_name);
    let params = HashMap::from([("service_name".to_string(), service_name)]);
    let result = execute_agent_command(&state, server_id, cmd_type, params).await?;
    // One metadata-only row per allowed control the agent reported as done (VEZHA-142): the
    // service name and nothing else. Never for a refused caller or an unknown server (the gate
    // above returned), for the agent's own service (refused above), for an agent that failed
    // (`success: false`) or did not answer (`?` above: a 502, a 504 or an unparsable reply is
    // NOT recorded as an unknown outcome here, unlike the integrity writes: today's agent has no
    // arm for commands 1 / 10 / 11, so every call times out and a row would claim an action that
    // never ran; see TESTING.md, VEZHA-142).
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            audit_action,
            serde_json::json!({ "service_name": audited_name }),
        )
        .await;
    }
    Ok(result)
}

/// The service name as written to an audit row: at most `MAX_SERVICE_NAME_LEN` (256)
/// characters, whatever a caller sent (the name is charset-validated since VEZHA-196; the cap is
/// the second line of defence, like `audit_container_id`).
pub(crate) fn audit_service_name(name: &str) -> String {
    name.chars().take(MAX_SERVICE_NAME_LEN).collect()
}

pub(crate) async fn is_agent_service(state: &AppState, server_id: Uuid, name: &str) -> bool {
    let Some(sample) = get_telemetry_sample(state, server_id).await else {
        return false;
    };
    sample.services.iter().any(|s| s.name == name && s.is_agent)
}

// ───── Containers REST ─────

pub(crate) async fn list_containers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<Vec<ContainerInfoDto>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_access(&state, server_id, &auth).await?;
    let sample = get_telemetry_sample(&state, server_id).await;
    let containers = match sample {
        Some(s) => s.containers.iter().map(convert_container_info).collect(),
        None => Vec::new(),
    };
    Ok(Json(containers))
}

pub(crate) async fn control_container(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, container_id, action)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Starting or stopping a container changes the host: Manager or higher (VEZHA-137).
    let cluster_id = verify_server_manager_access(&state, server_id, &auth).await?;
    // After the role, before the id goes anywhere near the agent's Docker API path (VEZHA-196).
    validate_container_id(&container_id)?;
    let (cmd_type, audit_action) = match action.as_str() {
        "start" => (12, "ContainerStart"),
        "stop" => (13, "ContainerStop"),
        "restart" => (14, "ContainerRestart"),
        _ => {
            return Err(ApiError::bad_request(
                0x00030021,
                "Invalid action; use start, stop, or restart",
            ));
        }
    };
    let audited_id = audit_container_id(&container_id);
    let params = HashMap::from([("container_id".to_string(), container_id)]);
    let result = execute_agent_command(&state, server_id, cmd_type, params).await?;
    // One metadata-only row per allowed control the agent reported as done (VEZHA-217, the
    // audit policy of VEZHA-142): never for a refused caller (the gate above returned) nor
    // when the agent failed (`success: false`, or no answer: `?` above).
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            audit_action,
            serde_json::json!({ "container_id": audited_id }),
        )
        .await;
    }
    Ok(result)
}

pub(crate) async fn get_container_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, container_id)): ApiPath<(String, Uuid, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Container logs can carry credentials and personal data, and the terminal, VNC and
    // docker exec already need Admin to reach the same data: Admin or higher (VEZHA-141).
    // The role is decided before the container id is read, before any command is built and
    // before anything is sent to the agent (local stream or NATS relay alike).
    let cluster_id = verify_server_container_logs_access(&state, server_id, &auth).await?;
    // Then the id and `tail` (VEZHA-196): a Viewer or Manager never learns what a valid one
    // looks like. The agent is told `tail` as the plain number (leading zeros dropped).
    validate_container_id(&container_id)?;
    let tail = validate_log_tail(query.get("tail").map(String::as_str))?;
    let audited_id = audit_container_id(&container_id);
    let params = HashMap::from([
        ("container_id".to_string(), container_id),
        ("tail".to_string(), tail.to_string()),
    ]);
    let result = execute_agent_command(&state, server_id, 15, params).await?;
    // One metadata-only row per allowed read the agent answered (VEZHA-217, the audit policy
    // of VEZHA-142): the action, the container id (capped) and the tail as a number. NEVER
    // the log content, which commonly carries credentials. A refused caller returned above,
    // an agent that failed (`success: false`, or no answer: `?` above) writes nothing, and
    // `audit_server_write` only logs a failing insert, so the read is never failed by it.
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            "ContainerLogsRead",
            serde_json::json!({ "container_id": audited_id, "tail": tail }),
        )
        .await;
    }
    Ok(result)
}

/// The container id as written to an audit row: at most `MAX_CONTAINER_ID_LEN` (128)
/// characters, whatever a caller sent (the id is charset-validated since VEZHA-196, the cap
/// keeps a row small even if that validation is ever loosened).
pub(crate) fn audit_container_id(id: &str) -> String {
    id.chars().take(MAX_CONTAINER_ID_LEN).collect()
}

pub(crate) async fn prune_docker_images(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Pruning images deletes data on the host: Manager or higher (VEZHA-137; whether
    // Manager should be allowed here at all is a product question).
    let cluster_id = verify_server_manager_access(&state, server_id, &auth).await?;
    let result = execute_agent_command(&state, server_id, 18, HashMap::new()).await?;
    // One metadata-only row per allowed prune the agent reported as done (VEZHA-217): no
    // parameters exist, so the metadata is empty. Nothing for a refused caller or an agent
    // that failed.
    if result.0.success {
        audit_server_write(
            &state,
            &headers,
            cluster_id,
            &auth,
            server_id,
            "DockerImagesPrune",
            serde_json::json!({}),
        )
        .await;
    }
    Ok(result)
}

// ───── Web forensic report (Total plan, background + chunked fetch) ─────
//
// Long-running scan: START kicks off a background job on the agent, STATUS
// polls progress, FETCH streams the finished JSON in base64 chunks so no
// single round-trip exceeds the default command budget, DELETE cleans up
// the on-disk temp file. Each endpoint is a thin proxy that forwards the
// agent's reply verbatim.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ForensicStartRequest {
    #[serde(default)]
    pub(crate) days: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ForensicFetchQuery {
    #[serde(default)]
    pub(crate) offset: Option<u64>,
    #[serde(default)]
    pub(crate) max_bytes: Option<u32>,
}

pub(crate) async fn forensic_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Json(body): Json<ForensicStartRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // A log scan of up to 30 days runs on the customer's host: Manager or higher
    // (VEZHA-104). The role is decided before the licence and before anything is sent.
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    let days = body.days.unwrap_or(7).clamp(1, 30);
    let params = HashMap::from([("days".to_string(), days.to_string())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        20,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "ForensicReportStart",
            metadata: serde_json::json!({ "days": days }),
        },
    )
    .await
}

pub(crate) async fn forensic_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, report_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // The report is a log analysis with client IPs and URLs: Manager or higher (VEZHA-216),
    // decided before the licence, the id and anything sent to the agent.
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id)]);
    run_agent_json_command(&state, server_id, 21, params).await
}

pub(crate) async fn forensic_fetch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, report_id)): ApiPath<(String, Uuid, String)>,
    Query(query): Query<ForensicFetchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // The chunks ARE the report (client IPs and URLs): Manager or higher (VEZHA-216).
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    validate_report_id(&report_id)?;
    let offset = query.offset.unwrap_or(0);
    let max_bytes = query
        .max_bytes
        .unwrap_or(256 * 1024)
        .clamp(1, 2 * 1024 * 1024);
    let params = HashMap::from([
        ("report_id".to_string(), report_id),
        ("offset".to_string(), offset.to_string()),
        ("max_bytes".to_string(), max_bytes.to_string()),
    ]);
    run_agent_json_command(&state, server_id, 22, params).await
}

pub(crate) async fn forensic_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, report_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_total_license(&state, server_id).await?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        23,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "ForensicReportDelete",
            metadata: serde_json::json!({ "report_id": report_id }),
        },
    )
    .await
}

// ───── Directory integrity (Total plan) ─────
//
// Thin proxies that forward to the agent. Same Total-plan gate as the
// forensic report; same START/STATUS/FETCH/DELETE lifecycle for diff
// reports so an arbitrarily large diff never blocks on a single command
// round-trip.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IntegrityWatchBody {
    /// Absolute path on the agent host.
    pub(crate) path: String,
    /// Display name. Optional — agent defaults to path basename.
    #[serde(default)]
    pub(crate) name: Option<String>,
    /// Gitignore-style globs; empty list means match everything (default
    /// `["**"]` on the agent side).
    #[serde(default)]
    pub(crate) includes: Vec<String>,
    /// Gitignore-style globs to skip.
    #[serde(default)]
    pub(crate) excludes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IntegrityDiffRequest {
    pub(crate) from_ts: String,
    pub(crate) to_ts: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IntegrityDiffFetchQuery {
    #[serde(default)]
    pub(crate) offset: Option<u64>,
    #[serde(default)]
    pub(crate) max_bytes: Option<u32>,
}

// ───── List + CRUD on watches ─────

pub(crate) async fn integrity_watch_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Watch configuration (watched directories, globs): Manager or higher (VEZHA-216).
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    run_agent_json_command(&state, server_id, 34, HashMap::new()).await
}

pub(crate) async fn integrity_watch_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Json(body): Json<IntegrityWatchBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Every write of the integrity feature changes what runs on the host: Manager or
    // higher (VEZHA-104). The read routes stay membership-only.
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    let params = build_watch_set_params(None, &body)?;
    run_agent_json_command_audited(
        &state,
        server_id,
        25,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityWatchCreate",
            metadata: serde_json::json!({ "path": body.path }),
        },
    )
    .await
}

pub(crate) async fn integrity_watch_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?; // same char set as a report id
    let params = HashMap::from([("watch_id".to_string(), watch_id)]);
    run_agent_json_command(&state, server_id, 24, params).await
}

pub(crate) async fn integrity_watch_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
    Json(body): Json<IntegrityWatchBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // An update can switch the monitoring off (excludes `**`): Admin or Owner (VEZHA-211).
    let cluster_id = verify_server_integrity_admin_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = build_watch_set_params(Some(&watch_id), &body)?;
    run_agent_json_command_audited(
        &state,
        server_id,
        25,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityWatchUpdate",
            metadata: serde_json::json!({ "watch_id": watch_id, "path": body.path }),
        },
    )
    .await
}

pub(crate) async fn integrity_watch_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Deleting a watch removes its snapshots and baseline: Admin or Owner (VEZHA-211).
    let cluster_id = verify_server_integrity_admin_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        26,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityWatchDelete",
            metadata: serde_json::json!({ "watch_id": watch_id }),
        },
    )
    .await
}

// ───── Per-watch lifecycle ─────

pub(crate) async fn integrity_reset_baseline(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // A reset wipes every snapshot taken so far: Admin or Owner (VEZHA-211).
    let cluster_id = verify_server_integrity_admin_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        27,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityBaselineReset",
            metadata: serde_json::json!({ "watch_id": watch_id }),
        },
    )
    .await
}

pub(crate) async fn integrity_snapshot_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id)]);
    run_agent_json_command(&state, server_id, 28, params).await
}

pub(crate) async fn integrity_snapshot_run_now(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    let params = HashMap::from([("watch_id".to_string(), watch_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        33,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegritySnapshotRun",
            metadata: serde_json::json!({ "watch_id": watch_id }),
        },
    )
    .await
}

pub(crate) async fn integrity_diff_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id)): ApiPath<(String, Uuid, String)>,
    Json(body): Json<IntegrityDiffRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?;
    validate_snapshot_ts(&body.from_ts)?;
    validate_snapshot_ts(&body.to_ts)?;
    let audit = serde_json::json!({
        "watch_id": watch_id,
        "from_ts": body.from_ts,
        "to_ts": body.to_ts,
    });
    let params = HashMap::from([
        ("watch_id".to_string(), watch_id),
        ("from_ts".to_string(), body.from_ts),
        ("to_ts".to_string(), body.to_ts),
    ]);
    run_agent_json_command_audited(
        &state,
        server_id,
        29,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityDiffStart",
            metadata: audit,
        },
    )
    .await
}

pub(crate) async fn integrity_diff_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id, report_id)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    // the watch id is not sent to the agent, but it is checked like on the other watch routes
    // (VEZHA-128)
    validate_report_id(&watch_id)?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id)]);
    run_agent_json_command(&state, server_id, 30, params).await
}

pub(crate) async fn integrity_diff_fetch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id, report_id)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
    Query(query): Query<IntegrityDiffFetchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // The chunks ARE the diff (paths, sizes and hashes of the watched files): Manager or
    // higher (VEZHA-216).
    verify_server_forensics_read_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    validate_report_id(&watch_id)?; // not sent to the agent, checked like the other watch routes (VEZHA-128)
    validate_report_id(&report_id)?;
    let offset = query.offset.unwrap_or(0);
    let max_bytes = query
        .max_bytes
        .unwrap_or(256 * 1024)
        .clamp(1, 2 * 1024 * 1024);
    let params = HashMap::from([
        ("report_id".to_string(), report_id),
        ("offset".to_string(), offset.to_string()),
        ("max_bytes".to_string(), max_bytes.to_string()),
    ]);
    run_agent_json_command(&state, server_id, 31, params).await
}

pub(crate) async fn integrity_diff_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id, watch_id, report_id)): ApiPath<(
        String,
        Uuid,
        String,
        String,
    )>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    let cluster_id = verify_server_forensics_write_access(&state, server_id, &auth).await?;
    require_integrity_license(&state, server_id, &auth).await?;
    // not sent to the agent, but checked like the other watch routes (VEZHA-128)
    validate_report_id(&watch_id)?;
    validate_report_id(&report_id)?;
    let params = HashMap::from([("report_id".to_string(), report_id.clone())]);
    run_agent_json_command_audited(
        &state,
        server_id,
        32,
        params,
        AuditedWrite {
            headers: &headers,
            cluster_id,
            auth: &auth,
            action: "IntegrityDiffDelete",
            // the watch id of the path is validated (VEZHA-128) but never sent to the agent,
            // so it is not written either
            metadata: serde_json::json!({ "report_id": report_id }),
        },
    )
    .await
}

/// Shared upsert-params builder. The agent treats empty `watch_id` as
/// "create new with fresh UUID" and non-empty as "update that id".
/// Include/exclude patterns come as newline-joined strings so the
/// gRPC params map (string→string) carries them without the agent
/// parsing a nested JSON array.
pub(crate) fn build_watch_set_params(
    watch_id: Option<&str>,
    body: &IntegrityWatchBody,
) -> Result<HashMap<String, String>, ApiError> {
    validate_watch_path(&body.path)?;
    // the display name is stored and shown as one line (VEZHA-128 QA)
    if body
        .name
        .as_deref()
        .is_some_and(integrity_input::has_control_character)
    {
        return Err(ApiError::bad_request(
            ERR_WATCH_NAME_CONTROL_CHARACTER,
            "name contains a control character",
        ));
    }
    // a pattern is ONE pattern (VEZHA-128): the agent splits what it receives at every newline,
    // so a newline (or any other control character) inside one would make two
    for p in body.includes.iter().chain(body.excludes.iter()) {
        match integrity_input::pattern(p) {
            Ok(()) => {}
            Err(integrity_input::PatternRefusal::Nul) => {
                return Err(ApiError::bad_request(0x000D0046, "pattern contains NUL"));
            }
            Err(integrity_input::PatternRefusal::ControlCharacter) => {
                return Err(ApiError::bad_request(
                    ERR_PATTERN_CONTROL_CHARACTER,
                    "pattern contains a control character",
                ));
            }
        }
    }
    let mut params: HashMap<String, String> = HashMap::new();
    if let Some(id) = watch_id {
        params.insert("watch_id".to_string(), id.to_string());
    }
    params.insert("path".to_string(), body.path.clone());
    params.insert("name".to_string(), body.name.clone().unwrap_or_default());
    params.insert("includes".to_string(), body.includes.join("\n"));
    params.insert("excludes".to_string(), body.excludes.join("\n"));
    Ok(params)
}

/// Basic shape check on the watched directory path before we hand it to the agent. The rule is
/// `vezha_domain::validation::validate_watch_path` (VEZHA-34 D4).
pub(crate) fn validate_watch_path(path: &str) -> Result<(), ApiError> {
    validation::validate_watch_path(path).map_err(ApiError::from)
}

/// Snapshot timestamps are either the literal `"baseline"` or an ISO-8601 basic-UTC stamp; the rule is
/// `vezha_domain::validation::validate_snapshot_ts` (VEZHA-34 D4).
pub(crate) fn validate_snapshot_ts(ts: &str) -> Result<(), ApiError> {
    validation::validate_snapshot_ts(ts).map_err(ApiError::from)
}

/// Guard against path-ish or otherwise malicious report IDs before we ship them down to the agent; the rule is
/// `vezha_domain::validation::validate_report_id` (VEZHA-34 D4).
pub(crate) fn validate_report_id(s: &str) -> Result<(), ApiError> {
    validation::validate_report_id(s).map_err(ApiError::from)
}

/// Code of the 400 for a watch path that is the filesystem root (VEZHA-128); the next free code
/// of the 0x000D family after `ERR_LICENSE_LEVEL_UNAVAILABLE`.
pub(crate) const ERR_WATCH_ROOT_IS_FILESYSTEM_ROOT: u64 = 0x000D0048;

/// Code of the 400 for a pattern holding a control character other than NUL (VEZHA-128).
pub(crate) const ERR_PATTERN_CONTROL_CHARACTER: u64 = 0x000D0049;

/// Code of the 400 for a watch display name holding a control character (VEZHA-128 QA).
pub(crate) const ERR_WATCH_NAME_CONTROL_CHARACTER: u64 = 0x000D004A;

/// Code of the 503 `require_total_license` answers when it cannot read the license level
/// (VEZHA-214); the next free code of the 0x000D family.
pub(crate) const ERR_LICENSE_LEVEL_UNAVAILABLE: u64 = 0x000D0047;

/// The Total gate of the WEB FORENSICS routes: the text names the web log feature. A platform
/// admin is NOT exempt here (pinned by `forensic_start_as_a_platform_admin_still_needs_the_total_licence`).
pub(crate) async fn require_total_license(
    state: &AppState,
    server_id: Uuid,
) -> Result<(), ApiError> {
    require_total_license_or_refuse(
        state,
        server_id,
        "Web log forensics requires the Total license",
    )
    .await
}

/// Refusal text of the integrity routes' licence gate (VEZHA-129). The code stays `0x000D0032`
/// (the licence-required code, shared with the forensics gate); only the text names the feature.
pub(crate) const INTEGRITY_LICENSE_REFUSAL: &str =
    "Directory integrity monitoring requires the Total license";

/// The Total gate of the DIRECTORY INTEGRITY routes (VEZHA-129; before it they used
/// `require_total_license` and answered with the web forensics text). Same licence check, its own
/// text, and a platform admin is exempt exactly as on the other routes that carry an admin
/// override (`auth.is_admin`, as in `require_license_of_cluster_owner_db`): the licence is then
/// not even read. ORCHESTRATOR DEFAULT pending an owner veto (TESTING.md, VEZHA-129): to revert,
/// call `require_total_license` (the forensics gate) in the twelve integrity handlers instead.
pub(crate) async fn require_integrity_license(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    if auth.is_admin {
        return Ok(());
    }
    require_total_license_or_refuse(state, server_id, INTEGRITY_LICENSE_REFUSAL).await
}

pub(crate) async fn require_total_license_or_refuse(
    state: &AppState,
    server_id: Uuid,
    refusal: &'static str,
) -> Result<(), ApiError> {
    // VEZHA-35 PG2c-2: the licence facts are read through the access port (the directory pool: one checkout, no connection of the
    // in-tree pool held while the gate waits). A pool with no connection: no licence to read, so no enforcement is skipped either;
    // the pool's 503 (as it was when the in-tree pool refused the checkout).
    // VEZHA-34 D4: LOAD the facts here, DECIDE in `vezha_domain::licensing::decide_total_gate`.
    // "no active license" is Free; a lookup that FAILED is not (VEZHA-214): it answers the 503 of
    // the outage contract, not a 403 that tells a licensed user the license is missing
    let lookup = match licence_level_through_port(state, server_id).await {
        Ok(level) => LicenceLookup::Level(level),
        Err(vezha_application::RepoError::Unavailable(_)) => {
            return Err(ApiError::pool_unavailable());
        }
        Err(err) => {
            warn!(%server_id, error = %err, "license level lookup failed; answering 503");
            LicenceLookup::Unavailable
        }
    };
    match decide_total_gate(lookup) {
        Ok(()) => Ok(()),
        Err(TotalGateRefusal::LevelUnavailable) => Err(ApiError::service_unavailable(
            ERR_LICENSE_LEVEL_UNAVAILABLE,
            "license level temporarily unavailable",
        )),
        Err(TotalGateRefusal::TotalRequired) => Err(ApiError::forbidden(0x000D0032, refusal)),
    }
}

/// Runs an agent command whose `output` field contains a JSON document,
/// parses it, and returns it verbatim to the caller. Used by forensic scans.
pub(crate) async fn run_agent_json_command(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(result) = execute_agent_command(state, server_id, cmd_type, params).await?;
    if !result.success {
        return Err(ApiError::internal(
            0x000D0033,
            result
                .error
                .unwrap_or_else(|| "agent command failed".into()),
        ));
    }
    let raw = result.output.unwrap_or_else(|| "{}".into());
    // the agent's answer did not come back intact (it is not the JSON document the route
    // proxies): a transport failure like the rest (502), not a failure of this backend (VEZHA-151
    // fix batch; it was a 500)
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| agent_transport_error(0x000D0034, format!("invalid agent JSON: {e}")))?;
    Ok(Json(parsed))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpgradeAgentResponse {
    pub(crate) accepted: bool,
    pub(crate) target_version: String,
    pub(crate) download_url: String,
    pub(crate) expected_sha256: String,
    pub(crate) file_size: u64,
}

/// POST /api/clusters/{cluster_id}/servers/{server_id}/upgrade
///
/// Fires a COMMAND_TYPE_UPGRADE_AGENT (= 19) at the agent. The agent will
/// download the new binary from `download_url`, verify its SHA256 against
/// `expected_sha256`, swap it in place of the running binary, and exit so
/// the service manager (systemd / launchd / Windows SCM) restarts it.
///
/// The endpoint returns 202 Accepted as soon as the command has been
/// dispatched; it does not wait for the agent to complete the upgrade.
pub(crate) async fn upgrade_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((cluster_id, server_id)): ApiPath<(String, Uuid)>,
) -> Result<(StatusCode, Json<UpgradeAgentResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = server_id;

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1): no connection of the in-tree pool is held while it waits for the directory pool
    require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;
    // Load server (need os + arch to pick the right binary).
    let server = {
        let pool = &state.business_db;
        let client_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*client_guard;
        let row_opt = client
            .query_opt("SELECT * FROM servers WHERE id = $1", &[&server_id])
            .await
            .map_err(|e| db_error("failed to load server", e))?;
        match row_opt {
            Some(row) => server_from_row(&row),
            None => return Err(ApiError::not_found(0x000D0001, "server not found")),
        }
    };

    let filename = agent_binary_filename_for(
        server.os.as_deref().unwrap_or(""),
        server.arch.as_deref().unwrap_or(""),
    )
    .ok_or_else(|| {
        ApiError::bad_request(
            0x000D0005,
            format!(
                "no agent binary available for os={} arch={}",
                server.os.as_deref().unwrap_or("unknown"),
                server.arch.as_deref().unwrap_or("unknown")
            ),
        )
    })?;

    let (sha, size) = state
        .agent_binary_checksums
        .get(filename)
        .cloned()
        .ok_or_else(|| {
            ApiError::service_unavailable(
                ERR_AGENT_BINARY_NOT_INSTALLED,
                format!("agent binary {filename} is not installed on the server"),
            )
        })?;

    // The download URL comes from the server's own configuration, never from a request header
    // (VEZHA-225): the agent GETs whatever URL it is handed.
    let base = upgrade_download_base(&state, &headers)?;
    let download_url = format!("{base}/api/downloads/{filename}");

    let mut params: HashMap<String, String> = HashMap::new();
    params.insert("download_url".to_string(), download_url.clone());
    params.insert("expected_sha256".to_string(), sha.clone());
    // The size the agent bounds its download with (an older agent ignores the parameter).
    params.insert("expected_size".to_string(), size.to_string());
    params.insert(
        "target_version".to_string(),
        LATEST_AGENT_VERSION.to_string(),
    );

    // TASK-040-B — sidecar Ed25519 signature over the SHA256 bytes.
    // The release pipeline (or the operator manually) signs each
    // agent binary's hash with the private key matching the agent's
    // embedded SIGNING_PUBKEY_HEX, and stores the base64 signature
    // at `${filename}.sig` next to the binary, in the configured agent binary directory
    // (`/app/downloads` in the image).
    // If the .sig file is absent we send an empty string and let
    // the agent's policy decide (it'll refuse the upgrade if its
    // pubkey is set, or proceed legacy-mode if it isn't).
    let sig_path = state.agent_binary_dir.join(format!("{filename}.sig"));
    let signature_b64 = match tokio::fs::read_to_string(&sig_path).await {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            warn!(path = %sig_path.display(), error = %e, "agent signature sidecar unreadable; upgrading without a signature");
            String::new()
        }
    };
    params.insert("signature_b64".to_string(), signature_b64);

    // Fire the command — don't wait for a result. After the upgrade, the
    // agent will exit and reconnect with the new version.
    // The gateway sends it on the hub's stream when the agent is here, else publishes it for the node that holds it (the agent may
    // be on ingress, not business-api); VEZHA-36 O5b: `ports.agents.fire_command`, the routing gateway of the composition root.
    // The transport answers are those of `execute_agent_command` (VEZHA-151): the same status,
    // code and text for no agent (502 `0x000D0011`), a hub that cannot send (`hub_command_error`)
    // and a failed NATS publish (502 `0x000D000B`); the upgrade had its own `0x000D0010`,
    // `0x000D000F` and a 500 `0x000D0007` for the same three. A publish says nothing about who holds the agent: the
    // route answers 202 for an agent nobody holds (kept).
    state
        .ports
        .agents
        .fire_command(server_id, vezha_application::Command { kind: 19, params })
        .await
        .map_err(|e| gateway_error_answer(&e))?;

    Ok((
        StatusCode::ACCEPTED,
        Json(UpgradeAgentResponse {
            accepted: true,
            target_version: LATEST_AGENT_VERSION.to_string(),
            download_url,
            expected_sha256: sha,
            file_size: size,
        }),
    ))
}

/// Pick the correct agent binary filename for the given reported os/arch.
pub(crate) fn agent_binary_filename_for(os: &str, arch: &str) -> Option<&'static str> {
    let os_l = os.to_ascii_lowercase();
    let arch_l = arch.to_ascii_lowercase();
    match os_l.as_str() {
        "linux" => Some("vezha-agent-linux-musl-x86_64"),
        "macos" | "darwin" => {
            if arch_l.contains("aarch64") || arch_l.contains("arm64") {
                Some("vezha-agent-macos-aarch64")
            } else {
                Some("vezha-agent-macos-x86_64")
            }
        }
        "windows" => Some("vezha-agent-windows-x86_64.exe"),
        _ => None,
    }
}

/// The code of the refusal when no public base URL is configured.
pub(crate) const ERR_UPGRADE_BASE_URL_UNSET: u64 = 0x000D0016;

/// The code of the 503 an upgrade answers when the agent binary for the server's os and arch is
/// not installed in the agent binary directory (VEZHA-74; it was a 500 `0x000D0006`). A
/// deployment state an operator fixes, not a fault of the request or of the server's code.
pub(crate) const ERR_AGENT_BINARY_NOT_INSTALLED: u64 = 0x000D0017;

/// The base URL (`https://app.vezha.io`) of the download an upgrade command hands the agent:
/// `PUBLIC_BASE_URL`. Without it the upgrade is refused with a 503 that names the setting; only
/// with `INSECURE_DEV_UPGRADE_URL_FROM_HEADERS` (development, dropped under `PRODUCTION`) does
/// the old behaviour stay, the URL built from the request's headers.
pub(crate) fn upgrade_download_base(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    if let Some(base) = &state.public_base_url {
        return Ok(base.clone());
    }
    if state.dev_upgrade_url_from_headers {
        return Ok(external_base_url_from_headers(headers));
    }
    Err(ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: ERR_UPGRADE_BASE_URL_UNSET,
        message: "agent upgrade is not available: the server has no PUBLIC_BASE_URL configured"
            .into(),
        retry_after: None,
    })
}

/// Derive the base URL from the incoming request headers (X-Forwarded-Host/Proto, then Host).
/// CLIENT INPUT: only [`upgrade_download_base`] may call it, and only behind the development
/// flag (VEZHA-225).
pub(crate) fn external_base_url_from_headers(headers: &HeaderMap) -> String {
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .unwrap_or_else(|| "https".to_string());
    let host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .unwrap_or_else(|| "localhost".to_string());
    format!("{proto}://{host}")
}

/// Sends a command to the agent of `server_id` and waits for its result: `ports.agents.send_command` (VEZHA-36 O5b), the routing gateway of
/// the composition root, which is what this function was: the hub when the agent is connected to THIS node (the check and the call are two
/// steps, and a hub that lost the agent in between answers 502 `0x000D0012`: it does NOT fall back to the relay), else the relay over the
/// bus, else 502 `0x000D0011` "Agent not connected" (no bus, not here). A failure is answered by [`gateway_error_answer`], the one table.
pub(crate) async fn execute_agent_command(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let reply = state
        .ports
        .agents
        .send_command(
            server_id,
            vezha_application::Command {
                kind: cmd_type,
                params,
            },
        )
        .await
        .map_err(|e| gateway_error_answer(&e))?;
    Ok(Json(command_result_dto(reply)))
}

/// What the agent answered, as the API says it: an empty text is `None`.
fn command_result_dto(reply: vezha_application::CommandReply) -> CommandResultDto {
    CommandResultDto {
        success: reply.success,
        output: if reply.output.is_empty() {
            None
        } else {
            Some(reply.output)
        },
        error: if reply.error.is_empty() {
            None
        } else {
            Some(reply.error)
        },
    }
}

/// The answer for an error of the agent hub while a command is sent or awaited (VEZHA-151): a
/// TRANSPORT failure, the same on every route that reaches an agent. The agent is not connected
/// (502 `0x000D0012`), the 30 s wait ended (504 `0x000D0013`), or the way to the agent or back
/// broke (502 `0x000D0008`: the send failed, or the hub dropped the waiter; it was a 500 before
/// VEZHA-151, the NATS relay already answered its lost reply as a 502). The code and the text
/// are untouched, so the VEZHA-211 outcome classifier (`unknown_outcome_reason`, it reads the
/// code and the text) is unaffected.
///
/// A thin delegate since VEZHA-36 O5b (tests only: production goes through the gateway): the hub's text becomes a `GatewayError`
/// by the local link's one function, and [`gateway_error_answer`] answers it.
#[cfg(test)]
pub(crate) fn hub_command_error(e: String) -> ApiError {
    gateway_error_answer(&grpc_modes::hub_error(e))
}

/// A transport failure toward an agent (VEZHA-151): 502, with the code and the text of the call
/// site. Never a 500: the backend itself did not fail, the way to the agent did.
pub(crate) fn agent_transport_error(code: u64, message: impl Into<String>) -> ApiError {
    ApiError::bad_gateway(code, message)
}

/// The command relay as it was called before VEZHA-36 O5b, over a bus the caller hands in: ONE exchange through the `EventBus` port
/// (`request`), 30 s over subscribe, flush, publish and the wait, the answers those of the one table ([`gateway_error_answer`]). Since
/// O5b the exchange itself is `RelayAgentLink::send_command` (`agent_relay`), which the routing gateway composed by the root calls
/// (production never reaches this function; it is the entry the tests of the relay's failure paths, written over a bus of their own,
/// keep using: the same code path as production, one function above it).
#[cfg(test)]
pub(crate) async fn execute_command_via_nats(
    nats: &SharedBus,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
) -> Result<Json<CommandResultDto>, ApiError> {
    let relay = crate::agent_relay::RelayAgentLink::for_tests(nats.clone());
    let reply = vezha_application::AgentGateway::send_command(
        &relay,
        server_id,
        vezha_application::Command {
            kind: cmd_type,
            params,
        },
    )
    .await
    .map_err(|e| gateway_error_answer(&e))?;
    Ok(Json(command_result_dto(reply)))
}

/// What a failed step of the relay is answered (the table of `## VEZHA-36 O1b`, "The relay codes"): the codes and texts are the ones
/// of the hand-rolled exchange (`0x000D0009` subscribe, `0x000D000A` flush, `0x000D000B` publish, `0x000D0011` not connected,
/// `0x000D0012` reply lost, the 504 wait), the text of a failed step is `NATS <step>: <the client's own words>`.
/// A thin delegate since VEZHA-36 O5b (tests only): `agent_relay::bus_error` makes the `GatewayError`, [`gateway_error_answer`] answers.
#[cfg(test)]
pub(crate) fn relay_error(error: &vezha_application::BusError) -> ApiError {
    gateway_error_answer(&crate::agent_relay::bus_error(error))
}

/// What an ingress node's reply says (VEZHA-151 fix batch: `transport_error` when the hub failed to carry the command; an older ingress
/// node does not send it, and its `success: false` stays a domain failure). A thin delegate since VEZHA-36 O5b (tests only): the wire
/// is `agent_relay::wire::decode_reply`, the answer [`gateway_error_answer`].
#[cfg(test)]
pub(crate) fn parse_nats_command_reply(data: &[u8]) -> Result<Json<CommandResultDto>, ApiError> {
    crate::agent_relay::wire::decode_reply(data)
        .map(|reply| Json(command_result_dto(reply)))
        .map_err(|e| gateway_error_answer(&e))
}

/// Whether the agent DID what an integrity / forensic write asked for.
///
/// `run_agent_json_command` only checks `CommandResult.success`, and the agent
/// sets that to true for every one of these commands (`send_cmd_json`, the
/// forensic arms of `grpc/stream.rs`): a refusal travels INSIDE the output, as
/// `{"ok": false, "error": "..."}` (watch set, reset baseline, an invalid id) or
/// as a bare `{"error": "..."}` (diff start: watch or snapshot not found, a
/// panicked worker). The route still passes such a reply through unchanged (the
/// UI reads it), but nothing happened on the host, so no audit row is written
/// for it. `{"ok": true, ...}` and the `{"reportId": ...}` of a started scan or
/// diff are accepted.
pub(crate) fn agent_reply_accepted(reply: &serde_json::Value) -> bool {
    reply.get("ok").and_then(serde_json::Value::as_bool) != Some(false)
        && reply.get("error").is_none_or(serde_json::Value::is_null)
}

/// One `audit_log` row for an ALLOWED, SUCCESSFUL write on a server, in the
/// shape of the terminal rows: `resource_type` "Server", `resource_id` the
/// server, the client IP, small JSON metadata. Written under the cluster of
/// the server (the value `verify_server_*` returned), never the path's. A
/// failed write is counted and logged at ERROR (like every other audit row of this API,
/// `record_audit_write_failure`), so the action the user asked for is never failed by it
/// and the gap is not silent.
pub(crate) async fn audit_server_write(
    state: &AppState,
    headers: &HeaderMap,
    cluster_id: Uuid,
    auth: &AuthContext,
    server_id: Uuid,
    action: &str,
    metadata: serde_json::Value,
) {
    let ip = extract_client_ip(headers);
    write_audit_log_on_pool(
        state.ports.audit_log.as_ref(),
        cluster_id,
        auth.user_id,
        action,
        "Server",
        Some(server_id),
        Some(&metadata.to_string()),
        ip.as_deref(),
    )
    .await;
}

/// Whether the agent ANSWERED that the command changed nothing (VEZHA-211): the delete of a
/// watch that was already gone (`{"ok": true, "note": "watch did not exist"}`) and a snapshot
/// run that did not start because another cycle was running (`{"ok": true, "started": false,
/// "busy": true}`; `agent/src/integrity.rs`) and the delete of a forensic report that was
/// already gone (`{"ok": true, "note": "report not found"}`; `agent/src/metrics/webstats.rs`,
/// added by the VEZHA-211 QA: the same kind of reply as the watch). All are accepted replies
/// (`agent_reply_accepted`) but no action happened on the host, which is what an audit row
/// records, so they leave no row: the same rule as for a refusal and for an agent failure
/// (VEZHA-142), and what the caller wanted to know (the watch is gone, a cycle is running) is in
/// the reply it gets. The diff delete cannot be told: the agent answers a plain `{"ok": true}`
/// whether the report existed or not.
pub(crate) fn agent_reply_changed_nothing(reply: &serde_json::Value) -> bool {
    reply.get("started").and_then(serde_json::Value::as_bool) == Some(false)
        || matches!(
            reply.get("note").and_then(serde_json::Value::as_str),
            Some("watch did not exist" | "report not found")
        )
}

/// Why the outcome of an agent command that WAS sent is unknown (VEZHA-211), from the error
/// the call ended in; `None` for every other error. The command had left the backend and the
/// agent may well have run it:
/// - the 30 s wait ended with no answer (504, `0x000D0013` on the local stream, `0x000D0015` on
///   the NATS relay: the hub and the relay only time out after the command was sent),
/// - the agent answered with an output that is not JSON (`0x000D0034`), or the NATS reply
///   envelope was not (`0x00FF000D`),
/// - the way back was lost after the command was sent (`reply_lost`): the hub dropped the waiter
///   (502 `0x000D0008` since VEZHA-151, a 500 before; its text is `COMMAND_WAITER_DROPPED`; the same code and a different
///   text, `Send to agent failed`, mean the command never left and are NOT recorded), or the
///   relay's reply subscription closed after the publish (502 `0x000D0014`).
///
/// Errors that happen BEFORE the command leaves (no agent, a failed publish) and the agent's own
/// `success: false` (`0x000D0033`) mean it did not run, and stay unaudited.
pub(crate) fn unknown_outcome_reason(error: &ApiError) -> Option<&'static str> {
    match error.code {
        codes::ERR_AGENT_COMMAND_TIMED_OUT | codes::ERR_AGENT_RELAY_TIMED_OUT => Some("timeout"),
        0x000D0034 | 0x00FF000D => Some("unparsable_reply"),
        codes::ERR_AGENT_RELAY_REPLY_LOST => Some("reply_lost"),
        codes::ERR_AGENT_SEND_FAILED if error.message == grpc_modes::COMMAND_WAITER_DROPPED => {
            Some("reply_lost")
        }
        _ => None,
    }
}

/// The audit row an integrity / forensic write leaves, written by
/// `run_agent_json_command_audited` once the call has ended (VEZHA-104, VEZHA-211).
pub(crate) struct AuditedWrite<'a> {
    pub(crate) headers: &'a HeaderMap,
    /// The cluster of the server, as the role gate returned it.
    pub(crate) cluster_id: Uuid,
    pub(crate) auth: &'a AuthContext,
    pub(crate) action: &'static str,
    /// Small JSON, ids and paths only: never what the agent answered.
    pub(crate) metadata: serde_json::Value,
}

/// `run_agent_json_command` for a write that leaves an audit row. The row is a record of what
/// was done on the host, so:
/// - the agent ACCEPTED the command and changed something: one row with `metadata`;
/// - the call ended with an unknown outcome (`unknown_outcome_reason`): one row with the same
///   action and `metadata` plus `"outcome": "unknown"` and a fixed `"reason"` (`timeout`,
///   `unparsable_reply` or `reply_lost`), never the agent's text; a row without `outcome` is a success;
/// - the agent refused, failed, answered that nothing changed (`agent_reply_changed_nothing`),
///   or the command never left: no row. A refused CALLER (a role or membership 403) never gets
///   here, and is not recorded either (the policy of VEZHA-142).
///
/// The reply or the error is returned as it always was.
pub(crate) async fn run_agent_json_command_audited(
    state: &AppState,
    server_id: Uuid,
    cmd_type: i32,
    params: HashMap<String, String>,
    audit: AuditedWrite<'_>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let outcome = run_agent_json_command(state, server_id, cmd_type, params).await;
    let metadata = match &outcome {
        Ok(Json(reply)) if agent_reply_accepted(reply) && !agent_reply_changed_nothing(reply) => {
            Some(audit.metadata.clone())
        }
        Ok(_) => None,
        Err(error) => unknown_outcome_reason(error).map(|reason| {
            let mut metadata = audit.metadata.clone();
            if let Some(map) = metadata.as_object_mut() {
                map.insert("outcome".into(), serde_json::json!("unknown"));
                map.insert("reason".into(), serde_json::json!(reason));
            }
            metadata
        }),
    };
    if let Some(metadata) = metadata {
        audit_server_write(
            state,
            audit.headers,
            audit.cluster_id,
            audit.auth,
            server_id,
            audit.action,
            metadata,
        )
        .await;
    }
    outcome
}
