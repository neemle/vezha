//! The REST administration of MCP (VEZHA-25 A4): who may mint, list and revoke the access tokens of a
//! cluster, and who may switch a server's MCP mode and edit its cloud roots.
//!
//! Authentication: the signed-in user only (`require_user`: the Keycloak access token in the header or
//! the cookie, like every route under `/api`). An MCP token is no credential here (it is not a Keycloak
//! token: the identity provider refuses it, so the answer is the 401 of the route) and the `/mcp`
//! bearer never works on these routes. Every handler authenticates first, then answers 404
//! `ERR_MCP_DISABLED` while `MCP_ENABLED` is unset, then asks the central resolver of cluster access
//! (`admin_gate`), then validates the input, and only then touches the data.
//!
//! The ladder (decision Q3 and the architect veto points):
//!
//! | action | who |
//! |---|---|
//! | list the tokens, revoke one, revoke all, read the settings of a server, probe the agent, set a mode to `off` (roots untouched) | Owner or Admin by the ordinary ladder: a platform admin and a legacy grant holder rank Owner there and MAY |
//! | mint a token (level `read`), set a mode to `read`, edit the cloud roots | an EXPLICIT Owner or Admin of the cluster (`clusters.owner_id` or a `cluster_members` row): a platform admin and a legacy grant holder who is not a member may NOT |
//! | set a mode to `full` (typed server name, a time box) | the EXPLICIT cluster Owner only |
//!
//! Wave A has no tool that needs `full`, and no token can be granted it: the level of a token is `read`
//! (any other value is refused), so nothing minted now silently gains a power when a later wave adds a
//! tool. A `full` mode is time-boxed (default 60 minutes, at most 480) and falls back to `read` at the
//! end of the box (`authz`, per call).
//!
//! Every action leaves one `audit_log` row (`audit::write_admin`, action `Mcp*`, kept 180 days) written
//! in the SAME transaction as the change: if the row cannot be written the change is not made (fail
//! closed), and if the change fails the row is not kept. The row names the actor, the cluster, the
//! token or server and ids and counts, never the token. A token is created, shown ONCE in the response
//! of the mint (`Cache-Control: no-store`) and never again: the list has the prefix only.
//!
//! Tenant isolation: the cluster of the path is the only scope. A token id or a server id of another
//! cluster answers exactly like an unknown one (404, same code and text).

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use prost::Message as _;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

use super::audit::{self, AdminRecord};
use super::authz;
use super::capabilities::CAP_MCP_FS_V1;
use super::token;
use vezha_application::mcp_store::{
    AdminAuditRow, MintOutcome, MintToken, NewToken, RevokeOutcome, ServerMcp, SettingsOutcome,
    SettingsVerdict, Step, StepError, TokenBrief,
};
// canonical module paths, not the `compat` facade (it becomes test-only in VEZHA-37 F1)
use crate::app_state::AppState;
use crate::client_ip::extract_client_ip;
use crate::codes;
use crate::datetime::{self, Timestamp, to_rfc3339};
use crate::http::access::{GateResource, get_caller_cluster_role_db};
use crate::http::api_error::ApiError;
use crate::http::auth_support::{AuthContext, require_user};
use crate::http::middleware::{refuse_role, role_label};
use crate::http::server_ops::execute_agent_command;
use crate::http::support::{parse_uuid, repo_api_error};
use vezha_domain::access::cluster_role_rank;

/// Active tokens a cluster may hold at once (not revoked, not expired).
pub(crate) const MAX_ACTIVE_TOKENS: i64 = 20;
/// Servers one token may be granted.
pub(crate) const MAX_GRANT_SERVERS: usize = 100;
/// The time box of mode `full`: the default and the longest, in minutes.
pub(crate) const FULL_DEFAULT_MINUTES: i64 = 60;
pub(crate) const FULL_MAX_MINUTES: i64 = 480;
/// Cloud roots of a server, and the longest root in bytes (the agent's own bounds).
pub(crate) const MAX_ROOTS: usize = 64;
pub(crate) const MAX_ROOT_BYTES: usize = 4096;
/// The shortest lifetime of a token, in seconds.
pub(crate) const MIN_TTL_SECS: i64 = 60;
/// How many added roots a row of the audit lists (the count is always there).
const AUDIT_ROOTS_LISTED: usize = 16;

// ---------------------------------------------------------------------------------------------
// the gate
// ---------------------------------------------------------------------------------------------

/// What an action needs (see the table in the module comment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Need {
    /// Owner or Admin by the ordinary ladder (a platform admin and a grant holder rank Owner).
    Manage,
    /// An EXPLICIT Admin or Owner of the cluster.
    Grant,
    /// The EXPLICIT cluster Owner.
    GrantFull,
}

/// The one gate of the administration: the central resolver of cluster access first (an outsider, an
/// unknown cluster and a cluster whose owner is deleted are refused alike, with the role `none`), then
/// the ladder of [`Need`]. A refusal is built by `refuse_role`, so it is logged like every role refusal.
///
/// The gate takes a connection of its own from the pool and gives it back before it answers (called as
/// `admin_gate(&state, ..)`, the way the gates of the routes that send a command are; the probe, which puts
/// a command on the wire, is classified by it in `server_role_gate_tests`): the handlers hold no connection
/// while they are asked, and this file names no database type (TL-A3-07).
pub(crate) async fn admin_gate(
    state: &AppState,
    auth: &AuthContext,
    cluster_id: Uuid,
    need: Need,
) -> Result<(), ApiError> {
    let resource = GateResource::Cluster(cluster_id);
    let admin_rank = cluster_role_rank("Admin");
    // the central resolver first, on the directory pool: no connection of the in-tree pool is held while it waits (VEZHA-35 PG2c-2,
    // PG2c-1b QA F-1); the connection of the explicit-role reads is taken after it
    let rank = get_caller_cluster_role_db(state, cluster_id, auth).await?;
    if rank.unwrap_or(u8::MAX) > admin_rank {
        return Err(refuse_role(
            auth,
            resource,
            "Admin",
            role_label(rank),
            codes::ERR_MCP_ADMIN_ROLE_REQUIRED,
            "Admin role or higher required to manage MCP access",
        ));
    }
    if need == Need::Manage {
        return Ok(());
    }
    // creating access: the EXPLICIT role (decision Q3), not the rank the ladder derives
    let explicit = state
        .ports
        .mcp_store
        .explicit_role(cluster_id, auth.user_id)
        .await
        .map_err(|err| repo_api_error("failed to check the membership for MCP access", err))?;
    let explicit_rank = explicit.as_deref().map(cluster_role_rank);
    if explicit_rank.unwrap_or(u8::MAX) > admin_rank {
        return Err(refuse_role(
            auth,
            resource,
            "Admin",
            role_label(explicit_rank),
            codes::ERR_MCP_GRANT_NEEDS_MEMBERSHIP,
            "an explicit Admin or Owner membership of the cluster is required to create MCP access",
        ));
    }
    if need == Need::GrantFull {
        let owner = authz::explicit_owner_may_grant(state, cluster_id, auth.user_id)
            .await
            .map_err(|err| {
                repo_api_error("failed to check the cluster owner for MCP access", err)
            })?;
        if !owner {
            return Err(refuse_role(
                auth,
                resource,
                "Owner",
                role_label(explicit_rank),
                codes::ERR_MCP_FULL_NEEDS_OWNER,
                "only the cluster Owner can enable full MCP access",
            ));
        }
    }
    Ok(())
}

/// 404 while the platform switch is off (after the sign-in: nothing is said to an anonymous caller).
fn require_enabled(state: &AppState) -> Result<(), ApiError> {
    if state.mcp.enabled() {
        Ok(())
    } else {
        Err(ApiError::not_found(
            codes::ERR_MCP_DISABLED,
            "MCP is not enabled",
        ))
    }
}

fn server_not_found() -> ApiError {
    ApiError::not_found(codes::ERR_MCP_SERVER_NOT_FOUND, "server not found")
}

fn token_not_found() -> ApiError {
    ApiError::not_found(codes::ERR_MCP_TOKEN_NOT_FOUND, "token not found")
}

/// The answer to a unit of the store that failed at a step (`McpStore::mint_token` and the other three): the text each step has always had,
/// per handler (`message`), except the AUDIT step, which is fail closed: 503 `ERR_MCP_AUDIT_UNAVAILABLE`, counted and logged by the
/// pipeline's gauge under `action`. The change was rolled back with it.
fn unit_error(failed: StepError, action: &str, message: impl Fn(Step) -> &'static str) -> ApiError {
    if failed.step == Step::Audit {
        return audit::admin_audit_failed(action, &failed.error).into_api_error();
    }
    repo_api_error(message(failed.step), failed.error)
}

// ---------------------------------------------------------------------------------------------
// validation (pure)
// ---------------------------------------------------------------------------------------------

/// The name of a token: `token::valid_name` (trimmed, 1 to 64 characters, no control, bidi, separator or
/// invisible character: the ONE predicate `token::is_unsafe_char`, shared with the roots below and the
/// text shown to an AI client; the name is shown as the actor of the audit rows of the token).
pub(crate) fn validate_name(raw: &str) -> Result<String, ApiError> {
    token::valid_name(raw).ok_or_else(|| {
        ApiError::bad_request(
            codes::ERR_MCP_INVALID_NAME,
            "the name must be 1 to 64 characters without control or invisible characters",
        )
    })
}

/// The lifetime of a new token in seconds: the default 7 days when none is given; a given one must be
/// between a minute and 30 days (above is REFUSED, not shortened).
pub(crate) fn validate_ttl(requested: Option<i64>) -> Result<i64, ApiError> {
    match requested {
        None => Ok(token::TTL_DEFAULT_SECS),
        Some(secs) if (MIN_TTL_SECS..=token::TTL_MAX_SECS).contains(&secs) => Ok(secs),
        Some(_) => Err(ApiError::bad_request(
            codes::ERR_MCP_INVALID_EXPIRY,
            "expiresInSeconds must be a whole number of seconds from 60 to 2592000 (30 days)",
        )),
    }
}

/// The level of a grant. Only `read` can be granted in this release.
///
/// QA-14 (accepted, no change): the CHECK of `mcp_token_grants.level` allows the reserved level `full`
/// (the exec wave will grant it) and no trigger refuses it, so a statement the application never runs
/// (direct SQL, which the project forbids outside migrations) can write one. It reaches nothing in wave
/// A: every tool needs `read`, `authz::decide` compares levels, and `tools/list` shows only the tools a
/// level reaches. The API (this function) is the gate, and the schema says what the exec wave will say.
pub(crate) fn validate_level(requested: Option<&str>) -> Result<(), ApiError> {
    match requested {
        None | Some("read") => Ok(()),
        Some("full") => Err(ApiError::bad_request(
            codes::ERR_MCP_INVALID_LEVEL,
            "full access cannot be granted to a token in this release; the level is read",
        )),
        Some(_) => Err(ApiError::bad_request(
            codes::ERR_MCP_INVALID_LEVEL,
            "the level must be read",
        )),
    }
}

/// The servers of a grant: 1 to 100 ids, each an id, none twice.
pub(crate) fn validate_servers(raw: &[String]) -> Result<Vec<Uuid>, ApiError> {
    let invalid =
        |why: &str| ApiError::bad_request(codes::ERR_MCP_INVALID_SERVERS, why.to_string());
    if raw.is_empty() || raw.len() > MAX_GRANT_SERVERS {
        return Err(invalid("serverIds must list 1 to 100 servers"));
    }
    let mut seen = Vec::with_capacity(raw.len());
    for text in raw {
        let id =
            Uuid::parse_str(text.trim()).map_err(|_| invalid("serverIds must hold server ids"))?;
        if seen.contains(&id) {
            return Err(invalid("serverIds must not repeat a server"));
        }
        seen.push(id);
    }
    Ok(seen)
}

/// The mode of a server.
pub(crate) fn validate_mode(raw: &str) -> Result<&'static str, ApiError> {
    match raw {
        "off" => Ok("off"),
        "read" => Ok("read"),
        "full" => Ok("full"),
        _ => Err(ApiError::bad_request(
            codes::ERR_MCP_INVALID_MODE,
            "the mode must be off, read or full",
        )),
    }
}

/// The cloud roots of a server, validated and NORMALISED (what the agent would make of them): each an
/// absolute path of at most 4096 bytes with no `..`, no NUL, control or invisible character and no
/// backslash; `//` and `/./` collapse, a trailing `/` goes, a repeat goes; at most 64.
pub(crate) fn normalise_roots(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let invalid = |why: &str| ApiError::bad_request(codes::ERR_MCP_INVALID_ROOTS, why.to_string());
    if raw.len() > MAX_ROOTS {
        return Err(invalid("at most 64 roots"));
    }
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for root in raw {
        if root.len() > MAX_ROOT_BYTES {
            return Err(invalid("a root is at most 4096 bytes"));
        }
        if !root.starts_with('/') {
            return Err(invalid("a root must be an absolute path"));
        }
        if root.chars().any(|c| token::is_unsafe_char(c) || c == '\\') {
            return Err(invalid(
                "a root must not hold a control or invisible character or a backslash",
            ));
        }
        let mut parts: Vec<&str> = Vec::new();
        for part in root.split('/') {
            match part {
                "" | "." => {}
                ".." => return Err(invalid("a root must not hold ..")),
                other => parts.push(other),
            }
        }
        let normal = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        if !out.contains(&normal) {
            out.push(normal);
        }
    }
    Ok(out)
}

/// Is the root `new` inside one of the `old` roots (equal, or below one by whole components)?
fn covered_by(new: &str, old: &[String]) -> bool {
    old.iter().any(|root| {
        root == "/"
            || new == root
            || new
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// What a change of the roots does: the roots that were not reachable before (`added`: a root inside an
/// old one is not an addition), the ones dropped, and whether the change WIDENS the access.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RootsDiff {
    pub(crate) added: Vec<String>,
    pub(crate) removed: Vec<String>,
    pub(crate) widened: bool,
}

pub(crate) fn diff_roots(old: &[String], new: &[String]) -> RootsDiff {
    let added: Vec<String> = new
        .iter()
        .filter(|root| !covered_by(root, old))
        .cloned()
        .collect();
    let removed: Vec<String> = old
        .iter()
        .filter(|root| !covered_by(root, new))
        .cloned()
        .collect();
    RootsDiff {
        widened: !added.is_empty(),
        added,
        removed,
    }
}

/// What the request needs, decided BEFORE its input is looked at (so an unknown mode is gated like the
/// most demanding one that is not `full`): `off` without roots is a kill switch, `full` is the Owner's,
/// everything else needs an explicit membership.
pub(crate) fn need_for(mode: &str, roots_given: bool) -> Need {
    match mode {
        "off" if !roots_given => Need::Manage,
        "full" => Need::GrantFull,
        _ => Need::Grant,
    }
}

fn parse_roots_json(text: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(text).unwrap_or_default()
}

fn listed(roots: &[String]) -> Vec<String> {
    roots
        .iter()
        .take(AUDIT_ROOTS_LISTED)
        .map(|root| audit::clean_text(root, audit::PATH_MAX_CHARS))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// the answers
// ---------------------------------------------------------------------------------------------

/// The settings of a server as the API answers them. `effectiveMode` is what the next call sees:
/// `full` only while its time box runs, else `read`.
fn server_json(server: &ServerMcp) -> Value {
    let effective = if server.mode == "full" && !server.full_active {
        "read"
    } else {
        server.mode.as_str()
    };
    json!({
        "serverId": server.server_id.to_string(),
        "serverName": server.name,
        "mode": server.mode,
        "effectiveMode": effective,
        "fullUntil": server.full_until.map(to_rfc3339),
        "fullActive": server.mode == "full" && server.full_active,
        "roots": parse_roots_json(&server.roots_json),
        "updatedAt": server.updated_at.map(to_rfc3339),
        "updatedBy": server.updated_by.map(|id| id.to_string()),
        "agentCapable": server.agent_capable,
        "identityVerified": server.has_identity,
        "platformPaused": server.platform_paused,
    })
}

// ---------------------------------------------------------------------------------------------
// tokens
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateTokenRequest {
    name: String,
    server_ids: Vec<String>,
    level: Option<String>,
    expires_in_seconds: Option<i64>,
}

/// `POST /api/clusters/{cluster_id}/mcp/tokens`: mint a token (shown once).
pub(crate) async fn create_mcp_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateTokenRequest>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    admin_gate(&state, &auth, cluster_id, Need::Grant).await?;

    let name = validate_name(&payload.name)?;
    let ttl_secs = validate_ttl(payload.expires_in_seconds)?;
    validate_level(payload.level.as_deref())?;
    let server_ids = validate_servers(&payload.server_ids)?;
    let generated = token::generate().map_err(|err| {
        tracing::error!(error = %err, "mcp: no token could be generated");
        ApiError::service_unavailable(codes::ERR_MCP_UNAVAILABLE, "a token could not be generated")
    })?;
    let token_id = Uuid::new_v4();
    let ip = extract_client_ip(&headers);

    let record = AdminRecord {
        cluster_id,
        actor: auth.user_id,
        action: audit::ACTION_TOKEN_CREATE,
        resource_type: "McpToken",
        resource_id: Some(token_id),
        metadata: json!({
            "tokenId": token_id.to_string(),
            "tokenName": name,
            "prefix": generated.prefix,
            "level": "read",
            "serverIds": server_ids.iter().map(Uuid::to_string).collect::<Vec<_>>(),
            "expiresInSeconds": ttl_secs,
        }),
        ip: ip.as_deref(),
    }
    .to_row();
    let new_token = NewToken {
        id: token_id,
        cluster_id,
        created_by: auth.user_id,
        name: name.clone(),
        prefix: generated.prefix.clone(),
        hash: generated.hash.to_vec(),
        ttl_secs,
    };
    // ONE unit of the store: the lock of the cluster's tokens, the cap, the servers, the audit row (first: no row, no change), the token,
    // its grants; a refusal writes nothing, a failure takes the row with it
    let outcome = state
        .ports
        .mcp_store
        .mint_token(MintToken {
            token: &new_token,
            servers: &server_ids,
            max_active: MAX_ACTIVE_TOKENS,
            audit: &record,
        })
        .await
        .map_err(|failed| {
            unit_error(failed, audit::ACTION_TOKEN_CREATE, |step| match step {
                Step::Begin => "failed to start the token mint",
                Step::Lock => "failed to lock the tokens of the cluster",
                Step::CountActive => "failed to count the tokens of the cluster",
                Step::CountServers => "failed to check the servers of the grant",
                Step::InsertToken => "failed to store the token",
                Step::InsertGrant => "failed to store the grant",
                _ => "failed to commit the token",
            })
        })?;
    let expires_at: Timestamp = match outcome {
        MintOutcome::Minted(expires_at) => expires_at,
        MintOutcome::LimitReached => {
            return Err(ApiError::conflict(
                codes::ERR_MCP_TOKEN_LIMIT,
                "the cluster already has 20 active tokens; revoke one first",
            ));
        }
        MintOutcome::ServerNotFound => return Err(server_not_found()),
    };
    // TL-V25-02: a token this process has just created EXISTS, so it is marked seen-valid now and its first
    // use is never asked of the brake on credentials that fail: a flood from its own source cannot hold up
    // the first call of a token minted while it lasts. Only THIS replica knows (the set is in process): the
    // first call of the token on another replica is still braked while a flood is on there.
    state.mcp.known.remember(generated.hash, token_id);

    let body = json!({
        "id": token_id.to_string(),
        "name": name,
        // the ONLY time the token is shown: the list has its prefix, the database its hash
        "token": generated.expose(),
        "prefix": generated.prefix,
        "level": "read",
        "serverIds": server_ids.iter().map(Uuid::to_string).collect::<Vec<_>>(),
        "expiresAt": to_rfc3339(expires_at),
        "expiresInSeconds": ttl_secs,
    });
    Ok((
        StatusCode::CREATED,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(body),
    )
        .into_response())
}

/// `GET /api/clusters/{cluster_id}/mcp/tokens`: the tokens of the cluster (prefix only).
pub(crate) async fn list_mcp_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    admin_gate(&state, &auth, cluster_id, Need::Manage).await?;

    let store = &state.ports.mcp_store;
    let items = store
        .list_tokens(cluster_id)
        .await
        .map_err(|err| repo_api_error("failed to list the MCP tokens", err))?;
    let grants = store
        .list_grants(cluster_id)
        .await
        .map_err(|err| repo_api_error("failed to list the MCP grants", err))?;
    let now = datetime::now();
    let mut active = 0;
    let tokens: Vec<Value> = items
        .iter()
        .map(|item| {
            let status = if item.revoked_at.is_some() {
                "revoked"
            } else if item.expires_at <= now {
                "expired"
            } else {
                active += 1;
                "active"
            };
            let mine: Vec<_> = grants.iter().filter(|g| g.token_id == item.id).collect();
            let level = if mine.iter().any(|g| g.level == "full") {
                Some("full")
            } else if mine.is_empty() {
                None
            } else {
                Some("read")
            };
            json!({
                "id": item.id.to_string(),
                "name": item.name,
                "prefix": item.prefix,
                "level": level,
                "servers": mine
                    .iter()
                    .map(|g| json!({"serverId": g.server_id.to_string(), "level": g.level}))
                    .collect::<Vec<_>>(),
                "createdBy": item.created_by.to_string(),
                "createdAt": to_rfc3339(item.created_at),
                "expiresAt": to_rfc3339(item.expires_at),
                "lastUsedAt": item.last_used_at.map(to_rfc3339),
                "lastUsedIp": item.last_used_ip,
                "revokedAt": item.revoked_at.map(to_rfc3339),
                "status": status,
            })
        })
        .collect();
    Ok(Json(json!({
        "tokens": tokens,
        "activeCount": active,
        "limit": MAX_ACTIVE_TOKENS,
    }))
    .into_response())
}

/// `DELETE /api/clusters/{cluster_id}/mcp/tokens/{token_id}`: revoke one token. A token that is already
/// revoked answers 204 again and writes no row (nothing changed).
pub(crate) async fn revoke_mcp_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, token_id)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let token_id = parse_uuid(&token_id)?;
    admin_gate(&state, &auth, cluster_id, Need::Manage).await?;
    let ip = extract_client_ip(&headers);

    // ONE unit of the store: the lock, the token INSIDE the cluster, (when it is not revoked yet) the audit row built from the token
    // as the unit found it, and the revoke
    let audit_of = |brief: &TokenBrief| -> AdminAuditRow {
        AdminRecord {
            cluster_id,
            actor: auth.user_id,
            action: audit::ACTION_TOKEN_REVOKE,
            resource_type: "McpToken",
            resource_id: Some(token_id),
            metadata: json!({
                "tokenId": token_id.to_string(),
                "tokenName": audit::clean_text(&brief.name, token::NAME_MAX_CHARS),
            }),
            ip: ip.as_deref(),
        }
        .to_row()
    };
    let outcome = state
        .ports
        .mcp_store
        .revoke_token(
            cluster_id,
            token_id,
            auth.user_id,
            "revoked_by_user",
            &audit_of,
        )
        .await
        .map_err(|failed| {
            unit_error(failed, audit::ACTION_TOKEN_REVOKE, |step| match step {
                Step::Begin => "failed to start the token revoke",
                Step::Lock => "failed to lock the tokens of the cluster",
                Step::LoadToken => "failed to load the token",
                Step::Revoke => "failed to revoke the token",
                _ => "failed to commit the revoke",
            })
        })?;
    if outcome == RevokeOutcome::NotFound {
        return Err(token_not_found());
    }
    // the limiter's buckets of a revoked token are of no use; the next call is refused by the database
    state.mcp.tokens.forget(token_id);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/clusters/{cluster_id}/mcp/revoke-all`: revoke every token of the cluster.
pub(crate) async fn revoke_all_mcp_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    admin_gate(&state, &auth, cluster_id, Need::Manage).await?;
    let ip = extract_client_ip(&headers);

    let audit_of = |ids: &[Uuid]| -> AdminAuditRow {
        AdminRecord {
            cluster_id,
            actor: auth.user_id,
            action: audit::ACTION_REVOKE_ALL,
            resource_type: "Cluster",
            resource_id: Some(cluster_id),
            metadata: json!({
                "revoked": ids.len(),
                "tokenIds": ids.iter().take(50).map(Uuid::to_string).collect::<Vec<_>>(),
            }),
            ip: ip.as_deref(),
        }
        .to_row()
    };
    let ids = state
        .ports
        .mcp_store
        .revoke_all_tokens(cluster_id, auth.user_id, "revoked_all_by_user", &audit_of)
        .await
        .map_err(|failed| {
            unit_error(failed, audit::ACTION_REVOKE_ALL, |step| match step {
                Step::Begin => "failed to start the revoke of all tokens",
                Step::Lock => "failed to lock the tokens of the cluster",
                Step::ListUnrevoked => "failed to list the tokens to revoke",
                Step::RevokeAll => "failed to revoke the tokens",
                _ => "failed to commit the revoke of all tokens",
            })
        })?;
    for id in &ids {
        state.mcp.tokens.forget(*id);
    }
    Ok(Json(json!({ "revoked": ids.len() })).into_response())
}

// ---------------------------------------------------------------------------------------------
// the settings of a server
// ---------------------------------------------------------------------------------------------

/// `GET /api/clusters/{cluster_id}/servers/{server_id}/mcp`: the MCP settings of a server.
pub(crate) async fn get_server_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let server_id = parse_uuid(&server_id)?;
    admin_gate(&state, &auth, cluster_id, Need::Manage).await?;
    let server = state
        .ports
        .mcp_store
        .server_mcp(cluster_id, server_id, CAP_MCP_FS_V1)
        .await
        .map_err(|err| repo_api_error("failed to load the MCP settings of the server", err))?
        .ok_or_else(server_not_found)?;
    Ok(Json(server_json(&server)).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PutServerMcpRequest {
    mode: String,
    /// The cloud roots; absent leaves them as they are, `[]` means no file access.
    roots: Option<Vec<String>>,
    /// The time box of `full`, in minutes (default 60, at most 480).
    full_for_minutes: Option<i64>,
    /// `full` only: the name of the server, typed.
    confirm_server_name: Option<String>,
}

/// `PUT /api/clusters/{cluster_id}/servers/{server_id}/mcp`: mode, time box and roots.
pub(crate) async fn put_server_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<PutServerMcpRequest>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let server_id = parse_uuid(&server_id)?;
    admin_gate(
        &state,
        &auth,
        cluster_id,
        need_for(&payload.mode, payload.roots.is_some()),
    )
    .await?;
    let store = &state.ports.mcp_store;
    if store
        .server_mcp(cluster_id, server_id, CAP_MCP_FS_V1)
        .await
        .map_err(|err| repo_api_error("failed to load the MCP settings of the server", err))?
        .is_none()
    {
        return Err(server_not_found());
    }

    let mode = validate_mode(&payload.mode)?;
    let roots = payload.roots.as_deref().map(normalise_roots).transpose()?;
    let full_minutes = match (mode, payload.full_for_minutes) {
        ("full", None) => Some(FULL_DEFAULT_MINUTES),
        ("full", Some(minutes)) if (1..=FULL_MAX_MINUTES).contains(&minutes) => Some(minutes),
        (_, None) => None,
        _ => {
            return Err(ApiError::bad_request(
                codes::ERR_MCP_INVALID_FULL_WINDOW,
                "fullForMinutes is a whole number of minutes from 1 to 480 and belongs to mode full only",
            ));
        }
    };
    // QA-13 (accepted, no change): the typed name is trimmed (every Unicode white space) and compared
    // EXACTLY with the stored one (case, dashes, look-alikes, zero-width and NFC against NFD are all
    // refused by the test of the QA). The only mismatch the trim causes is a stored name that ENDS in a
    // blank: the typed text cannot carry it, so `full` can never be confirmed for that server (fail
    // closed, never a bypass; the owner renames the server).
    let confirm = payload
        .confirm_server_name
        .as_deref()
        .map(str::trim)
        .map(str::to_string);
    let ip = extract_client_ip(&headers);

    // ONE unit of the store: the lock of the server's settings, the settings AGAIN under it (the name the typed confirmation is compared with
    // and the roots the change is compared with are the ones the write will replace), this verdict, the audit rows (the mode, then the roots
    // when they change: no row, no change), the write and the read back
    let decide = |current: &ServerMcp| -> SettingsVerdict {
        if mode == "full" && confirm.as_deref() != Some(current.name.as_str()) {
            return SettingsVerdict::Refuse;
        }
        let old_roots = parse_roots_json(&current.roots_json);
        // the SET of roots decides whether there is a change (the order of the array is not one)
        let sorted = |list: &[String]| {
            let mut copy = list.to_vec();
            copy.sort();
            copy
        };
        let roots_change = roots
            .as_ref()
            .filter(|new| sorted(new) != sorted(&old_roots))
            .map(|new| (new, diff_roots(&old_roots, new)));

        let mode_record = AdminRecord {
            cluster_id,
            actor: auth.user_id,
            action: audit::ACTION_MODE_SET,
            resource_type: "Server",
            resource_id: Some(server_id),
            metadata: json!({
                "serverId": server_id.to_string(),
                "serverName": audit::clean_text(&current.name, 128),
                "from": current.mode,
                "to": mode,
                "fullForMinutes": full_minutes,
            }),
            ip: ip.as_deref(),
        };
        let roots_record = roots_change.as_ref().map(|(new, diff)| AdminRecord {
            cluster_id,
            actor: auth.user_id,
            action: audit::ACTION_ROOTS_SET,
            resource_type: "Server",
            resource_id: Some(server_id),
            metadata: json!({
                "serverId": server_id.to_string(),
                "serverName": audit::clean_text(&current.name, 128),
                "count": new.len(),
                "widened": diff.widened,
                "addedCount": diff.added.len(),
                "added": listed(&diff.added),
                "removedCount": diff.removed.len(),
                "removed": listed(&diff.removed),
            }),
            ip: ip.as_deref(),
        });
        let mut audits = vec![mode_record.to_row()];
        audits.extend(roots_record.map(|record| record.to_row()));
        SettingsVerdict::Apply {
            audits,
            mode: mode.to_string(),
            full_for_secs: full_minutes.map(|minutes| minutes * 60),
            roots_json: roots.as_ref().map(|new| json!(new).to_string()),
            updated_by: auth.user_id,
        }
    };
    let outcome = store
        .change_server_settings(cluster_id, server_id, CAP_MCP_FS_V1, &decide)
        .await
        .map_err(|failed| {
            unit_error(failed, audit::ACTION_MODE_SET, |step| match step {
                Step::Begin => "failed to start the change of the MCP settings",
                Step::Lock => "failed to lock the MCP settings of the server",
                Step::LoadServer => "failed to load the MCP settings of the server",
                Step::WriteSettings => "failed to store the MCP settings",
                Step::ReadBack => "failed to read back the MCP settings",
                _ => "failed to commit the MCP settings",
            })
        })?;
    match outcome {
        SettingsOutcome::Changed(server) => Ok(Json(server_json(&server)).into_response()),
        SettingsOutcome::NotFound => Err(server_not_found()),
        SettingsOutcome::Refused => Err(ApiError::bad_request(
            codes::ERR_MCP_CONFIRMATION_REQUIRED,
            "type the name of the server in confirmServerName to enable full access",
        )),
    }
}

/// `GET /api/clusters/{cluster_id}/servers/{server_id}/mcp/probe`: what the agent says about itself.
///
/// Asks the agent (`MCP_PROBE`, answered by an agent that advertised `mcp_fs_v1`; an older one would
/// never answer, so it is not asked and the answer is 409 `ERR_MCP_AGENT_INCAPABLE`). The agent's
/// own statement is shown as counts and limits (never a path); a refusal of the agent is a 200 with
/// its `state`, a transport failure (agent offline, no answer in time) is the route family's own
/// 502 or 504. Nothing is changed on the host, so there is no audit row.
pub(crate) async fn probe_server_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    require_enabled(&state)?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let server_id = parse_uuid(&server_id)?;
    admin_gate(&state, &auth, cluster_id, Need::Manage).await?;
    let server = state
        .ports
        .mcp_store
        .server_mcp(cluster_id, server_id, CAP_MCP_FS_V1)
        .await
        .map_err(|err| repo_api_error("failed to load the MCP settings of the server", err))?
        .ok_or_else(server_not_found)?;
    if !server.agent_capable {
        return Err(ApiError::conflict(
            codes::ERR_MCP_AGENT_INCAPABLE,
            "the agent of this server does not support MCP file access; update the agent",
        ));
    }
    // 38 is COMMAND_TYPE_MCP_PROBE (pinned by a test of this file); the number is a literal so that the
    // scan of `server_role_gate_tests` can classify the command and find its gate
    let answer = execute_agent_command(&state, server_id, 38, HashMap::new())
        .await?
        .0;
    Ok(Json(probe_json(
        server_id,
        answer.success,
        answer.output.as_deref(),
        answer.error.as_deref(),
    ))
    .into_response())
}

/// The probe's answer from what the agent sent: `success`, the base64 of an `McpProbeResponse` and the
/// stable error text. Anything the agent says that is not a statement of that shape is `unreadable`; an
/// error text that is not `mcp_fs_<word>` is not echoed.
pub(crate) fn probe_json(
    server_id: Uuid,
    success: bool,
    output: Option<&str>,
    error: Option<&str>,
) -> Value {
    let base = |state: &str, reason: Option<&str>| {
        json!({
            "serverId": server_id.to_string(),
            "reachable": true,
            "state": state,
            "reason": reason,
            "rootCount": null,
            "maxReadBytes": null,
            "maxListEntries": null,
            "platformSupported": null,
            "capabilities": [],
        })
    };
    let reason = error.filter(|text| {
        text.len() <= 40
            && text.strip_prefix("mcp_fs_").is_some_and(|word| {
                !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
    });
    if !success {
        let state = match reason {
            Some("mcp_fs_disabled") => "disabled",
            Some("mcp_fs_unsupported_platform") => "unsupported_platform",
            _ => "error",
        };
        return base(state, reason);
    }
    let decoded = output
        .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
        .and_then(|bytes| crate::proto::v1::McpProbeResponse::decode(bytes.as_slice()).ok());
    let Some(probe) = decoded else {
        return base("unreadable", None);
    };
    // the RAW error field decides, like for every file answer (N1)
    if crate::mcp::agent_answer_failed(true, probe.error) {
        return base("error", None);
    }
    let capabilities: Vec<String> = probe
        .capabilities
        .iter()
        .take(32)
        .filter(|name| name.len() <= 64)
        .cloned()
        .collect();
    json!({
        "serverId": server_id.to_string(),
        "reachable": true,
        "state": if probe.platform_supported { "ok" } else { "unsupported_platform" },
        "reason": null,
        "rootCount": probe.root_count,
        "maxReadBytes": probe.max_read_bytes,
        "maxListEntries": probe.max_list_entries,
        "platformSupported": probe.platform_supported,
        "capabilities": capabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// `COMMAND_TYPE_MCP_PROBE`: the probe's command, as the literal `probe_server_mcp` sends (the pin of
    /// the test below; it is no production name, the handler needs the bare number for the gate's scan).
    const PROBE_COMMAND: i32 = 38;

    #[test]
    fn the_probe_sends_the_probe_command_and_no_other() {
        assert_eq!(
            PROBE_COMMAND,
            crate::proto::v1::CommandType::McpProbe as i32
        );
        // the literal in the handler is the constant (the scan of the gate reads a number, not a name)
        let source = include_str!("admin.rs");
        let call =
            ["execute_agent_command", "(&state, server_id, "].concat() + &PROBE_COMMAND.to_string();
        assert_eq!(source.matches(&call).count(), 1);
    }

    #[test]
    fn roots_are_normalised_the_way_the_agent_reads_them() {
        let got = normalise_roots(&roots(&[
            "/var/log",
            "/var//log/",
            "/var/./log",
            "/etc/nginx/",
            "/",
            "//",
        ]))
        .unwrap();
        assert_eq!(got, roots(&["/var/log", "/etc/nginx", "/"]));
        assert_eq!(normalise_roots(&[]).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_bad_root_is_refused_with_the_roots_code() {
        let long = format!("/{}", "a".repeat(MAX_ROOT_BYTES));
        let many: Vec<String> = (0..=MAX_ROOTS).map(|n| format!("/r{n}")).collect();
        for bad in [
            "",
            "relative/path",
            "./x",
            "/a/../b",
            "/a/..",
            "/..",
            "/nul\0byte",
            "/line\nbreak",
            "/tab\there",
            "/back\\slash",
            "/bidi\u{202E}override",
            "/zero\u{200B}width",
            long.as_str(),
        ] {
            let err = normalise_roots(&[bad.to_string()]).unwrap_err();
            assert_eq!(err.code, codes::ERR_MCP_INVALID_ROOTS, "{bad:?}");
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }
        let err = normalise_roots(&many).unwrap_err();
        assert_eq!(err.code, codes::ERR_MCP_INVALID_ROOTS);
        // exactly at the bounds is fine
        let at_bytes = format!("/{}", "a".repeat(MAX_ROOT_BYTES - 1));
        assert_eq!(at_bytes.len(), MAX_ROOT_BYTES);
        assert!(normalise_roots(&[at_bytes]).is_ok());
        assert!(normalise_roots(&many[..MAX_ROOTS]).is_ok());
    }

    #[test]
    fn a_name_is_one_to_sixty_four_visible_characters() {
        assert_eq!(validate_name("  ci bot ").unwrap(), "ci bot");
        assert!(validate_name(&"é".repeat(64)).is_ok());
        for bad in [
            "",
            "   ",
            "a\nb",
            "a\0b",
            "x\u{202E}y",
            "x\u{200B}y",
            &"a".repeat(65),
        ] {
            let err = validate_name(bad).unwrap_err();
            assert_eq!(err.code, codes::ERR_MCP_INVALID_NAME, "{bad:?}");
        }
    }

    #[test]
    fn the_lifetime_defaults_to_seven_days_and_is_refused_above_thirty() {
        assert_eq!(validate_ttl(None).unwrap(), 7 * 24 * 3600);
        assert_eq!(validate_ttl(Some(60)).unwrap(), 60);
        assert_eq!(validate_ttl(Some(30 * 24 * 3600)).unwrap(), 30 * 24 * 3600);
        for bad in [0, 59, -1, 30 * 24 * 3600 + 1, i64::MAX, i64::MIN] {
            let err = validate_ttl(Some(bad)).unwrap_err();
            assert_eq!(err.code, codes::ERR_MCP_INVALID_EXPIRY, "{bad}");
        }
    }

    #[test]
    fn only_the_read_level_can_be_granted_and_the_modes_are_an_enum() {
        assert!(validate_level(None).is_ok());
        assert!(validate_level(Some("read")).is_ok());
        for bad in ["full", "exec", "write", "READ", "", "*", "admin"] {
            let err = validate_level(Some(bad)).unwrap_err();
            assert_eq!(err.code, codes::ERR_MCP_INVALID_LEVEL, "{bad}");
        }
        for ok in ["off", "read", "full"] {
            assert_eq!(validate_mode(ok).unwrap(), ok);
        }
        for bad in ["", "Off", "exec", "write", "readonly", "on", "full "] {
            let err = validate_mode(bad).unwrap_err();
            assert_eq!(err.code, codes::ERR_MCP_INVALID_MODE, "{bad:?}");
        }
    }

    #[test]
    fn the_servers_of_a_grant_are_ids_without_repeats() {
        let a = Uuid::new_v4().to_string();
        let b = Uuid::new_v4().to_string();
        assert_eq!(validate_servers(&[a.clone(), b.clone()]).unwrap().len(), 2);
        let too_many: Vec<String> = (0..=MAX_GRANT_SERVERS)
            .map(|_| Uuid::new_v4().to_string())
            .collect();
        for bad in [
            Vec::new(),
            vec![a.clone(), a.clone()],
            vec!["not-an-id".to_string()],
            vec![String::new()],
            too_many,
        ] {
            let err = validate_servers(&bad).unwrap_err();
            assert_eq!(err.code, codes::ERR_MCP_INVALID_SERVERS);
        }
    }

    #[test]
    fn what_a_request_needs_is_decided_before_its_input_is_read() {
        assert_eq!(need_for("off", false), Need::Manage);
        assert_eq!(need_for("off", true), Need::Grant);
        assert_eq!(need_for("read", false), Need::Grant);
        assert_eq!(need_for("full", false), Need::GrantFull);
        assert_eq!(need_for("full", true), Need::GrantFull);
        // an unknown mode is gated like a grant, never like the kill switch
        assert_eq!(need_for("exec", false), Need::Grant);
        assert_eq!(need_for("", false), Need::Grant);
    }

    #[test]
    fn a_widening_of_the_roots_is_told_from_a_narrowing() {
        let old = roots(&["/var/log", "/etc/nginx"]);
        // the same set, a root inside an old one, a drop: no widening
        for new in [
            roots(&["/var/log", "/etc/nginx"]),
            roots(&["/var/log/app"]),
            roots(&[]),
            roots(&["/etc/nginx", "/var/log/app/x"]),
        ] {
            assert!(!diff_roots(&old, &new).widened, "{new:?}");
        }
        // a new place, a parent of an old root, the root of the file system, a sibling by prefix text
        for new in [
            roots(&["/var/log", "/srv"]),
            roots(&["/var"]),
            roots(&["/"]),
            roots(&["/var/logs"]),
        ] {
            assert!(diff_roots(&old, &new).widened, "{new:?}");
        }
        let diff = diff_roots(&old, &roots(&["/var/log", "/srv"]));
        assert_eq!(diff.added, roots(&["/srv"]));
        assert_eq!(diff.removed, roots(&["/etc/nginx"]));
        // from nothing, anything is wider
        assert!(diff_roots(&[], &roots(&["/a"])).widened);
        assert!(!diff_roots(&[], &[]).widened);
    }

    #[test]
    fn the_probe_tells_what_the_agent_said_and_echoes_nothing_it_made_up() {
        let server = Uuid::new_v4();
        let ok = crate::proto::v1::McpProbeResponse {
            error: 0,
            root_count: 2,
            max_read_bytes: 262_144,
            max_list_entries: 1000,
            platform_supported: true,
            capabilities: vec!["mcp_fs_v1".to_string()],
        };
        let text = base64::engine::general_purpose::STANDARD.encode(ok.encode_to_vec());
        let shown = probe_json(server, true, Some(&text), None);
        assert_eq!(shown["state"], "ok");
        assert_eq!(shown["rootCount"], 2);
        assert_eq!(shown["capabilities"][0], "mcp_fs_v1");
        // refusals
        assert_eq!(
            probe_json(server, false, None, Some("mcp_fs_disabled"))["state"],
            "disabled"
        );
        assert_eq!(
            probe_json(server, false, None, Some("mcp_fs_unsupported_platform"))["state"],
            "unsupported_platform"
        );
        let odd = probe_json(server, false, None, Some("secret /etc/shadow leaked"));
        assert_eq!(odd["state"], "error");
        assert!(odd["reason"].is_null(), "an arbitrary text is not echoed");
        // success that cannot be read, and a body whose raw error is not 0
        assert_eq!(
            probe_json(server, true, Some("not base64!"), None)["state"],
            "unreadable"
        );
        assert_eq!(probe_json(server, true, None, None)["state"], "unreadable");
        let failed = crate::proto::v1::McpProbeResponse {
            error: 99,
            ..ok.clone()
        };
        let text = base64::engine::general_purpose::STANDARD.encode(failed.encode_to_vec());
        assert_eq!(
            probe_json(server, true, Some(&text), None)["state"],
            "error"
        );
    }
}
