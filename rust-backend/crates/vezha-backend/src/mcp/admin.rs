//! The REST administration of MCP (VEZHA-25): the stubs of slice A3. Slice A4 fills the bodies of these
//! handlers (token mint, list, revoke, revoke-all, the per-server mode and the probe) and edits no
//! other file of the router: the routes, their names and the inventory already exist.
//!
//! Every handler authenticates first, like every other route under `/api` (the signed-in user; the
//! Keycloak session only, never an MCP token), so an anonymous caller gets the 401 of the route. Then:
//! 404 `ERR_MCP_DISABLED` while `MCP_ENABLED` is unset, else 501 `ERR_MCP_NOT_IMPLEMENTED` until A4.
//! A stub reads no cluster data and takes no path parameter; A4's handlers must reach the central
//! resolver of cluster access (`get_caller_cluster_role_db`) before they answer, and then the three
//! entries of `ROUTES_OUTSIDE_THE_GUARD` in `cluster_owner_deleted_tests` that name these routes go.
//!
//! What A4 must build on (A3 provides it): `repo` (the statements), `token` (generation and hashing),
//! `authz::explicit_owner_may_grant` (decision Q3: only an EXPLICIT cluster owner creates a grant; a
//! platform admin and a legacy grant holder may list, revoke and set a mode to `off`), `audit` (the
//! rows of these actions are normal `User` rows with an `Mcp*` action, which the retention keeps for
//! 180 days).

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use std::sync::Arc;

use crate::{ApiError, AppState, codes, require_user};

/// What a stub answers to a signed-in caller: 404 (off) or 501 (on).
fn stub_answer(state: &AppState) -> ApiError {
    if !state.mcp.enabled() {
        return ApiError::not_found(codes::ERR_MCP_DISABLED, "MCP is not enabled");
    }
    ApiError::not_implemented(
        codes::ERR_MCP_NOT_IMPLEMENTED,
        "MCP administration is not implemented yet",
    )
}

/// `POST /api/clusters/{cluster_id}/mcp/tokens`: mint a token (shown once).
pub(crate) async fn create_mcp_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}

/// `GET /api/clusters/{cluster_id}/mcp/tokens`: the tokens of the cluster (prefix only).
pub(crate) async fn list_mcp_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}

/// `DELETE /api/clusters/{cluster_id}/mcp/tokens/{token_id}`: revoke one token.
pub(crate) async fn revoke_mcp_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}

/// `POST /api/clusters/{cluster_id}/mcp/revoke-all`: revoke every token of the cluster.
pub(crate) async fn revoke_all_mcp_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}

/// `GET /api/clusters/{cluster_id}/servers/{server_id}/mcp`: the MCP settings of a server.
pub(crate) async fn get_server_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}

/// `PUT /api/clusters/{cluster_id}/servers/{server_id}/mcp`: mode, time box and roots.
pub(crate) async fn put_server_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}

/// `GET /api/clusters/{cluster_id}/servers/{server_id}/mcp/probe`: what the agent says about itself.
pub(crate) async fn probe_server_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_user(&headers, &state).await?;
    Err(stub_answer(&state))
}
