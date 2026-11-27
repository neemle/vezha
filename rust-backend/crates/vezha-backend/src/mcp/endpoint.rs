//! `POST /mcp`, the protocol endpoint (VEZHA-25). SLICE A3 registers the route and answers a stub; the
//! protocol (initialize, ping, tools/list, tools/call), the tools and the use of `authz::authorize_call`
//! are slice A5, which replaces the body of [`mcp_endpoint`] and touches no other file of the router.
//!
//! While `MCP_ENABLED` is unset the route answers a BARE 404, byte for byte the answer of the
//! fallback for an unknown path under an internal root (`INTERNAL_PATH_ROOTS` holds `/mcp`): nothing
//! says that the endpoint exists. Enabled, the stub answers 501 until A5. Neither answer is a 200.
//!
//! The route is outside `/api`, so `auth_first` and the BR-026 limits do not apply to it
//! (`Gate::of("/mcp")` is `None`): the endpoint authenticates itself, with the header-only reader of
//! `token::bearer_from_headers`, and limits itself with `limits`.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

use crate::{ApiError, AppState, codes};

/// The stub of `POST /mcp`: 404 while MCP is off, 501 once it is on.
pub(crate) async fn mcp_endpoint(State(state): State<Arc<AppState>>) -> Response {
    if !state.mcp.enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    ApiError::not_implemented(
        codes::ERR_MCP_NOT_IMPLEMENTED,
        "the MCP protocol endpoint is not implemented yet",
    )
    .into_response()
}
