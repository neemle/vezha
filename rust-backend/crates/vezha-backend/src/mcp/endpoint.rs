//! `POST /mcp`, the protocol endpoint (VEZHA-25). Slice A3 registered the route; slice A5 (this body)
//! serves the protocol (`protocol`: initialize, ping, server/discover, tools/list, tools/call) and its
//! tools (`tools`). The route line in `build_router` is unchanged: it names [`mcp_endpoint`].
//!
//! While `MCP_ENABLED` is unset the route answers a BARE 404, byte for byte the answer of the
//! fallback for an unknown path under an internal root (`INTERNAL_PATH_ROOTS` holds `/mcp`): nothing
//! says that the endpoint exists, and nothing of the request is looked at, not even its body. The
//! route is `post` only, so GET, DELETE and the other verbs are answered 405 by the router.
//!
//! The route is outside `/api`, so `auth_first` and the BR-026 limits do not apply to it
//! (`Gate::of("/mcp")` is `None`): the endpoint authenticates itself, with the header-only reader of
//! `token::bearer_from_headers`, and limits itself with `limits`.

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

use crate::AppState;

use super::protocol;

/// `POST /mcp`: 404 while MCP is off, else the protocol.
pub(crate) async fn mcp_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !state.mcp.enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    protocol::serve(state, headers, body).await
}
