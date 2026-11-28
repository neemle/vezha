//! `/mcp`, the protocol endpoint (VEZHA-25). Slice A3 registered the route; slice A5 (this body)
//! serves the protocol (`protocol`: initialize, ping, server/discover, tools/list, tools/call) and its
//! tools (`tools`). The route line in `build_router` is unchanged: it names [`mcp_endpoint`].
//!
//! While `MCP_ENABLED` is unset the route answers a BARE 404 to EVERY method, byte for byte the answer
//! of the fallback for an unknown path under an internal root (`INTERNAL_PATH_ROOTS` holds `/mcp`):
//! nothing says that the endpoint exists, and nothing of the request is looked at, not even its body.
//! The route is registered with `any` (QA-A3-01), so a verb other than `POST` is answered here: the bare
//! 404 while MCP is off, a 405 with `Allow: POST` once it is on.
//!
//! The route is outside `/api`, so `auth_first` and the BR-026 limits do not apply to it
//! (`Gate::of("/mcp")` is `None`): the endpoint authenticates itself, with the header-only reader of
//! `token::bearer_from_headers`, and limits itself with `limits`.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

use crate::AppState;

use super::protocol;

/// `/mcp`, registered for EVERY method (`any`, QA-A3-01): while MCP is off the answer to any method is
/// the bare 404 of an unknown path, with no 405 and no `Allow` header, so that a scanner cannot tell a
/// deployment that switched MCP off from one that never had it. (A route registered for `POST` only is
/// answered by the method router for every other verb with a 405 and `Allow: POST`, which no layer can
/// remove; `any` is the one registration that adds no `Allow` header.) Once MCP is on, a verb other
/// than `POST` is a 405 that names `POST`, and `POST` is the protocol. Paths under `/mcp/` that are not
/// routed are the SPA fallback's bare 404 (`INTERNAL_PATH_ROOTS`).
pub(crate) async fn mcp_endpoint(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if !state.mcp.enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if request.method() != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(axum::http::header::ALLOW, "POST")],
        )
            .into_response();
    }
    let (parts, body) = request.into_parts();
    let body: Body = body;
    protocol::serve(state, parts.headers, body).await
}
