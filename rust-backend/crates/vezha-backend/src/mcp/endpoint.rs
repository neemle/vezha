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
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

use crate::{ApiError, AppState, codes};

/// The stub of `/mcp`, registered for EVERY method (`any`, QA-A3-01): while MCP is off the answer to any
/// method is the bare 404 of an unknown path, with no 405 and no `Allow` header, so that a scanner cannot
/// tell a deployment that switched MCP off from one that never had it. (A route registered for `POST` only
/// is answered by the method router for every other verb with a 405 and `Allow: POST`, which no layer can
/// remove; `any` is the one registration that adds no `Allow` header.) Once MCP is on, a verb other than
/// `POST` is a 405 that names `POST`, and `POST` is a 501 until A5. Paths under `/mcp/` that are not
/// routed are the SPA fallback's bare 404 (`INTERNAL_PATH_ROOTS`).
pub(crate) async fn mcp_endpoint(State(state): State<Arc<AppState>>, method: Method) -> Response {
    if !state.mcp.enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(axum::http::header::ALLOW, "POST")],
        )
            .into_response();
    }
    ApiError::not_implemented(
        codes::ERR_MCP_NOT_IMPLEMENTED,
        "the MCP protocol endpoint is not implemented yet",
    )
    .into_response()
}
