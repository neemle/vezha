//! Authentication before extractor errors (VEZHA-94).
//!
//! Every authenticated handler of the business API authenticates inside its own body
//! (`require_user(&headers, &state)`, `require_admin`, `require_prometheus_auth`, or the
//! token read of the four streaming routes), and takes its `Json`, `Query`, `Path` and
//! `WebSocketUpgrade` extractors in the argument list. axum runs the extractors BEFORE the
//! body, in argument order, and a rejection short-circuits: an anonymous request with a body
//! or a query that does not fit got a text/plain 400 / 422 that names the field (and, for a
//! database column, sometimes the column), where every well-formed anonymous request gets the
//! 401 of the route. That told a caller who has no credential the shape of the admin API.
//!
//! The fix is ONE layer (`authenticate_before_extractor_errors`), not an edit of the ~110
//! handlers, and it costs the happy path nothing: it lets the request run, and only when the
//! answer is the refusal of an extractor (status 400, 413, 415, 422 or 426 with a `text/plain`
//! body: the shape of every axum rejection, while every `ApiError` is `application/json`) on a
//! route that needs a credential, it asks the route's own question "who is this?" and
//! - the caller has no valid credential: the answer is the 401 (or, on the four upgrade routes,
//!   the 403 of a foreign `Origin`, which those handlers check first) the handler itself gives
//!   a well-formed anonymous request, byte for byte (the same functions, the same codes);
//! - the caller has one: the extractor's own answer stays, exactly as before (an authenticated
//!   caller with a malformed body keeps its 4xx; an account the gate refuses for another reason
//!   than a credential, blocked or deleted, or a database that cannot answer, also keeps it).
//!
//! On the four upgrade routes the refusal of the upgrade extractor itself (a request that is no
//! handshake) is left alone: it names nothing of the API and is pinned as answering first.
//!
//! The authentication therefore runs a second time, but only for a request that was refused by
//! an extractor, never for a good one. A handler that already checked the credential before it
//! parsed anything is unaffected (its refusal is JSON). Public routes are not touched: the
//! login family, health, downloads, the Swagger UI and the SPA are not gated here. `/metrics` is
//! not public (its handler asks for the Prometheus credential) but it is outside `/api` and its
//! handler takes no extractor (State and HeaderMap only), so there is no extractor refusal for the
//! layer to answer; a `Query` or `Json` added to it must add a gate here (VEZHA-94 TL).
//!
//! The test of the guarantee is `auth_first_tests` (every authenticated route of the router
//! inventory, driven from the inventory, anonymous and with a bad token, with a body or query
//! that does not fit).

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::{
    ApiError, AppState, extract_bearer_token, require_allowed_ws_origin, require_prometheus_auth,
    require_user, require_user_from_token,
};

/// The statuses an axum extractor refuses with (`JsonRejection`, `QueryRejection`,
/// `PathRejection`, `BytesRejection`, `WebSocketUpgradeRejection`).
const EXTRACTOR_REFUSALS: [StatusCode; 5] = [
    StatusCode::BAD_REQUEST,
    StatusCode::PAYLOAD_TOO_LARGE,
    StatusCode::UNSUPPORTED_MEDIA_TYPE,
    StatusCode::UNPROCESSABLE_ENTITY,
    StatusCode::UPGRADE_REQUIRED,
];

/// The bodies of `WebSocketUpgradeRejection` (axum 0.8): a request that is not a handshake.
pub(crate) const UPGRADE_REFUSALS: [&str; 6] = [
    "Request method must be `GET`",
    "Connection header did not include 'upgrade'",
    "`Upgrade` header did not include 'websocket'",
    "`Sec-WebSocket-Version` header did not include '13'",
    "`Sec-WebSocket-Key` header missing",
    "WebSocket request couldn't be upgraded since no upgrade state was present",
];

/// How a route reads its credential, i.e. which unauthenticated answer it gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// `require_user` / `require_admin`: 401 `0x00010023` `missing bearer token`.
    User,
    /// `require_prometheus_auth` (OIDC or the static scrape token): 401 `0x000A0001`.
    Prometheus,
    /// `stream_admin_dashboard`: Origin first, then 401 `0x0008000A`.
    Dashboard,
    /// `stream_historical_metrics`: 401 `0x000E0001` `missing token`.
    HistoricalStream,
    /// `stream_live_telemetry`: 401 `0x000E0004` `missing token`.
    LiveTelemetry,
    /// `ws_terminal`: Origin first, then 401 `0x000B0001` `missing token`.
    Terminal,
    /// `ws_vnc`: Origin first, then 401 `0x000B0002` `missing token`.
    Vnc,
    /// `ws_docker_exec`: Origin first, then 401 `0x000B0003` `missing token`.
    Exec,
}

impl Gate {
    /// The gate of a request path, `None` for a public path (nothing to authenticate first).
    /// Public: everything outside `/api`, `/api/health`, `/api/downloads/*` and the login
    /// family `/api/auth/*` except `/api/auth/me`. Every other `/api` path needs a credential.
    pub(crate) fn of(path: &str) -> Option<Gate> {
        let segments: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        match segments.as_slice() {
            ["", "api", "health"] | ["", "api", "downloads", _] => None,
            ["", "api", "auth", "me"] => Some(Gate::User),
            ["", "api", "auth", ..] => None,
            ["", "api", "platform-admin", "dashboard"] => Some(Gate::Dashboard),
            ["", "api", "prometheus", ..] => Some(Gate::Prometheus),
            [
                "",
                "api",
                "clusters",
                _,
                "servers",
                _,
                "historical-metrics-stream",
            ] => Some(Gate::HistoricalStream),
            ["", "api", "clusters", _, "servers", _, "live-telemetry"] => Some(Gate::LiveTelemetry),
            ["", "api", "clusters", _, "servers", _, "terminal"] => Some(Gate::Terminal),
            ["", "api", "clusters", _, "servers", _, "vnc"] => Some(Gate::Vnc),
            [
                "",
                "api",
                "clusters",
                _,
                "servers",
                _,
                "docker",
                "containers",
                _,
                "exec",
            ] => Some(Gate::Exec),
            ["", "api", ..] => Some(Gate::User),
            _ => None,
        }
    }

    /// A route whose handler checks the `Origin` of the upgrade before it reads the credential
    /// (VEZHA-144); the refusal of a foreign origin is what a well-formed anonymous upgrade gets.
    fn origin_first(self) -> bool {
        // (VEZHA-22, QA-4: the two SSE streams check the Origin first too)
        matches!(
            self,
            Gate::Dashboard
                | Gate::Terminal
                | Gate::Vnc
                | Gate::Exec
                | Gate::HistoricalStream
                | Gate::LiveTelemetry
        )
    }

    /// The 401 of a request with no credential at all, as the route's handler words it.
    fn missing(self) -> ApiError {
        match self {
            Gate::User => ApiError::unauthorized(0x00010023, "missing bearer token"),
            Gate::Prometheus => ApiError::unauthorized(
                crate::codes::ERR_PROMETHEUS_MISSING_BEARER,
                "missing bearer token",
            ),
            Gate::Dashboard => ApiError::unauthorized(0x0008000A, "missing bearer token"),
            Gate::HistoricalStream => ApiError::unauthorized(0x000E0001, "missing token"),
            Gate::LiveTelemetry => ApiError::unauthorized(0x000E0004, "missing token"),
            Gate::Terminal => ApiError::unauthorized(0x000B0001, "missing token"),
            Gate::Vnc => ApiError::unauthorized(0x000B0002, "missing token"),
            Gate::Exec => ApiError::unauthorized(0x000B0003, "missing token"),
        }
    }

    /// The answer a caller WITHOUT a valid credential gets, as the handler gives it to a
    /// well-formed request; `None` when the credential is good (or the account is refused for
    /// another reason than a credential), i.e. when the extractor's answer is the answer.
    async fn refusal(self, state: &AppState, credentials: &HeaderMap) -> Option<ApiError> {
        if self.origin_first()
            && let Err(refusal) = require_allowed_ws_origin(state, credentials)
        {
            return Some(refusal);
        }
        let verdict = match self {
            Gate::User => require_user(credentials, state).await.map(|_| ()),
            Gate::Prometheus => require_prometheus_auth(credentials, state)
                .await
                .map(|_| ()),
            _ => match extract_bearer_token(credentials) {
                None => Err(self.missing()),
                Some(token) => require_user_from_token(state, token).await.map(|_| ()),
            },
        };
        match verdict {
            Err(refusal) if refusal.status == StatusCode::UNAUTHORIZED => Some(refusal),
            _ => None,
        }
    }
}

/// What the credential and the origin checks are asked about: ALL the headers of the request, as
/// the handler saw them (the values are reference-counted, a clone copies no byte).
///
/// (VEZHA-94 TL) The first version kept only `Authorization`, `Cookie` and `Origin`. With no
/// `PUBLIC_BASE_URL` the origin check compares the `Origin` with the request's `Host`, so the
/// layer refused every SAME-origin handshake as a foreign one (403 `0x000B0004` instead of the
/// 401 of the route, or instead of the extractor's own text for a valid caller). The layer must
/// give the shared functions exactly what the handler gives them, so it keeps the whole map and
/// a header a check starts to read later cannot be forgotten here.
fn credentials_of(headers: &HeaderMap) -> HeaderMap {
    headers.clone()
}

/// A framework (axum) extractor rejection: a refusal status with a `text/plain` body written by
/// the framework. Together with the mark below it is the ONE definition of "an extractor
/// refusal".
fn is_framework_text_refusal(response: &Response) -> bool {
    is_framework_text_refusal_of(
        response.status(),
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
    )
}

/// [`is_framework_text_refusal`] as a pure function of the two facts it reads, so that the tests
/// ask the same question of an `HttpResponse` as the layers ask of a `Response`.
pub(crate) fn is_framework_text_refusal_of(status: StatusCode, content_type: Option<&str>) -> bool {
    EXTRACTOR_REFUSALS.contains(&status)
        && content_type.is_some_and(|value| value.starts_with("text/plain"))
}

/// An extractor refusal: the framework text (above), or (VEZHA-189) the 400 of `ApiPath` (a path
/// parameter that is no uuid): its body is the JSON `{code, error}` of `parse_uuid`, no longer
/// axum's text, so it carries the `ExtractorRefusal` mark and an anonymous caller still gets the
/// 401 of the route, not the 400.
///
/// (Stage 1 of run 2) The two compose: the VEZHA-94 layer treats both as refusals (the credential
/// is checked first); the VEZHA-64 envelope layer converts the framework text only, so the marked
/// JSON 400 reaches the caller as `0x00FF0006`, never wrapped a second time.
pub(crate) fn is_extractor_refusal(response: &Response) -> bool {
    is_framework_text_refusal(response)
        || (EXTRACTOR_REFUSALS.contains(&response.status())
            && response
                .extensions()
                .get::<crate::path_rejection::ExtractorRefusal>()
                .is_some())
}

/// The layer: see the module comment.
pub(crate) async fn authenticate_before_extractor_errors(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(gate) = Gate::of(request.uri().path()) else {
        return next.run(request).await;
    };
    let credentials = credentials_of(request.headers());
    let response = next.run(request).await;
    if !is_extractor_refusal(&response) {
        return response;
    }
    // The refusals of the upgrade extractor itself (a request that is no WebSocket handshake)
    // stay as they are on the four upgrade routes: they are the protocol's answer, name nothing
    // of the API, and are pinned as answering before the Origin and the token (VEZHA-48,
    // VEZHA-144: "the Origin is no oracle"). A path that does not fit still gets the 401: the
    // `Path` extractor refuses before the upgrade one, with a different text.
    let response = if gate.origin_first() {
        let (parts, body) = response.into_parts();
        // (VEZHA-94 QA) The whole text is read and put back: an extractor text longer than any
        // upgrade refusal (the `Path` refusal repeats the offending segment) was read with a
        // limit, the read failed, and the answer of a valid caller went out with an EMPTY body.
        // The body is an in-memory text of the rejection, as long as the request line at most.
        let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
        let upgrade_refusal = UPGRADE_REFUSALS.iter().any(|text| bytes == text.as_bytes());
        let response = Response::from_parts(parts, Body::from(bytes));
        if upgrade_refusal {
            return response;
        }
        response
    } else {
        response
    };
    match gate.refusal(&state, &credentials).await {
        Some(refusal) => refusal.into_response(),
        None => response,
    }
}

/// The envelope a framework rejection of `status` is given, as `(code, fixed text)`: a pure table
/// (VEZHA-64 (6)); `None` for a status the layer leaves alone (a 413 and a 426 keep the
/// framework's text). The tests read the same table, never a copy of the three codes.
pub(crate) const fn rejection_envelope(status: StatusCode) -> Option<(u64, &'static str)> {
    match status {
        StatusCode::BAD_REQUEST => Some((
            crate::codes::ERR_REQUEST_REJECTED_BAD_REQUEST,
            "the request could not be read",
        )),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => Some((
            crate::codes::ERR_REQUEST_REJECTED_MEDIA_TYPE,
            "unsupported content type",
        )),
        StatusCode::UNPROCESSABLE_ENTITY => Some((
            crate::codes::ERR_REQUEST_REJECTED_UNPROCESSABLE,
            "the request body does not fit the route",
        )),
        _ => None,
    }
}

/// VEZHA-64 (6): the ONE place that gives a framework rejection (a `text/plain` 400, 415 or 422
/// of the `Json`, `Query` or `Path` extractor, left as it is by the layer above for a caller who
/// has a credential) the JSON `{code, error}` envelope of every other answer, with a fixed code
/// and a fixed text per status. The framework's own text (it names the field, and is owned by a
/// dependency that may reword it) is dropped. The refusals of the upgrade extractor on the
/// streaming routes stay as they are (the protocol's answer, see [`UPGRADE_REFUSALS`]). To
/// revert: remove this layer from `build_router`.
pub(crate) async fn envelope_extractor_refusals(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let Some((code, message)) = rejection_envelope(response.status()) else {
        return response;
    };
    // The framework text only: the marked JSON 400 of `ApiPath` (VEZHA-189) is already the
    // envelope of `parse_uuid` (`0x00FF0006`) and passes through untouched.
    if !is_framework_text_refusal(&response) {
        return response;
    }
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
    if UPGRADE_REFUSALS.iter().any(|text| bytes == text.as_bytes()) {
        return Response::from_parts(parts, Body::from(bytes));
    }
    ApiError {
        status: parts.status,
        code,
        message: message.to_string(),
        retry_after: None,
    }
    .into_response()
}
