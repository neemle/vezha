// VEZHA-37: csrf_guard, the client-ip layer, the refusal log layer (slice H3).

use crate::*;

/// CSRF synchronizer enforcement (TASK-040-K cookie-cutover finale).
///
/// When the request authenticates via the `auth_token` cookie *and*
/// uses an unsafe HTTP method (POST/PUT/PATCH/DELETE), require
/// `X-CSRF-Token` to match the `csrf_token` cookie. Bearer-token
/// auth requests bypass this — they're API consumers (CLI / curl)
/// that aren't subject to CSRF.
///
/// Routes that are inherently safe (login / oidc-exchange /
/// refresh-cookie / oidc-config) bypass this check because no
/// auth_token cookie is in play yet on those calls; the legacy
/// rate limiter is the only protection there.
pub(crate) async fn csrf_guard(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let unsafe_method = matches!(
        method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE,
    );
    if !unsafe_method || !path_is_at_or_under(&path, "/api") || is_csrf_exempt_path(&path) {
        return next.run(request).await;
    }
    let headers = request.headers();
    // Only enforce CSRF when the request is using cookie auth.
    // A request with a Bearer Authorization header is a programmatic
    // API consumer (CLI / curl / CI) that isn't subject to CSRF.
    // VEZHA-64 (4): the cookie is read by its exact name from the parsed `name=value` pairs
    // (`xauth_token=` is another cookie), as `extract_bearer_token` reads it.
    // F6: only a Bearer header exempts the request. Authentication ignores an Authorization
    // header of another scheme and falls back to the cookie, so `Authorization: Basic x` plus the
    // cookie is cookie auth and is checked.
    let using_cookie = authorization_bearer_token(headers).is_none()
        && extract_cookie_token(headers, "auth_token").is_some();
    if !using_cookie {
        return next.run(request).await;
    }

    let header_token = headers.get("X-CSRF-Token").and_then(|v| v.to_str().ok());
    let cookie_token = extract_cookie_token(headers, "csrf_token");
    let ok = match (header_token, cookie_token) {
        (Some(h), Some(c)) => !h.is_empty() && constant_time_eq(h.as_bytes(), c.as_bytes()),
        _ => false,
    };
    if !ok {
        let body = serde_json::json!({
            "error": "missing or invalid X-CSRF-Token header",
            "code": "0x00010027",
        });
        return (StatusCode::FORBIDDEN, Json(body)).into_response();
    }
    next.run(request).await
}

pub(crate) fn is_csrf_exempt_path(path: &str) -> bool {
    matches!(
        path,
        "/api/auth/login"
            | "/api/auth/register"
            | "/api/auth/refresh"
            | "/api/auth/refresh-cookie"
            | "/api/auth/oidc-exchange"
            | "/api/auth/oidc-config"
            | "/api/auth/logout"
    )
}
