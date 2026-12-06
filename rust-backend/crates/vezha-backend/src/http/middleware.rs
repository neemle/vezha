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

/// The name of a cluster role rank for the refusal log: `None` is a caller with no role in
/// the cluster. A fixed vocabulary: never the text of a role row.
pub(crate) fn role_label(rank: Option<u8>) -> &'static str {
    match rank {
        None => "none",
        Some(1) => "Owner",
        Some(2) => "Admin",
        Some(3) => "Manager",
        Some(4) => "Viewer",
        // the rank `unwrap_or(u8::MAX)` gives a caller with no role, and the rank of a role
        // text the ladder does not know: the gates that fold the two cannot tell them apart
        Some(_) => "none_or_unrecognised",
    }
}

/// How many refusals of one (user, resource, code) a minute may log before the rest are only
/// counted (VEZHA-226): a probing user makes one request per second at best, and one line per
/// request is the trace that is wanted, so the cap is a flood guard, not a sampler.
pub(crate) const ROLE_REFUSAL_LOG_BURST: u32 = 10;

/// The window of [`ROLE_REFUSAL_LOG_BURST`].
pub(crate) const ROLE_REFUSAL_LOG_WINDOW: StdDuration = StdDuration::from_secs(60);

/// The most (user, resource, code) triples the limiter remembers. A full table that holds no
/// expired entry logs without counting: the limiter may never be the reason a refusal is lost.
pub(crate) const ROLE_REFUSAL_LOG_MAX_KEYS: usize = 4096;

/// What the limiter says about one refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusalLogging {
    /// Log it; `suppressed` refusals of the same key were not logged since its last line.
    Log {
        suppressed: u32,
    },
    Suppress,
}

/// Per-process suppression of identical refusal lines: at most `burst` lines per `window` for
/// a (user, resource id, code) key, then a counter that the key's next line carries. The clock
/// is an argument so a test can move it.
pub(crate) struct RefusalLogLimiter {
    pub(crate) burst: u32,
    pub(crate) window: StdDuration,
    pub(crate) max_keys: usize,
    /// key -> its window (when it started, lines logged in it, refusals suppressed in it)
    pub(crate) seen: HashMap<(Uuid, Uuid, u64), Window>,
}

impl RefusalLogLimiter {
    pub(crate) fn new(burst: u32, window: StdDuration, max_keys: usize) -> Self {
        Self {
            burst,
            window,
            max_keys,
            seen: HashMap::new(),
        }
    }

    pub(crate) fn admit(&mut self, key: (Uuid, Uuid, u64), now: Instant) -> RefusalLogging {
        if self.seen.len() >= self.max_keys && !self.seen.contains_key(&key) {
            let window = self.window;
            self.seen.retain(|_, entry| {
                entry
                    .started()
                    .is_some_and(|start| now.saturating_duration_since(start) < window)
            });
            if self.seen.len() >= self.max_keys {
                return RefusalLogging::Log { suppressed: 0 };
            }
        }
        match self
            .seen
            .entry(key)
            .or_default()
            .admit(now, self.window, self.burst)
        {
            Some(carried) => RefusalLogging::Log {
                suppressed: u32::try_from(carried).unwrap_or(u32::MAX),
            },
            None => RefusalLogging::Suppress,
        }
    }
}

pub(crate) static ROLE_REFUSAL_LIMITER: std::sync::OnceLock<std::sync::Mutex<RefusalLogLimiter>> =
    std::sync::OnceLock::new();

/// The ONE place that records a refused role decision of a cluster or server gate
/// (VEZHA-226): a `warn!` with a stable text and structured fields, so that a user probing the
/// routes above their role leaves a trace an operator can search for. Fields: the user id, the
/// resource kind and id (the ones the gate holds), the role the gate requires, the caller's
/// role in the cluster (`none`, `unrecognised` or `unknown` when the gate did not look it up),
/// and the stable error code. NEVER the request's body, query, headers, an email or any free
/// text. It is a log line and not an `audit_log` row on purpose: a row per refusal would let a
/// probing user fill the audit table (TESTING.md, "Role refusals"). Identical lines of one user
/// are capped by [`RefusalLogLimiter`].
pub(crate) fn log_role_refusal(
    auth: &AuthContext,
    resource: GateResource,
    required: &str,
    caller: &str,
    code: u64,
) {
    let limiter = ROLE_REFUSAL_LIMITER.get_or_init(|| {
        std::sync::Mutex::new(RefusalLogLimiter::new(
            ROLE_REFUSAL_LOG_BURST,
            ROLE_REFUSAL_LOG_WINDOW,
            ROLE_REFUSAL_LOG_MAX_KEYS,
        ))
    });
    let verdict = limiter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .admit((auth.user_id, resource.id(), code), Instant::now());
    if let RefusalLogging::Log { suppressed } = verdict {
        warn!(
            user_id = %auth.user_id,
            resource_kind = %resource.kind(),
            resource_id = %resource.id(),
            required_role = %required,
            caller_role = %caller,
            code = %format_args!("0x{code:08X}"),
            suppressed_since_last_line = suppressed,
            "role gate refused the request"
        );
    }
}

/// The 403 of a refused role decision, logged by [`log_role_refusal`]: every role refusal of
/// a cluster or server gate is built here, so a refusal cannot be answered without leaving the
/// line (the sweep in `role_refusal_log_tests` fails on a role 403 built any other way). The
/// answer is exactly `ApiError::forbidden(code, text)`.
pub(crate) fn refuse_role(
    auth: &AuthContext,
    resource: GateResource,
    required: &str,
    caller: &str,
    code: u64,
    text: impl Into<String>,
) -> ApiError {
    log_role_refusal(auth, resource, required, caller, code);
    ApiError::forbidden(code, text)
}

pub(crate) async fn spa_fallback(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let path = uri.path();

    if is_internal_path(path) {
        return StatusCode::NOT_FOUND.into_response();
    }

    // VEZHA-64 (2): the shell is a page; only GET and HEAD read it. Any other method on a path
    // that is not an API route answers 405 instead of the page with a 200.
    if !matches!(method, axum::http::Method::GET | axum::http::Method::HEAD) {
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }

    if let Some(file_path) = resolve_static_file(&state.web_root, path) {
        if let Some(response) = try_serve_file(&file_path, &headers).await {
            return response;
        }
    }

    let index_path = state.web_root.join("index.html");
    try_serve_file(&index_path, &headers)
        .await
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// The roots the process answers itself; the SPA fallback never serves the shell under them.
pub(crate) const INTERNAL_PATH_ROOTS: &[&str] =
    &["/api", "/swagger", "/metrics", "/healthz", "/mcp"];

/// Is `path` the root or below it, on a path-segment boundary (VEZHA-64 (2): `/apiary` and
/// `/healthzzz` are not under `/api` and `/healthz`; they are SPA routes).
pub(crate) fn path_is_at_or_under(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub(crate) fn is_internal_path(path: &str) -> bool {
    INTERNAL_PATH_ROOTS
        .iter()
        .any(|root| path_is_at_or_under(path, root))
}

pub(crate) fn resolve_static_file(web_root: &Path, request_path: &str) -> Option<PathBuf> {
    let normalized = normalize_request_path(request_path)?;
    let candidate = if normalized.as_os_str().is_empty() {
        web_root.join("index.html")
    } else {
        web_root.join(normalized)
    };

    if candidate.is_file() {
        return Some(candidate);
    }

    let nested_index = candidate.join("index.html");
    if nested_index.is_file() {
        return Some(nested_index);
    }

    None
}

pub(crate) fn normalize_request_path(request_path: &str) -> Option<PathBuf> {
    let trimmed = request_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::new());
    }

    let mut normalized = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }

    Some(normalized)
}

pub(crate) async fn try_serve_file(path: &Path, request_headers: &HeaderMap) -> Option<Response> {
    let bytes = tokio::fs::read(path).await.ok()?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let is_html = mime.essence_str() == "text/html";

    // VEZHA-208 E-UX2 (F-5): the translation files are not content-hashed, so they must be asked
    // about on every load, and a validator makes that ask cheap: the strong ETag of the bytes, and a
    // 304 for a browser that already holds them (the 24 h of the class below left a browser with the
    // old file showing the raw keys of every new page, for up to a day after an upgrade).
    let etag = is_i18n_resource(path).then(|| content_etag(&bytes));
    if let Some(etag) = &etag {
        if if_none_match_matches(request_headers, etag) {
            let mut response = StatusCode::NOT_MODIFIED.into_response();
            stamp_i18n_validators(&mut response, etag);
            apply_security_headers(&mut response, false);
            return Some(response);
        }
    }

    let mut response = bytes.into_response();
    if let Some(etag) = &etag {
        stamp_i18n_validators(&mut response, etag);
    }
    if let Ok(content_type) = HeaderValue::from_str(mime.as_ref()) {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, content_type);
    }

    // Cache-Control. Without an explicit value Chrome / Firefox fall
    // back to "heuristic caching" — they invent a TTL based on
    // Date - Last-Modified (we send neither), often choosing several
    // hours. The result is users serving stale index.html long after
    // a deploy: even hard-reload sometimes returns the cached copy
    // because there's no validator (ETag / Last-Modified) for the
    // browser to revalidate against. The user's "old CSS bundle is
    // still loaded after deploy" report traced back here.
    //
    // Two cache classes:
    //
    //   - HASHED ASSETS (Angular emits filenames like main-3BWOMYVS.js,
    //     styles-5N6SC7YP.css, chunk-XYRI4HA2.js — name + dash + a
    //     run of UPPERCASE alphanumerics + extension). The filename
    //     IS the validator: any content change yields a different
    //     hash. Safe to cache forever and mark immutable so even a
    //     manual reload doesn't re-fetch.
    //
    //   - HTML and everything else: must revalidate every load so a
    //     deploy reaches users immediately.
    let cache_value = if is_html {
        "no-cache, must-revalidate"
    } else if etag.is_some() {
        I18N_CACHE_CONTROL
    } else if is_hashed_asset(path) {
        "public, max-age=31536000, immutable"
    } else {
        // Fonts, images, json — revalidate at least daily.
        "public, max-age=86400, must-revalidate"
    };
    if let Ok(v) = HeaderValue::from_str(cache_value) {
        response.headers_mut().insert(header::CACHE_CONTROL, v);
    }

    // TASK-040-L — apply security headers to every static asset.
    // CSP is the headline defence against XSS-to-token-exfil; the
    // others are cheap and catch related classes (clickjack, MIME
    // sniffing, referer leak, opener-pivot).
    apply_security_headers(&mut response, is_html);

    Some(response)
}

/// `no-cache` is "store it, but ask before using it": with the ETag every load is one cheap question.
const I18N_CACHE_CONTROL: &str = "no-cache";

/// A translation file of the SPA: `assets/i18n/<language>.json` (the loader fetches them by name).
pub(crate) fn is_i18n_resource(path: &Path) -> bool {
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    is_json
        && path
            .parent()
            .and_then(|dir| dir.file_name())
            .is_some_and(|dir| dir == "i18n")
}

/// The strong ETag of some bytes: the quoted SHA-256 prefix (128 bits).
pub(crate) fn content_etag(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hex = format!("{:x}", Sha256::digest(bytes));
    format!("\"{}\"", &hex[..32])
}

/// Does the request's `If-None-Match` name this ETag (a list, `*`, and the weak spelling of a strong tag
/// all count: RFC 9110 section 13.1.2 compares weakly for this header)?
pub(crate) fn if_none_match_matches(request_headers: &HeaderMap, etag: &str) -> bool {
    request_headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|candidate| candidate == "*" || candidate.trim_start_matches("W/") == etag)
}

fn stamp_i18n_validators(response: &mut Response, etag: &str) {
    if let Ok(v) = HeaderValue::from_str(etag) {
        response.headers_mut().insert(header::ETAG, v);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(I18N_CACHE_CONTROL),
    );
}

/// True if the file's basename matches Angular's hashed-output
/// pattern (e.g. `main-3BWOMYVS.js`, `styles-5N6SC7YP.css`,
/// `chunk-XYRI4HA2.js`). Conservative: requires the dash + 6+
/// uppercase-alnum char run + a JS / CSS extension. Other emit
/// pipelines may need extending.
pub(crate) fn is_hashed_asset(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let ext_ok = lower.ends_with(".js") || lower.ends_with(".css");
    if !ext_ok {
        return false;
    }
    let stem = match name.rfind('.') {
        Some(i) => &name[..i],
        None => return false,
    };
    let Some(dash) = stem.rfind('-') else {
        return false;
    };
    let hash = &stem[dash + 1..];
    hash.len() >= 6
        && hash
            .chars()
            .all(|c| c.is_ascii_alphanumeric() && (c.is_ascii_digit() || c.is_ascii_uppercase()))
}

/// Stamp the response with our standard security header set. Called
/// from any path that returns HTML or static assets to a browser.
/// Mounted on `try_serve_file` so the SPA, its bundles, and the
/// SPA fallback all get the same policy.
pub(crate) fn apply_security_headers(response: &mut Response, is_html: bool) {
    let h = response.headers_mut();
    // No frame embedding — defends against clickjacking and the rare
    // tabnabbing-style attacks.
    if !h.contains_key("X-Frame-Options") {
        h.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    }
    // No MIME-sniffing — Content-Type is authoritative, browsers
    // shouldn't guess based on body bytes.
    if !h.contains_key("X-Content-Type-Options") {
        h.insert(
            "X-Content-Type-Options",
            HeaderValue::from_static("nosniff"),
        );
    }
    // Don't leak full referers cross-origin.
    if !h.contains_key("Referrer-Policy") {
        h.insert(
            "Referrer-Policy",
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        );
    }
    if is_html {
        // Tight CSP for HTML responses.
        // - default 'self' so unknown directive types fall back here
        // - script-src 'self' only (no inline; the SPA bundle is
        //   already external)
        // - style-src includes cdn.jsdelivr.net + fonts.googleapis.com
        //   because the index.html and ng-zorro pull stylesheets
        //   from those CDNs today; pin to SRI in a follow-up
        // - 'unsafe-inline' for styles is unfortunately required by
        //   Angular's component style injection; revisit if/when the
        //   SPA migrates to nonces
        // - object-src 'none' kills Flash / plugin-based XSS
        // - frame-ancestors 'none' is stricter than X-Frame-Options
        // - base-uri 'self' prevents <base> hijack
        // - connect-src 'self' only (VEZHA-22 fix batch; it was `'self' wss: https:`, i.e. any
        //   script that ever ran could send data to ANY https or wss host). The SPA reads only
        //   same-origin: every `fetch`/`HttpClient` call is `/api/...`, the WebSockets and the
        //   EventSources are built from `window.location.host`, and the identity provider is
        //   reached by top-level NAVIGATION (authorize / logout redirects: not `connect-src`);
        //   the code exchange and the refresh go through `/api/auth/*`. `'self'` covers the
        //   same-host `wss:` of the terminal and VNC sockets in every browser that implements
        //   CSP3 (Chrome 59+, Firefox 63+, Safari 15.4+). Nothing is derived from the OIDC issuer
        //   because the browser never opens a connection to it.
        if !h.contains_key("Content-Security-Policy") {
            h.insert(
                "Content-Security-Policy",
                HeaderValue::from_static(
                    "default-src 'self'; \
                     script-src 'self'; \
                     style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; \
                     font-src 'self' data: https://fonts.gstatic.com; \
                     img-src 'self' data: blob:; \
                     connect-src 'self'; \
                     object-src 'none'; \
                     frame-ancestors 'none'; \
                     base-uri 'self'; \
                     form-action 'self'",
                ),
            );
        }
    }
}
