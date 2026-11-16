//! HTTP characterization suite 1: health / infra and auth route groups
//! (VEZHA-44).
//!
//! These tests PIN what the business-api router answers TODAY - status,
//! selected headers, body - so that a refactor (VEZHA-30/37) that changes a
//! response fails a test with a readable diff. They do not say the behaviour is
//! right; where it looks wrong it is left alone and listed in
//! [`PINNED_QUESTIONABLE`] (tracked as VEZHA-64, auth items as VEZHA-55), so a
//! deliberate fix flips the snapshot on purpose instead of being "repaired" by
//! accident.
//!
//! # How it works
//!
//! A table of cases ([`mem_cases`], [`db_cases`]) drives `TestApp` (the real
//! `build_router`, see `http_harness`), the response is rendered and normalised
//! (`snapshot`), and compared with `snapshots/health_auth/<case>.snap`. Record
//! or accept a change with `VEZHA_UPDATE_SNAPSHOTS=1 cargo test -p vezha-backend
//! http_characterization` (and `-- --ignored` for the database cases), then
//! review the diff in git.
//!
//! # Route groups (judged from the route paths in the inventory)
//!
//! * **health/infra** - `/healthz`, `/api/health`, `/api/downloads/{filename}`,
//!   `/metrics`, `/swagger`, `/swagger/`, `/swagger/index.html`,
//!   `/swagger/v1/swagger.json`, the SPA fallback (`FALLBACK`), and the global
//!   `csrf_guard` layer (exercised through unsafe requests to `/api/...`).
//! * **auth** - every `/api/auth/*` route: `register`, `login`, `refresh`,
//!   `refresh-cookie`, `oidc-exchange`, `logout`, `me`, `oidc-config`.
//! * **deferred to later suites** (see [`group_of`]): `/api/clusters*`
//!   (clusters, members, invitations, servers and everything under a server,
//!   alerts, incidents, integrity, docker, terminal/vnc websockets, SSE
//!   streams), `/api/alert-rules`, `/api/notifications/*`,
//!   `/api/platform-admin/*`, `/api/prometheus/*`. None of the streaming or
//!   websocket routes is in the two groups above, so the "first SSE event"
//!   question does not arise in this suite.
//!
//! # Coverage guard
//!
//! Every in-scope `(METHOD, path)` from the route inventory (the same source as
//! `route_inventory_tests`) must be named by some case's `covers` or listed in
//! [`UNCOVERED_ROUTES`] with a reason; a route that is in neither fails
//! `in_scope_routes_are_covered_or_listed`, and a path that belongs to no group
//! fails `every_route_belongs_to_a_group`, so a new route cannot slip through.
//!
//! # Not covered (all in-scope routes ARE covered; these branches are not)
//!
//! See [`UNCOVERED_BEHAVIOURS`].
//!
//! # Determinism
//!
//! No port, host, path, time or random id reaches a snapshot: see the
//! normaliser in `snapshot`. Each in-memory case builds its own `TestApp`
//! (own stub, own state, own client IP), so the process-global auth rate limit
//! cannot couple cases; the database cases share one app and use a fresh
//! client IP per request.

use super::http_harness::{next_client_ip, HttpResponse, TestApp, TestRequest};
use super::oidc_stub::{AuthFixture, TokenMode, TokenSpec, UserinfoMode};
use super::pg_test_harness::TestDb;
use super::snapshot::{recorded_names, render, snapshots_dir, verify_snapshot, BodyView, SnapCase};
use super::*;

const SUITE: &str = "health_auth";

/// In-scope routes that no case covers, as `("METHOD path", reason)`. Empty:
/// every route of the two groups has at least one case.
const UNCOVERED_ROUTES: &[(&str, &str)] = &[];

/// Branches of covered routes that are deliberately NOT characterised, with
/// the reason. Documentation only (nothing can enumerate branches).
const UNCOVERED_BEHAVIOURS: &[(&str, &str)] = &[
    (
        "POST /api/auth/register, enabled branch",
        "needs ALLOW_SELF_SERVE_REGISTRATION=1, a process-global env var that parallel tests must not set, \
         plus a Keycloak admin API stub (admin token + user creation); only the default (disabled, 403) is pinned",
    ),
    (
        "GET /metrics, static PROMETHEUS_BEARER_TOKEN",
        "needs a process-global env var; only the OIDC-token path is pinned",
    ),
    (
        "GET /api/downloads/{filename}, success",
        "the handler reads the absolute path /app/downloads (not configurable without a production change); \
         only the 404 paths are pinned, and the known-name case is skipped when /app/downloads exists",
    ),
    (
        "aux-mode HTTP surface (`run_aux_mode`: /healthz, /api/health, /readyz, /metrics, /)",
        "the router is built inline in a function that binds a socket, so it cannot be driven \
         in-process without a production change; the route inventory does not see it either (VEZHA-64)",
    ),
    (
        "auth rate limiter: window length, sweep and entry cap",
        "the 5 s window needs a clock seam (or a 5 s wait) and the over-cap eviction needs thousands of \
         distinct client IPs; only the one-request-per-window behaviour and the first-XFF-entry keying are pinned",
    ),
    (
        "auth cookies without Secure",
        "INSECURE_DEV_COOKIES is process-global; only the production default (Secure) is pinned",
    ),
    (
        "GET /api/auth/me for a user found only in the legacy `users` table",
        "needs a legacy-schema fixture (see the VEZHA-43 note in oidc_stub.rs)",
    ),
];

/// Pinned behaviour that looks wrong. Snapshots record it as is; changing it
/// is a deliberate decision tracked in VEZHA-64 (auth items: VEZHA-55). Case
/// names are the snapshot files under `snapshots/health_auth/`.
#[allow(dead_code)]
const PINNED_QUESTIONABLE: &[(&str, &str)] = &[
    (
        "metrics_with_user_token",
        "/metrics accepts any authenticated user, not an admin or scrape scope (VEZHA-64)",
    ),
    (
        "spa_answers_post_too / spa_internal_prefix_is_matched_by_prefix",
        "SPA fallback answers POST with index.html; the internal-path guard is a prefix match (VEZHA-64)",
    ),
    (
        "login_* (email vs IdP identity)",
        "login does not compare the submitted email with the identity the IdP returns (VEZHA-64)",
    ),
    (
        "csrf_*",
        "the guard matches the substring `auth_token=` in the Cookie header and never checks the cookie holds a valid token (VEZHA-64)",
    ),
    (
        "login_rate_limited / the XFF rotation case",
        "the limiter keys on a client-supplied first X-Forwarded-For entry and fails open without an IP (VEZHA-64)",
    ),
    (
        "extractor error cases (400/415/422)",
        "framework rejections are text/plain, not the JSON {code,error} envelope; text is framework-owned and may change on a dependency bump (VEZHA-64)",
    ),
];

/// Extra snapshots written by dedicated tests rather than by the tables.
const EXTRA_SNAPSHOTS: &[&str] = &["login_rate_limited", "db_health_unavailable"];

// ---------------------------------------------------------------------------
// Groups and the coverage guard
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Group {
    HealthInfra,
    Auth,
    Deferred(&'static str),
}

fn group_of(path: &str) -> Option<Group> {
    if path.is_empty() {
        return Some(Group::HealthInfra); // the fallback
    }
    let infra = matches!(path, "/healthz" | "/api/health" | "/metrics")
        || path.starts_with("/api/downloads/")
        || path.starts_with("/swagger");
    if infra {
        Some(Group::HealthInfra)
    } else if path.starts_with("/api/auth/") {
        Some(Group::Auth)
    } else if path == "/api/clusters" || path.starts_with("/api/clusters/") {
        Some(Group::Deferred("clusters and everything under them"))
    } else if path == "/api/alert-rules" {
        Some(Group::Deferred("alert rules"))
    } else if path.starts_with("/api/notifications/") {
        Some(Group::Deferred("notifications"))
    } else if path.starts_with("/api/platform-admin/") {
        Some(Group::Deferred("platform admin"))
    } else if path.starts_with("/api/prometheus/") {
        Some(Group::Deferred("prometheus scrape endpoints"))
    } else {
        None
    }
}

/// `(METHOD, path)` of every registration in the router inventory; the
/// fallback is `("FALLBACK", "")`.
fn inventory_routes() -> Vec<(String, String)> {
    const METHODS: [&str; 6] = ["get", "post", "put", "delete", "patch", "any"];
    let mut routes = Vec::new();
    for line in super::route_inventory_tests::inventory().lines() {
        if let Some(rest) = line.strip_prefix("route ") {
            let (path, handlers) = rest.split_once(" => ").expect("route line shape");
            for part in handlers.split(',') {
                let method = part
                    .split_once(':')
                    .map(|(method, _)| method)
                    .filter(|method| METHODS.contains(method));
                if let Some(method) = method {
                    routes.push((method.to_ascii_uppercase(), path.to_string()));
                }
            }
        } else if line.starts_with("fallback ") {
            routes.push(("FALLBACK".to_string(), String::new()));
        }
    }
    routes
}

fn route_key(method: &str, path: &str) -> String {
    if method == "FALLBACK" {
        "FALLBACK".to_string()
    } else {
        format!("{method} {path}")
    }
}

#[test]
fn every_route_belongs_to_a_group() {
    let unassigned: Vec<String> = inventory_routes()
        .into_iter()
        .filter(|(_, path)| group_of(path).is_none())
        .map(|(m, p)| route_key(&m, &p))
        .collect();
    assert!(
        unassigned.is_empty(),
        "routes with no group - add them to `group_of` (this suite or a deferred one): {unassigned:?}"
    );
}

fn covered_keys() -> Vec<&'static str> {
    mem_cases()
        .into_iter()
        .chain(db_cases())
        .flat_map(|c| c.covers)
        .collect()
}

#[test]
fn in_scope_routes_are_covered_or_listed() {
    let covered = covered_keys();
    let listed: Vec<&str> = UNCOVERED_ROUTES.iter().map(|(k, _)| *k).collect();
    let inventory = inventory_routes();

    let mut missing = Vec::new();
    for (method, path) in &inventory {
        let in_scope = matches!(group_of(path), Some(Group::HealthInfra) | Some(Group::Auth));
        let key = route_key(method, path);
        if in_scope && !covered.contains(&key.as_str()) && !listed.contains(&key.as_str()) {
            missing.push(key);
        }
    }
    assert!(
        missing.is_empty(),
        "in-scope routes with no case and no UNCOVERED_ROUTES entry: {missing:?}"
    );

    // And the other direction: nothing stale.
    let known: Vec<String> = inventory.iter().map(|(m, p)| route_key(m, p)).collect();
    for key in covered.iter().chain(listed.iter()) {
        assert!(
            known.iter().any(|k| k == key),
            "`{key}` is named by a case or by UNCOVERED_ROUTES but is not in the route inventory"
        );
    }
    for key in &covered {
        let path = key.split_once(' ').map(|(_, p)| p).unwrap_or("");
        assert!(
            matches!(group_of(path), Some(Group::HealthInfra) | Some(Group::Auth)),
            "`{key}` is covered by this suite but belongs to a deferred group"
        );
    }
    for key in &listed {
        assert!(
            !covered.contains(key),
            "`{key}` is listed as UNCOVERED but a case covers it"
        );
    }
}

#[test]
fn case_names_are_unique_and_snapshot_safe() {
    let mut names: Vec<&str> = mem_cases()
        .iter()
        .chain(db_cases().iter())
        .map(|c| c.name)
        .collect();
    names.extend(EXTRA_SNAPSHOTS);
    let total = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), total, "duplicate case names");
    for name in names {
        assert!(
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "{name}"
        );
    }
}

#[test]
fn every_recorded_snapshot_belongs_to_a_case() {
    let mut expected: Vec<String> = mem_cases()
        .iter()
        .chain(db_cases().iter())
        .map(|c| c.name.to_string())
        .collect();
    expected.extend(EXTRA_SNAPSHOTS.iter().map(|s| s.to_string()));
    let orphans: Vec<String> = recorded_names(&snapshots_dir(), SUITE)
        .into_iter()
        .filter(|name| !expected.contains(name))
        .collect();
    assert!(
        orphans.is_empty(),
        "snapshot files with no case (delete them, or restore the case): {orphans:?}"
    );
}

// ---------------------------------------------------------------------------
// The case table
// ---------------------------------------------------------------------------

/// Whose token a request carries, or the IdP issues. `Blocked` / `Deleted`
/// exist only with a database.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Who {
    User,
    Admin,
    Blocked,
    Deleted,
}

impl Who {
    fn label(self) -> &'static str {
        match self {
            Who::User => "valid user",
            Who::Admin => "valid platform admin",
            Who::Blocked => "blocked user",
            Who::Deleted => "deleted user",
        }
    }
}

/// How the request presents credentials.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Creds {
    None,
    Bearer,
    BadBearer,
    ExpiredBearer,
    BasicScheme,
    Cookie,
    CookieCsrf,
    CookieMismatchedCsrf,
    BearerAndCookie,
    UnrelatedCookie,
    RefreshCookie,
}

/// How the OIDC stub behaves for the case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Idp {
    /// Strict userinfo; `/token` answers 400 `invalid_grant`.
    Default,
    /// `/token` issues tokens for the case's `who`.
    IssueTokens,
    /// `/token` answers this status and body.
    TokenFixed(u16, &'static str),
    /// userinfo answers this status and body (whatever the token).
    UserinfoFixed(u16, &'static str),
    /// `/token` issues tokens, but userinfo answers this status and body.
    IssueTokensUserinfoFixed(u16, &'static str),
    /// The stub is stopped: connections are refused.
    Down,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Env {
    /// Plain in-memory app, swagger off, web root `.`.
    Plain,
    /// `expose_swagger = true`.
    Swagger,
    /// Web root = temp dir with index.html, a hashed asset and a plain asset.
    SpaFiles,
    /// Web root = empty temp dir.
    SpaEmpty,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Body {
    None,
    Json(&'static str),
    JsonWithoutContentType(&'static str),
}

#[derive(Clone)]
struct Case {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    creds: Creds,
    who: Who,
    body: Body,
    idp: Idp,
    env: Env,
    view: BodyView,
    /// Skipped (loudly) when the machine has `/app/downloads`.
    needs_no_app_downloads: bool,
    covers: Vec<&'static str>,
}

fn case(name: &'static str, method: &'static str, path: &'static str) -> Case {
    Case {
        name,
        method,
        path,
        creds: Creds::None,
        who: Who::User,
        body: Body::None,
        idp: Idp::Default,
        env: Env::Plain,
        view: BodyView::Full,
        needs_no_app_downloads: false,
        covers: Vec::new(),
    }
}

impl Case {
    fn creds(mut self, creds: Creds) -> Self {
        self.creds = creds;
        self
    }
    fn who(mut self, who: Who) -> Self {
        self.who = who;
        self
    }
    fn json(mut self, body: &'static str) -> Self {
        self.body = Body::Json(body);
        self
    }
    fn json_without_content_type(mut self, body: &'static str) -> Self {
        self.body = Body::JsonWithoutContentType(body);
        self
    }
    fn idp(mut self, idp: Idp) -> Self {
        self.idp = idp;
        self
    }
    fn env(mut self, env: Env) -> Self {
        self.env = env;
        self
    }
    fn digest(mut self) -> Self {
        self.view = BodyView::Digest;
        self
    }
    fn needs_no_app_downloads(mut self) -> Self {
        self.needs_no_app_downloads = true;
        self
    }
    fn covers(mut self, keys: &[&'static str]) -> Self {
        self.covers.extend_from_slice(keys);
        self
    }
}

const LOGIN_BODY: &str = r#"{"email":"User@Vezha.Test","password":"correct horse"}"#;
const EXCHANGE_BODY: &str = r#"{"code":"auth-code-1","code_verifier":"verifier-1","redirect_uri":"https://app.vezha.test/callback"}"#;

/// Cases that need no database.
fn mem_cases() -> Vec<Case> {
    use Creds::*;
    use Idp::*;
    vec![
        // ---- health / infra --------------------------------------------
        case("healthz", "GET", "/healthz").covers(&["GET /healthz"]),
        case("healthz_head", "HEAD", "/healthz"),
        case("healthz_rejects_post", "POST", "/healthz"),
        case("health_in_memory", "GET", "/api/health").covers(&["GET /api/health"]),
        case("health_rejects_put", "PUT", "/api/health"),
        case(
            "downloads_unknown_filename",
            "GET",
            "/api/downloads/evil.exe",
        )
        .covers(&["GET /api/downloads/{filename}"]),
        case(
            "downloads_known_filename_without_file",
            "GET",
            "/api/downloads/vezha-agent-linux-musl-x86_64",
        )
        .needs_no_app_downloads(),
        case(
            "downloads_encoded_traversal",
            "GET",
            "/api/downloads/..%2F..%2Fetc%2Fpasswd",
        ),
        case("metrics_without_token", "GET", "/metrics").covers(&["GET /metrics"]),
        case("metrics_with_garbage_token", "GET", "/metrics").creds(BadBearer),
        case("metrics_with_user_token", "GET", "/metrics").creds(Bearer),
        case("metrics_with_admin_token", "GET", "/metrics")
            .creds(Bearer)
            .who(Who::Admin),
        case("swagger_ui", "GET", "/swagger")
            .env(Env::Swagger)
            .covers(&["GET /swagger"]),
        case("swagger_ui_trailing_slash", "GET", "/swagger/")
            .env(Env::Swagger)
            .covers(&["GET /swagger/"]),
        case("swagger_ui_index_html", "GET", "/swagger/index.html")
            .env(Env::Swagger)
            .covers(&["GET /swagger/index.html"]),
        case("swagger_spec", "GET", "/swagger/v1/swagger.json")
            .env(Env::Swagger)
            .digest()
            .covers(&["GET /swagger/v1/swagger.json"]),
        case("swagger_not_exposed_by_default", "GET", "/swagger").covers(&["FALLBACK"]),
        case(
            "swagger_spec_not_exposed_by_default",
            "GET",
            "/swagger/v1/swagger.json",
        ),
        // ---- SPA fallback ----------------------------------------------
        case("spa_root_serves_index", "GET", "/").env(Env::SpaFiles),
        case(
            "spa_client_side_route_serves_index",
            "GET",
            "/dashboard/servers",
        )
        .env(Env::SpaFiles),
        case("spa_hashed_asset_is_immutable", "GET", "/main-3BWOMYVS.js").env(Env::SpaFiles),
        case("spa_plain_asset_revalidates", "GET", "/logo.svg").env(Env::SpaFiles),
        case(
            "spa_parent_dir_path_falls_back_to_index",
            "GET",
            "/a/../logo.svg",
        )
        .env(Env::SpaFiles),
        case("spa_unknown_api_path_is_404", "GET", "/api/does-not-exist").env(Env::SpaFiles),
        case(
            "spa_internal_prefix_is_matched_by_prefix",
            "GET",
            "/healthzzz",
        )
        .env(Env::SpaFiles),
        case("spa_answers_post_too", "POST", "/some-page").env(Env::SpaFiles),
        case("spa_without_index_is_404", "GET", "/dashboard").env(Env::SpaEmpty),
        // ---- global csrf_guard (vehicle: an unsafe request to an unknown /api path) ----
        case(
            "csrf_cookie_auth_without_token_is_forbidden",
            "POST",
            "/api/does-not-exist",
        )
        .creds(Cookie),
        case(
            "csrf_cookie_auth_with_mismatched_token_is_forbidden",
            "POST",
            "/api/does-not-exist",
        )
        .creds(CookieMismatchedCsrf),
        case(
            "csrf_cookie_auth_with_matching_token_passes_the_guard",
            "POST",
            "/api/does-not-exist",
        )
        .creds(CookieCsrf),
        case(
            "csrf_bearer_request_bypasses_the_guard",
            "POST",
            "/api/does-not-exist",
        )
        .creds(BearerAndCookie),
        case(
            "csrf_request_without_auth_cookie_bypasses_the_guard",
            "POST",
            "/api/does-not-exist",
        )
        .creds(UnrelatedCookie),
        case(
            "csrf_safe_method_with_cookie_auth_bypasses_the_guard",
            "GET",
            "/api/does-not-exist",
        )
        .creds(Cookie),
        case("csrf_guard_ignores_paths_outside_api", "POST", "/some-page").creds(Cookie),
        // The other unsafe methods are guarded too (QA finding on VEZHA-44).
        case(
            "csrf_put_with_cookie_auth_without_token_is_forbidden",
            "PUT",
            "/api/does-not-exist",
        )
        .creds(Cookie),
        case(
            "csrf_patch_with_cookie_auth_without_token_is_forbidden",
            "PATCH",
            "/api/does-not-exist",
        )
        .creds(Cookie),
        case(
            "csrf_delete_with_cookie_auth_without_token_is_forbidden",
            "DELETE",
            "/api/does-not-exist",
        )
        .creds(Cookie),
        // The exempt /api/auth/* routes must NOT demand a CSRF token even when
        // an auth_token cookie is present (each would answer 403 0x00010027
        // if it lost its exemption).
        case(
            "csrf_exempt_register_ignores_the_cookie",
            "POST",
            "/api/auth/register",
        )
        .creds(Cookie),
        case(
            "csrf_exempt_refresh_ignores_the_cookie",
            "POST",
            "/api/auth/refresh",
        )
        .creds(Cookie),
        case(
            "csrf_exempt_refresh_cookie_ignores_the_cookie",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .creds(Cookie),
        case(
            "csrf_exempt_oidc_exchange_ignores_the_cookie",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .creds(Cookie),
        case(
            "csrf_exempt_oidc_config_ignores_the_cookie",
            "POST",
            "/api/auth/oidc-config",
        )
        .creds(Cookie),
        // ---- auth: oidc-config, me, logout ----------------------------
        case("oidc_config", "GET", "/api/auth/oidc-config").covers(&["GET /api/auth/oidc-config"]),
        case("oidc_config_rejects_post", "POST", "/api/auth/oidc-config"),
        case("me_without_token", "GET", "/api/auth/me").covers(&["GET /api/auth/me"]),
        case("me_with_garbage_token", "GET", "/api/auth/me").creds(BadBearer),
        case("me_with_expired_token", "GET", "/api/auth/me").creds(ExpiredBearer),
        case("me_with_non_bearer_scheme", "GET", "/api/auth/me").creds(BasicScheme),
        case("me_with_user_token", "GET", "/api/auth/me").creds(Bearer),
        case("me_with_admin_token", "GET", "/api/auth/me")
            .creds(Bearer)
            .who(Who::Admin),
        case("me_with_cookie_token", "GET", "/api/auth/me").creds(Cookie),
        case("me_userinfo_unreachable", "GET", "/api/auth/me")
            .creds(Bearer)
            .idp(Down),
        case("me_userinfo_server_error", "GET", "/api/auth/me")
            .creds(Bearer)
            .idp(UserinfoFixed(500, r#"{"error":"boom"}"#)),
        case("me_userinfo_forbidden", "GET", "/api/auth/me")
            .creds(Bearer)
            .idp(UserinfoFixed(403, "")),
        case("me_userinfo_malformed", "GET", "/api/auth/me")
            .creds(Bearer)
            .idp(UserinfoFixed(200, "not json")),
        case("me_userinfo_without_email", "GET", "/api/auth/me")
            .creds(Bearer)
            .idp(UserinfoFixed(200, r#"{"sub":"s-1","name":"No Email"}"#)),
        case("me_userinfo_without_sub", "GET", "/api/auth/me")
            .creds(Bearer)
            .idp(UserinfoFixed(200, r#"{"email":"user@vezha.test"}"#)),
        case("logout_clears_the_cookies", "POST", "/api/auth/logout")
            .covers(&["POST /api/auth/logout"]),
        case(
            "logout_with_cookie_auth_needs_no_csrf_token",
            "POST",
            "/api/auth/logout",
        )
        .creds(Cookie),
        case("logout_rejects_get", "GET", "/api/auth/logout"),
        // ---- auth: login ----------------------------------------------
        case("login_rejects_get", "GET", "/api/auth/login"),
        case("login_ok", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .idp(IssueTokens)
            .covers(&["POST /api/auth/login"]),
        case("login_ok_admin", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .who(Who::Admin)
            .idp(IssueTokens),
        case("login_invalid_credentials", "POST", "/api/auth/login").json(LOGIN_BODY),
        case("login_empty_credentials", "POST", "/api/auth/login")
            .json(r#"{"email":"  ","password":""}"#),
        case("login_malformed_json", "POST", "/api/auth/login").json("{not json"),
        case("login_missing_field", "POST", "/api/auth/login")
            .json(r#"{"email":"user@vezha.test"}"#),
        case("login_without_content_type", "POST", "/api/auth/login")
            .json_without_content_type(LOGIN_BODY),
        case("login_without_body", "POST", "/api/auth/login"),
        case(
            "login_token_endpoint_unauthorized",
            "POST",
            "/api/auth/login",
        )
        .json(LOGIN_BODY)
        .idp(TokenFixed(401, "")),
        case(
            "login_token_endpoint_server_error",
            "POST",
            "/api/auth/login",
        )
        .json(LOGIN_BODY)
        .idp(TokenFixed(500, "oops")),
        case(
            "login_token_endpoint_unreachable",
            "POST",
            "/api/auth/login",
        )
        .json(LOGIN_BODY)
        .idp(Down),
        case("login_token_payload_malformed", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .idp(TokenFixed(200, "garbage")),
        case("login_token_payload_incomplete", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .idp(TokenFixed(
                200,
                r#"{"access_token":"a","refresh_token":"","expires_in":300}"#,
            )),
        case(
            "login_userinfo_rejects_the_issued_token",
            "POST",
            "/api/auth/login",
        )
        .json(LOGIN_BODY)
        .idp(IssueTokensUserinfoFixed(401, "")),
        // ---- auth: register -------------------------------------------
        case(
            "register_is_disabled_by_default",
            "POST",
            "/api/auth/register",
        )
        .json(r#"{"email":"new@vezha.test","password":"long enough pw","name":"New User"}"#)
        .covers(&["POST /api/auth/register"]),
        case(
            "register_rejects_incomplete_body",
            "POST",
            "/api/auth/register",
        )
        .json(r#"{"email":"x"}"#),
        // ---- auth: refresh --------------------------------------------
        case("refresh_ok", "POST", "/api/auth/refresh")
            .json(r#"{"refreshToken":"refresh-token-1"}"#)
            .idp(IssueTokens)
            .covers(&["POST /api/auth/refresh"]),
        case("refresh_empty_token", "POST", "/api/auth/refresh").json(r#"{"refreshToken":"   "}"#),
        case("refresh_idp_rejects_the_token", "POST", "/api/auth/refresh")
            .json(r#"{"refreshToken":"refresh-token-1"}"#),
        case(
            "refresh_snake_case_field_is_not_accepted",
            "POST",
            "/api/auth/refresh",
        )
        .json(r#"{"refresh_token":"refresh-token-1"}"#),
        // ---- auth: refresh-cookie -------------------------------------
        case(
            "refresh_cookie_without_cookie",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .covers(&["POST /api/auth/refresh-cookie"]),
        case("refresh_cookie_ok", "POST", "/api/auth/refresh-cookie")
            .creds(RefreshCookie)
            .idp(IssueTokens),
        case(
            "refresh_cookie_idp_rejects_the_token",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .creds(RefreshCookie),
        // ---- auth: oidc-exchange --------------------------------------
        case("oidc_exchange_ok", "POST", "/api/auth/oidc-exchange")
            .json(EXCHANGE_BODY)
            .idp(IssueTokens)
            .covers(&["POST /api/auth/oidc-exchange"]),
        case(
            "oidc_exchange_empty_code",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .json(
            r#"{"code":"","code_verifier":"v","redirect_uri":"https://app.vezha.test/callback"}"#,
        ),
        case(
            "oidc_exchange_missing_redirect_uri",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .json(r#"{"code":"c","code_verifier":"v"}"#),
        case(
            "oidc_exchange_idp_rejects_the_code",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .json(EXCHANGE_BODY),
    ]
}

/// Cases that need the disposable Postgres, seeded with the VEZHA-43 fixture.
fn db_cases() -> Vec<Case> {
    use Creds::*;
    use Idp::*;
    vec![
        case("db_health_ok", "GET", "/api/health"),
        case("db_metrics_counts_the_seeded_rows", "GET", "/metrics").creds(Bearer),
        case("db_me_seeded_user", "GET", "/api/auth/me").creds(Bearer),
        case("db_me_platform_admin", "GET", "/api/auth/me")
            .creds(Bearer)
            .who(Who::Admin),
        case("db_me_blocked_user", "GET", "/api/auth/me")
            .creds(Bearer)
            .who(Who::Blocked),
        case("db_me_deleted_user", "GET", "/api/auth/me")
            .creds(Bearer)
            .who(Who::Deleted),
        case("db_login_seeded_user", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .idp(IssueTokens),
        case("db_login_blocked_user", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .who(Who::Blocked)
            .idp(IssueTokens),
        case("db_login_deleted_user", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .who(Who::Deleted)
            .idp(IssueTokens),
        case("db_refresh_blocked_user", "POST", "/api/auth/refresh")
            .json(r#"{"refreshToken":"refresh-token-1"}"#)
            .who(Who::Blocked)
            .idp(IssueTokens),
        case(
            "db_refresh_cookie_blocked_user",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .creds(RefreshCookie)
        .who(Who::Blocked)
        .idp(IssueTokens),
        case(
            "db_oidc_exchange_seeded_user",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .json(EXCHANGE_BODY)
        .idp(IssueTokens),
        case(
            "db_oidc_exchange_deleted_user",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .json(EXCHANGE_BODY)
        .who(Who::Deleted)
        .idp(IssueTokens),
    ]
}

// ---------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------

/// The process environment must not carry the switches that change responses
/// (see the `http_harness` module comment); otherwise the snapshots would
/// silently describe a developer's shell.
fn assert_clean_environment() {
    // The two boolean flags are parsed by production with `is_truthy_env_flag`
    // (1/true/yes/on), so `0`/`false` leave the defaults in place and are
    // accepted here too; the bearer token matters whenever it is non-empty.
    for var in ["INSECURE_DEV_COOKIES", "ALLOW_SELF_SERVE_REGISTRATION"] {
        let value = std::env::var(var).unwrap_or_default();
        assert!(
            !is_truthy_env_flag(&value),
            "{var} is enabled in the test process environment; the HTTP snapshots describe the \
             production defaults - unset it (or set it to 0/false) before running these tests"
        );
    }
    let token = std::env::var("PROMETHEUS_BEARER_TOKEN").unwrap_or_default();
    assert!(
        token.trim().is_empty(),
        "PROMETHEUS_BEARER_TOKEN is set in the test process environment; the HTTP snapshots \
         describe the production defaults - unset it before running these tests"
    );
}

#[test]
fn the_environment_switches_that_change_responses_are_unset() {
    assert_clean_environment();
}

/// Temp web roots (our own directories under the OS temp, removed on drop).
struct WebRoots {
    files: PathBuf,
    empty: PathBuf,
}

impl WebRoots {
    fn create() -> WebRoots {
        let base = std::env::temp_dir().join(format!("vezha-web-{}", Uuid::new_v4().simple()));
        let files = base.join("files");
        let empty = base.join("empty");
        std::fs::create_dir_all(files.join("assets")).unwrap();
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(
            files.join("index.html"),
            "<!doctype html><title>vezha-test</title>\n",
        )
        .unwrap();
        std::fs::write(files.join("main-3BWOMYVS.js"), "console.log('main');\n").unwrap();
        std::fs::write(
            files.join("logo.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"/>\n",
        )
        .unwrap();
        WebRoots { files, empty }
    }

    fn base(&self) -> &Path {
        self.files.parent().unwrap()
    }
}

impl Drop for WebRoots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.base());
    }
}

fn token_spec(who: Who, fixture: Option<&AuthFixture>) -> TokenSpec {
    match (who, fixture) {
        (Who::User, None) => TokenSpec::user("user@vezha.test"),
        (Who::Admin, None) => TokenSpec::user("admin@vezha.test").admin(),
        (Who::User, Some(f)) => f.outsider.token_spec(),
        (Who::Admin, Some(f)) => f.platform_admin.token_spec().admin(),
        (Who::Blocked, Some(f)) => f.blocked.token_spec(),
        (Who::Deleted, Some(f)) => f.deleted.token_spec(),
        (who, None) => panic!("{who:?} needs a database"),
    }
}

fn describe_creds(case: &Case) -> Option<String> {
    let who = case.who.label();
    Some(match case.creds {
        Creds::None => return None,
        Creds::Bearer => format!("auth: bearer token of a {who}"),
        Creds::BadBearer => "auth: bearer token `not-a-jwt`".to_string(),
        Creds::ExpiredBearer => format!("auth: bearer token of a {who}, expired an hour ago"),
        Creds::BasicScheme => "auth: Authorization header with the Basic scheme".to_string(),
        Creds::Cookie => format!("auth: auth_token cookie of a {who}, no CSRF token"),
        Creds::CookieCsrf => {
            format!("auth: auth_token cookie of a {who}, X-CSRF-Token header equal to the csrf_token cookie")
        }
        Creds::CookieMismatchedCsrf => {
            format!("auth: auth_token cookie of a {who}, X-CSRF-Token header different from the csrf_token cookie")
        }
        Creds::BearerAndCookie => {
            format!("auth: bearer token and auth_token cookie of a {who}, no CSRF token")
        }
        Creds::UnrelatedCookie => "auth: only an unrelated cookie (theme=dark)".to_string(),
        Creds::RefreshCookie => "auth: auth_refresh_token cookie".to_string(),
    })
}

fn describe_idp(case: &Case) -> Option<String> {
    let who = case.who.label();
    Some(match case.idp {
        Idp::Default => return None,
        Idp::IssueTokens => format!("idp: /token issues tokens for a {who}"),
        Idp::TokenFixed(status, body) => format!("idp: /token answers {status} {body:?}"),
        Idp::UserinfoFixed(status, body) => format!("idp: userinfo answers {status} {body:?}"),
        Idp::IssueTokensUserinfoFixed(status, body) => {
            format!("idp: /token issues tokens for a {who}, userinfo answers {status} {body:?}")
        }
        Idp::Down => "idp: unreachable (connection refused)".to_string(),
    })
}

fn snap_notes(case: &Case, with_database: bool) -> Vec<String> {
    let mut notes = Vec::new();
    notes.extend(describe_creds(case));
    notes.extend(describe_idp(case));
    if matches!(case.body, Body::JsonWithoutContentType(_)) {
        notes.push("no Content-Type header".to_string());
    }
    match case.env {
        Env::Plain => {}
        Env::Swagger => notes.push("router: expose_swagger = true".to_string()),
        Env::SpaFiles => notes.push(
            "web root: a directory with index.html, main-3BWOMYVS.js and logo.svg".to_string(),
        ),
        Env::SpaEmpty => notes.push("web root: an empty directory".to_string()),
    }
    if with_database {
        notes.push(
            "database: disposable Postgres with the VEZHA-43 auth fixture (8 users, 1 cluster)"
                .to_string(),
        );
    }
    notes
}

async fn configure_idp(app: &TestApp, case: &Case, fixture: Option<&AuthFixture>) {
    // Back to the defaults first: a shared app serves many cases.
    app.stub.set_userinfo_mode(UserinfoMode::Strict);
    app.stub.set_token_mode(TokenMode::Fixed {
        status: 400,
        body: r#"{"error":"invalid_grant"}"#.to_string(),
    });
    let issue = || TokenMode::Issue(token_spec(case.who, fixture));
    match case.idp {
        Idp::Default => {}
        Idp::IssueTokens => app.stub.set_token_mode(issue()),
        Idp::TokenFixed(status, body) => app.stub.set_token_mode(TokenMode::Fixed {
            status,
            body: body.to_string(),
        }),
        Idp::UserinfoFixed(status, body) => app
            .stub
            .set_userinfo_mode(UserinfoMode::Fixed { status, body }),
        Idp::IssueTokensUserinfoFixed(status, body) => {
            app.stub.set_token_mode(issue());
            app.stub
                .set_userinfo_mode(UserinfoMode::Fixed { status, body });
        }
        Idp::Down => app.stub.stop().await,
    }
}

fn build_request(case: &Case, app: &TestApp, fixture: Option<&AuthFixture>) -> TestRequest {
    let mut request = TestRequest::new(case.method, case.path).client_ip(&next_client_ip());
    let token = || {
        let spec = token_spec(case.who, fixture);
        app.stub.mint(&spec)
    };
    request = match case.creds {
        Creds::None => request,
        Creds::Bearer => request.bearer(&token()),
        Creds::BadBearer => request.bearer("not-a-jwt"),
        Creds::ExpiredBearer => {
            request.bearer(&app.stub.mint(&token_spec(case.who, fixture).expired()))
        }
        Creds::BasicScheme => request.header("authorization", "Basic dTpw"),
        Creds::Cookie => request.cookie("auth_token", &token()),
        Creds::CookieCsrf => request.cookie("auth_token", &token()).csrf("csrf-value-1"),
        Creds::CookieMismatchedCsrf => request
            .cookie("auth_token", &token())
            .cookie("csrf_token", "csrf-value-1")
            .header("x-csrf-token", "csrf-value-2"),
        Creds::BearerAndCookie => request.bearer(&token()).cookie("auth_token", &token()),
        Creds::UnrelatedCookie => request.cookie("theme", "dark"),
        Creds::RefreshCookie => request.cookie("auth_refresh_token", "refresh-cookie-value-1"),
    };
    request = match case.body {
        Body::None => request,
        Body::Json(body) => request.json_body(body),
        Body::JsonWithoutContentType(body) => {
            request.body_without_content_type(body.as_bytes().to_vec())
        }
    };
    request
}

fn app_downloads_exists() -> bool {
    Path::new("/app/downloads").exists()
}

/// Sends the case through `app` and returns the rendered snapshot text.
async fn execute(case: &Case, app: &TestApp, fixture: Option<&AuthFixture>) -> String {
    configure_idp(app, case, fixture).await;
    let request = build_request(case, app, fixture);
    let response = app.fetch(request).await;
    let body = match case.body {
        Body::Json(b) | Body::JsonWithoutContentType(b) => Some(b),
        Body::None => None,
    };
    let snap = SnapCase {
        method: case.method,
        path: case.path,
        notes: snap_notes(case, fixture.is_some()),
        request_body: body,
    };
    render(&snap, &response, case.view)
}

fn finish(suite_failures: Vec<String>, ran: usize) {
    assert!(
        suite_failures.is_empty(),
        "{} of {ran} snapshot cases failed:\n\n{}",
        suite_failures.len(),
        suite_failures.join("\n\n")
    );
}

#[tokio::test]
async fn in_memory_cases_match_their_snapshots() {
    assert_clean_environment();
    let roots = WebRoots::create();
    let mut failures = Vec::new();
    let cases = mem_cases();
    let mut ran = 0;
    for case in &cases {
        if case.needs_no_app_downloads && app_downloads_exists() {
            eprintln!(
                "SKIPPED {}: /app/downloads exists on this machine",
                case.name
            );
            continue;
        }
        let mut builder = TestApp::builder();
        match case.env {
            Env::Plain => {}
            Env::Swagger => builder = builder.expose_swagger(true),
            Env::SpaFiles => builder = builder.web_root(&roots.files),
            Env::SpaEmpty => builder = builder.web_root(&roots.empty),
        }
        let app = builder.build().await;
        let rendered = execute(case, &app, None).await;
        ran += 1;
        if let Err(message) = verify_snapshot(SUITE, case.name, &rendered) {
            failures.push(message);
        }
    }
    finish(failures, ran);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_cases_match_their_snapshots() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let fixture = AuthFixture::seed(&db).await;
    let app = TestApp::with_database(db).await;
    let mut failures = Vec::new();
    let cases = db_cases();
    for case in &cases {
        let rendered = execute(case, &app, Some(&fixture)).await;
        if let Err(message) = verify_snapshot(SUITE, case.name, &rendered) {
            failures.push(message);
        }
    }
    finish(failures, cases.len());
}

/// `/api/health` is the one route whose answer depends on the database being
/// reachable. The database is made unreachable the way an outage looks to the
/// pool: new connections are refused and the open one is terminated.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_health_reports_unavailable_when_the_database_stops_accepting_connections() {
    assert_clean_environment();
    let db = TestDb::create().await.expect("create the test database");
    let (admin_url, name) = (db.admin_url().to_string(), db.name().to_string());
    let app = TestApp::with_database(db).await;
    let health = || TestRequest::new("GET", "/api/health").client_ip(&next_client_ip());

    let up = app.fetch(health()).await;
    assert_eq!((up.status, up.text().as_str()), (StatusCode::OK, "ok"));

    let admin = connect_postgres(&admin_url, "health-outage")
        .await
        .expect("admin connection");
    admin
        .batch_execute(&format!(
            "ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS false"
        ))
        .await
        .expect("refuse new connections");
    admin
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = $1 AND pid <> pg_backend_pid()",
            &[&name],
        )
        .await
        .expect("terminate the open connections");

    // The pool notices the dead connection asynchronously; wait for the
    // answer to settle.
    let mut last = app.fetch(health()).await;
    for _ in 0..100 {
        if last.status == StatusCode::SERVICE_UNAVAILABLE {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        last = app.fetch(health()).await;
    }
    let rendered = render(
        &SnapCase {
            method: "GET",
            path: "/api/health",
            notes: vec!["database: the test database refuses connections and its open connection was terminated".to_string()],
            request_body: None,
        },
        &last,
        BodyView::Full,
    );
    verify_snapshot(SUITE, "db_health_unavailable", &rendered).unwrap_or_else(|m| panic!("{m}"));
}

// ---------------------------------------------------------------------------
// Auth rate limit (process-global static; see the http_harness module comment)
// ---------------------------------------------------------------------------

const EMPTY_LOGIN: &str = r#"{"email":"","password":""}"#;

fn login_with(ip: &str, body: &str) -> TestRequest {
    TestRequest::new("POST", "/api/auth/login")
        .json_body(body)
        .client_ip(ip)
}

fn login(ip: &str) -> TestRequest {
    login_with(ip, EMPTY_LOGIN)
}

#[test]
fn uncovered_behaviours_are_documented_with_a_reason() {
    for (what, why) in UNCOVERED_BEHAVIOURS.iter().chain(UNCOVERED_ROUTES) {
        assert!(
            !what.is_empty() && why.len() > 20,
            "`{what}` needs a real reason"
        );
    }
}

fn code(response: &HttpResponse) -> String {
    response.json()["code"].as_str().unwrap_or("").to_string()
}

#[tokio::test]
async fn rate_limit_allows_one_request_per_window_per_route_and_ip() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    let ip = next_client_ip();

    let first = app.fetch(login(&ip)).await;
    assert_eq!(
        (first.status, code(&first).as_str()),
        (StatusCode::BAD_REQUEST, "0x00010014")
    );

    let second = app.fetch(login(&ip)).await;
    assert_eq!(
        (second.status, code(&second).as_str()),
        (StatusCode::TOO_MANY_REQUESTS, "0x00010013")
    );
    let rendered = render(
        &SnapCase {
            method: "POST",
            path: "/api/auth/login",
            notes: vec!["the second login from the same client IP within 5 seconds".to_string()],
            request_body: Some(EMPTY_LOGIN),
        },
        &second,
        BodyView::Full,
    );
    verify_snapshot(SUITE, "login_rate_limited", &rendered).unwrap_or_else(|m| panic!("{m}"));

    // Another IP is not affected.
    let other = app.fetch(login(&next_client_ip())).await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST);

    // The bucket is per route: refresh from the same IP is a different bucket.
    let refresh = app
        .fetch(
            TestRequest::new("POST", "/api/auth/refresh")
                .json_body(r#"{"refreshToken":""}"#)
                .client_ip(&ip),
        )
        .await;
    assert_eq!(
        (refresh.status, code(&refresh).as_str()),
        (StatusCode::UNAUTHORIZED, "0x00010015")
    );
    // ...and register is a third one (it answers 403 because it is disabled, after the limiter).
    let register = |ip: &str| {
        TestRequest::new("POST", "/api/auth/register")
            .json_body(r#"{"email":"a","password":"b","name":"c"}"#)
            .client_ip(ip)
    };
    let r1 = app.fetch(register(&ip)).await;
    assert_eq!(
        (r1.status, code(&r1).as_str()),
        (StatusCode::FORBIDDEN, "0x00010012")
    );
    let r2 = app.fetch(register(&ip)).await;
    assert_eq!(
        (r2.status, code(&r2).as_str()),
        (StatusCode::TOO_MANY_REQUESTS, "0x00010013")
    );
}

#[tokio::test]
async fn rate_limit_runs_after_body_parsing_so_a_malformed_body_does_not_use_the_window() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    let ip = next_client_ip();
    let malformed = app
        .fetch(
            TestRequest::new("POST", "/api/auth/login")
                .json_body("{not json")
                .client_ip(&ip),
        )
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    let valid = app.fetch(login(&ip)).await;
    assert_eq!(
        valid.status,
        StatusCode::BAD_REQUEST,
        "not 429: the malformed request never reached the limiter"
    );
    assert_eq!(code(&valid), "0x00010014");
}

#[tokio::test]
async fn rate_limit_does_not_apply_to_refresh_cookie_oidc_exchange_or_logout() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    let ip = next_client_ip();
    for _ in 0..3 {
        let r = app
            .fetch(TestRequest::new("POST", "/api/auth/refresh-cookie").client_ip(&ip))
            .await;
        assert_eq!(
            (r.status, code(&r).as_str()),
            (StatusCode::UNAUTHORIZED, "0x00010026")
        );
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/auth/oidc-exchange")
                    .json_body(r#"{"code":"","code_verifier":"","redirect_uri":""}"#)
                    .client_ip(&ip),
            )
            .await;
        assert_eq!(
            (r.status, code(&r).as_str()),
            (StatusCode::BAD_REQUEST, "0x00010025")
        );
        let r = app
            .fetch(TestRequest::new("POST", "/api/auth/logout").client_ip(&ip))
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
    }
}

#[tokio::test]
async fn rate_limit_keys_on_the_first_forwarded_for_entry_then_x_real_ip_and_fails_open_without_either(
) {
    assert_clean_environment();
    let app = TestApp::in_memory().await;

    // First X-Forwarded-For entry is the key; what follows it is ignored...
    let a = next_client_ip();
    let first = TestRequest::new("POST", "/api/auth/login")
        .json_body(EMPTY_LOGIN)
        .client_ip(&format!("{a}, 203.0.113.1"));
    let same_first_entry = TestRequest::new("POST", "/api/auth/login")
        .json_body(EMPTY_LOGIN)
        .client_ip(&format!("{a}, 203.0.113.2"));
    assert_eq!(app.fetch(first).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        app.fetch(same_first_entry).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // ...and because the entry is client-supplied, a client that rotates it
    // is never limited (the limiter is only as good as the proxy that
    // overwrites the header). Pinned as is, not endorsed.
    for _ in 0..3 {
        assert_eq!(
            app.fetch(login(&next_client_ip())).await.status,
            StatusCode::BAD_REQUEST
        );
    }

    // X-Real-IP is used when there is no X-Forwarded-For.
    let real = next_client_ip();
    let via_real_ip = || {
        TestRequest::new("POST", "/api/auth/login")
            .json_body(EMPTY_LOGIN)
            .no_client_ip()
            .header("x-real-ip", &real)
    };
    assert_eq!(
        app.fetch(via_real_ip()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.fetch(via_real_ip()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // With neither header the limiter fails open.
    for _ in 0..3 {
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/auth/login")
                    .json_body(EMPTY_LOGIN)
                    .no_client_ip(),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
}

// ---------------------------------------------------------------------------
// Behaviour that a snapshot cannot express
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_sends_a_normalised_password_grant_to_the_idp() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::user("user@vezha.test")));
    let response = app
        .fetch(
            TestRequest::new("POST", "/api/auth/login")
                .json_body(r#"{"email":"  User@Vezha.Test ","password":"  correct horse "}"#),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(app.stub.token_hits(), 1);
    let form = app.stub.last_token_form().expect("the idp was called");
    // email trimmed and lower-cased; the password is sent as typed (not trimmed)
    assert!(form.contains("grant_type=password"), "{form}");
    assert!(form.contains("username=user%40vezha.test"), "{form}");
    assert!(
        form.contains("password=++correct+horse+")
            || form.contains("password=%20%20correct%20horse%20"),
        "{form}"
    );
    assert!(form.contains("client_id=vezha"), "{form}");
    assert!(form.contains("scope="), "{form}");
    assert!(
        !form.contains("client_secret"),
        "no secret is configured: {form}"
    );
}

#[tokio::test]
async fn login_cookies_have_the_documented_attributes_and_a_fresh_csrf_token() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::user("user@vezha.test")));
    let mut csrf_values = Vec::new();
    for _ in 0..2 {
        let response = app.fetch(login_with(&next_client_ip(), LOGIN_BODY)).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let cookies = response.header_all("set-cookie");
        assert_eq!(cookies.len(), 3, "{cookies:?}");
        let access = cookies
            .iter()
            .find(|c| c.starts_with("auth_token="))
            .unwrap();
        let refresh = cookies
            .iter()
            .find(|c| c.starts_with("auth_refresh_token="))
            .unwrap();
        let csrf = cookies
            .iter()
            .find(|c| c.starts_with("csrf_token="))
            .unwrap();
        // The access lifetime follows the IdP's expires_in (300 s) minus the time spent.
        let max_age = |c: &str| -> i64 {
            c.split("; ")
                .find_map(|a| a.strip_prefix("Max-Age="))
                .unwrap()
                .parse()
                .unwrap()
        };
        assert!((290..=300).contains(&max_age(access)), "{access}");
        assert_eq!(max_age(refresh), 7 * 24 * 3600, "{refresh}");
        assert!((290..=300).contains(&max_age(csrf)), "{csrf}");
        assert!(
            access.contains("; HttpOnly; SameSite=Strict; Path=/; ")
                && access.ends_with("; Secure"),
            "{access}"
        );
        assert!(
            refresh.contains("; HttpOnly; SameSite=Strict; Path=/api/auth; ")
                && refresh.ends_with("; Secure"),
            "{refresh}"
        );
        assert!(
            !csrf.contains("HttpOnly")
                && csrf.contains("; SameSite=Strict; Path=/; ")
                && csrf.ends_with("; Secure"),
            "{csrf}"
        );
        let value = csrf
            .split(';')
            .next()
            .unwrap()
            .trim_start_matches("csrf_token=");
        assert_eq!(
            value.len(),
            43,
            "32 random bytes, url-safe base64 without padding: {value}"
        );
        csrf_values.push(value.to_string());
    }
    assert_ne!(csrf_values[0], csrf_values[1], "a new CSRF token per login");
}

/// End to end: the cookies a login hands out are accepted as credentials, and
/// the CSRF gate accepts exactly the value the login gave out.
#[tokio::test]
async fn cookies_from_login_authenticate_and_satisfy_the_csrf_guard() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::user("user@vezha.test")));
    let response = app.fetch(login_with(&next_client_ip(), LOGIN_BODY)).await;
    assert_eq!(response.status, StatusCode::OK);
    let value_of = |name: &str| -> String {
        response
            .header_all("set-cookie")
            .into_iter()
            .find_map(|c| {
                c.strip_prefix(&format!("{name}="))
                    .map(|v| v.split(';').next().unwrap().to_string())
            })
            .unwrap()
    };
    let (auth, csrf) = (value_of("auth_token"), value_of("csrf_token"));

    let me = app
        .fetch(TestRequest::new("GET", "/api/auth/me").cookie("auth_token", &auth))
        .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["email"], "user@vezha.test");

    let unsafe_request =
        || TestRequest::new("POST", "/api/does-not-exist").cookie("auth_token", &auth);
    let without = app.fetch(unsafe_request()).await;
    assert_eq!(
        (without.status, code(&without).as_str()),
        (StatusCode::FORBIDDEN, "0x00010027")
    );
    let with = app
        .fetch(
            unsafe_request()
                .cookie("csrf_token", &csrf)
                .header("x-csrf-token", &csrf),
        )
        .await;
    assert_eq!(
        with.status,
        StatusCode::NOT_FOUND,
        "passed the guard, then no such route"
    );
    let empty_pair = app
        .fetch(
            unsafe_request()
                .cookie("csrf_token", "")
                .header("x-csrf-token", ""),
        )
        .await;
    assert_eq!(
        empty_pair.status,
        StatusCode::FORBIDDEN,
        "an empty header never matches"
    );
}

#[tokio::test]
async fn the_idp_is_called_exactly_once_per_token_exchange_and_userinfo_once_per_login() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::user("user@vezha.test")));
    let before = app.stub.userinfo_hits();
    let response = app.fetch(login_with(&next_client_ip(), LOGIN_BODY)).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(app.stub.token_hits(), 1);
    assert_eq!(app.stub.userinfo_hits() - before, 1);
}
