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
//! A table of cases ([`mem_cases`], [`db_cases`]) is run by the shared runner
//! (`characterization::run_suite`, which drives `TestApp`: the real
//! `build_router`, see `http_harness`), the response is rendered and normalised
//! (`snapshot`), and compared with `snapshots/health_auth/<case>.snap`. Record
//! or accept a change with `VEZHA_UPDATE_SNAPSHOTS=1 cargo test -p vezha-backend
//! http_characterization` (and `-- --ignored` for the database cases), then
//! review the diff in git. `VEZHA_CASE=<substring>` runs only the matching
//! cases. The runner, the case DSL and the shared guards live in
//! `characterization`; this file keeps what is specific to the suite: its
//! scope, its tables, and the tests that a snapshot cannot express.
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

use super::characterization::{
    Case, Creds, Env, Idp, Matrix, Suite, Tier, Who, assert_case_names_unique_and_snapshot_safe,
    assert_clean_environment, assert_every_case_has_a_recorded_snapshot,
    assert_in_scope_routes_covered_or_listed, assert_no_orphan_snapshots,
    assert_reasons_documented, case, inventory_routes, route_key, run_suite, seed_auth_fixture,
};
use super::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use super::oidc_stub::{TokenMode, TokenSpec};
use super::pg_test_harness::TestDb;
use super::snapshot::{BodyView, SnapCase, render, verify_snapshot};
use crate::connect_postgres;
use axum::http::StatusCode;

const SUITE_NAME: &str = "health_auth";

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
        "since VEZHA-64 (8) the handler reads `state.agent_binary_dir` (a temp dir would reach the success path in-process: owed); \
         only the 404 paths are pinned, and the known-name case is skipped when /app/downloads exists",
    ),
    (
        "aux-mode HTTP surface (`run_aux_mode`: /healthz, /api/health, /readyz, /metrics, /)",
        "characterised OUTSIDE this suite since VEZHA-64: `build_aux_router` is its own function, the \
         route inventory has `aux_router_inventory_is_pinned` and the answers are \
         `aux_router_answers_what_it_is_pinned_to` (route_inventory_tests.rs); the aux serve loop is not run",
    ),
    (
        "auth rate limiter: window length, sweep and entry cap",
        "the 5 s window needs a clock seam (or a 5 s wait) and the over-cap eviction needs thousands of \
         distinct client IPs; only the one-request-per-window behaviour and the resolved-address keying are pinned (VEZHA-64: the burst of the cookie routes and the shared `unknown` bucket are owed tests)",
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
        "spa_post_is_405 / spa_internal_guard_is_on_a_segment_boundary",
        "DECIDED by VEZHA-64 (2): the SPA fallback answers GET and HEAD only (405 otherwise) and the internal-path guard is on a path-segment boundary (the snapshots flipped)",
    ),
    (
        "login_* (email vs IdP identity)",
        "DECIDED by VEZHA-64 (3): login compares the submitted email with the identity the IdP returns (case-insensitive) and refuses a mismatch like bad credentials; the mismatch case is owed (berserk debt)",
    ),
    (
        "csrf_*",
        "DECIDED by VEZHA-64 (4): the guard reads the cookie `auth_token` by exact name and `/api` on a segment boundary; it still never checks that the cookie holds a valid token (owner note: the bearer is validated downstream)",
    ),
    (
        "login_rate_limited / the XFF rotation case",
        "the limiter keys on the client address (the TRUSTED_PROXY_COUNTth X-Forwarded-For entry from the right, else the TCP peer: VEZHA-209) and, since VEZHA-64 (5), fails CLOSED without an address (the shared `unknown` bucket) and also counts refresh-cookie, oidc-exchange and logout (a burst of 20 per window)",
    ),
    (
        "login_malformed_json / login_missing_field / login_without_content_type / login_without_body",
        "DECIDED by VEZHA-64 (6): framework rejections (400/415/422) are the JSON {code,error} envelope with the fixed codes 0x00FF0011/12/13 (the snapshots flipped); the framework text is dropped",
    ),
];

/// Extra snapshots written by dedicated tests rather than by the tables.
const EXTRA_SNAPSHOTS: &[&str] = &["login_rate_limited", "db_health_unavailable"];

/// This suite as data for the shared runner (`characterization`).
pub(crate) static SUITE: Suite = Suite {
    name: SUITE_NAME,
    in_scope,
    cases,
    matrices: no_matrices,
    seed: seed_auth_fixture,
    seed_metrics: None,
    metrics_note: "",
    db_note: "database: disposable Postgres with the VEZHA-43 auth fixture (8 users, 1 cluster)",
    strict_coverage: false,
    uncovered_routes: UNCOVERED_ROUTES,
    uncovered_behaviours: UNCOVERED_BEHAVIOURS,
    pinned: PINNED_QUESTIONABLE,
    extra_snapshots: EXTRA_SNAPSHOTS,
};

/// This suite has no matrices (suite 2 introduced them).
fn no_matrices() -> Vec<Matrix> {
    Vec::new()
}

// ---------------------------------------------------------------------------
// Groups and the guards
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
    } else if path == "/mcp" {
        // (VEZHA-25 A3) the stub of the protocol endpoint, outside /api; see `DEFERRED_GROUPS`
        Some(Group::Deferred("MCP endpoint"))
    } else {
        None
    }
}

fn in_scope(path: &str) -> bool {
    matches!(group_of(path), Some(Group::HealthInfra) | Some(Group::Auth))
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

#[test]
fn in_scope_routes_are_covered_or_listed() {
    assert_in_scope_routes_covered_or_listed(&SUITE);
}

#[test]
fn case_names_are_unique_and_snapshot_safe() {
    assert_case_names_unique_and_snapshot_safe(&SUITE);
}

#[test]
fn every_recorded_snapshot_belongs_to_a_case() {
    assert_no_orphan_snapshots(&SUITE);
}

#[test]
fn every_case_has_a_recorded_snapshot() {
    assert_every_case_has_a_recorded_snapshot(&SUITE);
}

#[test]
fn uncovered_behaviours_are_documented_with_a_reason() {
    assert_reasons_documented(&SUITE);
}

// ---------------------------------------------------------------------------
// The case table
// ---------------------------------------------------------------------------

/// Every case: the memory tier, then the database tier (all `Shared`: none of
/// them changes the database).
fn cases() -> Vec<Case> {
    let mut all = mem_cases();
    all.extend(db_cases().into_iter().map(Case::shared_db));
    all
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
            "spa_internal_guard_is_on_a_segment_boundary",
            "GET",
            "/healthzzz",
        )
        .env(Env::SpaFiles),
        case("spa_post_is_405", "POST", "/some-page").env(Env::SpaFiles),
        case("spa_apiary_is_a_spa_route", "GET", "/apiary").env(Env::SpaFiles),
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
        // VEZHA-64 (3): the identity the IdP vouches for is not the one the caller named
        case(
            "login_identity_mismatch_is_refused_like_bad_credentials",
            "POST",
            "/api/auth/login",
        )
        .json(LOGIN_BODY)
        .who(Who::Admin)
        .idp(IssueTokens),
        case("login_invalid_credentials", "POST", "/api/auth/login")
            .json(LOGIN_BODY)
            .covers(&["POST /api/auth/login"]),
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
        case("refresh_empty_token", "POST", "/api/auth/refresh")
            .json(r#"{"refreshToken":"   "}"#)
            .covers(&["POST /api/auth/refresh"]),
        case("refresh_idp_rejects_the_token", "POST", "/api/auth/refresh")
            .json(r#"{"refreshToken":"refresh-token-1"}"#),
        // ---- auth: refresh-cookie -------------------------------------
        case(
            "refresh_cookie_without_cookie",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .covers(&["POST /api/auth/refresh-cookie"]),
        case(
            "refresh_cookie_idp_rejects_the_token",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .creds(RefreshCookie),
        // ---- auth: oidc-exchange --------------------------------------
        case(
            "oidc_exchange_empty_code",
            "POST",
            "/api/auth/oidc-exchange",
        )
        .covers(&["POST /api/auth/oidc-exchange"])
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
        case("db_health_ok", "GET", "/api/health").covers(&["GET /api/health"]),
        case("db_metrics_counts_the_seeded_rows", "GET", "/metrics")
            .creds(Bearer)
            .who(Who::Admin),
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
            .json(r#"{"email":"Outsider@Vezha.Test","password":"correct horse"}"#)
            .idp(IssueTokens),
        case("db_login_blocked_user", "POST", "/api/auth/login")
            .json(r#"{"email":"Blocked@Vezha.Test","password":"correct horse"}"#)
            .who(Who::Blocked)
            .idp(IssueTokens),
        case("db_login_deleted_user", "POST", "/api/auth/login")
            .json(r#"{"email":"Deleted@Vezha.Test","password":"correct horse"}"#)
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
        // VEZHA-33 F1 QA (gap C): the database-tier twins of the memory-tier sign-in cases that
        // left with the in-memory user store (login_ok_admin, me_with_cookie_token,
        // metrics_with_user_token, refresh_ok, refresh_snake_case_field_is_accepted,
        // refresh_cookie_ok); the others have theirs above (db_login_seeded_user,
        // db_me_seeded_user, db_me_platform_admin, db_metrics_counts_the_seeded_rows,
        // db_oidc_exchange_seeded_user)
        case("db_login_platform_admin", "POST", "/api/auth/login")
            .json(r#"{"email":"Root@Vezha.Test","password":"correct horse"}"#)
            .who(Who::Admin)
            .idp(IssueTokens),
        case("db_me_cookie_token", "GET", "/api/auth/me").creds(Cookie),
        case("db_metrics_with_user_token", "GET", "/metrics").creds(Bearer),
        case("db_refresh_seeded_user", "POST", "/api/auth/refresh")
            .json(r#"{"refreshToken":"refresh-token-1"}"#)
            .idp(IssueTokens),
        case(
            "db_refresh_snake_case_field_is_accepted",
            "POST",
            "/api/auth/refresh",
        )
        .json(r#"{"refresh_token":"refresh-token-1"}"#)
        .idp(IssueTokens),
        case(
            "db_refresh_cookie_seeded_user",
            "POST",
            "/api/auth/refresh-cookie",
        )
        .creds(RefreshCookie)
        .idp(IssueTokens),
    ]
}

// ---------------------------------------------------------------------------
// Running the table
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plain_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Plain).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Database).await;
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
    verify_snapshot(SUITE_NAME, "db_health_unavailable", &rendered)
        .unwrap_or_else(|m| panic!("{m}"));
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

fn code(response: &HttpResponse) -> String {
    response.json()["code"].as_str().unwrap_or("").to_string()
}

#[tokio::test]
async fn rate_limit_allows_one_request_per_window_per_route_and_ip() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let ip = next_client_ip();

    let first = app.fetch(login(&ip)).await;
    assert_eq!(
        (first.status, code(&first).as_str()),
        (StatusCode::BAD_REQUEST, "0x00010014")
    );

    let second = app.fetch(login(&ip)).await;
    assert_eq!(
        (second.status, code(&second).as_str()),
        (StatusCode::TOO_MANY_REQUESTS, "0x00010036")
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
    verify_snapshot(SUITE_NAME, "login_rate_limited", &rendered).unwrap_or_else(|m| panic!("{m}"));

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
        (StatusCode::TOO_MANY_REQUESTS, "0x00010036")
    );
}

#[tokio::test]
async fn rate_limit_runs_after_body_parsing_so_a_malformed_body_does_not_use_the_window() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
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
    let app = TestApp::unconnected().await;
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
async fn rate_limit_keys_on_the_last_forwarded_for_entry_ignores_x_real_ip_and_fails_closed_without_an_address()
 {
    assert_clean_environment();
    // The harness plays one trusted proxy (TRUSTED_PROXY_COUNT=1): the key is the entry
    // that proxy appended, the LAST one (VEZHA-209; before it, the first, which the
    // client wrote). `client_ip_tests` covers the other counts and the forged cases.
    let app = TestApp::unconnected().await;

    // The last X-Forwarded-For entry is the key; what precedes it is ignored...
    let a = next_client_ip();
    let first = TestRequest::new("POST", "/api/auth/login")
        .json_body(EMPTY_LOGIN)
        .client_ip(&format!("203.0.113.1, {a}"));
    let same_last_entry = TestRequest::new("POST", "/api/auth/login")
        .json_body(EMPTY_LOGIN)
        .client_ip(&format!("203.0.113.2, {a}"));
    assert_eq!(app.fetch(first).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        app.fetch(same_last_entry).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // ...so rotating the part the client controls does not get a fresh bucket; only
    // a different address in the proxy's entry does (a different client).
    for _ in 0..3 {
        assert_eq!(
            app.fetch(login(&next_client_ip())).await.status,
            StatusCode::BAD_REQUEST
        );
    }

    // X-Real-IP is not read (a client can send it as easily as the other).
    let real = next_client_ip();
    let via_real_ip = || {
        TestRequest::new("POST", "/api/auth/login")
            .json_body(EMPTY_LOGIN)
            .no_client_ip()
            .header("x-real-ip", &real)
    };
    // VEZHA-64 (5): a request with no address (X-Real-IP is no address; no header, no peer: a
    // request that did not come over a socket) is counted in the ONE shared `unknown` bucket, so
    // the limiter fails CLOSED. The bucket is process-global and other tests may have used the
    // window, so the first request may be refused as well; what is pinned: all after it are.
    let mut statuses = Vec::new();
    for _ in 0..3 {
        statuses.push(app.fetch(via_real_ip()).await.status);
    }
    for _ in 0..3 {
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/auth/login")
                    .json_body(EMPTY_LOGIN)
                    .no_client_ip(),
            )
            .await;
        statuses.push(r.status);
    }
    assert!(
        statuses[1..]
            .iter()
            .all(|s| *s == StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
}

// ---------------------------------------------------------------------------
// Behaviour that a snapshot cannot express
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn login_sends_a_normalised_password_grant_to_the_idp() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn login_cookies_have_the_documented_attributes_and_a_fresh_csrf_token() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn cookies_from_login_authenticate_and_satisfy_the_csrf_guard() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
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
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_idp_is_called_exactly_once_per_token_exchange_and_userinfo_once_per_login() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::user("user@vezha.test")));
    let before = app.stub.userinfo_hits();
    let response = app.fetch(login_with(&next_client_ip(), LOGIN_BODY)).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(app.stub.token_hits(), 1);
    assert_eq!(app.stub.userinfo_hits() - before, 1);
}
