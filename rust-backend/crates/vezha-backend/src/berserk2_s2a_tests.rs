//! BERSERK RUN 2, STAGE 2, group A: the tests the run owed for VEZHA-64 items (1) to (4) (the
//! `/metrics` gate, the SPA fallback, the login identity check, the CSRF guard). The debt list is
//! "BERSERK DEBT" under VEZHA-64 in `rust-backend/TESTING.md`; the note "BERSERK stage 2 (group
//! A)" there records the coverage before and after, and the planted failures (mutants) each test
//! turns red.
//!
//! Plain tier: the in-memory app through the real router (no database); the three tests that
//! need the process environment (the static scrape token) run in a child process of this very
//! test binary (see [`run_child`]): setting `PROMETHEUS_BEARER_TOKEN` in the shared process would
//! race `assert_clean_environment` and every snapshot case that asks `/metrics`.
//! Database tier (`#[ignore]`): the real router and SQL on the cluster fixture.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::characterization::{
    Built, Env, TestDirs, Who, assert_clean_environment, build_database_app,
    build_database_app_behind_faults, build_unconnected_app, build_unseeded_database_app, call,
    scalar, stored_user_emails,
};
use crate::http_characterization_clusters_tests::SUITE;
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::oidc_stub::{TokenMode, TokenSpec, UserinfoMode};

const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// A request from a fresh client address (the limiter of the login route counts per address).
fn fresh(request: TestRequest) -> TestRequest {
    request.client_ip(&next_client_ip())
}

fn code(response: &HttpResponse) -> String {
    crate::characterization::code_of(response).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// the child process (the static scrape token is process environment)
// ---------------------------------------------------------------------------------------------

/// Set in the environment of a child process: the `child_*` tests below do their work only then
/// (run alone they pass without asserting anything; the parent test fails when its child did not
/// run, so the assertions cannot silently go missing).
const CHILD_MARKER: &str = "VEZHA_S2A_CHILD";

fn in_child() -> bool {
    std::env::var(CHILD_MARKER).is_ok()
}

/// Runs the test of this binary named `test` in a child process with `envs` added to its
/// environment, and fails with the child's output unless it ran and passed.
fn run_child(test: &str, envs: &[(&str, &str)]) {
    let exe = std::env::current_exe().expect("the path of the test binary");
    let output = std::process::Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads", "1"])
        .env(CHILD_MARKER, "1")
        .envs(envs.iter().copied())
        .output()
        .expect("spawn the test binary");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the child failed:\n{text}");
    assert!(
        text.contains("test result: ok. 1 passed"),
        "the child test {test} did not run:\n{text}"
    );
}

// ---------------------------------------------------------------------------------------------
// (1) /metrics: a platform admin or the static scrape token, nobody else
// ---------------------------------------------------------------------------------------------

/// The gate on the OIDC path (no environment needed): no token is the route's 401, an ordinary
/// signed-in user is the 403 `0x000A0004`, a platform admin reads the exposition. HEAD is the
/// same decision with no body (the route is a GET route: HEAD must not be a way round the gate).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_metrics_is_for_a_platform_admin_and_head_is_gated_the_same() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let app = &built.app;
    let user = app.stub.mint(&TokenSpec::user("plain@vezha.test"));
    let admin = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());

    for method in ["GET", "HEAD"] {
        let anonymous = app.fetch(fresh(TestRequest::new(method, "/metrics"))).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{method}");
        if method == "GET" {
            assert_eq!(code(&anonymous), "0x000A0001");
        }

        let denied = app
            .fetch(fresh(TestRequest::new(method, "/metrics").bearer(&user)))
            .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{method} user");
        if method == "GET" {
            assert_eq!(code(&denied), "0x000A0004");
            assert_eq!(
                denied.json()["error"],
                "metrics are for platform administrators"
            );
        } else {
            assert!(denied.body.is_empty(), "HEAD has no body");
        }
        assert!(
            !denied.text().contains("# EOF"),
            "the refusal carries no exposition"
        );

        let served = app
            .fetch(fresh(TestRequest::new(method, "/metrics").bearer(&admin)))
            .await;
        assert_eq!(served.status, StatusCode::OK, "{method} admin");
        assert_eq!(served.header("content-type"), Some(OPENMETRICS), "{method}");
        if method == "GET" {
            assert!(served.text().contains("# EOF"), "{}", served.text());
        } else {
            assert!(served.body.is_empty(), "HEAD has no body");
        }
    }
}

/// The refusal of an ordinary user does not depend on the token arriving in the cookie instead
/// of the header; an admin claim on a token that is no good (expired) is the 401 of the route.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_metrics_refuses_a_user_whose_token_arrives_in_the_cookie_too() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let app = &built.app;
    let user = app.stub.mint(&TokenSpec::user("plain@vezha.test"));
    let by_cookie = app
        .fetch(fresh(
            TestRequest::new("GET", "/metrics").cookie("auth_token", &user),
        ))
        .await;
    // BERSERK fix batch F5: /metrics reads its credential from the Authorization header only, so a
    // token in the cookie is a missing credential (401), not a refused user (403).
    assert_eq!(by_cookie.status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&by_cookie), "0x000A0001");
    let user_by_header = app
        .fetch(fresh(TestRequest::new("GET", "/metrics").bearer(&user)))
        .await;
    assert_eq!(user_by_header.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&user_by_header), "0x000A0004");
    let expired = app
        .stub
        .mint(&TokenSpec::user("root@vezha.test").admin().expired());
    let refused = app
        .fetch(fresh(TestRequest::new("GET", "/metrics").bearer(&expired)))
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

/// The static scrape token reads the exposition (GET and HEAD); a token that is a near miss of
/// it (one byte, a prefix, one more byte, a trailing space) is NOT the scrape token and is judged
/// as an OIDC token (401); an ordinary user's token stays refused while the variable is set.
/// Runs in a child process with the variable set.
#[tokio::test]
async fn child_metrics_with_the_static_scrape_token() {
    if !in_child() {
        return;
    }
    const SCRAPE: &str = "scrape-secret-0123456789";
    assert_eq!(
        std::env::var("PROMETHEUS_BEARER_TOKEN").as_deref(),
        Ok(SCRAPE)
    );
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
    let app = &built.app;

    for method in ["GET", "HEAD"] {
        let served = app
            .fetch(fresh(TestRequest::new(method, "/metrics").bearer(SCRAPE)))
            .await;
        assert_eq!(served.status, StatusCode::OK, "{method}");
        assert_eq!(served.header("content-type"), Some(OPENMETRICS));
        if method == "GET" {
            assert!(served.text().contains("# EOF"), "{}", served.text());
        } else {
            assert!(served.body.is_empty());
        }
    }

    for near in [
        "scrape-secret-012345678",   // a prefix of it
        "scrape-secret-01234567890", // one byte more
        "scrape-secret-0123456788",  // the last byte differs
        "Scrape-secret-0123456789",  // the first byte differs
        "scrape-secret-0123456789 ", // a trailing space
    ] {
        let response = app
            .fetch(fresh(
                TestRequest::new("GET", "/metrics")
                    .header("authorization", &format!("Bearer {near}")),
            ))
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "{near:?} is not the scrape token"
        );
    }

    // the scrape token is not "any bearer": a user's token is judged as an OIDC token, which needs
    // the user store, so without a business database it is the pool's 503 and nothing is served
    // (VEZHA-33 F1: the half "an ordinary user is 403, an admin served" ran on the in-memory
    // store; the database form of both is `db_metrics_is_for_a_platform_admin_and_head_is_gated_the_same`
    // and `metrics_on_the_database_tier_is_for_the_platform_admin_row_only`, without the variable)
    for token in [
        app.stub.mint(&TokenSpec::user("plain@vezha.test")),
        app.stub.mint(&TokenSpec::user("root@vezha.test").admin()),
    ] {
        let response = app
            .fetch(fresh(TestRequest::new("GET", "/metrics").bearer(&token)))
            .await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code(&response), "0x00090001");
    }
}

/// An empty `PROMETHEUS_BEARER_TOKEN` (a variable that is set but blank) is no scrape token: an
/// empty bearer and any other bearer are judged as OIDC tokens (401), never as the scraper.
#[tokio::test]
async fn child_metrics_with_an_empty_static_scrape_token() {
    if !in_child() {
        return;
    }
    assert_eq!(std::env::var("PROMETHEUS_BEARER_TOKEN").as_deref(), Ok(""));
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
    for authorization in ["Bearer ", "Bearer x", "Bearer  "] {
        let response = built
            .app
            .fetch(fresh(
                TestRequest::new("GET", "/metrics").header("authorization", authorization),
            ))
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "{authorization:?} must not pass as the scrape token"
        );
    }
    let cookie = built
        .app
        .fetch(fresh(
            TestRequest::new("GET", "/metrics").cookie("auth_token", ""),
        ))
        .await;
    assert_eq!(cookie.status, StatusCode::UNAUTHORIZED);
}

#[test]
fn the_static_scrape_token_gate_runs_in_a_child_process_with_the_variable_set() {
    run_child(
        "berserk2_s2a_tests::child_metrics_with_the_static_scrape_token",
        &[("PROMETHEUS_BEARER_TOKEN", "scrape-secret-0123456789")],
    );
}

#[test]
fn an_empty_static_scrape_token_gate_runs_in_a_child_process_with_the_variable_blank() {
    run_child(
        "berserk2_s2a_tests::child_metrics_with_an_empty_static_scrape_token",
        &[("PROMETHEUS_BEARER_TOKEN", "")],
    );
}

/// The database-backed callers: only the platform admin ROW is an admin. A cluster owner, a
/// cluster admin, a manager, a viewer and an outsider are all refused with `0x000A0004`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn metrics_on_the_database_tier_is_for_the_platform_admin_row_only() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for who in [
        Who::User,
        Who::Owner,
        Who::ClusterAdmin,
        Who::Manager,
        Who::Viewer,
    ] {
        let response = call(&built, Some(who), "GET", "/metrics", None).await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?}");
        assert_eq!(code(&response), "0x000A0004", "{who:?}");
        let head = call(&built, Some(who), "HEAD", "/metrics", None).await;
        assert_eq!(head.status, StatusCode::FORBIDDEN, "HEAD {who:?}");
    }
    let admin = call(&built, Some(Who::Admin), "GET", "/metrics", None).await;
    assert_eq!(admin.status, StatusCode::OK, "{}", admin.text());
    assert!(admin.text().contains("# EOF"));
    let head = call(&built, Some(Who::Admin), "HEAD", "/metrics", None).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
}

// ---------------------------------------------------------------------------------------------
// (2) the SPA fallback: GET and HEAD only; the internal guard is on a segment boundary
// ---------------------------------------------------------------------------------------------

/// `path_is_at_or_under` is the root itself or a path BELOW it, never a longer name that merely
/// starts with it.
#[test]
fn a_path_is_at_or_under_a_root_only_on_a_segment_boundary() {
    use crate::path_is_at_or_under as under;
    for (path, expected) in [
        ("/api", true),
        ("/api/", true),
        ("/api/x", true),
        ("/api/x/y", true),
        ("/apiary", false),
        ("/api-docs", false),
        ("/apix/y", false),
        ("/ap", false),
        ("/", false),
        ("", false),
        ("/a/api", false),
        ("/API", false),
        ("api", false),
        ("//api", false),
    ] {
        assert_eq!(under(path, "/api"), expected, "{path:?} under /api");
    }
    assert!(under("/healthz", "/healthz") && !under("/healthzzz", "/healthz"));
}

/// Every internal root, exact, with a slash and below it, is internal; the near misses are not.
#[test]
fn the_internal_path_guard_names_the_four_roots_on_a_segment_boundary() {
    for root in ["/api", "/swagger", "/metrics", "/healthz"] {
        assert!(crate::is_internal_path(root), "{root}");
        assert!(crate::is_internal_path(&format!("{root}/")), "{root}/");
        assert!(
            crate::is_internal_path(&format!("{root}/x/y")),
            "{root}/x/y"
        );
        assert!(!crate::is_internal_path(&format!("{root}x")), "{root}x");
        assert!(
            !crate::is_internal_path(&format!("{root}zz/a")),
            "{root}zz/a"
        );
        assert!(
            !crate::is_internal_path(&format!("/app{root}")),
            "/app{root}"
        );
    }
    for spa in ["/", "/dashboard", "/readyz", "/health", "/apps", "/swag"] {
        assert!(!crate::is_internal_path(spa), "{spa}");
    }
}

/// HEAD reads the shell like GET (200, the content type and the cache headers; the server drops
/// the body of a HEAD answer on the wire, `oneshot` does not); a path under an internal root is a
/// 404 for HEAD too, and its near miss is the shell.
#[tokio::test]
async fn the_spa_fallback_answers_head_like_get_without_a_body() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let built = build_unconnected_app(Env::SpaFiles, &dirs).await;
    let app = &built.app;
    let get = app.fetch(TestRequest::new("GET", "/some/page")).await;
    assert_eq!(get.status, StatusCode::OK);
    assert!(get.text().contains("vezha-test"), "the shell");
    for path in ["/some/page", "/", "/healthzzz", "/apiary", "/metricsx"] {
        let head = app.fetch(TestRequest::new("HEAD", path)).await;
        assert_eq!(head.status, StatusCode::OK, "HEAD {path}");
        assert!(
            head.header("content-type")
                .is_some_and(|t| t.starts_with("text/html")),
            "HEAD {path}: {:?}",
            head.header("content-type")
        );
        assert_eq!(
            head.header("cache-control"),
            get.header("cache-control"),
            "HEAD {path} carries the headers of the shell"
        );
    }
    for path in ["/api", "/api/", "/api/nothing", "/healthz/x", "/metrics/"] {
        let head = app.fetch(TestRequest::new("HEAD", path)).await;
        assert_eq!(head.status, StatusCode::NOT_FOUND, "HEAD {path}");
    }
}

/// Every method that is not GET or HEAD is refused with 405 and `Allow: GET, HEAD` on an SPA
/// route, a path of a static file and a near miss of an internal root (never the shell with a
/// 200), and the refusal has no body.
#[tokio::test]
async fn the_spa_fallback_refuses_every_other_method_with_405_and_allow() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let built = build_unconnected_app(Env::SpaFiles, &dirs).await;
    let app = &built.app;
    for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"] {
        for path in [
            "/some/page",
            "/",
            "/logo.svg",
            "/main-3BWOMYVS.js",
            "/apiary",
            "/healthzzz",
            "/metricsx",
        ] {
            let response = app.fetch(TestRequest::new(method, path)).await;
            assert_eq!(
                response.status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
            assert_eq!(
                response.header("allow"),
                Some("GET, HEAD"),
                "{method} {path}"
            );
            assert!(response.body.is_empty(), "{method} {path}");
        }
    }
}

/// The internal guard comes BEFORE the method check: under an internal root every method is the
/// plain 404 (no `Allow`), and a method the SPA refuses is a 405 only outside the roots.
#[tokio::test]
async fn the_internal_guard_answers_404_for_every_method_under_a_root() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let built = build_unconnected_app(Env::SpaFiles, &dirs).await;
    let app = &built.app;
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"] {
        for path in [
            "/api/nothing",
            "/api/",
            "/healthz/x",
            "/swagger",
            "/metrics/x",
        ] {
            let response = app.fetch(fresh(TestRequest::new(method, path))).await;
            assert_eq!(response.status, StatusCode::NOT_FOUND, "{method} {path}");
            assert!(
                response.header("allow").is_none(),
                "{method} {path}: an internal 404 is not a 405"
            );
        }
    }
}

/// The boundary through the router: the near misses of the four roots are the shell (200), the
/// roots and what is below them are not. (`/swagger` is internal even with the UI off.)
#[tokio::test]
async fn the_spa_serves_the_near_misses_of_the_internal_roots_as_routes() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let built = build_unconnected_app(Env::SpaFiles, &dirs).await;
    let app = &built.app;
    for path in [
        "/apiary",
        "/api-docs",
        "/apix/y",
        "/swaggers",
        "/swagger-ui",
        "/metricsx",
        "/metrics-old",
        "/healthzzz",
        "/healthz-ui/a",
        "/API",
    ] {
        let response = app.fetch(TestRequest::new("GET", path)).await;
        assert_eq!(response.status, StatusCode::OK, "{path}");
        assert!(response.text().contains("vezha-test"), "{path}: the shell");
    }
    for path in [
        "/api",
        "/api/",
        "/api/x",
        "/swagger",
        "/swagger/x",
        "/metrics/x",
        "/healthz/x",
    ] {
        let response = app.fetch(fresh(TestRequest::new("GET", path))).await;
        assert!(
            !response.text().contains("vezha-test"),
            "{path} must not serve the shell"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// (3) login: the submitted e-mail must be the identity the IdP vouches for, before anything is
// stored or any invitation accepted
// ---------------------------------------------------------------------------------------------

/// A login with `email` in the body, the IdP issuing for `spec`.
async fn login_with(built: &Built, email: &str, spec: &TokenSpec) -> HttpResponse {
    built
        .app
        .stub
        .set_token_mode(TokenMode::Issue(spec.clone()));
    let body = serde_json::json!({"email": email, "password": "correct horse"}).to_string();
    built
        .app
        .fetch(fresh(
            TestRequest::new("POST", "/api/auth/login").json_body(&body),
        ))
        .await
}

/// What the database holds of users and memberships: it must not change by a refused login.
async fn store_summary(built: &Built) -> (Vec<String>, usize, usize) {
    let emails = stored_user_emails(built).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "s2a-members-probe",
    )
    .await
    .expect("connect the probe");
    let members: i64 = client
        .query_one("SELECT count(*) FROM cluster_members", &[])
        .await
        .expect("probe query")
        .get(0);
    let users = emails.len();
    (emails, users, members as usize)
}

fn assert_invalid_credentials(response: &HttpResponse, context: &str) {
    assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{context}");
    assert_eq!(code(response), "0x00010019", "{context}");
    assert_eq!(response.json()["error"], "invalid credentials", "{context}");
    assert!(
        !response.text().contains("accessToken") && !response.text().contains("access_token"),
        "{context}: no token is handed out"
    );
}

/// A mismatch is refused like bad credentials and NOTHING is stored: not the identity the
/// caller typed, not the one the IdP vouched for. The same login with the matching identity
/// stores the user (so the empty store is the refusal's doing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_login_whose_email_is_not_the_idp_identity_stores_nothing() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let before = store_summary(&built).await;

    let idp = TokenSpec::verified("victim@vezha.test");
    let refused = login_with(&built, "mallory@vezha.test", &idp).await;
    assert_invalid_credentials(&refused, "another identity");
    assert_eq!(
        built.app.stub.userinfo_hits(),
        1,
        "the identity was asked of the IdP, then compared"
    );
    assert_eq!(
        store_summary(&built).await,
        before,
        "a refused login synced no user"
    );

    let accepted = login_with(&built, "victim@vezha.test", &idp).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
    let after = store_summary(&built).await;
    assert_eq!(after.0, vec!["victim@vezha.test".to_string()]);
}

/// The names that are NOT the identity: a longer name, a shorter one, a `+tag`, another domain.
/// None is accepted by a prefix, suffix or substring match.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_login_email_that_only_contains_or_extends_the_identity_is_refused() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let before = store_summary(&built).await;
    let idp = TokenSpec::verified("victim@vezha.test");
    for typed in [
        "xvictim@vezha.test",
        "victim@vezha.test.evil",
        "victim+tag@vezha.test",
        "victim@vezha.tes",
        "ictim@vezha.test",
        "victim@vezha.test\u{0}",
        "victim@vezha.test,mallory@vezha.test",
    ] {
        let refused = login_with(&built, typed, &idp).await;
        assert_invalid_credentials(&refused, typed);
    }
    assert_eq!(store_summary(&built).await, before);
}

/// The comparison is case-insensitive and ignores surrounding blanks on BOTH sides: the typed
/// e-mail in any case with blanks, the IdP's e-mail in another case with blanks. The user is
/// stored under the lower-case identity and the IdP is asked for the normalised username.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_login_email_matches_the_idp_identity_ignoring_case_and_blanks() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let spec = TokenSpec::verified("victim@vezha.test");
    let accepted = login_with(&built, "  ViCtIm@VEZHA.Test \t", &spec).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
    let form = built.app.stub.last_token_form().expect("the token call");
    assert!(
        form.contains("username=victim%40vezha.test"),
        "the IdP is asked for the lower-case name: {form}"
    );
    assert_eq!(
        store_summary(&built).await.0,
        vec!["victim@vezha.test".to_string()]
    );

    // the IdP's own spelling has a different case and blanks around it
    let other = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    other.app.stub.set_userinfo_mode(UserinfoMode::Fixed {
        status: 200,
        body: r#"{"sub":"7c9e6679-7425-40de-944b-e07fc1f90ae7","email":"  Victim@Vezha.TEST  "}"#,
    });
    let accepted = login_with(&other, "victim@vezha.test", &spec).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
    let refused = login_with(&other, "victim@vezha.test.evil", &spec).await;
    assert_invalid_credentials(&refused, "the IdP's e-mail with another case and blanks");
}

/// A userinfo without an e-mail is the IdP's own refusal (401 `0x00010021`) before any
/// comparison, and stores nothing; an empty typed e-mail is the 400 of the route.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_login_whose_idp_identity_has_no_email_stores_nothing() {
    assert_clean_environment();
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    built.app.stub.set_userinfo_mode(UserinfoMode::Fixed {
        status: 200,
        body: r#"{"sub":"7c9e6679-7425-40de-944b-e07fc1f90ae7","name":"No Mail"}"#,
    });
    let before = store_summary(&built).await;
    let refused = login_with(
        &built,
        "victim@vezha.test",
        &TokenSpec::user("x@vezha.test"),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&refused), "0x00010021");
    assert_eq!(store_summary(&built).await, before);

    let empty = login_with(&built, "   ", &TokenSpec::user("x@vezha.test")).await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&empty), "0x00010014");
}

const NEW_PERSON: &str = "new.person@vezha.test";

async fn invitations_of(built: &Built, email: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM cluster_invitations WHERE lower(email) = lower('{email}')"
        ),
    )
    .await
}

async fn users_named(built: &Built, email: &str) -> String {
    scalar(
        built,
        &format!("SELECT count(*)::text FROM app_users WHERE lower(email) = lower('{email}')"),
    )
    .await
}

async fn outsider_flag(built: &Built) -> String {
    scalar(
        built,
        "SELECT is_admin::text FROM app_users WHERE email = 'outsider@vezha.test'",
    )
    .await
}

async fn table_counts(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM app_users)::text || '/' || \
                (SELECT count(*) FROM cluster_members)::text || '/' || \
                (SELECT count(*) FROM cluster_invitations)::text",
    )
    .await
}

/// A refused login accepts NO invitation and writes NO row, in either direction of the mismatch:
/// the caller types the invited person's e-mail while the IdP vouches for someone else, and the
/// IdP vouches for the invited person while the caller typed another e-mail. Before this test the
/// property held only by the order of the code lines. The matching login is the control: the
/// same pending invitation is accepted there (case-insensitively), so the refusals did not fail
/// for some other reason. A stored user is not changed either: a mismatch does not sync the
/// admin flag from the token of the identity the IdP named.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mismatched_login_stores_nothing_and_accepts_no_invitation() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let invited = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/members",
        Some(&format!(r#"{{"email":"{NEW_PERSON}","role":"Admin"}}"#)),
    )
    .await;
    assert_eq!(invited.json()["invited"], true, "{}", invited.text());
    assert_eq!(invitations_of(&built, NEW_PERSON).await, "1");
    let tables = table_counts(&built).await;

    // (a) typed: the invited person; the IdP vouches for somebody else (verified)
    let refused = login_with(
        &built,
        NEW_PERSON,
        &TokenSpec::verified("attacker@vezha.test"),
    )
    .await;
    assert_invalid_credentials(
        &refused,
        "typed the invited person, the IdP says the attacker",
    );
    // (b) typed: somebody else; the IdP vouches for the invited person (verified)
    let refused = login_with(
        &built,
        "attacker@vezha.test",
        &TokenSpec::verified(NEW_PERSON),
    )
    .await;
    assert_invalid_credentials(
        &refused,
        "typed the attacker, the IdP says the invited person",
    );
    assert_eq!(
        table_counts(&built).await,
        tables,
        "no row of the three tables moved"
    );
    assert_eq!(
        invitations_of(&built, NEW_PERSON).await,
        "1",
        "still pending"
    );
    assert_eq!(users_named(&built, NEW_PERSON).await, "0");
    assert_eq!(users_named(&built, "attacker@vezha.test").await, "0");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_members m JOIN app_users u ON u.id = m.user_id \
             WHERE lower(u.email) IN ('new.person@vezha.test', 'attacker@vezha.test')"
        )
        .await,
        "0"
    );

    // (c) a stored user: the mismatch does not write the admin flag of the token's identity
    let outsider = "outsider@vezha.test";
    assert_eq!(outsider_flag(&built).await, "false");
    let refused = login_with(
        &built,
        "someone.else@vezha.test",
        &TokenSpec::user(outsider).admin(),
    )
    .await;
    assert_invalid_credentials(&refused, "a stored user's identity with an admin claim");
    assert_eq!(
        outsider_flag(&built).await,
        "false",
        "the claim was not synced"
    );
    assert_eq!(table_counts(&built).await, tables);

    // the control: the matching login (typed in another case, with blanks) accepts the invitation
    let accepted = login_with(
        &built,
        " New.Person@Vezha.Test ",
        &TokenSpec::verified(NEW_PERSON),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
    assert_eq!(invitations_of(&built, NEW_PERSON).await, "0", "consumed");
    assert_eq!(users_named(&built, NEW_PERSON).await, "1");
    assert_eq!(
        scalar(
            &built,
            "SELECT m.role FROM cluster_members m JOIN app_users u ON u.id = m.user_id \
             WHERE u.email = 'new.person@vezha.test'"
        )
        .await,
        "Admin"
    );
}

/// The comparison needs no database: with the database gone (every connection cut) a mismatched
/// login is still the plain 401 `0x00010019` (it is decided before the user is synced; a sync
/// before the comparison would be a server error here), while the MATCHING login cannot sync its
/// user: it answers a server error and hands out no token and no cookie (the error branch of the
/// sync inside the login). Once the database is back the same matching login signs in.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mismatched_login_is_refused_without_the_database_and_a_failed_sync_issues_nothing() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let (built, faults) = build_database_app_behind_faults(&SUITE, Env::Plain, &dirs).await;
    let outsider = "outsider@vezha.test";
    faults.cut();

    let refused = login_with(
        &built,
        "attacker@vezha.test",
        &TokenSpec::verified(outsider),
    )
    .await;
    assert_invalid_credentials(&refused, "a mismatch with no database");

    let failed = login_with(&built, outsider, &TokenSpec::user(outsider)).await;
    assert!(
        failed.status.is_server_error(),
        "the sync cannot run: {} {}",
        failed.status,
        failed.text()
    );
    assert!(failed.header_all("set-cookie").is_empty());
    assert!(
        !failed.text().contains("accessToken") && !failed.text().contains("access_token"),
        "no token: {}",
        failed.text()
    );

    faults.restore();
    let accepted = login_with(&built, outsider, &TokenSpec::user(outsider)).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
}

// ---------------------------------------------------------------------------------------------
// (4) the CSRF guard: the exact cookie `auth_token`, `/api` on a segment boundary
// ---------------------------------------------------------------------------------------------

fn cookie_headers(raw: Option<&[u8]>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(raw) = raw {
        headers.insert(
            header::COOKIE,
            HeaderValue::from_bytes(raw).expect("a header value"),
        );
    }
    headers
}

/// `extract_cookie_token` (the cookie reader of the CSRF guard and of the bearer extraction):
/// the exact name, from the parsed `name=value` pairs, a non-empty value, the first match.
#[test]
fn the_cookie_reader_matches_the_exact_name_of_a_pair() {
    let read = |raw: Option<&str>, name: &str| {
        crate::extract_cookie_token(&cookie_headers(raw.map(str::as_bytes)), name)
            .map(str::to_string)
    };
    // the exact name, alone and among others, with blanks around the pairs
    assert_eq!(
        read(Some("auth_token=abc"), "auth_token").as_deref(),
        Some("abc")
    );
    assert_eq!(
        read(Some("a=1; auth_token=abc; b=2"), "auth_token").as_deref(),
        Some("abc")
    );
    assert_eq!(
        read(Some("a=1;auth_token=abc;b=2"), "auth_token").as_deref(),
        Some("abc")
    );
    assert_eq!(
        read(Some("  auth_token=abc  "), "auth_token").as_deref(),
        Some("abc")
    );
    // another cookie whose name ENDS with it, or STARTS with it, or that carries it in its value
    assert_eq!(read(Some("xauth_token=abc"), "auth_token"), None);
    assert_eq!(read(Some("auth_token2=abc"), "auth_token"), None);
    assert_eq!(read(Some("my-auth_token=abc"), "auth_token"), None);
    assert_eq!(read(Some("foo=auth_token=abc"), "auth_token"), None);
    assert_eq!(read(Some("foo=1; xauth_token=abc"), "auth_token"), None);
    assert_eq!(
        read(Some("Auth_Token=abc"), "auth_token"),
        None,
        "names are case-sensitive"
    );
    // no value, no `=`, no header, a header that is not text
    assert_eq!(read(Some("auth_token="), "auth_token"), None);
    assert_eq!(read(Some("auth_token=; b=2"), "auth_token"), None);
    assert_eq!(read(Some("auth_token"), "auth_token"), None);
    assert_eq!(read(Some("auth_token = abc"), "auth_token"), None);
    assert_eq!(read(Some(""), "auth_token"), None);
    assert_eq!(read(None, "auth_token"), None);
    assert_eq!(
        crate::extract_cookie_token(&cookie_headers(Some(&[0xff, 0xfe])), "auth_token"),
        None
    );
    // the first non-empty match wins; an empty one before it is skipped; `=` stays in the value
    assert_eq!(
        read(Some("auth_token=a; auth_token=b"), "auth_token").as_deref(),
        Some("a")
    );
    assert_eq!(
        read(Some("auth_token=; auth_token=b"), "auth_token").as_deref(),
        Some("b")
    );
    assert_eq!(
        read(Some("auth_token=a=b=="), "auth_token").as_deref(),
        Some("a=b==")
    );
    // the same reader serves the other name of the guard
    assert_eq!(
        read(Some("csrf_token=c; auth_token=a"), "csrf_token").as_deref(),
        Some("c")
    );
    assert_eq!(read(Some("xcsrf_token=c"), "csrf_token"), None);
}

/// `extract_bearer_token`: the header wins over the cookie; a header that is not `Bearer` falls
/// back to the cookie; the exact cookie name only.
#[test]
fn the_bearer_extraction_takes_the_header_first_then_the_exact_cookie() {
    let mut headers = cookie_headers(Some(b"auth_token=from-cookie"));
    assert_eq!(crate::extract_bearer_token(&headers), Some("from-cookie"));
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer from-header"),
    );
    assert_eq!(crate::extract_bearer_token(&headers), Some("from-header"));
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
    assert_eq!(crate::extract_bearer_token(&headers), Some("from-cookie"));
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("bearer lower"),
    );
    assert_eq!(crate::extract_bearer_token(&headers), Some("from-cookie"));
    let other = cookie_headers(Some(b"xauth_token=nope"));
    assert_eq!(crate::extract_bearer_token(&other), None);
}

/// What the guard did to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guard {
    /// 403 `0x00010027`, the route never ran.
    Refused,
    /// The request went on to the route / the fallback.
    Passed,
}

async fn guard(built: &Built, request: TestRequest) -> Guard {
    let response = built.app.fetch(fresh(request)).await;
    if response.status == StatusCode::FORBIDDEN && code(&response) == "0x00010027" {
        assert_eq!(
            response.json()["error"],
            "missing or invalid X-CSRF-Token header"
        );
        Guard::Refused
    } else {
        Guard::Passed
    }
}

/// The guard acts on the cookie named exactly `auth_token` (a non-empty value) found among the
/// parsed pairs, and not on a cookie that merely contains the text.
#[tokio::test]
async fn the_csrf_guard_acts_on_the_exact_auth_cookie_only() {
    assert_clean_environment();
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
    let vehicle = || TestRequest::new("POST", "/api/does-not-exist");

    // the guard acts: the exact cookie, alone and among others, in any position
    for raw in [
        "auth_token=t",
        "a=1; auth_token=t",
        "auth_token=t; a=1",
        "a=1; auth_token=t; b=2",
        "xauth_token=x; auth_token=t",
        "auth_token=; auth_token=t",
    ] {
        assert_eq!(
            guard(&built, vehicle().header("cookie", raw)).await,
            Guard::Refused,
            "{raw}"
        );
    }
    // it does not: no such cookie, another name that contains it, no value, or no cookie
    for raw in [
        "xauth_token=t",
        "auth_token2=t",
        "my.auth_token=t",
        "foo=auth_token=t",
        "auth_token=",
        "auth_token",
        "Auth_Token=t",
        "csrf_token=c",
        "",
    ] {
        assert_eq!(
            guard(&built, vehicle().header("cookie", raw)).await,
            Guard::Passed,
            "{raw:?} is not the auth cookie"
        );
    }
    assert_eq!(guard(&built, vehicle()).await, Guard::Passed, "no cookie");

    // a bearer header is an API consumer, whatever the cookie says
    assert_eq!(
        guard(&built, vehicle().cookie("auth_token", "t").bearer("b")).await,
        Guard::Passed
    );
}

/// With the cookie in play the synchroniser must match: both halves, equal, non-empty. A cookie
/// of another name does not count as the synchroniser either.
#[tokio::test]
async fn the_csrf_guard_wants_both_halves_of_the_synchroniser_equal() {
    assert_clean_environment();
    let built = build_unconnected_app(Env::Plain, &TestDirs::create()).await;
    let vehicle = || TestRequest::new("POST", "/api/does-not-exist").cookie("auth_token", "t");
    assert_eq!(guard(&built, vehicle().csrf("c1")).await, Guard::Passed);
    assert_eq!(
        guard(
            &built,
            vehicle()
                .cookie("csrf_token", "c1")
                .header("x-csrf-token", "c2")
        )
        .await,
        Guard::Refused,
        "different values"
    );
    assert_eq!(
        guard(
            &built,
            vehicle()
                .cookie("csrf_token", "c1")
                .header("x-csrf-token", "c")
        )
        .await,
        Guard::Refused,
        "a prefix of the cookie"
    );
    assert_eq!(
        guard(
            &built,
            vehicle()
                .cookie("csrf_token", "c")
                .header("x-csrf-token", "c1")
        )
        .await,
        Guard::Refused,
        "the cookie is a prefix of the header"
    );
    assert_eq!(
        guard(&built, vehicle().header("x-csrf-token", "c1")).await,
        Guard::Refused,
        "no cookie half"
    );
    assert_eq!(
        guard(&built, vehicle().cookie("csrf_token", "c1")).await,
        Guard::Refused,
        "no header half"
    );
    assert_eq!(
        guard(
            &built,
            vehicle()
                .cookie("csrf_token", "")
                .header("x-csrf-token", "")
        )
        .await,
        Guard::Refused,
        "both empty"
    );
    assert_eq!(
        guard(
            &built,
            vehicle()
                .cookie("xcsrf_token", "c1")
                .header("x-csrf-token", "c1")
        )
        .await,
        Guard::Refused,
        "a cookie of another name is not the synchroniser"
    );
}

/// `/api` is guarded on a segment boundary: the root, with a slash and below it are guarded; a
/// path that only starts with the letters (`/apiary`, `/api-docs`, `/apix`) is a page of the
/// SPA and is not (the SPA answers it 405 for these methods); a path that is not under `/api`
/// at all (`/API/x`, `/x/api/y`) is not either. The unsafe methods are guarded, the safe ones
/// never.
#[tokio::test]
async fn the_csrf_guard_covers_api_on_a_segment_boundary() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let built = build_unconnected_app(Env::SpaFiles, &dirs).await;
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        for path in ["/api", "/api/", "/api/x", "/api/x/y", "/api/auth/logins"] {
            assert_eq!(
                guard(
                    &built,
                    TestRequest::new(method, path).cookie("auth_token", "t")
                )
                .await,
                Guard::Refused,
                "{method} {path}"
            );
        }
        for path in [
            "/apiary",
            "/api-docs",
            "/apix/y",
            "/API/x",
            "/x/api/y",
            "/some-page",
            "/",
        ] {
            assert_eq!(
                guard(
                    &built,
                    TestRequest::new(method, path).cookie("auth_token", "t")
                )
                .await,
                Guard::Passed,
                "{method} {path} is outside /api"
            );
        }
    }
    for method in ["GET", "HEAD", "OPTIONS"] {
        assert_eq!(
            guard(
                &built,
                TestRequest::new(method, "/api/x").cookie("auth_token", "t")
            )
            .await,
            Guard::Passed,
            "{method} is a safe method"
        );
    }
    // the exempt routes (no cookie is in play yet) stay exempt
    for path in ["/api/auth/login", "/api/auth/refresh", "/api/auth/logout"] {
        assert_eq!(
            guard(
                &built,
                TestRequest::new("POST", path).cookie("auth_token", "t")
            )
            .await,
            Guard::Passed,
            "{path}"
        );
    }
}
