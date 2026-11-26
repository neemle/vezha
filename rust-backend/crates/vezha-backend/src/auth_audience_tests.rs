//! VEZHA-55, BERSERK stage 2: `OIDC_AUDIENCE` through the router, and the logs of the new
//! settings (the debt of the dev report).
//!
//! `auth_tests.rs` proves the verifier (`verify_admin_role`) against the audience matrix; this file
//! proves what the ROUTES do with the verdict: a platform-admin route is open to a token for a
//! configured audience (by `aud`, or by `azp` alone), closed to a token for another client of the
//! realm, never demotes an administrator that is stored, and never stops a request from
//! authenticating (the userinfo endpoint decides that).

use super::http_harness::TestApp;
use super::oidc_stub::*;
use crate::auth_db_outage_tests::capture_warnings;
use crate::{build_oidc_config_from, reject_if_blocked_or_deleted};
use axum::http::StatusCode;
use uuid::Uuid;

const ADMIN_ROUTE: &str = "/api/platform-admin/servers/disk-usage";
/// An authenticated route that answers from memory without a business database (this suite runs
/// in memory): `/api/clusters` answers the pool's 503 there since VEZHA-33 D2 and
/// `/api/alert-rules` since VEZHA-33 D1, `/api/auth/me` in both worlds.
const MEMORY_USER_ROUTE: &str = "/api/auth/me";
const ERR_NOT_ADMIN: &str = "0x00080038";

async fn app_with_audience(audience: &str) -> TestApp {
    TestApp::builder()
        .config_value("OIDC_AUDIENCE", audience)
        .build()
        .await
}

fn admin(email: &str) -> TokenSpec {
    TokenSpec::user(email).admin()
}

/// With `OIDC_AUDIENCE` set, the admin route opens for a matching `aud` (string or list) and for a
/// matching `azp` alone, and stays shut (403, not elevated) for a token that carries another
/// audience, none, or a list without it; `/api/auth/me` says the same.
#[tokio::test]
async fn the_admin_route_follows_the_configured_audience() {
    let app = app_with_audience("vezha-backend, account2").await;
    let cases: Vec<(&str, TokenSpec, bool)> = vec![
        (
            "aud string",
            admin("a1@vezha.test").aud(serde_json::json!("vezha-backend")),
            true,
        ),
        (
            "aud list",
            admin("a2@vezha.test").aud(serde_json::json!(["x", "account2"])),
            true,
        ),
        (
            "azp only",
            admin("a3@vezha.test")
                .aud(serde_json::json!("account"))
                .azp(serde_json::json!("vezha-backend")),
            true,
        ),
        (
            "another client's token",
            admin("a4@vezha.test")
                .aud(serde_json::json!("someone-else"))
                .azp(serde_json::json!("other-client")),
            false,
        ),
        (
            "no aud, no azp",
            admin("a5@vezha.test")
                .aud(serde_json::Value::Null)
                .azp(serde_json::Value::Null),
            false,
        ),
        (
            "aud list without a match",
            admin("a6@vezha.test")
                .aud(serde_json::json!(["a", 7, null]))
                .azp(serde_json::Value::Null),
            false,
        ),
    ];
    for (label, spec, elevated) in cases {
        let token = app.stub.mint(&spec);
        let (status, body) = app.request("GET", ADMIN_ROUTE, Some(&token)).await;
        if elevated {
            assert_eq!(status, StatusCode::OK, "{label}: {body}");
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {body}");
            assert_eq!(body["code"].as_str(), Some(ERR_NOT_ADMIN), "{label}");
        }
        let (status, me) = app.request("GET", "/api/auth/me", Some(&token)).await;
        assert_eq!(status, StatusCode::OK, "{label}: still authenticated");
        assert_eq!(me["isPlatformAdmin"], elevated, "{label}");
        // it never decides authentication: an ordinary route answers
        let (status, _) = app.request("GET", MEMORY_USER_ROUTE, Some(&token)).await;
        assert_eq!(status, StatusCode::OK, "{label}: an ordinary route");
    }
}

/// A token for another client of the realm is `NoClaim`: not elevated for that request, and NOT a
/// demotion: the stored administrator is an administrator again with the next token for the
/// configured audience.
#[tokio::test]
async fn a_token_of_another_client_never_demotes_a_stored_administrator() {
    let app = app_with_audience("vezha-backend").await;
    let right = app
        .stub
        .mint(&admin("root@vezha.test").aud(serde_json::json!("vezha-backend")));
    let wrong = app.stub.mint(
        &admin("root@vezha.test")
            .aud(serde_json::json!("someone-else"))
            .azp(serde_json::json!("other-client")),
    );
    let (status, me) = app.request("GET", "/api/auth/me", Some(&right)).await;
    assert_eq!(
        (status, &me["isPlatformAdmin"]),
        (StatusCode::OK, &serde_json::json!(true))
    );
    for _ in 0..2 {
        let (status, me) = app.request("GET", "/api/auth/me", Some(&wrong)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            me["isPlatformAdmin"], false,
            "not elevated for this request"
        );
        let response = app.request("GET", ADMIN_ROUTE, Some(&wrong)).await;
        assert_eq!(response.0, StatusCode::FORBIDDEN, "{}", response.1);
    }
    // NOTHING was written: the stored flag is still an administrator's right after the wrong
    // tokens (before any right token could write it again)
    {
        let store = app.state.store.read().await;
        let id = store.users_by_email["root@vezha.test"];
        assert!(
            store.users[&id].is_admin,
            "a token of another client demoted the stored administrator"
        );
    }
    // and the right token is an administrator again
    let (status, me) = app.request("GET", "/api/auth/me", Some(&right)).await;
    assert_eq!(
        (status, &me["isPlatformAdmin"]),
        (StatusCode::OK, &serde_json::json!(true))
    );
}

/// Unset: the admin role is verified as before, whatever the token's audience, and ONE startup
/// warn says so; set: no such warn.
#[tokio::test]
async fn the_startup_warns_once_that_the_audience_is_not_checked_and_only_then() {
    let stub = OidcStub::start().await;
    let (log, _guard) = capture_warnings();
    let _config = build_oidc_config_from(stub.settings(&[])).expect("config");
    let logged = log.text();
    assert_eq!(
        logged.matches("OIDC_AUDIENCE is not set").count(),
        1,
        "{logged}"
    );
    assert!(logged.contains("NOT checked"), "{logged}");

    let (log, _guard) = capture_warnings();
    let _config = build_oidc_config_from(stub.settings(&[("OIDC_AUDIENCE", "vezha-backend")]))
        .expect("config");
    assert!(
        !log.text().contains("OIDC_AUDIENCE"),
        "a configured audience warns about nothing: {}",
        log.text()
    );
    // blanks only is "unset"
    let (log, _guard) = capture_warnings();
    let config =
        build_oidc_config_from(stub.settings(&[("OIDC_AUDIENCE", " , ,")])).expect("config");
    assert!(config.audiences.is_empty());
    assert!(
        log.text().contains("OIDC_AUDIENCE is not set"),
        "{}",
        log.text()
    );
}

/// An unparsable `OIDC_JWKS_TTL_SECONDS` is the default, and is said once; a number is not said
/// at all.
#[tokio::test]
async fn an_unparsable_jwks_lifetime_is_the_default_and_is_logged() {
    let stub = OidcStub::start().await;
    for raw in ["abc", "", "1.5", "-5", "3600s"] {
        let (log, _guard) = capture_warnings();
        let config = build_oidc_config_from(stub.settings(&[("OIDC_JWKS_TTL_SECONDS", raw)]))
            .expect("config");
        if raw.is_empty() {
            // an empty variable is "not set": the default, nothing to say
            assert_eq!(config.jwks_ttl, std::time::Duration::from_secs(300));
            assert!(
                !log.text().contains("OIDC_JWKS_TTL_SECONDS"),
                "{}",
                log.text()
            );
            continue;
        }
        assert_eq!(
            config.jwks_ttl,
            std::time::Duration::from_secs(300),
            "{raw:?}"
        );
        assert_eq!(
            log.text()
                .matches("OIDC_JWKS_TTL_SECONDS is not a whole number")
                .count(),
            1,
            "{raw:?}: {}",
            log.text()
        );
    }
    let (log, _guard) = capture_warnings();
    let config =
        build_oidc_config_from(stub.settings(&[("OIDC_JWKS_TTL_SECONDS", "120")])).expect("config");
    assert_eq!(config.jwks_ttl, std::time::Duration::from_secs(120));
    assert!(
        !log.text().contains("OIDC_JWKS_TTL_SECONDS"),
        "{}",
        log.text()
    );
}

/// The in-memory standing check that cannot answer says so in the log (the user id, no more) and
/// refuses with the fixed 503.
#[tokio::test]
async fn the_in_memory_standing_that_cannot_answer_is_logged_and_refused() {
    let app = TestApp::in_memory().await;
    let unknown = Uuid::new_v4();
    let (log, _guard) = capture_warnings();
    let err = reject_if_blocked_or_deleted(&app.state, &unknown)
        .await
        .expect_err("fails closed");
    assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    let logged = log.text();
    assert!(
        logged.contains("the in-memory store holds no such user"),
        "{logged}"
    );
    assert!(logged.contains(&unknown.to_string()), "{logged}");
}
