//! What the adapter LOGS (VEZHA-36 O3): the name of a failed call, the status, a transport error without its URL, and never a
//! token, a secret or the body of an answer; and the rate limit of the warning of a token that could not be verified. The
//! subscriber is installed process-wide (`common::global_logs`): every test of this binary writes into one capture, so each
//! assertion is on what is unique to its test, and the secrets of ALL the tests must be absent from the whole capture.

mod common;

use std::time::Duration;

use common::{
    ADMIN_PASSWORD, CLIENT_SECRET, PRIMARY, PRIMARY_KID, Reply, SERVICE_SECRET, Server, claims,
    global_logs, identity, identity_clocked, identity_with, mint, settings,
};
use serde_json::json;
use vezha_application::{
    AdminToken, IdentityAdmin, IdentityUserId, NewIdentityUser, TokenGrant, TokenVerifier,
};

const ADMIN_BEARER: &str = "logs-admin-bearer-9f3a";
const USER_PASSWORD: &str = "logs-pw-Secret-77";
const ECHO: &str = "ECHO-of-the-password-logs-pw-Secret-77-and-client_secret-hint";

fn a() -> AdminToken {
    AdminToken {
        token: ADMIN_BEARER.to_string(),
        expires_in: None,
    }
}

fn uid() -> IdentityUserId {
    IdentityUserId("u-logs".to_string())
}

async fn call_everything(idp: &vezha_adapter_keycloak::KeycloakIdentity) {
    let _ = idp.admin_token().await;
    let _ = idp
        .create_user(
            &a(),
            &NewIdentityUser {
                email: "logs@b.test".to_string(),
                password: USER_PASSWORD.to_string(),
                name: "L L".to_string(),
            },
        )
        .await;
    let _ = idp.set_user_enabled(&a(), &uid(), false).await;
    let _ = idp.delete_user(&a(), &uid()).await;
    let _ = idp.set_platform_admin_role(&a(), &uid(), true).await;
    let _ = idp.user_exists(&a(), &uid()).await;
    let _ = idp.user_account(&a(), &uid()).await;
    for grant in [
        TokenGrant::Password {
            username: "logs@b.test".to_string(),
            password: USER_PASSWORD.to_string(),
            scope: "openid".to_string(),
        },
        TokenGrant::AuthorizationCode {
            code: "logs-the-code-31".to_string(),
            code_verifier: "logs-verifier-32".to_string(),
            redirect_uri: "https://app.test/cb".to_string(),
        },
        TokenGrant::RefreshToken {
            refresh_token: "logs-refresh-33".to_string(),
        },
    ] {
        let _ = idp.exchange_token(&grant).await;
    }
    let _ = idp.userinfo("logs.user.access.token").await;
    let _ = idp.verify_admin_role("logs.some.jwt").await;
}

/// The secrets and tokens that are in play, and the text a server echoes back in a refused answer: none of it may reach a log line.
#[tokio::test]
async fn no_secret_token_or_body_reaches_a_log_line() {
    let logs = global_logs();
    for reply in [
        Reply::text(500, ECHO),
        Reply::text(200, ECHO),
        Reply::Drop,
        Reply::Truncated {
            status: 200,
            claimed: 100,
            sent: ECHO.as_bytes().to_vec(),
        },
        Reply::Raw(ECHO.as_bytes().to_vec()),
        Reply::json(200, &json!({"error": ECHO})),
        Reply::redirect(302, "http://127.0.0.1:9/ECHO-redirect"),
    ] {
        let server = Server::start(move |_| reply.clone()).await;
        let mut s = settings(&server);
        s.client_secret = Some(CLIENT_SECRET.to_string());
        call_everything(&identity_with(s)).await;
    }
    let text = logs.text();
    assert!(
        text.contains("Keycloak admin token request failed"),
        "the failure of a call is named: {text}"
    );
    assert!(text.contains("status=500"), "and its status: {text}");
    assert!(
        text.contains("failed to parse OIDC token response"),
        "{text}"
    );
    for secret in [
        ADMIN_BEARER,
        CLIENT_SECRET,
        SERVICE_SECRET,
        ADMIN_PASSWORD,
        USER_PASSWORD,
        "logs-the-code-31",
        "logs-verifier-32",
        "logs-refresh-33",
        "logs.user.access.token",
        "logs.some.jwt",
        "ECHO-of-the-password",
        "client_secret-hint",
        "ECHO-redirect",
        "logs@b.test",
    ] {
        assert!(
            !text.contains(secret),
            "{secret:?} reached a log line:\n{text}"
        );
    }
}

/// A transport error would print the URL of the request (`reqwest` does): the URL can carry credentials (`http://user:pw@host`).
#[tokio::test]
async fn a_transport_error_names_no_url() {
    let logs = global_logs();
    let mut s = common::settings(&Server::start(|_| Reply::Drop).await);
    s.issuer_url = "http://logs-user:logs-url-pw-55@127.0.0.1:1/realms/vezha".to_string();
    let idp = identity_with(s);
    let _ = idp.admin_token().await;
    let _ = idp.userinfo("t").await;
    let _ = idp
        .verify_admin_role(&mint(
            &PRIMARY,
            PRIMARY_KID,
            &claims("x", &["platform-admin"]),
        ))
        .await;
    let text = logs.text();
    assert!(
        text.contains("failed to obtain Keycloak admin token"),
        "{text}"
    );
    assert!(!text.contains("logs-url-pw-55"), "{text}");
    assert!(!text.contains("logs-user"), "{text}");
    // `reqwest::Error` prints the URL of the request (the path of the endpoint included) unless it is told not to: the lines of
    // the failed calls say what failed, not where
    let transport: Vec<String> = logs
        .lines()
        .into_iter()
        .filter(|l| {
            l.contains("failed to obtain Keycloak admin token")
                || l.contains("failed to call OIDC userinfo endpoint")
        })
        .collect();
    assert!(transport.len() >= 2, "{text}");
    for line in transport {
        assert!(
            !line.contains("/realms/") && !line.contains("openid-connect"),
            "a transport error line names the URL: {line}"
        );
    }
}

#[tokio::test]
async fn a_token_that_cannot_be_verified_warns_once_a_minute_and_not_per_request() {
    let logs = global_logs();
    let server = Server::start(|_| Reply::status(503)).await;
    let marker = format!("127.0.0.1:{}", server.addr.port());
    let (idp, clock) = identity_clocked(settings(&server));
    let token = mint(
        &PRIMARY,
        PRIMARY_KID,
        &claims(&common::issuer_of(&server), &["platform-admin"]),
    );
    let ours = |logs: &common::LogCapture| {
        logs.lines()
            .into_iter()
            .filter(|l| l.contains("could not verify the admin role") && l.contains(&marker))
            .collect::<Vec<_>>()
    };
    for _ in 0..5 {
        assert_eq!(
            idp.verify_admin_role(&token).await,
            vezha_application::AdminVerdict::Unknown
        );
    }
    let first = ours(&logs);
    assert_eq!(
        first.len(),
        1,
        "five unverifiable tokens, one warning: {first:?}"
    );
    assert!(
        first[0].contains("similar_warnings_held_back=0"),
        "{first:?}"
    );
    assert!(first[0].contains("WARN"), "{first:?}");
    assert!(!first[0].contains(&token), "the token is never logged");
    assert!(
        first[0].contains("JWKS HTTP 503"),
        "the cause is: {first:?}"
    );
    assert_eq!(
        idp.jwks_fetches(),
        1,
        "the failure is cached: one fetch for five tokens"
    );

    // the gate counts wall time (the warning window is not the cache clock): move on a minute for real is too slow, so only
    // check what the second window says once it opens: the held back lines are counted into it
    clock.advance(Duration::from_secs(11));
    assert_eq!(
        idp.verify_admin_role(&token).await,
        vezha_application::AdminVerdict::Unknown
    );
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "after the backoff the key set is asked again"
    );
    assert_eq!(
        ours(&logs).len(),
        1,
        "still inside the warning's own window: held back"
    );
}

#[tokio::test]
async fn the_adapter_logs_nothing_on_success() {
    let logs = global_logs();
    let server = Server::start(|_| {
        Reply::ok_json(&json!({"access_token": "logs-ok-token-61", "expires_in": 20, "sub": "s"}))
    })
    .await;
    let marker = format!("127.0.0.1:{}", server.addr.port());
    let idp = identity(&server);
    let _ = idp.admin_token().await.unwrap();
    let _ = idp.userinfo("logs-ok-user-62").await.unwrap();
    let text = logs.text();
    for needle in ["logs-ok-token-61", "logs-ok-user-62", marker.as_str()] {
        let hits: Vec<String> = text
            .lines()
            .filter(|l| l.contains(needle))
            .map(str::to_string)
            .collect();
        assert!(hits.is_empty(), "{needle:?} is in a log line: {hits:?}");
    }
}
