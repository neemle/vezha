//! VEZHA-36 O3 QA: planted secrets against EVERY `tracing` event of the process at TRACE (the dev's `logs.rs` captures the adapter's own
//! target only; a dependency (hyper, hyper-util, tokio, the HTTP client's connector) logs at DEBUG / TRACE what a production filter
//! drops, but an operator who sets `RUST_LOG=trace` must not find a credential in it either).
//!
//! The secrets are planted everywhere a call carries one: the client secret, the service-account secret, the admin password, the
//! user's password, the code and the refresh token of the token endpoint, the admin bearer token, the access token of userinfo, a
//! token in a `Location` header and in a query string of the key-set URL, and the credentials of a URL (`user:password@host`).
//! Each of seven hostile servers (an echo of the whole request in the answer, a drop, junk, a redirect, a refusal, a truncated body,
//! a key set that is not one) is called with every operation of both ports. No line may hold any secret.
//!
//! `log`-crate records (`reqwest` writes `log::debug!("starting new connection: {dst:?}")` and, only with `connection_verbose`, the
//! bytes of a connection) are not `tracing` events and are not captured here: the first holds the destination URI (the credentials
//! of a URL are moved into a header by reqwest before the connector sees it), the second is off unless the builder turns it on, which
//! the adapter never does (`tests/qa_o3_trace.rs` records the targets seen so the report can name them).

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use common::{Reply, Server};
use serde_json::json;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use vezha_adapter_keycloak::{KeycloakConfig, KeycloakIdentity, KeycloakSettings};
use vezha_application::{
    AdminToken, IdentityAdmin, IdentityUserId, NewIdentityUser, TokenGrant, TokenVerifier,
};

#[derive(Clone, Default)]
struct Everything {
    lines: Arc<Mutex<Vec<(String, String)>>>,
}

struct Fields(String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={:?}", field.name(), value));
    }
}

impl Subscriber for Everything {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let mut fields = Fields(String::new());
        attrs.record(&mut fields);
        self.lines.lock().unwrap().push((
            attrs.metadata().target().to_string(),
            format!("span {}{}", attrs.metadata().name(), fields.0),
        ));
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.lines.lock().unwrap().push((
            event.metadata().target().to_string(),
            format!("{} {}", event.metadata().level(), fields.0),
        ));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

const CLIENT_SECRET: &str = "QA-CLIENT-SECRET-7f3a91";
const SERVICE_SECRET: &str = "QA-SERVICE-SECRET-9c1d42";
const ADMIN_PASSWORD: &str = "QA-ADMIN-PASSWORD-5b2e07";
const USER_PASSWORD: &str = "QA-USER-PASSWORD-8d4f63";
const ADMIN_BEARER: &str = "QA-ADMIN-BEARER-1a6c55";
const USER_TOKEN: &str = "QA-USER-ACCESS-TOKEN-3e9b18";
const REFRESH: &str = "QA-REFRESH-TOKEN-6a7b29";
const CODE: &str = "QA-AUTH-CODE-2c8d71";
const VERIFIER: &str = "QA-PKCE-VERIFIER-4e1f30";
const URL_PASSWORD: &str = "QA-URL-PASSWORD-0a9b84";
const QUERY_SECRET: &str = "QA-QUERY-SECRET-7d2e16";
const LOCATION_SECRET: &str = "QA-LOCATION-SECRET-5f3c92";
const ECHO: &str = "QA-ECHOED-BODY-SECRET-8a4d07";

const ALL: [&str; 13] = [
    CLIENT_SECRET,
    SERVICE_SECRET,
    ADMIN_PASSWORD,
    USER_PASSWORD,
    ADMIN_BEARER,
    USER_TOKEN,
    REFRESH,
    CODE,
    VERIFIER,
    URL_PASSWORD,
    QUERY_SECRET,
    LOCATION_SECRET,
    ECHO,
];

async fn every_call(origin: &str) {
    // credentials in the URLs and a token in the key-set query: all of it configuration an operator might have written
    let host = origin.trim_start_matches("http://");
    let mut settings = KeycloakSettings::new(
        format!("http://qa-url-user:{URL_PASSWORD}@{host}/realms/vezha"),
        "vezha-api",
    );
    settings.client_secret = Some(CLIENT_SECRET.to_string());
    settings.service_client_id = Some("vezha-service".to_string());
    settings.service_client_secret = Some(SERVICE_SECRET.to_string());
    settings.admin_password = ADMIN_PASSWORD.to_string();
    settings.jwks_url = Some(format!(
        "http://qa-url-user:{URL_PASSWORD}@{host}/realms/vezha/protocol/openid-connect/certs?token={QUERY_SECRET}"
    ));
    settings.http_timeout = std::time::Duration::from_secs(3);
    let idp =
        KeycloakIdentity::new(KeycloakConfig::from_settings(settings.clone()).unwrap()).unwrap();
    let admin = AdminToken {
        token: ADMIN_BEARER.to_string(),
        expires_in: None,
    };
    let user = IdentityUserId("qa-user-1".to_string());
    let _ = idp.admin_token().await;
    let _ = idp
        .create_user(
            &admin,
            &NewIdentityUser {
                email: "qa@example.test".into(),
                name: "Q A".into(),
                password: USER_PASSWORD.into(),
            },
        )
        .await;
    let _ = idp.set_user_enabled(&admin, &user, false).await;
    let _ = idp.delete_user(&admin, &user).await;
    let _ = idp.set_platform_admin_role(&admin, &user, true).await;
    let _ = idp.user_exists(&admin, &user).await;
    let _ = idp.user_account(&admin, &user).await;
    for grant in [
        TokenGrant::Password {
            username: "qa@example.test".into(),
            password: USER_PASSWORD.into(),
            scope: "openid".into(),
        },
        TokenGrant::AuthorizationCode {
            code: CODE.into(),
            code_verifier: VERIFIER.into(),
            redirect_uri: "http://localhost/cb".into(),
        },
        TokenGrant::RefreshToken {
            refresh_token: REFRESH.into(),
        },
    ] {
        let _ = idp.exchange_token(&grant).await;
    }
    let _ = idp.userinfo(USER_TOKEN).await;
    // a token that names a kid: the key set is asked for (with the query token in its URL)
    let token = format!(
        "{}.{}.{}",
        common::b64url(br#"{"alg":"RS256","kid":"qa-kid"}"#),
        common::b64url(json!({"iss": "x", "exp": 1}).to_string().as_bytes()),
        common::b64url(USER_TOKEN.as_bytes())
    );
    let _ = idp.verify_admin_role(&token).await;
}

/// Everything an operator can put in a URL setting: credentials, a token in the query, a fragment.
const URL_WITH_CREDENTIALS: &str = "http://qa-url-user:QA-URL-PASSWORD-0a9b84@kc.internal:8080/realms/vezha?token=QA-QUERY-SECRET-7d2e16#frag";

#[test]
fn the_debug_of_the_settings_the_config_and_the_adapter_shows_no_credentials_of_a_url() {
    let mut settings = KeycloakSettings::new(
        "http://qa-url-user:QA-URL-PASSWORD-0a9b84@kc.internal:8080/realms/vezha",
        "vezha-api",
    );
    settings.client_secret = Some(CLIENT_SECRET.to_string());
    settings.service_client_id = Some("vezha-service".to_string());
    settings.service_client_secret = Some(SERVICE_SECRET.to_string());
    settings.admin_password = ADMIN_PASSWORD.to_string();
    settings.external_issuer_url = Some(URL_WITH_CREDENTIALS.to_string());
    settings.token_url = Some(URL_WITH_CREDENTIALS.to_string());
    settings.userinfo_url = Some(URL_WITH_CREDENTIALS.to_string());
    settings.jwks_url = Some(URL_WITH_CREDENTIALS.to_string());
    let config = KeycloakConfig::from_settings(settings.clone()).unwrap();
    let idp = KeycloakIdentity::new(config.clone()).unwrap();
    for (what, text) in [
        ("the settings", format!("{settings:?}")),
        ("the settings, pretty", format!("{settings:#?}")),
        ("the config", format!("{config:?}")),
        ("the config, pretty", format!("{config:#?}")),
        ("the adapter", format!("{idp:?}")),
    ] {
        for secret in ALL {
            assert!(
                !text.contains(secret),
                "{secret} is in the Debug of {what}: {text}"
            );
        }
        assert!(
            !text.contains("qa-url-user"),
            "the user part of a URL is in the Debug of {what}: {text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_reaches_any_tracing_event_of_any_crate_at_trace() {
    let capture = Everything::default();
    tracing::subscriber::set_global_default(capture.clone())
        .expect("the only global subscriber of this binary");

    let echo_all = |status: u16| {
        move |req: &common::Request| {
            // an answer that echoes the whole request (head, body) and every secret the server could know
            let echoed = format!(
                "{} {} {:?} {} {ECHO} {CLIENT_SECRET} {SERVICE_SECRET} {USER_PASSWORD} {USER_TOKEN}",
                req.method,
                req.target,
                req.headers,
                req.body_text()
            );
            Reply::json(
                status,
                &json!({"error": echoed, "error_description": echoed, "access_token": echoed}),
            )
        }
    };
    let servers: Vec<(&str, Server)> = vec![
        ("500 echoing the request", Server::start(echo_all(500)).await),
        ("200 echoing the request", Server::start(echo_all(200)).await),
        ("401 echoing the request", Server::start(echo_all(401)).await),
        ("a dropped connection", Server::start(|_| Reply::Drop).await),
        ("junk bytes", Server::start(|_| Reply::Raw(format!("\x00\x01 not http {ECHO} {CLIENT_SECRET}").into_bytes())).await),
        (
            "a truncated body",
            Server::start(|_| Reply::Truncated {
                status: 200,
                claimed: 5000,
                sent: format!("{{\"access_token\":\"{ECHO}\",\"x\":\"").into_bytes(),
            })
            .await,
        ),
        (
            "a redirect carrying a token",
            Server::start(|_| Reply::redirect(307, &format!("/elsewhere?access_token={LOCATION_SECRET}"))).await,
        ),
        (
            "a redirect to another host carrying a token",
            Server::start(|_| Reply::redirect(302, &format!("http://localhost:1/x?access_token={LOCATION_SECRET}"))).await,
        ),
        (
            "a key set that is not one",
            Server::start(|_| Reply::ok_json(&json!({"keys": [{"kid": ECHO, "kty": "RSA", "n": ECHO, "e": ECHO}], "echo": ECHO}))).await,
        ),
    ];
    for (name, server) in &servers {
        eprintln!("calling every operation against: {name}");
        every_call(&server.origin()).await;
    }
    // and a provider nobody listens on
    every_call("http://127.0.0.1:9").await;

    let lines = capture.lines.lock().unwrap().clone();
    let mut by_target: BTreeMap<String, usize> = BTreeMap::new();
    for (target, _) in &lines {
        *by_target
            .entry(target.split("::").next().unwrap_or("").to_string())
            .or_default() += 1;
    }
    eprintln!("tracing events by crate: {by_target:?}");
    assert!(
        !lines.is_empty(),
        "the capture saw nothing: the test would pass for the wrong reason"
    );
    for (target, line) in &lines {
        for secret in ALL {
            assert!(
                !line.contains(secret),
                "{secret} is in a line of {target}: {line}"
            );
        }
        assert!(
            !line.contains("qa-url-user"),
            "the user part of a URL is in a line of {target}: {line}"
        );
    }
    // the adapter's own events are there (the test saw the failures it provoked)
    assert!(
        by_target.contains_key("vezha_adapter_keycloak"),
        "no event of the adapter: {by_target:?}"
    );
}
