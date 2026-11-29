//! VEZHA-36 O3: `KeycloakIdentity` against a REAL Keycloak 26.1 (the image the stack runs). Every test is `#[ignore]`d (the plain tier
//! runs no server): run them with `scripts/ci/adapter-keycloak-tests.sh`, or by hand
//!
//! ```text
//! VEZHA_TEST_KEYCLOAK_URL=http://<host>:8080 cargo test -p vezha-adapter-keycloak --test real_keycloak -- --ignored
//! ```
//!
//! against a DISPOSABLE server started with the realm of `tests/fixtures/test-realm.json` (the stack's `vezha-realm.json` plus a
//! short access-token lifespan and a confidential client; the recipe is in `rust-backend/TESTING.md`, `## VEZHA-36 O3`):
//!
//! ```text
//! docker run -d --name <name> --network <net> -v <dir with test-realm.json>:/opt/keycloak/data/import:ro \
//!     -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=test-only-admin-password -e KC_HTTP_ENABLED=true \
//!     -e KC_HOSTNAME_STRICT=false quay.io/keycloak/keycloak:26.1 start-dev --import-realm
//! ```
//!
//! `VEZHA_TEST_KEYCLOAK_ADMIN_USER` / `_PASSWORD` default to the bootstrap admin above. `VEZHA_TEST_EXTERNAL_ISSUER` (as in the
//! backend's real tests) names the issuer the tokens carry when the server runs like the stack, behind a `KC_HOSTNAME` (add
//! `-e KC_HOSTNAME=https://auth.example.test -e KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true -e KC_PROXY_HEADERS=xforwarded` to the recipe
//! and set the variable to `https://auth.example.test/realms/vezha`): the adapter is then configured with it as its external issuer. The first test of the process creates the
//! service-account client `vezha-service` and gives it the realm-management roles the backend's service account has (Keycloak 26.1
//! cannot import a service account at start-up), idempotently. The tests create users with unique addresses and the key-rotation
//! test adds a signing key to the realm: nothing here may run against a deployment.
//!
//! What runs: the contract suites of `vezha-application` through the adapter (the very harness of `contract_model.rs`, which runs
//! them on a model of this server: the answers of the model are checked here), and what only a real server can say: the realm roles
//! in a real token, the audience and issuer rules on real tokens, a real key rotation, a disabled user, an expired admin token, the
//! confidential client's secret, the statuses of the error cases.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use common::{b64url, identity_with, now};
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use uuid::Uuid;
use vezha_adapter_keycloak::{KeycloakIdentity, KeycloakSettings};
use vezha_application::testing::{
    Wait, port_contract_identity_admin, port_contract_token_lifetime, port_contract_token_verifier,
};
use vezha_application::{
    AdminToken, AdminVerdict, IdentityAccount, IdentityAdmin, IdentityErrorKind, IdentityStep,
    IdentityUserId, NewIdentityUser, TokenGrant, TokenVerifier,
};

const NEEDS: &str = "needs VEZHA_TEST_KEYCLOAK_URL (a disposable Keycloak with tests/fixtures/test-realm.json, see rust-backend/TESTING.md)";

const PUBLIC_CLIENT: &str = "vezha-api";
const CONFIDENTIAL_CLIENT: &str = "vezha-confidential";
const CONFIDENTIAL_SECRET: &str = "test-only-confidential-secret";
const SERVICE_CLIENT: &str = "vezha-service";
const SERVICE_SECRET: &str = "test-only-service-secret";
const PASSWORD: &str = "contract-Password-1";

/// How long the whole test binary may run: a call that never answers would otherwise hang the run.
const WHOLE_BINARY_BOUND: Duration = Duration::from_secs(900);

fn base() -> String {
    std::env::var("VEZHA_TEST_KEYCLOAK_URL")
        .expect(NEEDS)
        .trim_end_matches('/')
        .to_string()
}

fn admin_user() -> String {
    std::env::var("VEZHA_TEST_KEYCLOAK_ADMIN_USER").unwrap_or_else(|_| "admin".to_string())
}

fn admin_password() -> String {
    std::env::var("VEZHA_TEST_KEYCLOAK_ADMIN_PASSWORD")
        .unwrap_or_else(|_| "test-only-admin-password".to_string())
}

fn arm_watchdog() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(WHOLE_BINARY_BOUND);
            eprintln!(
                "real_keycloak: still running after {WHOLE_BINARY_BOUND:?}: a call never answers; aborting the run"
            );
            std::process::exit(101);
        });
    });
}

fn fresh_email(tag: &str) -> String {
    format!("{tag}-{}@real.example.test", Uuid::new_v4().simple())
}

fn realm_issuer() -> String {
    format!("{}/realms/vezha", base())
}

/// N3 (VEZHA-36 O3b QA): the issuer the tokens of a server started like the stack carry (`KC_HOSTNAME=https://auth.example.test`
/// puts that host into `iss`, whatever URL the test reached the realm by), as `VEZHA_TEST_EXTERNAL_ISSUER`, the variable the
/// backend's real tests read. Unset: the server's own URL is the issuer (the fixture-realm shape). It is handed to the adapter as
/// its `OIDC_EXTERNAL_ISSUER_URL`, exactly as the stack's deployment sets it.
fn external_issuer() -> Option<String> {
    std::env::var("VEZHA_TEST_EXTERNAL_ISSUER")
        .ok()
        .map(|issuer| issuer.trim().trim_end_matches('/').to_string())
        .filter(|issuer| !issuer.is_empty())
}

/// The `iss` a real token carries on this server.
fn token_issuer() -> String {
    external_issuer().unwrap_or_else(realm_issuer)
}

/// Settings for the backend's own client `vezha-api` and the service account.
fn real_settings() -> KeycloakSettings {
    arm_watchdog();
    let mut s = KeycloakSettings::new(realm_issuer(), PUBLIC_CLIENT);
    s.external_issuer_url = external_issuer();
    s.service_client_id = Some(SERVICE_CLIENT.to_string());
    s.service_client_secret = Some(SERVICE_SECRET.to_string());
    s.http_timeout = Duration::from_secs(15);
    s
}

fn real_identity() -> KeycloakIdentity {
    identity_with(real_settings())
}

static SETUP: OnceCell<()> = OnceCell::const_new();

/// The one-time preparation of the disposable server: the service account of the backend.
async fn setup() {
    arm_watchdog();
    SETUP
        .get_or_init(|| async {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .expect("client");
            // a server that is still starting answers late: wait for the realm
            let deadline = std::time::Instant::now() + Duration::from_secs(240);
            loop {
                let up = http
                    .get(format!(
                        "{}/.well-known/openid-configuration",
                        realm_issuer()
                    ))
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                if up {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the realm `vezha` never came up at {}",
                    base()
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let token: Value = http
                .post(format!(
                    "{}/realms/master/protocol/openid-connect/token",
                    base()
                ))
                .form(&[
                    ("grant_type", "password"),
                    ("client_id", "admin-cli"),
                    ("username", admin_user().as_str()),
                    ("password", admin_password().as_str()),
                ])
                .send()
                .await
                .expect("master token")
                .json()
                .await
                .expect("master token body");
            let bearer = token["access_token"]
                .as_str()
                .expect(
                    "the bootstrap admin can log in (VEZHA_TEST_KEYCLOAK_ADMIN_USER / _PASSWORD)",
                )
                .to_string();
            let admin = format!("{}/admin/realms/vezha", base());
            let get = |path: String| {
                let http = http.clone();
                let bearer = bearer.clone();
                async move {
                    http.get(path)
                        .bearer_auth(bearer)
                        .send()
                        .await
                        .expect("admin GET")
                        .json::<Value>()
                        .await
                        .expect("admin GET body")
                }
            };
            let existing = get(format!("{admin}/clients?clientId={SERVICE_CLIENT}")).await;
            if existing.as_array().is_none_or(Vec::is_empty) {
                let created = http
                    .post(format!("{admin}/clients"))
                    .bearer_auth(&bearer)
                    .json(&json!({
                        "clientId": SERVICE_CLIENT,
                        "enabled": true,
                        "publicClient": false,
                        "secret": SERVICE_SECRET,
                        "standardFlowEnabled": false,
                        "directAccessGrantsEnabled": false,
                        "serviceAccountsEnabled": true,
                        "protocol": "openid-connect",
                    }))
                    .send()
                    .await
                    .expect("create the service client");
                assert!(
                    created.status().is_success() || created.status().as_u16() == 409,
                    "creating the service client: {}",
                    created.status()
                );
            }
            let service = get(format!("{admin}/clients?clientId={SERVICE_CLIENT}")).await;
            let service_uuid = service[0]["id"]
                .as_str()
                .expect("service client id")
                .to_string();
            let account = get(format!(
                "{admin}/clients/{service_uuid}/service-account-user"
            ))
            .await;
            let account_id = account["id"]
                .as_str()
                .expect("service account user")
                .to_string();
            let management = get(format!("{admin}/clients?clientId=realm-management")).await;
            let management_uuid = management[0]["id"]
                .as_str()
                .expect("realm-management")
                .to_string();
            let mut roles = Vec::new();
            for name in [
                "manage-users",
                "view-users",
                "query-users",
                "view-realm",
                "manage-realm",
            ] {
                roles.push(get(format!("{admin}/clients/{management_uuid}/roles/{name}")).await);
            }
            let mapped = http
                .post(format!(
                    "{admin}/users/{account_id}/role-mappings/clients/{management_uuid}"
                ))
                .bearer_auth(&bearer)
                .json(&roles)
                .send()
                .await
                .expect("map the roles");
            assert!(
                mapped.status().is_success(),
                "mapping the realm-management roles: {}",
                mapped.status()
            );
        })
        .await;
}

/// The scenario `wait` for a real clock (see `contract_model.rs`): the contract's own margins are one second and a JWT's `exp` has
/// whole-second resolution, so the first wait stops 2 s early and the second goes 3 s past.
fn real_wait() -> impl Fn(Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    let calls = std::cell::Cell::new(0u32);
    move |by: Duration| {
        calls.set(calls.get() + 1);
        let real = if calls.get() == 1 {
            by.saturating_sub(Duration::from_secs(2))
        } else {
            by + Duration::from_secs(3)
        };
        Box::pin(tokio::time::sleep(real))
    }
}

fn password_grant(email: &str, scope: &str) -> TokenGrant {
    TokenGrant::Password {
        username: email.to_string(),
        password: PASSWORD.to_string(),
        scope: scope.to_string(),
    }
}

async fn new_user(
    idp: &KeycloakIdentity,
    token: &AdminToken,
    email: &str,
    name: &str,
) -> IdentityUserId {
    idp.create_user(
        token,
        &NewIdentityUser {
            email: email.to_string(),
            password: PASSWORD.to_string(),
            name: name.to_string(),
        },
    )
    .await
    .expect("create a user")
}

fn jwt_claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("a JWT");
    let decoded = decode_b64url(payload);
    serde_json::from_slice(&decoded).expect("claims")
}

fn jwt_header(token: &str) -> Value {
    let head = token.split('.').next().expect("a JWT");
    serde_json::from_slice(&decode_b64url(head)).expect("header")
}

fn decode_b64url(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

// ------------------------------------------------------------------------------------------------------------- the contracts

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_identity_admin_contract_passes_with_the_service_account() {
    setup().await;
    let idp = real_identity();
    port_contract_identity_admin(&idp, &fresh_email("svc")).await;
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_identity_admin_contract_passes_with_the_admin_user_of_the_master_realm() {
    setup().await;
    let mut s = real_settings();
    s.service_client_id = None;
    s.service_client_secret = None;
    s.admin_username = admin_user();
    s.admin_password = admin_password();
    let idp = identity_with(s);
    assert!(!idp.config().uses_service_account());
    port_contract_identity_admin(&idp, &fresh_email("adm")).await;
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_verifier_contract_passes() {
    setup().await;
    let idp = real_identity();
    port_contract_token_verifier(&idp).await;
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_token_lifetime_contract_passes_on_a_real_clock() {
    setup().await;
    let mut s = real_settings();
    s.token_leeway = Duration::ZERO;
    let verifier = identity_with(s);
    // The scenario deletes its user AFTER the wait with the admin token it took at the start: the service account's token lives as
    // long as the realm's access tokens (20 s here), so the admin token comes from the master realm (60 s), the verifier is the
    // adapter of the realm. The two adapters share nothing but the server.
    let mut a = real_settings();
    a.service_client_id = None;
    a.service_client_secret = None;
    a.admin_username = admin_user();
    a.admin_password = admin_password();
    let admin = identity_with(a);
    let wait = real_wait();
    let wait_ref: Wait<'_> = &wait;
    port_contract_token_lifetime(&admin, &verifier, &fresh_email("life"), wait_ref).await;
}

// ---------------------------------------------------------------------------------------------------------------- the profile

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn userinfo_says_whose_token_it_is_as_the_realm_says_it() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let email = fresh_email("Mixed.Case");
    let id = new_user(&idp, &admin, &email, "Ada Lovelace").await;
    let tokens = idp
        .exchange_token(&password_grant(&email, "openid profile email"))
        .await
        .unwrap();
    assert!(!tokens.access_token.is_empty() && !tokens.refresh_token.is_empty());
    assert!(
        tokens.expires_in > 0 && tokens.expires_in <= 20,
        "the realm's lifespan: {}",
        tokens.expires_in
    );
    let profile = idp.userinfo(&tokens.access_token).await.unwrap();
    assert_eq!(
        profile.sub, id.0,
        "`sub` is the id create_user returned (app_users.id is the token's sub)"
    );
    assert_eq!(
        profile.email,
        email.to_lowercase(),
        "Keycloak stores the address lower-cased (the backend lower-cases too)"
    );
    assert_eq!(profile.name, "Ada Lovelace");
    assert!(
        !profile.email_verified,
        "a registrant never proved the address: emailVerified is false"
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn a_single_word_name_is_both_the_first_and_the_last_name() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let email = fresh_email("single");
    let id = new_user(&idp, &admin, &email, "Plato").await;
    let tokens = idp
        .exchange_token(&password_grant(&email, "openid profile email"))
        .await
        .unwrap();
    assert_eq!(
        idp.userinfo(&tokens.access_token).await.unwrap().name,
        "Plato Plato"
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_same_address_in_another_case_is_a_conflict() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let email = fresh_email("dup");
    let id = new_user(&idp, &admin, &email, "A B").await;
    let err = idp
        .create_user(
            &admin,
            &NewIdentityUser {
                email: email.to_uppercase(),
                password: PASSWORD.to_string(),
                name: "A B".to_string(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::CreateUser, IdentityErrorKind::Conflict)
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

// ------------------------------------------------------------------------------------------------------- the token endpoint

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn a_refresh_token_gives_new_tokens_and_a_bad_credential_is_rejected() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let email = fresh_email("refresh");
    let id = new_user(&idp, &admin, &email, "R T").await;
    let first = idp
        .exchange_token(&password_grant(&email, "openid"))
        .await
        .unwrap();
    let second = idp
        .exchange_token(&TokenGrant::RefreshToken {
            refresh_token: first.refresh_token.clone(),
        })
        .await
        .unwrap();
    assert_ne!(first.access_token, second.access_token);
    assert!(idp.userinfo(&second.access_token).await.is_ok());
    for bad in [
        TokenGrant::RefreshToken {
            refresh_token: "not-a-refresh-token".to_string(),
        },
        TokenGrant::AuthorizationCode {
            code: "not-a-code".to_string(),
            code_verifier: "x".repeat(64),
            redirect_uri: "http://localhost/cb".to_string(),
        },
        TokenGrant::Password {
            username: email.clone(),
            password: "wrong".to_string(),
            scope: "openid".to_string(),
        },
        TokenGrant::Password {
            username: "nobody@real.example.test".to_string(),
            password: PASSWORD.to_string(),
            scope: "openid".to_string(),
        },
    ] {
        let err = idp.exchange_token(&bad).await.unwrap_err();
        assert_eq!(
            (err.step, err.kind),
            (IdentityStep::TokenExchange, IdentityErrorKind::Rejected),
            "{bad:?}"
        );
    }
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn a_confidential_client_needs_its_secret_and_the_adapter_sends_it() {
    setup().await;
    let admin_idp = real_identity();
    let admin = admin_idp.admin_token().await.unwrap();
    let email = fresh_email("conf");
    let id = new_user(&admin_idp, &admin, &email, "C C").await;

    let mut with_secret = KeycloakSettings::new(realm_issuer(), CONFIDENTIAL_CLIENT);
    with_secret.client_secret = Some(CONFIDENTIAL_SECRET.to_string());
    with_secret.service_client_id = Some(SERVICE_CLIENT.to_string());
    with_secret.service_client_secret = Some(SERVICE_SECRET.to_string());
    let confidential = identity_with(with_secret);
    let tokens = confidential
        .exchange_token(&password_grant(&email, "openid"))
        .await
        .unwrap();
    assert_eq!(jwt_claims(&tokens.access_token)["azp"], CONFIDENTIAL_CLIENT);
    assert!(confidential.userinfo(&tokens.access_token).await.is_ok());

    for secret in [None, Some("wrong-secret".to_string())] {
        let mut s = KeycloakSettings::new(realm_issuer(), CONFIDENTIAL_CLIENT);
        s.client_secret = secret.clone();
        s.admin_username = "unused".to_string();
        let idp = identity_with(s);
        let err = idp
            .exchange_token(&password_grant(&email, "openid"))
            .await
            .unwrap_err();
        assert_eq!(
            (err.step, err.kind),
            (IdentityStep::TokenExchange, IdentityErrorKind::Rejected),
            "secret {secret:?}"
        );
    }
    admin_idp.delete_user(&admin, &id).await.unwrap();
}

// -------------------------------------------------------------------------------------------------- the admin token, its limits

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_admin_token_has_a_lifetime_and_is_refused_after_it() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let lifetime = admin.expires_in.expect("Keycloak says expires_in");
    assert!(
        lifetime > 0 && lifetime <= 20,
        "the realm's access token lifespan: {lifetime}"
    );
    let id = IdentityUserId(Uuid::new_v4().to_string());
    assert_eq!(
        idp.user_account(&admin, &id).await.unwrap(),
        IdentityAccount::Missing
    );
    tokio::time::sleep(Duration::from_secs(lifetime + 3)).await;
    for err in [
        idp.user_exists(&admin, &id).await.unwrap_err(),
        idp.user_account(&admin, &id)
            .await
            .map(|_| true)
            .unwrap_err(),
    ] {
        assert_eq!(
            (err.step, err.kind),
            (
                IdentityStep::UserLookup,
                IdentityErrorKind::Refused { status: 401 }
            ),
            "an expired admin token is a 401 (the watchdog drops its cached token on it)"
        );
    }
    let fresh = idp.admin_token().await.unwrap();
    assert!(idp.user_exists(&fresh, &id).await.is_ok());
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn a_wrong_secret_a_wrong_password_and_a_wrong_realm_are_refused_at_the_admin_token() {
    setup().await;
    let mut wrong_secret = real_settings();
    wrong_secret.service_client_secret = Some("wrong".to_string());
    let err = identity_with(wrong_secret).admin_token().await.unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (
            IdentityStep::AdminToken,
            IdentityErrorKind::Refused { status: 401 }
        )
    );

    let mut wrong_password = real_settings();
    wrong_password.service_client_id = None;
    wrong_password.service_client_secret = None;
    wrong_password.admin_username = admin_user();
    wrong_password.admin_password = "wrong".to_string();
    let err = identity_with(wrong_password)
        .admin_token()
        .await
        .unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (
            IdentityStep::AdminToken,
            IdentityErrorKind::Refused { status: 401 }
        )
    );

    let mut wrong_realm = real_settings();
    wrong_realm.issuer_url = format!("{}/realms/no-such-realm", base());
    let err = identity_with(wrong_realm).admin_token().await.unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (
            IdentityStep::AdminToken,
            IdentityErrorKind::Refused { status: 404 }
        ),
        "a wrong realm name answers 404 for the token too"
    );
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn a_wrong_realm_answers_404_for_every_user_as_the_watchdog_expects() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let mut s = real_settings();
    s.issuer_url = format!("{}/realms/no-such-realm", base());
    // the service account token is the real realm's; only the admin URLs name the wrong realm
    let other = identity_with(s);
    let id = IdentityUserId(Uuid::new_v4().to_string());
    assert_eq!(
        idp.user_account(&admin, &id).await.unwrap(),
        IdentityAccount::Missing
    );
    match other.user_account(&admin, &id).await {
        Ok(IdentityAccount::Missing) => {}
        other => panic!(
            "a wrong realm reads as a missing user (the misconfiguration the watchdog guards against): {other:?}"
        ),
    }
}

// ------------------------------------------------------------------------------------------ disabling, deleting, the id as a path

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn a_disabled_user_cannot_log_in_and_a_token_it_holds_is_refused_at_userinfo() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    let email = fresh_email("blocked");
    let id = new_user(&idp, &admin, &email, "B U").await;
    let tokens = idp
        .exchange_token(&password_grant(&email, "openid"))
        .await
        .unwrap();
    assert!(idp.userinfo(&tokens.access_token).await.is_ok());
    idp.set_user_enabled(&admin, &id, false).await.unwrap();
    assert_eq!(
        idp.user_account(&admin, &id).await.unwrap(),
        IdentityAccount::Disabled
    );
    let err = idp
        .exchange_token(&password_grant(&email, "openid"))
        .await
        .unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::TokenExchange, IdentityErrorKind::Rejected)
    );
    let err = idp.userinfo(&tokens.access_token).await.unwrap_err();
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::Userinfo, IdentityErrorKind::Rejected),
        "Keycloak refuses the token of a disabled user at userinfo"
    );
    // the LOCAL check knows nothing of the account: the signature and the claims are still good
    assert_ne!(
        idp.verify_admin_role(&tokens.access_token).await,
        AdminVerdict::Unknown
    );
    idp.set_user_enabled(&admin, &id, true).await.unwrap();
    assert!(
        idp.exchange_token(&password_grant(&email, "openid"))
            .await
            .is_ok()
    );
    idp.delete_user(&admin, &id).await.unwrap();
    assert_eq!(
        idp.user_account(&admin, &id).await.unwrap(),
        IdentityAccount::Missing
    );
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn an_id_that_would_walk_the_path_never_reaches_another_resource() {
    setup().await;
    let idp = real_identity();
    let admin = idp.admin_token().await.unwrap();
    for id in ["", ".", ".."] {
        let err = idp
            .user_exists(&admin, &IdentityUserId(id.to_string()))
            .await
            .unwrap_err();
        assert_eq!(err.kind, IdentityErrorKind::InvalidInput, "{id:?}");
    }
    for id in [
        "../../master",
        "..%2F..%2Fmaster",
        "a/b",
        "a?x=1",
        "a#b",
        "%2e%2e",
        "a\\b",
        "ünï",
    ] {
        let id = IdentityUserId(id.to_string());
        assert!(
            !idp.user_exists(&admin, &id).await.unwrap(),
            "{id:?} is one segment: a user that does not exist"
        );
        assert_eq!(
            idp.user_account(&admin, &id).await.unwrap(),
            IdentityAccount::Missing,
            "{id:?}"
        );
        idp.delete_user(&admin, &id).await.unwrap();
        idp.set_user_enabled(&admin, &id, false).await.unwrap();
    }
}

// -------------------------------------------------------------------------------------------- the verifier on real tokens

async fn user_with_token(
    idp: &KeycloakIdentity,
    tag: &str,
    admin_role: bool,
) -> (IdentityUserId, String, AdminToken) {
    let admin = idp.admin_token().await.unwrap();
    let email = fresh_email(tag);
    let id = new_user(idp, &admin, &email, "V U").await;
    if admin_role {
        idp.set_platform_admin_role(&admin, &id, true)
            .await
            .unwrap();
    }
    let tokens = idp
        .exchange_token(&password_grant(&email, "openid"))
        .await
        .unwrap();
    (id, tokens.access_token, admin)
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_realm_role_of_a_real_token_decides_the_verdict() {
    setup().await;
    let idp = real_identity();
    let (id, ordinary, admin) = user_with_token(&idp, "ordinary", false).await;
    assert_eq!(
        idp.verify_admin_role(&ordinary).await,
        AdminVerdict::NotAdmin,
        "a realm role list without platform-admin"
    );
    let roles = jwt_claims(&ordinary)["realm_access"]["roles"].clone();
    assert!(
        roles.is_array(),
        "the realm-roles mapper puts the list in the token: {roles}"
    );

    idp.set_platform_admin_role(&admin, &id, true)
        .await
        .unwrap();
    let tokens = idp
        .exchange_token(&password_grant(
            jwt_claims(&ordinary)["email"].as_str().unwrap(),
            "openid",
        ))
        .await
        .unwrap();
    assert!(
        jwt_claims(&tokens.access_token)["realm_access"]["roles"]
            .to_string()
            .contains("platform-admin")
    );
    assert_eq!(
        idp.verify_admin_role(&tokens.access_token).await,
        AdminVerdict::Admin
    );
    // the OLD token was issued before the grant: its own roles stand (the claim is the token's, not the account's)
    assert_eq!(
        idp.verify_admin_role(&ordinary).await,
        AdminVerdict::NotAdmin
    );

    idp.set_platform_admin_role(&admin, &id, false)
        .await
        .unwrap();
    let again = idp
        .exchange_token(&password_grant(
            jwt_claims(&ordinary)["email"].as_str().unwrap(),
            "openid",
        ))
        .await
        .unwrap();
    assert_eq!(
        idp.verify_admin_role(&again.access_token).await,
        AdminVerdict::NotAdmin
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_audience_rule_runs_on_the_authorized_party_of_a_real_token() {
    setup().await;
    let idp = real_identity();
    let (id, token, admin) = user_with_token(&idp, "aud", true).await;
    let claims = jwt_claims(&token);
    assert_eq!(claims["azp"], PUBLIC_CLIENT);
    let with = |audiences: &[&str]| {
        let mut s = real_settings();
        s.audiences = audiences.iter().map(|a| a.to_string()).collect();
        identity_with(s)
    };
    assert_eq!(
        with(&[]).verify_admin_role(&token).await,
        AdminVerdict::Admin,
        "no audience configured: not checked"
    );
    assert_eq!(
        with(&[PUBLIC_CLIENT]).verify_admin_role(&token).await,
        AdminVerdict::Admin,
        "azp is the configured client"
    );
    assert_eq!(
        with(&["nobody", PUBLIC_CLIENT])
            .verify_admin_role(&token)
            .await,
        AdminVerdict::Admin
    );
    assert_eq!(
        with(&["account"]).verify_admin_role(&token).await,
        AdminVerdict::Admin,
        "aud holds `account` for the default roles audience"
    );
    assert_eq!(
        with(&["somebody-else"]).verify_admin_role(&token).await,
        AdminVerdict::NoClaim,
        "a token for none of the audiences is silent"
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_issuer_of_a_real_token_is_checked_against_both_configured_issuers() {
    setup().await;
    let idp = real_identity();
    let (id, token, admin) = user_with_token(&idp, "iss", true).await;
    assert_eq!(
        jwt_claims(&token)["iss"],
        token_issuer(),
        "the token carries the URL the client reached the realm by (or the server's configured host)"
    );
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);

    // the issuer the adapter expects is another one (and no external issuer is configured), the key set is still the real one
    let mut wrong = real_settings();
    wrong.issuer_url = format!("{}/realms/other", base());
    wrong.external_issuer_url = None;
    wrong.jwks_url = Some(format!("{}/protocol/openid-connect/certs", realm_issuer()));
    assert_eq!(
        identity_with(wrong.clone()).verify_admin_role(&token).await,
        AdminVerdict::NotAdmin
    );
    // either configured issuer will do: the external one is the real one
    wrong.external_issuer_url = Some(token_issuer());
    assert_eq!(
        identity_with(wrong).verify_admin_role(&token).await,
        AdminVerdict::Admin
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn the_key_set_is_fetched_once_and_a_real_rotation_is_picked_up() {
    setup().await;
    let idp = real_identity();
    let (id, old_token, admin) = user_with_token(&idp, "rotate", true).await;
    let old_kid = jwt_header(&old_token)["kid"].as_str().unwrap().to_string();
    assert_eq!(idp.verify_admin_role(&old_token).await, AdminVerdict::Admin);
    assert_eq!(idp.verify_admin_role(&old_token).await, AdminVerdict::Admin);
    assert_eq!(idp.jwks_fetches(), 1, "a fresh cache is not asked again");

    // rotate: a new signing key of higher priority becomes the active one
    let http = reqwest::Client::new();
    let master: Value = http
        .post(format!(
            "{}/realms/master/protocol/openid-connect/token",
            base()
        ))
        .form(&[
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", admin_user().as_str()),
            ("password", admin_password().as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bearer = master["access_token"].as_str().unwrap();
    let realm: Value = http
        .get(format!("{}/admin/realms/vezha", base()))
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let created = http
        .post(format!("{}/admin/realms/vezha/components", base()))
        .bearer_auth(bearer)
        .json(&json!({
            "name": format!("rotated-{}", Uuid::new_v4().simple()),
            "providerId": "rsa-generated",
            "providerType": "org.keycloak.keys.KeyProvider",
            "parentId": realm["id"],
            "config": { "priority": [(now() * 10).to_string()], "keySize": ["2048"], "enabled": ["true"], "active": ["true"] },
        }))
        .send().await.unwrap();
    assert!(
        created.status().is_success(),
        "adding a signing key: {}",
        created.status()
    );

    let email = jwt_claims(&old_token)["email"]
        .as_str()
        .unwrap()
        .to_string();
    let new_token = idp
        .exchange_token(&password_grant(&email, "openid"))
        .await
        .unwrap()
        .access_token;
    let new_kid = jwt_header(&new_token)["kid"].as_str().unwrap().to_string();
    assert_ne!(new_kid, old_kid, "the realm signs with the new key now");
    assert_eq!(
        idp.verify_admin_role(&new_token).await,
        AdminVerdict::Admin,
        "an unknown kid in a fresh cache forces ONE refetch"
    );
    assert_eq!(idp.jwks_fetches(), 2);
    assert_eq!(idp.verify_admin_role(&new_token).await, AdminVerdict::Admin);
    assert_eq!(
        idp.verify_admin_role(&old_token).await,
        AdminVerdict::Admin,
        "the old key is still published: its tokens still verify"
    );
    assert_eq!(idp.jwks_fetches(), 2);
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a real Keycloak"]
async fn sixteen_cold_verifications_fetch_the_key_set_once() {
    setup().await;
    let idp = std::sync::Arc::new(real_identity());
    let (id, token, admin) = user_with_token(&idp, "flight", true).await;
    let fresh = std::sync::Arc::new(real_identity());
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let idp = fresh.clone();
        let token = token.clone();
        tasks.push(tokio::spawn(
            async move { idp.verify_admin_role(&token).await },
        ));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), AdminVerdict::Admin);
    }
    assert_eq!(
        fresh.jwks_fetches(),
        1,
        "single flight: one fetch for sixteen callers"
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn forged_tokens_are_not_admins_on_the_real_key_set() {
    setup().await;
    let idp = real_identity();
    let (id, token, admin) = user_with_token(&idp, "forge", true).await;
    let kid = jwt_header(&token)["kid"].as_str().unwrap().to_string();
    let claims = jwt_claims(&token);
    // alg none with the real kid
    let none_header = json!({ "alg": "none", "kid": kid });
    let none = format!(
        "{}.{}.",
        b64url(none_header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    assert_eq!(idp.verify_admin_role(&none).await, AdminVerdict::NotAdmin);
    // the real header and claims with another signature
    let parts: Vec<&str> = token.split('.').collect();
    let resigned = format!("{}.{}.{}", parts[0], parts[1], b64url(&[7u8; 256]));
    assert_eq!(
        idp.verify_admin_role(&resigned).await,
        AdminVerdict::NotAdmin
    );
    // a tampered payload under the real signature
    let mut tampered = claims.clone();
    tampered["realm_access"]["roles"] = json!(["platform-admin", "extra"]);
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        b64url(tampered.to_string().as_bytes()),
        parts[2]
    );
    assert_eq!(
        idp.verify_admin_role(&tampered).await,
        AdminVerdict::NotAdmin
    );
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    idp.delete_user(&admin, &id).await.unwrap();
}

// --------------------------------------------------------------------------------------- QA of O3: what the verifier relies on

/// The raw token endpoint answer of the public client (the port returns the access and refresh tokens only; the id token is the QA's).
async fn raw_tokens(email: &str) -> Value {
    reqwest::Client::new()
        .post(format!("{}/protocol/openid-connect/token", realm_issuer()))
        .form(&[
            ("grant_type", "password"),
            ("client_id", PUBLIC_CLIENT),
            ("username", email),
            ("password", PASSWORD),
            ("scope", "openid profile email"),
        ])
        .send()
        .await
        .expect("token endpoint")
        .json()
        .await
        .expect("token endpoint body")
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn qa_a_real_access_token_has_the_claims_the_hardened_check_needs() {
    // `iss` is REQUIRED by the adapter (the reference accepted a token without one): a real Keycloak token always has it, equal to the
    // realm's issuer. `nbf` is not validated by the adapter and NOT PRESENT in a real token (so validating it would change nothing
    // for Keycloak). `typ` is `Bearer`.
    setup().await;
    let idp = real_identity();
    let (id, token, admin) = user_with_token(&idp, "claims", true).await;
    let claims = jwt_claims(&token);
    assert_eq!(
        claims["iss"],
        token_issuer(),
        "iss is the issuer of the realm"
    );
    assert!(claims["exp"].is_u64() && claims["iat"].is_u64());
    assert_eq!(claims["typ"], "Bearer");
    assert!(
        claims.get("nbf").is_none(),
        "a real Keycloak access token carries no nbf: {claims}"
    );
    let header = jwt_header(&token);
    assert_eq!(header["alg"], "RS256");
    assert!(header["kid"].is_string());
    assert!(
        header.get("jku").is_none() && header.get("x5u").is_none() && header.get("jwk").is_none(),
        "a real header names no other key source: {header}"
    );
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn qa_pinned_the_id_token_of_an_admin_is_an_admin_to_the_local_check_but_userinfo_refuses_it()
{
    // The local check reads the signature, the issuer, the expiry and the roles; it does not read `typ`. An ID token (`typ: ID`, signed
    // with the realm's RS256 key, carrying the roles mapper's claim) therefore verifies as `Admin`. The backend reads userinfo FIRST
    // and the real server refuses an ID token there (401): the order is what keeps it out. Pinned: a caller of `verify_admin_role`
    // that does not read userinfo first (O3b must not reorder them) would take an ID token for an access token.
    setup().await;
    let idp = real_identity();
    let (id, access, admin) = user_with_token(&idp, "idtoken", true).await;
    let email = jwt_claims(&access)["email"].as_str().unwrap().to_string();
    let tokens = raw_tokens(&email).await;
    let id_token = tokens["id_token"]
        .as_str()
        .expect("an id token")
        .to_string();
    assert_eq!(jwt_claims(&id_token)["typ"], "ID");
    assert_eq!(idp.verify_admin_role(&id_token).await, AdminVerdict::Admin);
    let err = idp
        .userinfo(&id_token)
        .await
        .expect_err("userinfo refuses an id token");
    assert_eq!(
        (err.step, err.kind),
        (IdentityStep::Userinfo, IdentityErrorKind::Rejected)
    );
    // the refresh token (HS512, the realm's HMAC key) and a token of the master realm (another key set) are not admins
    let refresh = tokens["refresh_token"].as_str().unwrap();
    assert_eq!(idp.verify_admin_role(refresh).await, AdminVerdict::NotAdmin);
    let master = reqwest::Client::new()
        .post(format!(
            "{}/realms/master/protocol/openid-connect/token",
            base()
        ))
        .form(&[
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", admin_user().as_str()),
            ("password", admin_password().as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let master_token = master["access_token"].as_str().unwrap();
    assert_eq!(
        idp.verify_admin_role(master_token).await,
        AdminVerdict::NotAdmin
    );
    idp.delete_user(&admin, &id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a real Keycloak"]
async fn qa_the_realm_publishes_an_encryption_key_and_verification_still_works() {
    // Keycloak may list an RSA-OAEP key with `use: enc` in the key set; the adapter keeps every RSA key (it reads neither `use` nor
    // `alg`, as the reference code did). Recorded on the real server; the signing key is the one a token names.
    setup().await;
    let idp = real_identity();
    let jwks: Value = reqwest::Client::new()
        .get(format!("{}/protocol/openid-connect/certs", realm_issuer()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys = jwks["keys"].as_array().expect("keys");
    let uses: Vec<(String, String, String)> = keys
        .iter()
        .map(|k| {
            (
                k["kty"].as_str().unwrap_or("").to_string(),
                k["use"].as_str().unwrap_or("").to_string(),
                k["alg"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    assert!(
        uses.iter().any(|(kty, u, _)| kty == "RSA" && u == "sig"),
        "{uses:?}"
    );
    println!("QA: the realm's key set (kty, use, alg): {uses:?}");
    let (id, token, admin) = user_with_token(&idp, "enc", true).await;
    assert_eq!(idp.verify_admin_role(&token).await, AdminVerdict::Admin);
    idp.delete_user(&admin, &id).await.unwrap();
}
