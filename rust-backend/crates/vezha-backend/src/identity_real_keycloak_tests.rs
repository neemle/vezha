//! VEZHA-36 O3b: the identity facades of the backend against a REAL Keycloak 26.1, as a GOLDEN.
//!
//! This is the QA's 73-row differential of the O3 review (`vezha-adapter-keycloak/tests/qa_plants/qa_o3_diff_tests.rs.txt`, which put the
//! backend's reference code next to the adapter on the real server and found 0 differences) frozen as a recording of the REFERENCE side:
//! `identity_real_golden.txt` holds, for every scenario, what the backend's facades answered on the real server BEFORE O3b removed the
//! reference code (the success value, or `status code` of the `ApiError`; the user a created account ends up as at Keycloak; the realm
//! roles after a grant or a removal; the verdicts over real tokens). The same scenarios run, unchanged, through the migrated facades
//! (`Ports` -> `vezha-adapter-keycloak` -> the real server): a row that differs is a change of behaviour of the backend.
//!
//! Every test is `#[ignore]`d and needs `VEZHA_TEST_KEYCLOAK_URL` (the disposable realm of `vezha-adapter-keycloak/tests/fixtures/test-realm.json`
//! with the `vezha-service` client that the adapter's own real tests create: run `scripts/ci/adapter-keycloak-tests.sh`, which runs the adapter's
//! tests first and then these). Set `VEZHA_TEST_EXTERNAL_ISSUER` when the server runs behind a `KC_HOSTNAME` (the tokens then carry that issuer: the
//! production shape); the rows are the same. They are not part of the db tier (`backend-tests.sh db` skips every test whose name has
//! `real_keycloak`) and not of any floor.
//!
//! Recording: `VEZHA_IDENTITY_GOLDEN_OUT=<path>` writes the rows instead of comparing them.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::idp_standing::IdpStanding;
use crate::oidc_stub::{IdentityRig, TokenSpec};
use crate::*;

const GOLDEN: &str = include_str!("identity_real_golden.txt");

// ---- the handle the facades take: the ONLY lines of this file O3b changes ------------------------------------------------

/// What the facades take as their first argument (O3b): the identity provider as the composition root builds it, whose `Ports` the
/// facades call. (Recorded with the reference configuration, `Arc<OidcConfig>`, in these two lines.)
type Handle = Arc<IdentityRig>;

fn handle(settings: OidcSettings) -> Handle {
    IdentityRig::build(settings)
}

// ---- the server and the variants of the configuration -----------------------------------------------------------------------

fn base() -> String {
    std::env::var("VEZHA_TEST_KEYCLOAK_URL")
        .expect("needs VEZHA_TEST_KEYCLOAK_URL (a disposable Keycloak with the fixture realm, see rust-backend/TESTING.md)")
        .trim_end_matches('/')
        .to_string()
}

#[derive(Clone)]
struct Variant {
    issuer: String,
    service_secret: Option<String>,
    service_id: Option<String>,
    admin_user: String,
    admin_password: String,
    audiences: Vec<String>,
    external: Option<String>,
}

impl Variant {
    fn good() -> Variant {
        Variant {
            issuer: format!("{}/realms/vezha", base()),
            service_id: Some("vezha-service".into()),
            service_secret: Some("test-only-service-secret".into()),
            admin_user: String::new(),
            admin_password: String::new(),
            audiences: vec![],
            external: std::env::var("VEZHA_TEST_EXTERNAL_ISSUER").ok(),
        }
    }

    fn admin_user_flow() -> Variant {
        let mut v = Variant::good();
        v.service_id = None;
        v.service_secret = None;
        v.admin_user = "admin".into();
        v.admin_password = "test-only-admin-password".into();
        v
    }

    fn settings(&self) -> OidcSettings {
        OidcSettings {
            issuer_url: self.issuer.clone(),
            client_id: "vezha-api".into(),
            client_secret: None,
            scope: "openid profile email".into(),
            external_issuer_url: self.external.clone(),
            token_url: None,
            userinfo_url: None,
            jwks_url: None,
            service_client_id: self.service_id.clone(),
            service_client_secret: self.service_secret.clone(),
            admin_username: self.admin_user.clone(),
            admin_password: self.admin_password.clone(),
            audiences: self.audiences.clone(),
            jwks_ttl: StdDuration::from_secs(300),
        }
    }

    fn handle(&self) -> Handle {
        handle(self.settings())
    }
}

fn unit(r: Result<(), ApiError>) -> String {
    match r {
        Ok(()) => "ok".to_string(),
        Err(e) => err(&e),
    }
}

fn err(e: &ApiError) -> String {
    format!("{} {:#010x}", e.status.as_u16(), e.code)
}

/// The rows of ONE test; every row starts with the test's tag (`A` the admin exchanges, `B` the token endpoint, userinfo and verdicts).
struct Rows(&'static str, Vec<String>);

impl Rows {
    fn row(&mut self, name: &str, value: impl std::fmt::Debug) {
        let line = format!("{}: {name} => {value:?}", self.0);
        self.1.push(line);
    }

    /// Compares the rows with the golden rows of the same tag (or, when `VEZHA_IDENTITY_GOLDEN_OUT` is set, APPENDS them to that file).
    fn finish(self) {
        let actual = self.1.join("\n") + "\n";
        if let Ok(path) = std::env::var("VEZHA_IDENTITY_GOLDEN_OUT") {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open the golden rows file");
            file.write_all(actual.as_bytes())
                .expect("write the golden rows");
            println!("appended {} golden rows to {path}", self.1.len());
            return;
        }
        let tag = format!("{}: ", self.0);
        let want: Vec<&str> = GOLDEN.lines().filter(|l| l.starts_with(&tag)).collect();
        let got: Vec<&str> = actual.lines().collect();
        let mut diffs = Vec::new();
        for i in 0..want.len().max(got.len()) {
            let (w, g) = (want.get(i).copied(), got.get(i).copied());
            if w != g {
                diffs.push(format!(
                    "row {}:\n  golden: {}\n  actual: {}",
                    i + 1,
                    w.unwrap_or("<none>"),
                    g.unwrap_or("<none>")
                ));
            }
        }
        assert!(
            diffs.is_empty(),
            "the identity facades differ from the golden ({} rows differ of {}):\n{}",
            diffs.len(),
            want.len(),
            diffs.join("\n")
        );
    }
}

/// A raw admin API session of the test itself (master realm): to read what the facades did and to look users up.
struct Raw {
    http: reqwest::Client,
    bearer: String,
}

impl Raw {
    async fn new() -> Raw {
        let http = reqwest::Client::new();
        let t: Value = http
            .post(format!(
                "{}/realms/master/protocol/openid-connect/token",
                base()
            ))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "admin"),
                ("password", "test-only-admin-password"),
            ])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Raw {
            bearer: t["access_token"].as_str().unwrap().to_string(),
            http,
        }
    }

    async fn get(&self, path: &str) -> Value {
        self.http
            .get(format!("{}/admin/realms/vezha{path}", base()))
            .bearer_auth(&self.bearer)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn user(&self, id: &str) -> Value {
        self.get(&format!("/users/{id}")).await
    }

    async fn find(&self, email: &str) -> Option<String> {
        let v = self.get(&format!("/users?email={email}&exact=true")).await;
        v.as_array()
            .and_then(|a| a.first())
            .and_then(|u| u["id"].as_str())
            .map(str::to_string)
    }

    async fn roles_of(&self, id: &str) -> Vec<String> {
        let v = self.get(&format!("/users/{id}/role-mappings/realm")).await;
        let mut names: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["name"].as_str().map(str::to_string))
            .filter(|n| n == "platform-admin" || n == "customer")
            .collect();
        names.sort();
        names
    }
}

/// A raw token request of the test itself (no facade): the id token of a user, a token of the master realm.
async fn post_form(realm: &str, form: Vec<(&str, String)>) -> Value {
    reqwest::Client::new()
        .post(format!(
            "{}/realms/{realm}/protocol/openid-connect/token",
            base()
        ))
        .form(&form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn email(tag: &str) -> String {
    format!("golden-{tag}-{}@real.example.test", Uuid::new_v4().simple())
}

/// The fields of a user representation the registration sets (what a created account must look like), without the address.
fn shape(u: &Value) -> Value {
    json!({
        "emailVerified": u["emailVerified"], "enabled": u["enabled"],
        "firstName": u["firstName"], "lastName": u["lastName"],
    })
}

fn standing(a: crate::idp_standing::IdpAccount) -> String {
    format!("{a:?}")
}

#[tokio::test]
#[ignore = "needs a real Keycloak (VEZHA_TEST_KEYCLOAK_URL)"]
async fn real_keycloak_golden_admin_exchanges() {
    let mut t = Rows("A", Vec::new());
    let raw = Raw::new().await;

    // 1 + 2: the admin token, both flows, and the failures
    let variants: Vec<(&str, Variant)> = vec![
        ("service account", Variant::good()),
        ("admin user", Variant::admin_user_flow()),
        ("wrong service secret", {
            let mut v = Variant::good();
            v.service_secret = Some("not-the-secret".into());
            v
        }),
        ("wrong realm (service)", {
            let mut v = Variant::good();
            v.issuer = format!("{}/realms/nope", base());
            v
        }),
        ("wrong admin password", {
            let mut v = Variant::admin_user_flow();
            v.admin_password = "wrong".into();
            v
        }),
        ("service id without secret falls back to the admin user", {
            let mut v = Variant::admin_user_flow();
            v.service_id = Some("vezha-service".into());
            v
        }),
        ("unreachable provider", {
            let mut v = Variant::good();
            v.issuer = "http://127.0.0.1:9/realms/vezha".into();
            v
        }),
    ];
    for (name, v) in &variants {
        let got = request_keycloak_admin_token(&v.handle())
            .await
            .map(|(tok, exp)| (!tok.is_empty(), exp.is_some()))
            .map_err(|e| err(&e));
        t.row(&format!("admin_token / {name}"), got);
    }

    let good = Variant::good();
    let h = good.handle();
    let (tok, _) = request_keycloak_admin_token(&h).await.unwrap();
    let bad_tok = "not.a.token";

    // 3 + 4: create user, the name forms, a conflict, a refused token
    for (tag, name) in [
        ("two", "Ada Lovelace"),
        ("one", "Cher"),
        ("three", "Mary Jane Watson"),
        ("trail", "Trailing "),
        ("uni", "Zoë Müller"),
        ("quote", "Quo\"te \\Back"),
    ] {
        let mail = email(tag);
        let got = unit(create_keycloak_user(&h, &tok, &mail, "Contract-Pw-1", name).await);
        t.row(&format!("create_user / {name}"), got);
        let stored = match raw.find(&mail).await {
            Some(id) => shape(&raw.user(&id).await),
            None => json!(null),
        };
        t.row(&format!("created user shape / {name}"), stored);
    }
    let dup = email("dup");
    unit(create_keycloak_user(&h, &tok, &dup, "Contract-Pw-1", "Du Plicate").await);
    t.row(
        "create_user / the same address again",
        unit(create_keycloak_user(&h, &tok, &dup, "Contract-Pw-1", "Du Plicate").await),
    );
    t.row(
        "create_user / the address in another case",
        unit(
            create_keycloak_user(&h, &tok, &dup.to_uppercase(), "Contract-Pw-1", "Du Plicate")
                .await,
        ),
    );
    t.row(
        "create_user / a refused admin token",
        unit(create_keycloak_user(&h, bad_tok, &email("badtok"), "Contract-Pw-1", "Bad Tok").await),
    );
    t.row(
        "create_user / an empty password",
        unit(create_keycloak_user(&h, &tok, &email("nopw"), "", "No Pw").await),
    );

    // a user the facades act on
    let who = email("who");
    unit(create_keycloak_user(&h, &tok, &who, "Contract-Pw-1", "Who Ever").await);
    let id = raw.find(&who).await.unwrap();
    let ghost = Uuid::new_v4().to_string();

    // 5 block / unblock
    for (name, enabled) in [("block", false), ("unblock", true)] {
        t.row(
            &format!("set_user_enabled / {name}"),
            unit(keycloak_set_user_enabled(&h, &tok, &id, enabled).await),
        );
        t.row(
            &format!("enabled at the server after {name}"),
            raw.user(&id).await["enabled"].clone(),
        );
    }
    t.row(
        "set_user_enabled / an unknown user (404 is success)",
        unit(keycloak_set_user_enabled(&h, &tok, &ghost, false).await),
    );
    t.row(
        "set_user_enabled / a refused admin token",
        unit(keycloak_set_user_enabled(&h, bad_tok, &id, true).await),
    );

    // 8: role grant and remove, the resulting mapping on the server
    for (name, grant) in [
        ("grant", true),
        ("remove", false),
        ("remove again", false),
        ("grant", true),
    ] {
        t.row(
            &format!("set_platform_admin_role / {name}"),
            unit(keycloak_set_platform_admin_role(&h, &tok, &id, grant).await),
        );
        t.row(
            &format!("roles on the server after {name}"),
            raw.roles_of(&id).await,
        );
    }
    t.row(
        "set_platform_admin_role / an unknown user (404 is NOT success)",
        unit(keycloak_set_platform_admin_role(&h, &tok, &ghost, true).await),
    );
    t.row(
        "set_platform_admin_role / a refused admin token (role lookup)",
        unit(keycloak_set_platform_admin_role(&h, bad_tok, &id, true).await),
    );

    // 9: user exists
    let exists = |r: Result<bool, ApiError>| r.map_err(|e| err(&e));
    t.row(
        "user_exists / present",
        exists(keycloak_user_exists(&h, &tok, &id).await),
    );
    t.row(
        "user_exists / unknown",
        exists(keycloak_user_exists(&h, &tok, &ghost).await),
    );
    t.row(
        "user_exists / a refused admin token",
        exists(keycloak_user_exists(&h, bad_tok, &id).await),
    );
    t.row(
        "user_exists / an id that is not a uuid",
        exists(keycloak_user_exists(&h, &tok, "not-a-uuid").await),
    );

    // 10: the watchdog's lookup
    let state = IdpStanding::new();
    let uuid = Uuid::parse_str(&id).unwrap();
    let ghost_uuid = Uuid::parse_str(&ghost).unwrap();
    // prime the 404 ratio with answers of existing users so that one 404 is read as "deleted"
    for _ in 0..3 {
        state.forget(uuid);
        let _ = state.account(&h, uuid).await;
    }
    state.forget(uuid);
    t.row(
        "idp_standing / an enabled user",
        standing(state.account(&h, uuid).await),
    );
    keycloak_set_user_enabled(&h, &tok, &id, false)
        .await
        .unwrap();
    state.forget(uuid);
    t.row(
        "idp_standing / a disabled user",
        standing(state.account(&h, uuid).await),
    );
    t.row(
        "idp_standing / an unknown user",
        standing(state.account(&h, ghost_uuid).await),
    );
    let mut bad = Variant::good();
    bad.service_secret = Some("wrong".into());
    let state2 = IdpStanding::new();
    t.row(
        "idp_standing / the admin token cannot be had",
        standing(state2.account(&bad.handle(), uuid).await),
    );

    // 6: delete
    t.row(
        "delete_user / a refused admin token",
        unit(keycloak_delete_user(&h, bad_tok, &id).await),
    );
    t.row(
        "delete_user / present",
        unit(keycloak_delete_user(&h, &tok, &id).await),
    );
    t.row(
        "delete_user / unknown (404 is success)",
        unit(keycloak_delete_user(&h, &tok, &ghost).await),
    );
    t.finish();
}

#[tokio::test]
#[ignore = "needs a real Keycloak (VEZHA_TEST_KEYCLOAK_URL)"]
async fn real_keycloak_golden_token_endpoint_userinfo_and_verify() {
    let mut t = Rows("B", Vec::new());
    let good = Variant::good();
    let h = good.handle();
    let (tok, _) = request_keycloak_admin_token(&h).await.unwrap();

    // two users (one admin)
    let (admin_mail, plain_mail) = (email("adm"), email("pln"));
    create_keycloak_user(&h, &tok, &admin_mail, "Contract-Pw-1", "Ad Min")
        .await
        .unwrap();
    let raw = Raw::new().await;
    let admin_id = raw.find(&admin_mail).await.unwrap();
    keycloak_set_platform_admin_role(&h, &tok, &admin_id, true)
        .await
        .unwrap();
    create_keycloak_user(&h, &tok, &plain_mail, "Contract-Pw-1", "Pl Ain")
        .await
        .unwrap();

    // 11: the token endpoint
    let pw_form = |user: &str, pw: &str| -> Vec<(String, String)> {
        vec![
            ("grant_type".into(), "password".into()),
            ("username".into(), user.into()),
            ("password".into(), pw.into()),
            ("scope".into(), "openid profile email".into()),
        ]
    };
    let shape_t = |r: Result<OidcTokenResponse, ApiError>| {
        r.map(|t| {
            (
                !t.access_token.is_empty(),
                !t.refresh_token.is_empty(),
                t.expires_in > 0,
            )
        })
        .map_err(|e| err(&e))
    };
    let mut form = pw_form(&admin_mail, "Contract-Pw-1");
    t.row(
        "token endpoint / password grant",
        shape_t(exchange_oidc_token(&h, &mut form, "bad credentials").await),
    );
    let mut form = pw_form(&admin_mail, "wrong");
    t.row(
        "token endpoint / wrong password",
        shape_t(exchange_oidc_token(&h, &mut form, "bad credentials").await),
    );
    let mut form = pw_form("nobody@real.example.test", "x");
    t.row(
        "token endpoint / unknown user",
        shape_t(exchange_oidc_token(&h, &mut form, "bad credentials").await),
    );
    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), "garbage".to_string()),
    ];
    t.row(
        "token endpoint / a garbage refresh token",
        shape_t(exchange_oidc_token(&h, &mut form, "bad credentials").await),
    );
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), "bogus".to_string()),
        ("code_verifier".to_string(), "v".repeat(50)),
        (
            "redirect_uri".to_string(),
            "http://localhost/cb".to_string(),
        ),
    ];
    t.row(
        "token endpoint / a bogus authorization code",
        shape_t(exchange_oidc_token(&h, &mut form, "bad credentials").await),
    );
    let down = Variant {
        issuer: "http://127.0.0.1:9/realms/vezha".into(),
        ..Variant::good()
    };
    let mut form = pw_form(&admin_mail, "Contract-Pw-1");
    t.row(
        "token endpoint / unreachable",
        shape_t(exchange_oidc_token(&down.handle(), &mut form, "bad credentials").await),
    );

    // tokens: an admin and a plain user, a token of the master realm and of the service account
    let mut f = pw_form(&admin_mail, "Contract-Pw-1");
    let admin_tokens = exchange_oidc_token(&h, &mut f, "x").await.unwrap();
    let mut f = pw_form(&plain_mail, "Contract-Pw-1");
    let plain_tokens = exchange_oidc_token(&h, &mut f, "x").await.unwrap();
    let id_token = post_form(
        "vezha",
        vec![
            ("grant_type", "password".into()),
            ("client_id", "vezha-api".into()),
            ("username", admin_mail.clone()),
            ("password", "Contract-Pw-1".into()),
            ("scope", "openid profile email".into()),
        ],
    )
    .await["id_token"]
        .as_str()
        .unwrap()
        .to_string();
    let master_token = post_form(
        "master",
        vec![
            ("grant_type", "password".into()),
            ("client_id", "admin-cli".into()),
            ("username", "admin".into()),
            ("password", "test-only-admin-password".into()),
        ],
    )
    .await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 12: userinfo
    let profile = |r: Result<OidcUserInfoResponse, ApiError>| {
        r.map(|p| (p.sub, p.email, p.name, p.email_verified))
            .map_err(|e| err(&e))
    };
    for (name, token) in [
        ("an admin's access token", admin_tokens.access_token.clone()),
        (
            "a plain user's access token",
            plain_tokens.access_token.clone(),
        ),
        ("a garbage token", "garbage".to_string()),
        ("the id token offered as an access token", id_token.clone()),
        (
            "the refresh token offered as an access token",
            admin_tokens.refresh_token.clone(),
        ),
        ("an empty token", String::new()),
    ] {
        let got = profile(fetch_oidc_profile(&h, &token).await);
        // the subject and the address differ per run: compare their SHAPE
        let shown = got.map(|(sub, mail, name, verified)| {
            (
                Uuid::parse_str(&sub).is_ok(),
                mail.ends_with("@real.example.test"),
                name,
                verified,
            )
        });
        t.row(&format!("userinfo / {name}"), shown);
    }
    t.row(
        "userinfo / unreachable",
        profile(fetch_oidc_profile(&down.handle(), &admin_tokens.access_token).await).map(|_| ()),
    );

    // 13 + the local check: the verdicts over real tokens
    for (name, token) in [
        ("an admin's access token", admin_tokens.access_token.clone()),
        (
            "a plain user's access token",
            plain_tokens.access_token.clone(),
        ),
        ("the id token of an admin", id_token.clone()),
        (
            "the refresh token (HS512)",
            admin_tokens.refresh_token.clone(),
        ),
        (
            "a master realm token (other realm, other key)",
            master_token,
        ),
        ("the service account's token", tok.clone()),
        ("garbage", "a.b.c".to_string()),
        ("empty", String::new()),
    ] {
        t.row(
            &format!("verify_admin_role / {name}"),
            format!("{:?}", verify_admin_role(&h, &token).await),
        );
    }
    // the audience rule, the same configuration on every side
    for aud in [
        vec!["vezha-api".to_string()],
        vec!["account".to_string()],
        vec!["nobody".to_string()],
    ] {
        let v = Variant {
            audiences: aud.clone(),
            ..Variant::good()
        };
        t.row(
            &format!("verify_admin_role / audience {aud:?}"),
            format!(
                "{:?}",
                verify_admin_role(&v.handle(), &admin_tokens.access_token).await
            ),
        );
    }
    // a stub-minted token is not one of this realm's: the key is not published here
    let stub_token = {
        let stub = crate::oidc_stub::OidcStub::start().await;
        stub.mint(&TokenSpec::user("x@example.test").admin())
    };
    t.row(
        "verify_admin_role / a token signed by a key this realm does not publish",
        format!("{:?}", verify_admin_role(&h, &stub_token).await),
    );
    t.finish();
}

// ---- end to end: the backend's auth paths through the router, the database and the REAL Keycloak ------------------------------

/// The auth paths of the backend with the migrated wiring, over a disposable Postgres and a real Keycloak 26.1: the state is built by
/// the PRODUCTION assembly (`build_app_state_with_clock`: the settings -> ONE `KeycloakIdentity` behind both identity ports of `Ports`),
/// and every identity-provider exchange below goes through a handler or a facade into the port and the adapter:
///
/// * the registration's two calls (admin token with the service account, create user + password: `create_keycloak_user`);
/// * the login (the token endpoint of the backend's own client, userinfo, the local check of the role, the user row);
/// * an authenticated request (userinfo, the key set and the verdict) as an administrator and as an ordinary user;
/// * the role change route (the realm role granted and removed AT Keycloak, the stored flag after it);
/// * block, unblock and delete through the admin routes (`PUT /users/{id}` with `enabled`, `DELETE /users/{id}`), the account the
///   watchdog sees at each step (`IdpStanding` -> `user_account`), and the 5-minute reconciliation (`user_exists`).
///
/// Needs VEZHA_TEST_DATABASE_URL as well as VEZHA_TEST_KEYCLOAK_URL; run by `scripts/ci/adapter-keycloak-tests.sh`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_KEYCLOAK_URL and VEZHA_TEST_DATABASE_URL (see rust-backend/TESTING.md, scripts/ci/adapter-keycloak-tests.sh)"]
async fn real_keycloak_e2e_the_auth_paths_through_the_router_the_database_and_keycloak() {
    use crate::http_harness::{TestApp, TestRequest, next_client_ip};
    use crate::pg_test_harness::TestDb;

    let db = TestDb::create().await.expect("create the test database");
    let mut builder = TestApp::builder()
        .database(db)
        .config_value("OIDC_ISSUER_URL", &format!("{}/realms/vezha", base()))
        .config_value("OIDC_CLIENT_ID", "vezha-api")
        .config_value("KEYCLOAK_SERVICE_CLIENT_ID", "vezha-service")
        .config_value("KEYCLOAK_SERVICE_CLIENT_SECRET", "test-only-service-secret");
    if let Ok(external) = std::env::var("VEZHA_TEST_EXTERNAL_ISSUER") {
        builder = builder.config_value("OIDC_EXTERNAL_ISSUER_URL", &external);
    }
    let app = builder.build().await;
    let ports = app.state.ports.clone();
    let raw = Raw::new().await;
    let call = |method: &'static str, path: String, token: Option<String>, body: Option<String>| {
        let app = &app;
        async move {
            let mut request = TestRequest::new(method, &path).client_ip(&next_client_ip());
            if let Some(token) = &token {
                request = request.bearer(token);
            }
            if let Some(body) = &body {
                request = request.json_body(body);
            }
            let response = app.fetch(request).await;
            (response.status, response.json())
        }
    };
    let login = |email: String, password: &'static str| {
        let call = &call;
        async move {
            call(
                "POST",
                "/api/auth/login".to_string(),
                None,
                Some(json!({"email": email, "password": password}).to_string()),
            )
            .await
        }
    };

    // the registration's two calls (the handler needs a process-wide switch; the facades are what it calls)
    let (admin_mail, plain_mail, victim_mail) =
        (email("e2e-adm"), email("e2e-pln"), email("e2e-vic"));
    let tok = get_keycloak_admin_token(&ports)
        .await
        .expect("the service account's admin token");
    for (mail, name) in [
        (&admin_mail, "E2e Admin"),
        (&plain_mail, "E2e Plain"),
        (&victim_mail, "E2e Victim"),
    ] {
        create_keycloak_user(&ports, &tok, mail, "Contract-Pw-1", name)
            .await
            .expect("create");
    }
    let admin_id = raw.find(&admin_mail).await.unwrap();
    let plain_id = raw.find(&plain_mail).await.unwrap();
    let victim_id = raw.find(&victim_mail).await.unwrap();
    keycloak_set_platform_admin_role(&ports, &tok, &admin_id, true)
        .await
        .expect("grant");

    // the login: token endpoint -> userinfo -> the verdict of the local check -> the row
    let (status, admin_login) = login(admin_mail.clone(), "Contract-Pw-1").await;
    assert_eq!(status, StatusCode::OK, "{admin_login}");
    let admin_token = admin_login["accessToken"]
        .as_str()
        .or_else(|| admin_login["access_token"].as_str())
        .expect("an access token")
        .to_string();
    let (status, plain_login) = login(plain_mail.clone(), "Contract-Pw-1").await;
    assert_eq!(status, StatusCode::OK, "{plain_login}");
    let plain_token = plain_login["accessToken"]
        .as_str()
        .or_else(|| plain_login["access_token"].as_str())
        .expect("an access token")
        .to_string();
    let (status, bad) = login(plain_mail.clone(), "not-the-password").await;
    assert_eq!(
        (status, bad["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("0x00010019")),
        "{bad}"
    );

    // authenticated requests: the administrator is one (the realm role in a real token), the other is not
    let (status, me) = call(
        "GET",
        "/api/auth/me".into(),
        Some(admin_token.clone()),
        None,
    )
    .await;
    assert_eq!(
        (status, me["isPlatformAdmin"].as_bool(), me["id"].as_str()),
        (StatusCode::OK, Some(true), Some(admin_id.as_str())),
        "{me}"
    );
    let (status, me) = call(
        "GET",
        "/api/auth/me".into(),
        Some(plain_token.clone()),
        None,
    )
    .await;
    assert_eq!(
        (status, me["isPlatformAdmin"].as_bool(), me["id"].as_str()),
        (StatusCode::OK, Some(false), Some(plain_id.as_str())),
        "{me}"
    );
    let admin_route = "/api/platform-admin/servers/disk-usage".to_string();
    let (status, _) = call("GET", admin_route.clone(), Some(admin_token.clone()), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an administrator reaches the admin route"
    );
    let (status, refused) = call("GET", admin_route, Some(plain_token.clone()), None).await;
    assert_eq!(
        (status, refused["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("0x00080038")),
        "{refused}"
    );
    let (status, garbage) = call("GET", "/api/auth/me".into(), Some("garbage".into()), None).await;
    assert_eq!(
        (status, garbage["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("0x0001001E")),
        "{garbage}"
    );

    // the role change: made AT Keycloak, then stored
    let role_route = format!("/api/platform-admin/users/{plain_id}/role");
    let (status, changed) = call(
        "PUT",
        role_route.clone(),
        Some(admin_token.clone()),
        Some(json!({"isPlatformAdmin": true}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(
        raw.roles_of(&plain_id).await,
        ["platform-admin"],
        "the realm role was granted at Keycloak"
    );
    // (another platform administrator cannot be demoted through the route, by design: the removal is the facade's call, at Keycloak)
    let (status, refused) = call(
        "PUT",
        role_route,
        Some(admin_token.clone()),
        Some(json!({"isPlatformAdmin": false}).to_string()),
    )
    .await;
    assert_eq!(
        (status, refused["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("0x00080042")),
        "{refused}"
    );
    keycloak_set_platform_admin_role(&ports, &tok, &plain_id, false)
        .await
        .expect("remove");
    assert!(raw.roles_of(&plain_id).await.is_empty(), "and removed");

    // the watchdog's lookup, with every user known to the realm answering first (a 404 among answers is a deleted user)
    let standing = IdpStanding::new();
    let account = |id: &str| Uuid::parse_str(id).unwrap();
    for id in [&admin_id, &plain_id, &victim_id] {
        assert_eq!(
            format!("{:?}", standing.account(&ports, account(id)).await),
            "Active",
            "{id}"
        );
    }

    // the victim signs in once (its row is provisioned by the first login, as in production)
    let (status, first) = login(victim_mail.clone(), "Contract-Pw-1").await;
    assert_eq!(status, StatusCode::OK, "{first}");

    // block: Keycloak FIRST (`enabled: false`), then the row; the provider then refuses the account's tokens and the watchdog sees it
    let (status, _) = call(
        "POST",
        format!("/api/platform-admin/customers/{victim_id}/block"),
        Some(admin_token.clone()),
        None,
    )
    .await;
    assert!(status.is_success(), "block: {status}");
    assert_eq!(
        raw.user(&victim_id).await["enabled"],
        json!(false),
        "disabled at Keycloak"
    );
    let fresh = IdpStanding::new();
    assert_eq!(
        format!("{:?}", fresh.account(&ports, account(&victim_id)).await),
        "Disabled"
    );
    let (status, refused) = login(victim_mail.clone(), "Contract-Pw-1").await;
    assert!(
        !status.is_success(),
        "a blocked account cannot log in: {refused}"
    );
    // unblock
    let (status, _) = call(
        "POST",
        format!("/api/platform-admin/customers/{victim_id}/unblock"),
        Some(admin_token.clone()),
        None,
    )
    .await;
    assert!(status.is_success(), "unblock: {status}");
    assert_eq!(
        raw.user(&victim_id).await["enabled"],
        json!(true),
        "enabled again at Keycloak"
    );
    let (status, again) = login(victim_mail.clone(), "Contract-Pw-1").await;
    assert_eq!(status, StatusCode::OK, "{again}");

    // the reconciliation sees them all; then the delete: gone at Keycloak, gone for the watchdog, and the reconciliation says so
    sync_keycloak_users_once(&app.state)
        .await
        .expect("the sync runs");
    let (status, _) = call(
        "DELETE",
        format!("/api/platform-admin/customers/{victim_id}"),
        Some(admin_token.clone()),
        None,
    )
    .await;
    assert!(status.is_success(), "delete: {status}");
    assert!(
        raw.find(&victim_mail).await.is_none(),
        "deleted at Keycloak"
    );
    assert_eq!(
        format!(
            "{:?}",
            IdpStanding::new()
                .account(&ports, account(&victim_id))
                .await
        ),
        "Unknown",
        "a 404 alone (no answer of an existing user before it) is read as a misconfigured realm, the session is kept"
    );
    for id in [&admin_id, &plain_id] {
        let _ = standing.account(&ports, account(id)).await;
    }
    assert!(
        !keycloak_user_exists(&ports, &tok, &victim_id)
            .await
            .expect("the lookup answers"),
        "the reconciliation's call: gone"
    );
}
