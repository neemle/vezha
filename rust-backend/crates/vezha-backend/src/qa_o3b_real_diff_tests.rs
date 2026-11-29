//! VEZHA-36 O3b QA: the second differential of the identity facades, against a REAL Keycloak 26.1, over inputs the developer's real
//! golden does not hold. Same method as `qa_o3b_diff_tests.rs`: this file is compiled in the reference tree (base `6fe3445b` + the
//! developer's golden tests, with the shim of `qa_o3b_diff_shim_ref.txt`) and in the migrated tree, both run against the SAME
//! server with `QA_DIFF_OUT=<dir>`, and the rows (`<dir>/R.rows`) are compared with `diff`. Every row is shaped so that values that
//! differ per run (ids, tokens, times) do not appear: booleans and the status / code of the answer.
//!
//! `#[ignore]`d: needs `VEZHA_TEST_KEYCLOAK_URL` (the fixture realm and the `vezha-service` client, see
//! `scripts/ci/adapter-keycloak-tests.sh`). `VEZHA_TEST_EXTERNAL_ISSUER` when the server runs behind a `KC_HOSTNAME`.
//! Not part of any floor: the db tier skips every test with `real_keycloak` in its name.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::{Value, json};

use crate::idp_standing::IdpStanding;
use crate::qa_o3b_diff_tests::{Handle, age, handle};
use crate::*;

fn base() -> String {
    std::env::var("VEZHA_TEST_KEYCLOAK_URL")
        .expect("needs VEZHA_TEST_KEYCLOAK_URL")
        .trim_end_matches('/')
        .to_string()
}

#[derive(Clone)]
struct Variant {
    issuer: String,
    client_secret: Option<String>,
    client_id: String,
    service: bool,
    audiences: Vec<String>,
    external: Option<String>,
    jwks_url: Option<String>,
}

impl Variant {
    fn good() -> Variant {
        Variant {
            issuer: format!("{}/realms/vezha", base()),
            client_secret: None,
            client_id: "vezha-api".into(),
            service: true,
            audiences: vec![],
            external: std::env::var("VEZHA_TEST_EXTERNAL_ISSUER").ok(),
            jwks_url: None,
        }
    }

    fn handle(&self) -> Handle {
        handle(OidcSettings {
            issuer_url: self.issuer.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            scope: "openid profile email".into(),
            external_issuer_url: self.external.clone(),
            token_url: None,
            userinfo_url: None,
            jwks_url: self.jwks_url.clone(),
            service_client_id: self.service.then(|| "vezha-service".to_string()),
            service_client_secret: self.service.then(|| "test-only-service-secret".to_string()),
            admin_username: if self.service {
                String::new()
            } else {
                "admin".into()
            },
            admin_password: if self.service {
                String::new()
            } else {
                "test-only-admin-password".into()
            },
            audiences: self.audiences.clone(),
            jwks_ttl: StdDuration::from_secs(300),
        })
    }
}

fn unit(r: Result<(), ApiError>) -> String {
    match r {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("{} {:#010x}", e.status.as_u16(), e.code),
    }
}

fn err(e: &ApiError) -> String {
    format!("{} {:#010x}", e.status.as_u16(), e.code)
}

struct Rows(Vec<String>);

impl Rows {
    fn row(&mut self, name: &str, value: impl std::fmt::Debug) {
        self.0.push(format!("R: {name} => {value:?}"));
    }

    fn finish(self) {
        let text = self.0.join("\n") + "\n";
        match std::env::var("QA_DIFF_OUT") {
            Ok(dir) => {
                std::fs::create_dir_all(&dir).expect("create the output directory");
                std::fs::write(format!("{dir}/R.rows"), &text).expect("write the rows");
                println!("QA_DIFF_ROWS R {}", self.0.len());
            }
            Err(_) => {
                // without the recording directory the rows are only shown (the comparison is the two trees' `diff`)
                println!("{text}");
            }
        }
    }
}

/// The master-realm admin session of the test itself.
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

    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut r = self
            .http
            .request(method, format!("{}/admin/realms/vezha{path}", base()))
            .bearer_auth(&self.bearer);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let status = resp.status().as_u16();
        let v = resp.json::<Value>().await.unwrap_or(Value::Null);
        (status, v)
    }

    async fn find(&self, email: &str) -> Option<String> {
        let (_, v) = self
            .send(
                reqwest::Method::GET,
                &format!("/users?email={email}&exact=true"),
                None,
            )
            .await;
        v.as_array()
            .and_then(|a| a.first())
            .and_then(|u| u["id"].as_str())
            .map(str::to_string)
    }

    async fn user(&self, id: &str) -> Value {
        self.send(reqwest::Method::GET, &format!("/users/{id}"), None)
            .await
            .1
    }

    async fn roles_of(&self, id: &str) -> Vec<String> {
        let (_, v) = self
            .send(
                reqwest::Method::GET,
                &format!("/users/{id}/role-mappings/realm"),
                None,
            )
            .await;
        let mut names: Vec<String> = v
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|r| r["name"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        names.retain(|n| n == "platform-admin" || n == "customer");
        names.sort();
        names
    }
}

fn email(tag: &str) -> String {
    format!("qa-{tag}-{}@real.example.test", Uuid::new_v4().simple())
}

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

fn password_form(user: &str, pw: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".into(), "password".into()),
        ("username".into(), user.into()),
        ("password".into(), pw.into()),
        ("scope".into(), "openid profile email".into()),
    ]
}

fn token_shape(r: Result<OidcTokenResponse, ApiError>) -> String {
    match r {
        Ok(t) => format!(
            "ok access={} refresh={} expires={}",
            !t.access_token.is_empty(),
            !t.refresh_token.is_empty(),
            t.expires_in > 0
        ),
        Err(e) => err(&e),
    }
}

fn jwt_part(token: &str, n: usize) -> Value {
    let part = token.split('.').nth(n).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// A counting, switchable TCP forwarder in front of the real server: while `down` is set every new connection is closed at once.
struct Forwarder {
    addr: std::net::SocketAddr,
    down: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Forwarder {
    async fn start(target: std::net::SocketAddr) -> Forwarder {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::default();
        let (d, a, c) = (down.clone(), accepted.clone(), conns.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                a.fetch_add(1, Ordering::SeqCst);
                if d.load(Ordering::SeqCst) {
                    drop(inbound);
                    continue;
                }
                let handle = tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                c.lock().unwrap().push(handle);
            }
        });
        Forwarder {
            addr,
            down,
            accepted,
            conns,
            task,
        }
    }

    /// The server goes away (or comes back): going away also cuts the connections that are open (a pooled keep-alive connection
    /// would otherwise carry the next request across the "outage").
    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
        if down {
            for handle in self.conns.lock().unwrap().drain(..) {
                handle.abort();
            }
        }
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn target_addr() -> std::net::SocketAddr {
    use std::net::ToSocketAddrs;
    let url = base();
    let hostport = url
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    hostport.to_socket_addrs().unwrap().next().unwrap()
}

#[tokio::test]
#[ignore = "needs a real Keycloak (VEZHA_TEST_KEYCLOAK_URL)"]
async fn qa_o3b_real_keycloak_differential() {
    let mut t = Rows(Vec::new());
    let raw = Raw::new().await;
    let good = Variant::good();
    let h = good.handle();
    let (tok, exp) = request_keycloak_admin_token(&h).await.unwrap();
    t.row(
        "admin token / service account",
        (!tok.is_empty(), exp.is_some()),
    );

    // ---- the admin token over odd configurations
    let mut variants: Vec<(&str, Variant)> = Vec::new();
    variants.push(("issuer with trailing slashes", {
        let mut v = Variant::good();
        v.issuer = format!("{}/realms/vezha//", base());
        v
    }));
    variants.push(("issuer without /realms/", {
        let mut v = Variant::good();
        v.issuer = format!("{}/identity", base());
        v
    }));
    variants.push(("realm in another case", {
        let mut v = Variant::good();
        v.issuer = format!("{}/realms/VEZHA", base());
        v
    }));
    variants.push(("admin user flow", {
        let mut v = Variant::good();
        v.service = false;
        v
    }));
    variants.push(("a path prefix before /realms/", {
        let mut v = Variant::good();
        v.issuer = format!("{}/auth/realms/vezha", base());
        v
    }));
    for (name, v) in &variants {
        t.row(
            &format!("admin token / {name}"),
            request_keycloak_admin_token(&v.handle())
                .await
                .map(|(t, e)| (!t.is_empty(), e.is_some()))
                .map_err(|e| err(&e)),
        );
    }

    // ---- users: create, conflicts, odd inputs, the stored shape
    let mut ids: Vec<String> = Vec::new();
    for (tag, display, mail_edit) in [
        ("plain", "Ann Lee", 0),
        ("onename", "Solo", 0),
        ("empty", "", 0),
        ("spaces", "   ", 0),
        ("long", &"N".repeat(300) as &str, 0),
        ("upper", "Up Per", 1),
        ("plus", "Pl Us", 2),
    ] {
        let mut mail = email(tag);
        match mail_edit {
            1 => mail = mail.to_uppercase(),
            2 => mail = mail.replace('@', "+x@"),
            _ => {}
        }
        let got = unit(create_keycloak_user(&h, &tok, &mail, "Contract-Pw-1", display).await);
        let stored = match raw.find(&mail.to_lowercase()).await {
            Some(id) => {
                let u = raw.user(&id).await;
                ids.push(id);
                json!([
                    u["emailVerified"],
                    u["enabled"],
                    u["firstName"],
                    u["lastName"]
                ])
            }
            None => json!(null),
        };
        t.row(&format!("create_user / {tag}"), (got, stored));
    }
    let dup = email("dup");
    t.row(
        "create_user / first",
        unit(create_keycloak_user(&h, &tok, &dup, "Contract-Pw-1", "D U").await),
    );
    t.row(
        "create_user / the same address",
        unit(create_keycloak_user(&h, &tok, &dup, "Contract-Pw-1", "D U").await),
    );
    t.row(
        "create_user / the same address in capitals",
        unit(create_keycloak_user(&h, &tok, &dup.to_uppercase(), "Contract-Pw-1", "D U").await),
    );
    for (name, mail) in [
        ("an empty address", String::new()),
        (
            "an address with a space",
            "a b@real.example.test".to_string(),
        ),
        ("not an address", "no-at-sign".to_string()),
        (
            "an address with a quote",
            "a\"b@real.example.test".to_string(),
        ),
    ] {
        t.row(
            &format!("create_user / {name}"),
            unit(create_keycloak_user(&h, &tok, &mail, "Contract-Pw-1", "X Y").await),
        );
    }
    t.row(
        "create_user / an empty password",
        unit(create_keycloak_user(&h, &tok, &email("nopw"), "", "X Y").await),
    );
    t.row(
        "create_user / a refused admin token",
        unit(
            create_keycloak_user(&h, "not.a.token", &email("badtok"), "Contract-Pw-1", "X Y").await,
        ),
    );
    t.row(
        "create_user / an admin token with a newline",
        unit(create_keycloak_user(&h, "to\nken", &email("nl"), "Contract-Pw-1", "X Y").await),
    );

    // ---- block, unblock, delete, exists, the role
    let victim_mail = email("victim");
    create_keycloak_user(&h, &tok, &victim_mail, "Contract-Pw-1", "Vic Tim")
        .await
        .unwrap();
    let vid = raw.find(&victim_mail).await.unwrap();
    for (name, enabled) in [
        ("block", false),
        ("block again", false),
        ("unblock", true),
        ("unblock again", true),
    ] {
        let got = unit(keycloak_set_user_enabled(&h, &tok, &vid, enabled).await);
        t.row(
            &format!("{name}"),
            (got, raw.user(&vid).await["enabled"].clone()),
        );
    }
    t.row(
        "exists / the user",
        keycloak_user_exists(&h, &tok, &vid)
            .await
            .map_err(|e| err(&e)),
    );
    let ghost = Uuid::new_v4().to_string();
    t.row(
        "exists / a ghost",
        keycloak_user_exists(&h, &tok, &ghost)
            .await
            .map_err(|e| err(&e)),
    );
    for id in ["not-a-uuid", "a%20b", "0", "x y", "a+b", "ünï", "a@b"] {
        t.row(
            &format!("exists / the id {id:?}"),
            keycloak_user_exists(&h, &tok, id)
                .await
                .map_err(|e| err(&e)),
        );
        t.row(
            &format!("block / the id {id:?}"),
            unit(keycloak_set_user_enabled(&h, &tok, id, false).await),
        );
        t.row(
            &format!("delete / the id {id:?}"),
            unit(keycloak_delete_user(&h, &tok, id).await),
        );
    }
    t.row(
        "exists / a refused admin token",
        keycloak_user_exists(&h, "x.y.z", &vid)
            .await
            .map_err(|e| err(&e)),
    );
    t.row(
        "block / a ghost",
        unit(keycloak_set_user_enabled(&h, &tok, &ghost, false).await),
    );
    for (name, grant) in [
        ("grant", true),
        ("grant again", true),
        ("remove", false),
        ("remove again", false),
        ("grant", true),
    ] {
        let got = unit(keycloak_set_platform_admin_role(&h, &tok, &vid, grant).await);
        t.row(&format!("role / {name}"), (got, raw.roles_of(&vid).await));
    }
    t.row(
        "role / a ghost",
        unit(keycloak_set_platform_admin_role(&h, &tok, &ghost, true).await),
    );
    t.row(
        "role / a refused admin token",
        unit(keycloak_set_platform_admin_role(&h, "x.y.z", &vid, true).await),
    );
    t.row(
        "role / the id not-a-uuid",
        unit(keycloak_set_platform_admin_role(&h, &tok, "not-a-uuid", true).await),
    );

    // ---- the watchdog
    let state = IdpStanding::new();
    let wid = Uuid::parse_str(&vid).unwrap();
    t.row(
        "watchdog / enabled admin",
        format!("{:?}", state.account(&h, wid).await),
    );
    keycloak_set_user_enabled(&h, &tok, &vid, false)
        .await
        .unwrap();
    state.forget(wid);
    t.row(
        "watchdog / blocked",
        format!("{:?}", state.account(&h, wid).await),
    );
    state.forget(wid);
    keycloak_delete_user(&h, &tok, &vid).await.unwrap();
    t.row(
        "watchdog / deleted",
        format!("{:?}", state.account(&h, wid).await),
    );
    let state2 = IdpStanding::new();
    let mut bad = Variant::good();
    bad.issuer = format!("{}/realms/nope", base());
    t.row(
        "watchdog / a realm that does not exist",
        format!("{:?}", state2.account(&bad.handle(), wid).await),
    );

    // ---- the token endpoint
    let (mail_a, mail_b) = (email("tka"), email("tkb"));
    create_keycloak_user(&h, &tok, &mail_a, "Contract-Pw-1", "Tok Ena")
        .await
        .unwrap();
    create_keycloak_user(&h, &tok, &mail_b, "Contract-Pw-1", "Tok Enb")
        .await
        .unwrap();
    let id_b = raw.find(&mail_b).await.unwrap();
    let id_a = raw.find(&mail_a).await.unwrap();
    keycloak_set_platform_admin_role(&h, &tok, &id_a, true)
        .await
        .unwrap();
    let mut f = password_form(&mail_a, "Contract-Pw-1");
    let a_tokens = exchange_oidc_token(&h, &mut f, "x").await.unwrap();
    t.row(
        "token / password grant",
        (
            !a_tokens.access_token.is_empty(),
            !a_tokens.refresh_token.is_empty(),
            a_tokens.expires_in > 0,
        ),
    );
    let mut f = password_form(&mail_a, "Contract-Pw-1");
    f.retain(|(k, _)| k != "scope");
    t.row(
        "token / password grant without a scope",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = password_form(&mail_a, "Contract-Pw-1");
    f.iter_mut().for_each(|(k, v)| {
        if k == "scope" {
            *v = "openid nonexistent-scope".into()
        }
    });
    t.row(
        "token / an unknown scope",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = password_form(&mail_a, "");
    t.row(
        "token / an empty password",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = password_form("", "x");
    t.row(
        "token / an empty user name",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = password_form(&mail_a.to_uppercase(), "Contract-Pw-1");
    t.row(
        "token / the address in capitals",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = password_form(&format!(" {mail_a} "), "Contract-Pw-1");
    t.row(
        "token / the address padded",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = password_form(&mail_a, &"p".repeat(10_000));
    t.row(
        "token / a 10000 byte password",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    // the confidential client
    for (name, secret) in [
        ("no secret", None),
        (
            "the secret",
            Some("test-only-confidential-secret".to_string()),
        ),
        ("a wrong secret", Some("nope".to_string())),
    ] {
        let mut v = Variant::good();
        v.client_id = "vezha-confidential".into();
        v.client_secret = secret;
        let mut f = password_form(&mail_a, "Contract-Pw-1");
        t.row(
            &format!("token / the confidential client with {name}"),
            token_shape(exchange_oidc_token(&v.handle(), &mut f, "x").await),
        );
    }
    let mut v = Variant::good();
    v.client_id = "no-such-client".into();
    let mut f = password_form(&mail_a, "Contract-Pw-1");
    t.row(
        "token / an unknown client",
        token_shape(exchange_oidc_token(&v.handle(), &mut f, "x").await),
    );
    // refresh
    let mut f = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), a_tokens.refresh_token.clone()),
    ];
    let refreshed = exchange_oidc_token(&h, &mut f, "x").await;
    t.row(
        "token / a refresh grant",
        match &refreshed {
            Ok(r) => format!(
                "ok access={} refresh={} expires={}",
                !r.access_token.is_empty(),
                !r.refresh_token.is_empty(),
                r.expires_in > 0
            ),
            Err(e) => err(e),
        },
    );
    let mut f = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        (
            "refresh_token".to_string(),
            format!("{}x", a_tokens.refresh_token),
        ),
    ];
    t.row(
        "token / a refresh token with a changed tail",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), String::new()),
    ];
    t.row(
        "token / an empty refresh token",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    let mut f = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), "c".to_string()),
        ("code_verifier".to_string(), "v".repeat(50)),
        (
            "redirect_uri".to_string(),
            "http://evil.example/cb".to_string(),
        ),
    ];
    t.row(
        "token / an authorization code with a foreign redirect",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    // a disabled user
    keycloak_set_user_enabled(&h, &tok, &id_b, false)
        .await
        .unwrap();
    let mut f = password_form(&mail_b, "Contract-Pw-1");
    t.row(
        "token / a disabled user",
        token_shape(exchange_oidc_token(&h, &mut f, "x").await),
    );
    keycloak_set_user_enabled(&h, &tok, &id_b, true)
        .await
        .unwrap();

    // ---- userinfo and the local check over real tokens
    let plain_tokens = {
        let mut f = password_form(&mail_b, "Contract-Pw-1");
        exchange_oidc_token(&h, &mut f, "x").await.unwrap()
    };
    let id_token = post_form(
        "vezha",
        vec![
            ("grant_type", "password".into()),
            ("client_id", "vezha-api".into()),
            ("username", mail_a.clone()),
            ("password", "Contract-Pw-1".into()),
            ("scope", "openid profile email".into()),
        ],
    )
    .await["id_token"]
        .as_str()
        .unwrap()
        .to_string();
    let openid_only = post_form(
        "vezha",
        vec![
            ("grant_type", "password".into()),
            ("client_id", "vezha-api".into()),
            ("username", mail_a.clone()),
            ("password", "Contract-Pw-1".into()),
            ("scope", "openid".into()),
        ],
    )
    .await["access_token"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let service_token = post_form(
        "vezha",
        vec![
            ("grant_type", "client_credentials".into()),
            ("client_id", "vezha-service".into()),
            ("client_secret", "test-only-service-secret".into()),
        ],
    )
    .await["access_token"]
        .as_str()
        .unwrap_or("")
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
    let confidential_token = post_form(
        "vezha",
        vec![
            ("grant_type", "password".into()),
            ("client_id", "vezha-confidential".into()),
            ("client_secret", "test-only-confidential-secret".into()),
            ("username", mail_a.clone()),
            ("password", "Contract-Pw-1".into()),
            ("scope", "openid profile email".into()),
        ],
    )
    .await["access_token"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let tokens: Vec<(&str, String)> = vec![
        ("an admin access token", a_tokens.access_token.clone()),
        (
            "a plain user access token",
            plain_tokens.access_token.clone(),
        ),
        ("an access token with the openid scope only", openid_only),
        ("the service account token", service_token),
        ("a master realm token", master_token),
        (
            "an access token of the confidential client",
            confidential_token,
        ),
        ("the id token of an admin", id_token),
        ("a refresh token", a_tokens.refresh_token.clone()),
        (
            "the refreshed access token",
            refreshed.map(|r| r.access_token).unwrap_or_default(),
        ),
    ];
    for (name, token) in &tokens {
        let ui = fetch_oidc_profile(&h, token).await;
        t.row(
            &format!("userinfo / {name}"),
            ui.map(|p| {
                (
                    Uuid::parse_str(&p.sub).is_ok(),
                    p.email.ends_with("@real.example.test"),
                    p.email_verified,
                    !p.name.is_empty(),
                )
            })
            .map_err(|e| err(&e)),
        );
        let verdict = verify_admin_role(&h, token).await;
        t.row(&format!("verdict / {name}"), format!("{verdict:?}"));
    }
    // the claims the realm puts in a real token, as the verifier reads them (shape only)
    let claims = jwt_part(&a_tokens.access_token, 1);
    t.row(
        "claims of a real admin token",
        (
            claims["iss"].is_string(),
            claims["aud"].clone(),
            claims["azp"].clone(),
            claims["realm_access"]["roles"]
                .as_array()
                .map(|r| r.iter().any(|x| x == "platform-admin")),
        ),
    );
    // the audience rule and the issuer rule over real tokens
    for aud in [
        "account",
        "vezha-api",
        "nobody",
        "vezha-confidential",
        " account , x ",
    ] {
        let mut v = Variant::good();
        v.audiences = aud
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        t.row(
            &format!("verdict / audience {aud:?} over the admin token"),
            format!(
                "{:?}",
                verify_admin_role(&v.handle(), &a_tokens.access_token).await
            ),
        );
    }
    let mut v = Variant::good();
    v.issuer = format!("{}/realms/other", base());
    v.external = None;
    t.row(
        "verdict / the admin token under another configured issuer",
        format!(
            "{:?}",
            verify_admin_role(&v.handle(), &a_tokens.access_token).await
        ),
    );
    let mut v = Variant::good();
    v.jwks_url = Some(format!(
        "{}/realms/master/protocol/openid-connect/certs",
        base()
    ));
    t.row(
        "verdict / the key set of ANOTHER realm",
        format!(
            "{:?}",
            verify_admin_role(&v.handle(), &a_tokens.access_token).await
        ),
    );
    // userinfo after the account is blocked and after it is deleted
    keycloak_set_user_enabled(&h, &tok, &id_b, false)
        .await
        .unwrap();
    t.row(
        "userinfo / the token of a user blocked since",
        fetch_oidc_profile(&h, &plain_tokens.access_token)
            .await
            .map(|_| ())
            .map_err(|e| err(&e)),
    );
    t.row(
        "verdict / the token of a user blocked since",
        format!(
            "{:?}",
            verify_admin_role(&h, &plain_tokens.access_token).await
        ),
    );
    keycloak_delete_user(&h, &tok, &id_b).await.unwrap();
    t.row(
        "userinfo / the token of a user deleted since",
        fetch_oidc_profile(&h, &plain_tokens.access_token)
            .await
            .map(|_| ())
            .map_err(|e| err(&e)),
    );
    // a revoked session: log out the admin's session and read userinfo with its token
    let logout = reqwest::Client::new()
        .post(format!(
            "{}/realms/vezha/protocol/openid-connect/logout",
            base()
        ))
        .form(&[
            ("client_id", "vezha-api"),
            ("refresh_token", a_tokens.refresh_token.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    t.row("logout status", logout);
    t.row(
        "userinfo / the token of a logged-out session",
        fetch_oidc_profile(&h, &a_tokens.access_token)
            .await
            .map(|_| ())
            .map_err(|e| err(&e)),
    );
    t.row(
        "verdict / the token of a logged-out session (the local check cannot know)",
        format!("{:?}", verify_admin_role(&h, &a_tokens.access_token).await),
    );

    // ---- the provider unreachable, then back: a forwarder in front of the real server for the key set only
    let fw = Forwarder::start(target_addr()).await;
    let mail_c = email("fwd");
    create_keycloak_user(&h, &tok, &mail_c, "Contract-Pw-1", "Fo Rward")
        .await
        .unwrap();
    let id_c = raw.find(&mail_c).await.unwrap();
    keycloak_set_platform_admin_role(&h, &tok, &id_c, true)
        .await
        .unwrap();
    let c_token = {
        let mut f = password_form(&mail_c, "Contract-Pw-1");
        exchange_oidc_token(&h, &mut f, "x")
            .await
            .unwrap()
            .access_token
    };
    let mut v = Variant::good();
    v.jwks_url = Some(format!(
        "http://{}/realms/vezha/protocol/openid-connect/certs",
        fw.addr
    ));
    let hf = v.handle();
    t.row(
        "key set outage / the forwarder is up, cold cache",
        format!("{:?}", verify_admin_role(&hf, &c_token).await),
    );
    fw.set_down(true);
    t.row(
        "key set outage / down, fresh cache",
        format!("{:?}", verify_admin_role(&hf, &c_token).await),
    );
    age(&hf, 301);
    t.row(
        "key set outage / down, stale cache",
        format!("{:?}", verify_admin_role(&hf, &c_token).await),
    );
    age(&hf, 11);
    fw.set_down(false);
    t.row(
        "key set outage / back up",
        format!("{:?}", verify_admin_role(&hf, &c_token).await),
    );
    let cold = v.handle();
    fw.set_down(true);
    t.row(
        "key set outage / down, cold cache",
        format!("{:?}", verify_admin_role(&cold, &c_token).await),
    );
    let _ = fw.accepted.load(Ordering::SeqCst);
    fw.set_down(false);

    // ---- a real rotation: a new signing key of higher priority becomes the active one, with a cold and with a warm cache
    let realm_json = raw.send(reqwest::Method::GET, "", None).await.1;
    let warm = good.handle();
    t.row(
        "rotation / warm up",
        format!("{:?}", verify_admin_role(&warm, &c_token).await),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let created = raw
        .send(
            reqwest::Method::POST,
            "/components",
            Some(json!({
                "name": format!("qa-rotated-{}", Uuid::new_v4().simple()),
                "providerId": "rsa-generated",
                "providerType": "org.keycloak.keys.KeyProvider",
                "parentId": realm_json["id"],
                "config": { "priority": [(now * 10).to_string()], "keySize": ["2048"], "enabled": ["true"], "active": ["true"] },
            })),
        )
        .await
        .0;
    t.row("rotation / the key is created", created);
    let mut f = password_form(&mail_c, "Contract-Pw-1");
    let new_token = exchange_oidc_token(&h, &mut f, "x")
        .await
        .unwrap()
        .access_token;
    t.row(
        "rotation / the realm signs with another key",
        jwt_part(&new_token, 0)["kid"] != jwt_part(&c_token, 0)["kid"],
    );
    t.row(
        "rotation / the new key's token, warm cache",
        format!("{:?}", verify_admin_role(&warm, &new_token).await),
    );
    t.row(
        "rotation / the old key's token still verifies",
        format!("{:?}", verify_admin_role(&warm, &c_token).await),
    );
    let cold = good.handle();
    t.row(
        "rotation / the new key's token, cold cache",
        format!("{:?}", verify_admin_role(&cold, &new_token).await),
    );
    keycloak_delete_user(&h, &tok, &id_c).await.unwrap();
    keycloak_delete_user(&h, &tok, &id_a).await.unwrap();
    for id in ids {
        let _ = keycloak_delete_user(&h, &tok, &id).await;
    }
    t.finish();
}
