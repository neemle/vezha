//! VEZHA-36 O3b: the GOLDEN of the backend's identity facades (`get_keycloak_admin_token`, `create_keycloak_user`,
//! `keycloak_set_user_enabled`, `keycloak_delete_user`, `keycloak_set_platform_admin_role`, `keycloak_user_exists`,
//! `exchange_oidc_token`, `fetch_oidc_profile`, `verify_admin_role` and the session watchdog's `IdpStanding::account`).
//!
//! It was recorded FIRST, against the reference implementation (the backend's own `reqwest` / `jsonwebtoken` code, before O3b
//! moved the call sites onto the `vezha-adapter-keycloak` adapter), and the file `identity_facade_golden.txt` next to this one
//! is that recording: every row is `scenario => what the facade answered` (the success value, or `status code message` of the
//! `ApiError`), plus, for the calls that send something, the request the identity provider SAW (`METHOD path [bearer] body`).
//! The same scenarios run, unchanged, against the migrated facades (through `Ports` into the adapter): a row that differs is a
//! change of behaviour of the backend's own API.
//!
//! The server is a scripted loopback HTTP server (`Idp` below): every request is recorded, every answer is chosen by the
//! scenario, including the nasty ones (a connection that is dropped, a body that is not JSON). The verdicts of
//! `verify_admin_role` run against the OIDC stub's real RS256 key set and tokens.
//!
//! Recording: `VEZHA_IDENTITY_GOLDEN_OUT=<path> cargo test ... identity_facade_golden` writes the rows to `<path>` instead of
//! comparing them. Not set in CI; the committed file is what is compared.
//!
//! What O3b changes ON PURPOSE is not in this file (the old answer would fail after the migration): a token without `iss`, a
//! redirect to another host, a body over 1 MiB, an id that is more than one path segment, the text of a transport log line.
//! Those are pinned by `identity_hardening_tests.rs` (the new answer) and listed in `rust-backend/TESTING.md`, `## VEZHA-36 O3b`.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::oidc_stub::{IdentityRig, JwksMode, OidcStub, TokenSpec};
use crate::stub_net::{StubTask, accept_loop, bind_loopback};
use crate::*;

const GOLDEN: &str = include_str!("identity_facade_golden.txt");

// ---- the handle the facades take: the ONLY lines of this file O3b changes ------------------------------------------------

/// What the facades take as their first argument (O3b): the identity provider as the composition root builds it, whose `Ports` the
/// facades call. (Recorded with the reference configuration, `Arc<OidcConfig>`, in the same two functions.)
pub(crate) type Handle = Arc<IdentityRig>;

fn handle(settings: OidcSettings) -> Handle {
    IdentityRig::build(settings)
}

fn stub_handle(stub: &OidcStub, extra: &[(&str, &str)]) -> Handle {
    stub.rig_with(extra)
}

// ---- the scripted identity provider -----------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct Req {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) bearer: bool,
    pub(crate) body: String,
}

#[derive(Clone)]
pub(crate) enum R {
    Json(u16, Value),
    Text(u16, &'static str),
    Status(u16),
    Created(&'static str),
    Drop,
    /// (O3b hardening tests) A redirect with this status to this `Location`.
    Redirect(u16, String),
    /// (O3b hardening tests) This status with exactly these body bytes (`application/json`).
    Body(u16, Vec<u8>),
}

pub(crate) struct Idp {
    pub(crate) addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Req>>>,
    _task: StubTask,
}

impl Idp {
    pub(crate) async fn start(script: impl Fn(&Req) -> R + Send + Sync + 'static) -> Idp {
        let (listener, addr) = bind_loopback("golden identity provider").await;
        Idp::serve_on(listener, addr, script)
    }

    /// (O3b hardening tests) The same server on ANOTHER loopback address (`127.0.0.2`: the whole of 127.0.0.0/8 is local on Linux, so
    /// that is another HOST for the redirect rule, which may listen on the very port of the first).
    pub(crate) async fn start_on(
        ip: &str,
        script: impl Fn(&Req) -> R + Send + Sync + 'static,
    ) -> Idp {
        let listener = tokio::net::TcpListener::bind((ip, 0))
            .await
            .unwrap_or_else(|e| panic!("bind {ip}: {e}"));
        let addr = listener.local_addr().unwrap();
        Idp::serve_on(listener, addr, script)
    }

    fn serve_on(
        listener: tokio::net::TcpListener,
        addr: std::net::SocketAddr,
        script: impl Fn(&Req) -> R + Send + Sync + 'static,
    ) -> Idp {
        let seen: Arc<Mutex<Vec<Req>>> = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(script);
        let log = seen.clone();
        let task = accept_loop(listener, move |stream| {
            let script = script.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let _ = serve(stream, script, log).await;
            });
        });
        Idp {
            addr,
            seen,
            _task: task,
        }
    }

    pub(crate) fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(crate) fn requests(&self) -> Vec<Req> {
        self.seen.lock().unwrap().clone()
    }

    /// What the provider saw, one line per request: `METHOD path [bearer] body`.
    fn seen_lines(&self) -> String {
        let lines: Vec<String> = self
            .requests()
            .iter()
            .map(|r| {
                format!(
                    "{} {}{}{}",
                    r.method,
                    r.path,
                    if r.bearer { " [bearer]" } else { "" },
                    if r.body.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", r.body)
                    }
                )
            })
            .collect();
        lines.join(" | ")
    }
}

async fn serve(
    mut stream: TcpStream,
    script: Arc<dyn Fn(&Req) -> R + Send + Sync>,
    log: Arc<Mutex<Vec<Req>>>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut bearer = false;
    let mut want = 0usize;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "authorization" => bearer = v.trim().to_ascii_lowercase().starts_with("bearer "),
            "content-length" => want = v.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < want {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(want);
    let request = Req {
        method,
        path,
        bearer,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    log.lock().unwrap().push(request.clone());
    let (status, headers, payload): (u16, Vec<(&str, String)>, Vec<u8>) = match script(&request) {
        R::Drop => return Ok(()),
        R::Json(status, value) => (
            status,
            vec![("content-type", "application/json".to_string())],
            serde_json::to_vec(&value).unwrap(),
        ),
        R::Text(status, text) => (
            status,
            vec![("content-type", "text/plain".to_string())],
            text.as_bytes().to_vec(),
        ),
        R::Status(status) => (status, Vec::new(), Vec::new()),
        R::Created(location) => (201, vec![("location", location.to_string())], Vec::new()),
        R::Redirect(status, location) => (status, vec![("location", location)], Vec::new()),
        R::Body(status, bytes) => (
            status,
            vec![("content-type", "application/json".to_string())],
            bytes,
        ),
    };
    let mut out = format!("HTTP/1.1 {status} X\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        payload.len()
    ));
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.shutdown().await
}

// ---- the rows ---------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Rows(Vec<String>);

impl Rows {
    fn row(&mut self, name: &str, value: impl std::fmt::Display) {
        self.0.push(format!("{name} => {value}"));
    }

    fn finish(self, golden: &str) {
        let actual = self.0.join("\n") + "\n";
        if let Ok(path) = std::env::var("VEZHA_IDENTITY_GOLDEN_OUT") {
            std::fs::write(&path, &actual).expect("write the golden rows");
            println!("wrote {} golden rows to {path}", self.0.len());
            return;
        }
        let want: Vec<&str> = golden.lines().collect();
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
            "the identity facades differ from the golden ({} rows differ of {} golden):\n{}",
            diffs.len(),
            want.len(),
            diffs.join("\n")
        );
    }
}

fn unit(result: Result<(), ApiError>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(e) => err(&e),
    }
}

pub(crate) fn err(e: &ApiError) -> String {
    format!("{} {:#010x} {}", e.status.as_u16(), e.code, e.message)
}

const SERVICE_ID: &str = "vezha-service";
const SERVICE_SECRET: &str = "golden-service-secret";

pub(crate) fn settings_for(origin: &str, tweak: impl FnOnce(&mut OidcSettings)) -> OidcSettings {
    let mut settings = OidcSettings {
        issuer_url: format!("{origin}/realms/vezha"),
        client_id: "vezha-api".to_string(),
        client_secret: None,
        scope: "openid profile email".to_string(),
        external_issuer_url: None,
        token_url: None,
        userinfo_url: None,
        jwks_url: None,
        service_client_id: Some(SERVICE_ID.to_string()),
        service_client_secret: Some(SERVICE_SECRET.to_string()),
        admin_username: String::new(),
        admin_password: String::new(),
        audiences: Vec::new(),
        jwks_ttl: StdDuration::from_secs(300),
    };
    tweak(&mut settings);
    settings
}

pub(crate) fn with_service(idp: &Idp) -> Handle {
    handle(settings_for(&idp.origin(), |_| {}))
}

fn with_admin_user(idp: &Idp) -> Handle {
    handle(settings_for(&idp.origin(), |s| {
        s.service_client_id = None;
        s.service_client_secret = None;
        s.admin_username = "golden-admin".to_string();
        s.admin_password = "golden-admin-password".to_string();
    }))
}

pub(crate) const TOKEN_PATH: &str = "/realms/vezha/protocol/openid-connect/token";
pub(crate) const ADMIN: &str = "/admin/realms/vezha";

pub(crate) fn ok_token() -> R {
    R::Json(200, json!({"access_token": "admin-tok", "expires_in": 60}))
}

// ---- the scenarios ----------------------------------------------------------------------------------------------------

async fn admin_token_rows(rows: &mut Rows) {
    // both flows, what they send, what they return
    let idp = Idp::start(|_| ok_token()).await;
    let got = get_keycloak_admin_token(&with_service(&idp)).await;
    rows.row(
        "admin token / service account",
        format!("{got:?} sent: {}", idp.seen_lines()),
    );
    let idp = Idp::start(|_| ok_token()).await;
    let got = get_keycloak_admin_token(&with_admin_user(&idp)).await;
    rows.row(
        "admin token / admin user",
        format!("{got:?} sent: {}", idp.seen_lines()),
    );
    // a service id without its secret falls back to the admin user
    let idp = Idp::start(|_| ok_token()).await;
    let h = handle(settings_for(&idp.origin(), |s| {
        s.service_client_secret = None;
        s.admin_username = "golden-admin".to_string();
        s.admin_password = "golden-admin-password".to_string();
    }));
    let got = get_keycloak_admin_token(&h).await;
    rows.row(
        "admin token / a service id without its secret falls back to the admin user",
        format!("{got:?} sent: {}", idp.seen_lines()),
    );
    // the expiry
    for (name, body) in [
        ("no expiry", json!({"access_token": "t"})),
        (
            "a string expiry",
            json!({"access_token": "t", "expires_in": "300"}),
        ),
        (
            "a negative expiry",
            json!({"access_token": "t", "expires_in": -5}),
        ),
        (
            "a float expiry",
            json!({"access_token": "t", "expires_in": 60.5}),
        ),
    ] {
        let idp = Idp::start(move |_| R::Json(200, body.clone())).await;
        rows.row(
            &format!("admin token / {name}"),
            format!(
                "{:?}",
                request_keycloak_admin_token(&with_service(&idp)).await
            ),
        );
    }
    // the failures
    let cases: Vec<(&str, R)> = vec![
        (
            "a 401",
            R::Json(401, json!({"error": "unauthorized_client"})),
        ),
        ("a 500", R::Status(500)),
        (
            "a 503 with a body that echoes the secret",
            R::Text(503, "golden-service-secret"),
        ),
        (
            "a body that is not JSON",
            R::Text(200, "<html>not json</html>"),
        ),
        ("an empty body", R::Status(200)),
        ("no access_token", R::Json(200, json!({"expires_in": 60}))),
        (
            "an access_token that is not text",
            R::Json(200, json!({"access_token": 5})),
        ),
        (
            "a null access_token",
            R::Json(200, json!({"access_token": null})),
        ),
        ("a connection that is dropped", R::Drop),
    ];
    for (name, reply) in cases {
        let idp = Idp::start(move |_| reply.clone()).await;
        let got = get_keycloak_admin_token(&with_service(&idp)).await;
        rows.row(
            &format!("admin token / {name}"),
            match got {
                Ok(t) => format!("ok {t}"),
                Err(e) => err(&e),
            },
        );
    }
    // nothing listens
    let closed = Idp::start(|_| R::Drop).await;
    let h = with_service(&closed);
    let addr = closed.addr;
    drop(closed);
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_err() {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    rows.row(
        "admin token / nothing listens",
        match get_keycloak_admin_token(&h).await {
            Ok(_) => "ok".to_string(),
            Err(e) => err(&e),
        },
    );
}

async fn create_user_rows(rows: &mut Rows) {
    let happy = |location: &'static str| {
        move |r: &Req| match (r.method.as_str(), r.path.as_str()) {
            ("POST", p) if p == format!("{ADMIN}/users") => R::Created(location),
            ("PUT", _) => R::Status(204),
            _ => R::Status(404),
        }
    };
    for (name, display) in [
        ("two words", "Ada Lovelace"),
        ("one word", "Cher"),
        ("three words", "Mary Jane Watson"),
        ("a trailing space", "Trailing "),
        ("non-ASCII", "Zoë Müller"),
        ("a quote and a backslash", "Quo\"te \\Back"),
    ] {
        let idp = Idp::start(happy("http://idp/admin/realms/vezha/users/new-id-1")).await;
        let got = create_keycloak_user(
            &with_service(&idp),
            "admin-tok",
            "ada@example.test",
            "Golden-Pw-1",
            display,
        )
        .await;
        rows.row(
            &format!("create user / {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    // the answers of the first call
    let first: Vec<(&str, R)> = vec![
        ("a 409", R::Status(409)),
        ("a 500", R::Text(500, "golden-password-echo")),
        ("a 401", R::Status(401)),
        ("a 403", R::Status(403)),
        ("a connection that is dropped", R::Drop),
        ("a 201 without a Location", R::Status(201)),
        (
            "a Location that ends in a slash",
            R::Created("http://idp/admin/realms/vezha/users/"),
        ),
        ("a Location that is only a name", R::Created("new-id-2")),
    ];
    for (name, reply) in first {
        let idp = Idp::start(move |_| reply.clone()).await;
        let got = create_keycloak_user(
            &with_service(&idp),
            "admin-tok",
            "a@example.test",
            "pw",
            "A B",
        )
        .await;
        rows.row(
            &format!("create user / first call: {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    // the answers of the second call (the password reset)
    let second: Vec<(&str, R)> = vec![
        ("a 500", R::Text(500, "golden-password-echo")),
        ("a 400", R::Status(400)),
        ("a 404", R::Status(404)),
        ("a connection that is dropped", R::Drop),
    ];
    for (name, reply) in second {
        let idp = Idp::start(move |r| {
            if r.method == "POST" {
                R::Created("http://idp/admin/realms/vezha/users/new-id-3")
            } else {
                reply.clone()
            }
        })
        .await;
        let got = create_keycloak_user(
            &with_service(&idp),
            "admin-tok",
            "a@example.test",
            "pw",
            "A B",
        )
        .await;
        rows.row(
            &format!("create user / password reset: {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
}

async fn user_call_rows(rows: &mut Rows) {
    // block / unblock / delete: the statuses that count as a result
    let statuses: [(&str, R); 7] = [
        ("a 204", R::Status(204)),
        ("a 200", R::Json(200, json!({}))),
        ("a 404", R::Status(404)),
        ("a 401", R::Status(401)),
        ("a 500", R::Text(500, "golden-echo")),
        ("a 302", R::Status(302)),
        ("a connection that is dropped", R::Drop),
    ];
    for (name, reply) in &statuses {
        for (call, enabled) in [("block", false), ("unblock", true)] {
            let reply = reply.clone();
            let idp = Idp::start(move |_| reply.clone()).await;
            let got =
                keycloak_set_user_enabled(&with_service(&idp), "admin-tok", "user-1", enabled)
                    .await;
            rows.row(
                &format!("{call} / {name}"),
                format!("{} sent: {}", unit(got), idp.seen_lines()),
            );
        }
        let reply = reply.clone();
        let idp = Idp::start(move |_| reply.clone()).await;
        let got = keycloak_delete_user(&with_service(&idp), "admin-tok", "user-1").await;
        rows.row(
            &format!("delete / {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    // does the user exist
    let exists: [(&str, R); 6] = [
        (
            "a 200 with a user",
            R::Json(200, json!({"id": "user-1", "enabled": true})),
        ),
        ("a 200 whose body is not JSON", R::Text(200, "garbage")),
        ("a 404", R::Status(404)),
        ("a 500", R::Status(500)),
        ("a 401", R::Status(401)),
        ("a connection that is dropped", R::Drop),
    ];
    for (name, reply) in exists {
        let idp = Idp::start(move |_| reply.clone()).await;
        let got = keycloak_user_exists(&with_service(&idp), "admin-tok", "user-1").await;
        rows.row(
            &format!("user exists / {name}"),
            format!(
                "{} sent: {}",
                match got {
                    Ok(present) => format!("ok {present}"),
                    Err(e) => err(&e),
                },
                idp.seen_lines()
            ),
        );
    }
}

async fn role_rows(rows: &mut Rows) {
    let role_path = format!("{ADMIN}/roles/platform-admin");
    let mapping_path = format!("{ADMIN}/users/user-1/role-mappings/realm");
    for (name, grant) in [("grant", true), ("remove", false)] {
        let (rp, mp) = (role_path.clone(), mapping_path.clone());
        let idp = Idp::start(move |r| {
            if r.path == rp {
                R::Json(200, json!({"id": "role-id-9", "name": "platform-admin"}))
            } else if r.path == mp {
                R::Status(204)
            } else {
                R::Status(404)
            }
        })
        .await;
        let got =
            keycloak_set_platform_admin_role(&with_service(&idp), "admin-tok", "user-1", grant)
                .await;
        rows.row(
            &format!("platform-admin role / {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    let lookups: Vec<(&str, R)> = vec![
        ("lookup: a 500", R::Status(500)),
        ("lookup: a 404", R::Status(404)),
        ("lookup: a connection that is dropped", R::Drop),
        ("lookup: a body that is not JSON", R::Text(200, "nope")),
        (
            "lookup: no id",
            R::Json(200, json!({"name": "platform-admin"})),
        ),
        (
            "lookup: an id that is not text",
            R::Json(200, json!({"id": 7})),
        ),
    ];
    for (name, reply) in lookups {
        let idp = Idp::start(move |_| reply.clone()).await;
        let got =
            keycloak_set_platform_admin_role(&with_service(&idp), "admin-tok", "user-1", true)
                .await;
        rows.row(
            &format!("platform-admin role / {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    let mappings: Vec<(&str, R)> = vec![
        ("mapping: a 404", R::Status(404)),
        ("mapping: a 500", R::Text(500, "echo")),
        ("mapping: a 409", R::Status(409)),
        ("mapping: a connection that is dropped", R::Drop),
    ];
    for (name, reply) in mappings {
        for (call, grant) in [("grant", true), ("remove", false)] {
            let (rp, reply) = (role_path.clone(), reply.clone());
            let idp = Idp::start(move |r| {
                if r.path == rp {
                    R::Json(200, json!({"id": "role-id-9"}))
                } else {
                    reply.clone()
                }
            })
            .await;
            let got =
                keycloak_set_platform_admin_role(&with_service(&idp), "admin-tok", "user-1", grant)
                    .await;
            rows.row(&format!("platform-admin role / {call} / {name}"), unit(got));
        }
    }
}

fn form_of(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn password_form() -> Vec<(String, String)> {
    form_of(&[
        ("grant_type", "password"),
        ("username", "ada@example.test"),
        ("password", "Golden-Pw-1"),
        ("scope", "openid profile email"),
    ])
}

fn code_form() -> Vec<(String, String)> {
    form_of(&[
        ("grant_type", "authorization_code"),
        ("code", "golden-code"),
        ("code_verifier", "golden-verifier"),
        ("redirect_uri", "http://localhost/cb"),
    ])
}

fn refresh_form() -> Vec<(String, String)> {
    form_of(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "golden-refresh"),
    ])
}

fn tokens(result: Result<OidcTokenResponse, ApiError>) -> String {
    match result {
        Ok(t) => format!(
            "ok access={} refresh={} expires_in={}",
            t.access_token, t.refresh_token, t.expires_in
        ),
        Err(e) => err(&e),
    }
}

async fn token_endpoint_rows(rows: &mut Rows) {
    let good = json!({"access_token": "acc-1", "refresh_token": "ref-1", "expires_in": 300});
    // what each grant sends, for a public and a confidential client
    for (name, form) in [
        ("password", password_form()),
        ("code", code_form()),
        ("refresh", refresh_form()),
    ] {
        for secret in [None, Some("golden-client-secret")] {
            let body = good.clone();
            let idp = Idp::start(move |_| R::Json(200, body.clone())).await;
            let h = handle(settings_for(&idp.origin(), |s| {
                s.client_secret = secret.map(str::to_string);
            }));
            let mut form = form.clone();
            let got = exchange_oidc_token(&h, &mut form, "the caller's text").await;
            rows.row(
                &format!(
                    "token endpoint / {name} grant, {} client",
                    if secret.is_some() {
                        "confidential"
                    } else {
                        "public"
                    }
                ),
                format!("{} sent: {}", tokens(got), idp.seen_lines()),
            );
        }
    }
    let cases: Vec<(&str, R)> = vec![
        ("a 400", R::Json(400, json!({"error": "invalid_grant"}))),
        ("a 401", R::Json(401, json!({"error": "invalid_client"}))),
        ("a 403", R::Status(403)),
        ("a 500", R::Text(500, "Golden-Pw-1")),
        ("a 503", R::Status(503)),
        ("a connection that is dropped", R::Drop),
        ("a 200 that is not JSON", R::Text(200, "<html>")),
        (
            "a 200 with no access_token",
            R::Json(200, json!({"refresh_token": "r"})),
        ),
        (
            "a 200 with no refresh_token",
            R::Json(200, json!({"access_token": "a", "expires_in": 5})),
        ),
        (
            "a 200 with an empty access_token",
            R::Json(200, json!({"access_token": "  ", "refresh_token": "r"})),
        ),
        (
            "a 200 with an empty refresh_token",
            R::Json(200, json!({"access_token": "a", "refresh_token": " "})),
        ),
        (
            "a 200 with no expiry",
            R::Json(200, json!({"access_token": "a", "refresh_token": "r"})),
        ),
        (
            "a 200 with a null expiry",
            R::Json(
                200,
                json!({"access_token": "a", "refresh_token": "r", "expires_in": null}),
            ),
        ),
        (
            "a 200 with a negative expiry",
            R::Json(
                200,
                json!({"access_token": "a", "refresh_token": "r", "expires_in": -9}),
            ),
        ),
        (
            "a 200 with a string expiry",
            R::Json(
                200,
                json!({"access_token": "a", "refresh_token": "r", "expires_in": "300"}),
            ),
        ),
    ];
    for (name, reply) in cases {
        let idp = Idp::start(move |_| reply.clone()).await;
        let mut form = password_form();
        let got = exchange_oidc_token(&with_service(&idp), &mut form, "the caller's text").await;
        rows.row(&format!("token endpoint / {name}"), tokens(got));
    }
    // an MCP token never leaves the process, in any field of any grant
    for (name, form) in [
        (
            "as the password",
            form_of(&[
                ("grant_type", "password"),
                ("username", "a@example.test"),
                ("password", "vzm_abcdefghijklmnopqrstuvwxyz0123456789"),
                ("scope", "openid"),
            ]),
        ),
        (
            "as the code",
            form_of(&[
                ("grant_type", "authorization_code"),
                ("code", " \"vzm_abcdefghijklmnopqrstuvwxyz0123456789"),
                ("code_verifier", "v"),
                ("redirect_uri", "http://localhost/cb"),
            ]),
        ),
        (
            "as the refresh token",
            form_of(&[
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    "auth_token= vzm_abcdefghijklmnopqrstuvwxyz0123456789",
                ),
            ]),
        ),
    ] {
        let idp = Idp::start(|_| R::Status(500)).await;
        let mut form = form;
        let got = exchange_oidc_token(&with_service(&idp), &mut form, "the caller's text").await;
        rows.row(
            &format!("token endpoint / an MCP token {name}"),
            format!("{} requests: {}", tokens(got), idp.requests().len()),
        );
    }
}

fn profile(result: Result<OidcUserInfoResponse, ApiError>) -> String {
    match result {
        Ok(p) => format!(
            "ok sub={} email={:?} name={:?} email_verified={}",
            p.sub, p.email, p.name, p.email_verified
        ),
        Err(e) => err(&e),
    }
}

async fn userinfo_rows(rows: &mut Rows) {
    let cases: Vec<(&str, R)> = vec![
        (
            "a full profile",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "ada@example.test", "name": "Ada", "email_verified": true}),
            ),
        ),
        (
            "an address to trim and lower-case",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "  Ada@Example.TEST ", "name": "Ada"}),
            ),
        ),
        (
            "email_verified as the text true",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "a@b.test", "email_verified": "true"}),
            ),
        ),
        (
            "email_verified as the text yes",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "a@b.test", "email_verified": "yes"}),
            ),
        ),
        (
            "email_verified false",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "a@b.test", "email_verified": false}),
            ),
        ),
        (
            "email_verified null",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "a@b.test", "email_verified": null}),
            ),
        ),
        (
            "email_verified a number",
            R::Json(
                200,
                json!({"sub": "s-1", "email": "a@b.test", "email_verified": 1}),
            ),
        ),
        (
            "no name",
            R::Json(200, json!({"sub": "s-1", "email": "a@b.test"})),
        ),
        ("no email", R::Json(200, json!({"sub": "s-1", "name": "N"}))),
        (
            "a blank email",
            R::Json(200, json!({"sub": "s-1", "email": "   "})),
        ),
        ("no sub", R::Json(200, json!({"email": "a@b.test"}))),
        ("a body that is not JSON", R::Text(200, "<html>")),
        ("a 401", R::Status(401)),
        ("a 403", R::Status(403)),
        ("a 400", R::Status(400)),
        ("a 404", R::Status(404)),
        ("a 500", R::Text(500, "golden-token")),
        ("a connection that is dropped", R::Drop),
    ];
    for (name, reply) in cases {
        let idp = Idp::start(move |_| reply.clone()).await;
        let got = fetch_oidc_profile(&with_service(&idp), "golden-token").await;
        rows.row(
            &format!("userinfo / {name}"),
            format!("{} sent: {}", profile(got), idp.seen_lines()),
        );
    }
    let idp = Idp::start(|_| R::Status(500)).await;
    for (name, token) in [
        ("an MCP token", "vzm_abcdefghijklmnopqrstuvwxyz0123456789"),
        (
            "an MCP token after a quote",
            "\"vzm_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "an MCP token after a blank",
            " vzm_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
    ] {
        let got = fetch_oidc_profile(&with_service(&idp), token).await;
        rows.row(
            &format!("userinfo / {name}"),
            format!("{} requests: {}", profile(got), idp.requests().len()),
        );
    }
}

fn verdict(v: AdminVerdict) -> String {
    format!("{v:?}")
}

async fn verdict_rows(rows: &mut Rows) {
    let stub = OidcStub::start().await;
    let h = stub_handle(&stub, &[]);
    let user = "golden@example.test";
    let tokens: Vec<(&str, String)> = vec![
        ("an admin", stub.mint(&TokenSpec::user(user).admin())),
        ("an ordinary user", stub.mint(&TokenSpec::user(user))),
        (
            "a token with the roles list empty",
            stub.mint(&TokenSpec::user(user).roles(&[])),
        ),
        (
            "a token with another realm role",
            stub.mint(&TokenSpec::user(user).roles(&["customer"])),
        ),
        (
            "a token with no realm_access at all",
            stub.mint(&TokenSpec::user(user).no_realm_access()),
        ),
        (
            "an expired admin",
            stub.mint(&TokenSpec::user(user).admin().expired()),
        ),
        (
            "an admin of another issuer",
            stub.mint(&TokenSpec::user(user).admin().wrong_issuer()),
        ),
        (
            "an admin signed by the rogue key under an unpublished kid",
            stub.mint(&TokenSpec::user(user).admin().rogue_key_unknown_kid()),
        ),
        (
            "an admin signed by the rogue key under the published kid",
            stub.mint(&TokenSpec::user(user).admin().signed_by_rogue_key()),
        ),
        (
            "an admin with no kid",
            stub.mint(&TokenSpec::user(user).admin().without_kid()),
        ),
        (
            "the HS256 algorithm-confusion token",
            stub.mint_hs256_confusion(user),
        ),
        ("garbage", "not-a-token".to_string()),
        ("an empty token", String::new()),
    ];
    for (name, token) in &tokens {
        rows.row(
            &format!("verify admin role / {name}"),
            verdict(verify_admin_role(&h, token).await),
        );
    }
    rows.row(
        "verify admin role / key set fetches over the whole list above",
        stub.jwks_hits(),
    );
    // the issuer is either of the two configured URLs
    let external = "https://auth.example.test/realms/vezha";
    let h2 = stub_handle(&stub, &[("OIDC_EXTERNAL_ISSUER_URL", external)]);
    for (name, issuer) in [
        ("the external issuer", external.to_string()),
        ("the internal issuer", stub.issuer().to_string()),
        (
            "a third issuer",
            "https://elsewhere.test/realms/vezha".to_string(),
        ),
    ] {
        let token = stub.mint(&TokenSpec::user(user).admin().issuer(&issuer));
        rows.row(
            &format!("verify admin role / an admin whose issuer is {name}"),
            verdict(verify_admin_role(&h2, &token).await),
        );
    }
    // the audience rule
    let admin = stub.mint(&TokenSpec::user(user).admin());
    for (name, audience) in [
        ("the azp of the stub", "vezha"),
        ("the aud of the stub", "account"),
        ("neither", "nobody"),
        ("a list with the aud among others", "x, account ,y"),
    ] {
        let h = stub_handle(&stub, &[("OIDC_AUDIENCE", audience)]);
        rows.row(
            &format!("verify admin role / the audience is configured as {name}"),
            verdict(verify_admin_role(&h, &admin).await),
        );
    }
    // a key set that cannot be had
    for (name, mode) in [
        ("a 500", JwksMode::Status(500)),
        ("a body that is not a key set", JwksMode::Garbage),
        ("no keys", JwksMode::Body(r#"{"keys":[]}"#)),
        (
            "only keys of another type",
            JwksMode::Body(r#"{"keys":[{"kid":"k","kty":"EC","crv":"P-256","x":"a","y":"b"}]}"#),
        ),
    ] {
        let stub = OidcStub::start().await;
        stub.set_jwks_mode(mode);
        let h = stub_handle(&stub, &[]);
        let token = stub.mint(&TokenSpec::user(user).admin());
        let first = verdict(verify_admin_role(&h, &token).await);
        let second = verdict(verify_admin_role(&h, &token).await);
        rows.row(
            &format!("verify admin role / the key set is {name}"),
            format!("{first}, then {second}, fetches {}", stub.jwks_hits()),
        );
    }
}

// the watchdog's lookup

fn standing(account: crate::idp_standing::IdpAccount) -> String {
    format!("{account:?}")
}

/// The token endpoint gives a token; a user lookup gets `body`.
pub(crate) fn user_reply(body: R) -> impl Fn(&Req) -> R + Send + Sync + 'static {
    let user_prefix = format!("{ADMIN}/users/");
    move |r: &Req| {
        if r.path == TOKEN_PATH {
            ok_token()
        } else if r.path.starts_with(&user_prefix) {
            body.clone()
        } else {
            R::Status(404)
        }
    }
}

/// A user id that is the same in every run (the lookups print their path).
pub(crate) fn user(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

async fn watchdog_rows(rows: &mut Rows) {
    use crate::idp_standing::IdpStanding;
    let cases: Vec<(&str, R)> = vec![
        (
            "an enabled user",
            R::Json(200, json!({"id": "u", "enabled": true})),
        ),
        (
            "a disabled user",
            R::Json(200, json!({"id": "u", "enabled": false})),
        ),
        (
            "a user with no enabled flag",
            R::Json(200, json!({"id": "u"})),
        ),
        (
            "a user whose enabled is text",
            R::Json(200, json!({"id": "u", "enabled": "false"})),
        ),
        (
            "a user whose enabled is null",
            R::Json(200, json!({"id": "u", "enabled": null})),
        ),
        ("a body that is not JSON", R::Text(200, "<html>")),
        ("a 401", R::Status(401)),
        ("a 403", R::Status(403)),
        ("a 500", R::Status(500)),
        ("a 429", R::Status(429)),
        ("a connection that is dropped", R::Drop),
    ];
    for (name, reply) in cases {
        let idp = Idp::start(user_reply(reply)).await;
        let state = IdpStanding::new();
        let got = state.account(&with_service(&idp), user(1)).await;
        rows.row(
            &format!("watchdog / {name}"),
            format!("{} sent: {}", standing(got), idp.seen_lines()),
        );
    }
    // a 404: alone it reads as a misconfigured realm, among answers of existing users it is a deleted user
    let idp = Idp::start(user_reply(R::Status(404))).await;
    let state = IdpStanding::new();
    let got = state.account(&with_service(&idp), user(1)).await;
    rows.row(
        "watchdog / a 404 as the only answer",
        format!(
            "{} misconfiguration errors: {}",
            standing(got),
            state.misconfiguration_errors()
        ),
    );
    let seen_by_path = Arc::new(Mutex::new(0usize));
    let counter = seen_by_path.clone();
    let idp = Idp::start(move |r| {
        if r.path == TOKEN_PATH {
            return ok_token();
        }
        let mut n = counter.lock().unwrap();
        *n += 1;
        // the first three lookups find a user, the fourth does not
        if *n <= 3 {
            R::Json(200, json!({"enabled": true}))
        } else {
            R::Status(404)
        }
    })
    .await;
    let state = IdpStanding::new();
    let h = with_service(&idp);
    let mut answers = Vec::new();
    for n in 0..4 {
        answers.push(standing(state.account(&h, user(10 + n)).await));
    }
    rows.row(
        "watchdog / a 404 after three users that were found",
        format!(
            "{} misconfiguration errors: {}",
            answers.join(", "),
            state.misconfiguration_errors()
        ),
    );
    // every 2xx outcome is an answer, whatever the body: a 200 that is not JSON and a 200 without the flag count against the 404
    for (name, first) in [
        ("a 200 that is not JSON", R::Text(200, "<html>")),
        (
            "a 200 without the enabled flag",
            R::Json(200, json!({"id": "u"})),
        ),
        (
            "a 200 that says disabled",
            R::Json(200, json!({"enabled": false})),
        ),
    ] {
        let calls = Arc::new(Mutex::new(0usize));
        let counter = calls.clone();
        let idp = Idp::start(move |r| {
            if r.path == TOKEN_PATH {
                return ok_token();
            }
            let mut n = counter.lock().unwrap();
            *n += 1;
            if *n == 1 {
                first.clone()
            } else {
                R::Status(404)
            }
        })
        .await;
        let state = IdpStanding::new();
        let h = with_service(&idp);
        let a = standing(state.account(&h, user(20)).await);
        let b = standing(state.account(&h, user(21)).await);
        rows.row(
            &format!("watchdog / {name}, then a 404"),
            format!(
                "{a}, then {b}, misconfiguration errors: {}",
                state.misconfiguration_errors()
            ),
        );
    }
    // the admin token is cached across users and dropped when the provider refuses it
    let idp = Idp::start(user_reply(R::Json(200, json!({"enabled": true})))).await;
    let state = IdpStanding::new();
    let h = with_service(&idp);
    for n in 0..3 {
        state.account(&h, user(30 + n)).await;
    }
    let token_calls = idp
        .requests()
        .iter()
        .filter(|r| r.path == TOKEN_PATH)
        .count();
    rows.row(
        "watchdog / three users share one admin token",
        format!(
            "token requests: {token_calls}, lookups: {}",
            idp.requests().len() - token_calls
        ),
    );
    for status in [401u16, 403] {
        let idp = Idp::start(user_reply(R::Status(status))).await;
        let state = IdpStanding::new();
        let h = with_service(&idp);
        let a = standing(state.account(&h, user(40)).await);
        let b = standing(state.account(&h, user(41)).await);
        let token_calls = idp
            .requests()
            .iter()
            .filter(|r| r.path == TOKEN_PATH)
            .count();
        rows.row(
            &format!("watchdog / a {status} drops the cached admin token"),
            format!("{a}, {b}, token requests: {token_calls}"),
        );
    }
    // the admin token cannot be had: Unknown, and not asked again for every user of the tick
    for (name, reply) in [
        ("a 401", R::Status(401)),
        ("a connection that is dropped", R::Drop),
        ("no access_token", R::Json(200, json!({}))),
    ] {
        let idp = Idp::start(move |_| reply.clone()).await;
        let state = IdpStanding::new();
        let h = with_service(&idp);
        let a = standing(state.account(&h, user(50)).await);
        let b = standing(state.account(&h, user(51)).await);
        rows.row(
            &format!("watchdog / the admin token request gets {name}"),
            format!("{a}, {b}, requests: {}", idp.requests().len()),
        );
    }
    // an answer is reused for the same user inside its lifetime
    let idp = Idp::start(user_reply(R::Json(200, json!({"enabled": false})))).await;
    let state = IdpStanding::new();
    let h = with_service(&idp);
    let a = standing(state.account(&h, user(60)).await);
    let b = standing(state.account(&h, user(60)).await);
    let lookups = idp
        .requests()
        .iter()
        .filter(|r| r.path != TOKEN_PATH)
        .count();
    rows.row(
        "watchdog / one user asked twice inside the lifetime",
        format!("{a}, {b}, lookups: {lookups}"),
    );
}

#[tokio::test]
async fn the_identity_facades_answer_as_they_were_recorded() {
    let mut rows = Rows::default();
    admin_token_rows(&mut rows).await;
    create_user_rows(&mut rows).await;
    user_call_rows(&mut rows).await;
    role_rows(&mut rows).await;
    token_endpoint_rows(&mut rows).await;
    userinfo_rows(&mut rows).await;
    verdict_rows(&mut rows).await;
    watchdog_rows(&mut rows).await;
    rows.finish(GOLDEN);
}
