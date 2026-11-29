//! VEZHA-36 O3b QA: a SECOND differential of the backend's identity facades, over inputs the developer's golden does not hold.
//!
//! The reference answers are in `qa_o3b_diff_golden.txt`: they were recorded on the code of base commit `6fe3445b` (the backend's
//! own `reqwest` / `jsonwebtoken` code, before O3b deleted it; the tree `16ee1501` = that base plus the developer's golden tests,
//! built in a throw-away copy), by this very file with the two shim lines below swapped for their reference spelling
//! (`qa_o3b_diff_shim_ref.txt`). The test compares what the MIGRATED facades answer with that recording; a row that differs is
//! either listed in [`KNOWN`] (a difference the developer documented, pinned with its NEW value) or a failure.
//!
//! The scripted provider is a loopback HTTP server of this file (a copy of the golden's, with more nasty answers: a redirect, a
//! truncated body, a chunked body, a body that is not UTF-8). Tokens are minted by this file with the stub's key pair
//! (`TestKey::qa_sign`), so a claim the stub's `TokenSpec` cannot express can be tried (`nbf`, `iss` as a list, a header with no
//! `kid`, `alg: none`, PS256, RS384, a `kid` that is a number ...).
//!
//! Recording: `QA_DIFF_OUT=<dir>` writes `<dir>/<tag>.rows` instead of comparing; the two trees are then compared with `diff`.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::oidc_stub::{JwksMode, OidcStub, PRIMARY, PRIMARY_KID, ROGUE, ROGUE_KID};
use crate::stub_net::{StubTask, accept_loop, bind_loopback};
use crate::*;

const GOLDEN: &str = include_str!("qa_o3b_diff_golden.txt");

// SHIM-BEGIN: the ONLY lines that differ between the reference tree and the migrated one --------------------------------------
pub(crate) type Handle = Arc<crate::oidc_stub::IdentityRig>;

pub(crate) fn handle(settings: OidcSettings) -> Handle {
    crate::oidc_stub::IdentityRig::build(settings)
}

pub(crate) fn age(h: &Handle, secs: u64) {
    h.clock.advance(StdDuration::from_secs(secs));
}

// SHIM-END ------------------------------------------------------------------------------------------------------------------

fn stub_handle(stub: &OidcStub, extra: &[(&str, &str)]) -> Handle {
    handle(stub.settings(extra))
}

// ---- the scripted provider ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Req {
    method: String,
    path: String,
    host: String,
    bearer: bool,
    body: String,
}

#[derive(Clone)]
enum R {
    Json(u16, Value),
    Text(u16, &'static str),
    Bytes(u16, Vec<u8>),
    Status(u16),
    Created(String),
    Drop,
    Redirect(u16, String),
    /// Announces `len` bytes and sends the first `body.len()` of them, then closes.
    Truncated(u16, usize, Vec<u8>),
    Chunked(u16, Vec<Vec<u8>>),
    /// No `content-length`: the body ends when the connection closes.
    CloseDelimited(u16, Vec<u8>),
}

struct Idp {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Req>>>,
    _task: StubTask,
}

impl Idp {
    async fn start(script: impl Fn(&Req) -> R + Send + Sync + 'static) -> Idp {
        let (listener, addr) = bind_loopback("qa identity provider").await;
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

    fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Req> {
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
    let (mut bearer, mut want, mut host) = (false, 0usize, String::new());
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "authorization" => bearer = v.trim().to_ascii_lowercase().starts_with("bearer "),
            "content-length" => want = v.trim().parse().unwrap_or(0),
            "host" => host = v.trim().to_string(),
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
        host,
        bearer,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    log.lock().unwrap().push(request.clone());
    let json_ct = "content-type: application/json\r\n";
    match script(&request) {
        R::Drop => Ok(()),
        R::Json(status, value) => {
            let payload = serde_json::to_vec(&value).unwrap();
            let head = format!(
                "HTTP/1.1 {status} X\r\n{json_ct}content-length: {}\r\nconnection: close\r\n\r\n",
                payload.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&payload).await?;
            stream.shutdown().await
        }
        R::Text(status, text) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                text.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(text.as_bytes()).await?;
            stream.shutdown().await
        }
        R::Bytes(status, payload) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\n{json_ct}content-length: {}\r\nconnection: close\r\n\r\n",
                payload.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&payload).await?;
            stream.shutdown().await
        }
        R::Status(status) => {
            let head =
                format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            stream.write_all(head.as_bytes()).await?;
            stream.shutdown().await
        }
        R::Created(location) => {
            let head = format!(
                "HTTP/1.1 201 X\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await?;
            stream.shutdown().await
        }
        R::Redirect(status, location) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await?;
            stream.shutdown().await
        }
        R::Truncated(status, len, payload) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\n{json_ct}content-length: {len}\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&payload).await?;
            stream.shutdown().await
        }
        R::Chunked(status, chunks) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\n{json_ct}transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await?;
            for c in chunks {
                stream
                    .write_all(format!("{:x}\r\n", c.len()).as_bytes())
                    .await?;
                stream.write_all(&c).await?;
                stream.write_all(b"\r\n").await?;
            }
            stream.write_all(b"0\r\n\r\n").await?;
            stream.shutdown().await
        }
        R::CloseDelimited(status, payload) => {
            let head = format!("HTTP/1.1 {status} X\r\n{json_ct}connection: close\r\n\r\n");
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&payload).await?;
            stream.shutdown().await
        }
    }
}

// ---- the rows -----------------------------------------------------------------------------------------------------------------

/// What the migrated facades answer differently ON PURPOSE (the developer's list, `TESTING.md` `## VEZHA-36 O3b`, "Behaviour that
/// changed on purpose"): the row's name and its NEW value. The recording holds the reference's value.
///
/// The match is on the row's name (the recording and the actual row have the same name) and on a text the NEW value must contain.
const KNOWN: &[(&str, &str)] = &[
    // F1: a correctly signed token with no `iss` (absent, or null) is no administrator
    ("C / token without iss", "NotAdmin"),
    (
        "C / token without iss, external issuer configured",
        "NotAdmin",
    ),
    ("verdict / iss null", "NotAdmin"),
    // the redirect rule (F4): a redirect to another port or another host is not followed, the secret is not re-sent. (The budget of
    // ten follows is the reference's again since N2: the loop rows are the recording's, eleven requests, no entry here.)
    (
        "admin token / a 307 to ANOTHER PORT of the same host",
        "second saw: []",
    ),
    ("admin token / a 307 to ANOTHER HOST", "second saw: []"),
    // N5: a key set whose only entry has an EMPTY modulus holds no usable key: "could not verify" (Unknown, nothing decided, no
    // stored administrator demoted), where the reference counted the set as usable and answered NotAdmin
    ("key set / odd answer: an empty modulus", "Unknown, Unknown"),
    // F7: a user id is ONE percent-encoded path segment; `.` and `..` are refused before anything is sent
    (
        "create user / a Location with a query",
        "abc%3Fx%3D1/reset-password",
    ),
    (
        "create user / a Location with a fragment",
        "abc%23frag/reset-password",
    ),
    (
        "create user / a Location with an encoded slash",
        "a%252Fb/reset-password",
    ),
    ("create user / a Location that is a dot", "0x00010008"),
    ("create user / a Location that is two dots", "0x00010008"),
    ("delete / the id a@b.test", "users/a%40b.test"),
    ("delete / the id plus+sign", "users/plus%2Bsign"),
    // the facade builds the token form from the three grants a handler builds: a field no handler sends is not forwarded (a code
    // grant without a verifier and a password grant without a scope leave the field OUT again since N1, as the reference did)
    (
        "token endpoint grant / a form with the grant fields twice",
        "refresh_token=a&client_id",
    ),
    (
        "token endpoint grant / a code grant with extra fields",
        "code_verifier=v&redirect_uri=u&client_id",
    ),
];

struct Rows(&'static str, Vec<String>);

impl Rows {
    fn row(&mut self, name: &str, value: impl std::fmt::Display) {
        self.1.push(format!("{}: {name} => {value}", self.0));
    }

    fn finish(self) {
        let actual = self.1.join("\n") + "\n";
        if let Ok(dir) = std::env::var("QA_DIFF_OUT") {
            std::fs::create_dir_all(&dir).expect("create the output directory");
            std::fs::write(format!("{dir}/{}.rows", self.0), &actual).expect("write the rows");
            println!("QA_DIFF_ROWS {} {}", self.0, self.1.len());
            return;
        }
        let tag = format!("{}: ", self.0);
        let want: Vec<&str> = GOLDEN.lines().filter(|l| l.starts_with(&tag)).collect();
        let got: Vec<&str> = actual.lines().collect();
        let mut diffs = Vec::new();
        for i in 0..want.len().max(got.len()) {
            let (w, g) = (want.get(i).copied(), got.get(i).copied());
            if w == g {
                continue;
            }
            // a documented difference: the row's name is known and the row carries the NEW value
            let known = g.is_some_and(|g| {
                KNOWN.iter().any(|(name, new)| {
                    let head = format!("{tag}{name} => ");
                    g.starts_with(&head)
                        && w.is_some_and(|w| w.starts_with(&head))
                        && g.contains(new)
                })
            });
            if !known {
                diffs.push(format!(
                    "row {}:\n  recorded: {}\n  actual:   {}",
                    i + 1,
                    w.unwrap_or("<none>"),
                    g.unwrap_or("<none>")
                ));
            }
        }
        assert!(
            diffs.is_empty(),
            "the migrated facades differ from the reference recording ({} rows of {}):\n{}",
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

fn err(e: &ApiError) -> String {
    format!("{} {:#010x} {}", e.status.as_u16(), e.code, e.message)
}

const SERVICE_ID: &str = "vezha-service";
const SERVICE_SECRET: &str = "qa-service-secret";
const TOKEN_PATH: &str = "/realms/vezha/protocol/openid-connect/token";
const ADMIN: &str = "/admin/realms/vezha";

fn settings_for(origin: &str, tweak: impl FnOnce(&mut OidcSettings)) -> OidcSettings {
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

fn with_service(idp: &Idp) -> Handle {
    handle(settings_for(&idp.origin(), |_| {}))
}

fn ok_token() -> R {
    R::Json(200, json!({"access_token": "admin-tok", "expires_in": 60}))
}

/// A server that answers the token endpoint with a token and every other path with `reply`.
fn after_token(reply: R) -> impl Fn(&Req) -> R + Send + Sync + 'static {
    move |r: &Req| {
        if r.path == TOKEN_PATH {
            ok_token()
        } else {
            reply.clone()
        }
    }
}

// ---- A: the settings, the URLs the facades call -------------------------------------------------------------------------

/// A server that records every path and answers 200 with a token / a user so each facade succeeds.
async fn recording_idp() -> Idp {
    Idp::start(|r: &Req| {
        if r.path.contains("/protocol/openid-connect/token") {
            R::Json(
                200,
                json!({"access_token": "a", "refresh_token": "r", "expires_in": 5}),
            )
        } else if r.path.contains("/protocol/openid-connect/userinfo") {
            R::Json(200, json!({"sub": "s", "email": "a@b.test"}))
        } else if r.method == "POST" && r.path.ends_with("/users") {
            R::Created(format!("http://{}{}/users/new-id", r.host, "/x"))
        } else if r.path.ends_with("/roles/platform-admin") {
            R::Json(200, json!({"id": "role-id"}))
        } else {
            R::Status(204)
        }
    })
    .await
}

/// Runs every URL-building facade against `settings` and returns what the provider saw, one line per call.
async fn urls_for(settings: impl FnOnce(&str) -> OidcSettings) -> String {
    let idp = recording_idp().await;
    let h = handle(settings(&idp.origin()));
    let mut out = Vec::new();
    let mark = |idp: &Idp, from: usize| -> String {
        idp.requests()[from..]
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let n = idp.requests().len();
    let t = request_keycloak_admin_token(&h)
        .await
        .map(|(t, _)| t)
        .unwrap_or_default();
    out.push(format!("admin_token: {}", mark(&idp, n)));
    let n = idp.requests().len();
    let _ = create_keycloak_user(&h, &t, "a@b.test", "pw", "A B").await;
    out.push(format!("create: {}", mark(&idp, n)));
    let n = idp.requests().len();
    let _ = keycloak_set_user_enabled(&h, &t, "u1", false).await;
    out.push(format!("enable: {}", mark(&idp, n)));
    let n = idp.requests().len();
    let _ = keycloak_set_platform_admin_role(&h, &t, "u1", true).await;
    out.push(format!("role: {}", mark(&idp, n)));
    let n = idp.requests().len();
    let mut form = vec![
        ("grant_type".to_string(), "refresh_token".to_string()),
        ("refresh_token".to_string(), "rt".to_string()),
    ];
    let _ = exchange_oidc_token(&h, &mut form, "m").await;
    out.push(format!("token: {}", mark(&idp, n)));
    let n = idp.requests().len();
    let _ = fetch_oidc_profile(&h, "tok").await;
    out.push(format!("userinfo: {}", mark(&idp, n)));
    out.join("; ")
}

async fn url_rows(t: &mut Rows) {
    type Settings = Box<dyn FnOnce(&str) -> OidcSettings>;
    let cases: Vec<(&str, Settings)> = vec![
        ("plain issuer", Box::new(|o| settings_for(o, |_| {}))),
        (
            "trailing slashes on the issuer",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/realms/vezha///");
                s
            }),
        ),
        (
            "a path prefix before /realms/",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/auth/realms/vezha");
                s
            }),
        ),
        (
            "no /realms/ in the issuer",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/identity");
                s
            }),
        ),
        (
            "two /realms/ in the issuer",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/realms/a/realms/b");
                s
            }),
        ),
        (
            "a realm with a slash",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/realms/a/b");
                s
            }),
        ),
        (
            "a realm with a space written as %20",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/realms/my%20realm");
                s
            }),
        ),
        (
            "an issuer with a query",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/realms/vezha?x=1");
                s
            }),
        ),
        (
            "an empty realm",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.issuer_url = format!("{o}/realms/");
                s
            }),
        ),
        (
            "token, userinfo and key-set URLs overridden",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.token_url = Some(format!("{o}/custom/tok"));
                s.userinfo_url = Some(format!("{o}/custom/ui"));
                s.jwks_url = Some(format!("{o}/custom/jwks"));
                s
            }),
        ),
        (
            "the admin user flow",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.service_client_id = None;
                s.service_client_secret = None;
                s.admin_username = "adm in".to_string();
                s.admin_password = "p&w=%20+é".to_string();
                s
            }),
        ),
        (
            "a service id and a secret that is empty text",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.service_client_secret = Some(String::new());
                s
            }),
        ),
        (
            "a confidential client",
            Box::new(|o| {
                let mut s = settings_for(o, |_| {});
                s.client_secret = Some("c&s=1".to_string());
                s
            }),
        ),
    ];
    for (name, make) in cases {
        let got = urls_for(make).await;
        t.row(&format!("urls / {name}"), got);
    }
}

// ---- B: the facades over answers the golden does not hold -----------------------------------------------------------------------

async fn admin_token_rows(t: &mut Rows) {
    let replies: Vec<(&str, R)> = vec![
        (
            "expires_in is the largest u64",
            R::Text(
                200,
                r#"{"access_token":"t","expires_in":18446744073709551615}"#,
            ),
        ),
        (
            "expires_in is 0",
            R::Json(200, json!({"access_token": "t", "expires_in": 0})),
        ),
        (
            "expires_in is 1e3",
            R::Text(200, r#"{"access_token":"t","expires_in":1e3}"#),
        ),
        ("a JSON array", R::Json(200, json!([1, 2]))),
        ("JSON null", R::Text(200, "null")),
        (
            "an empty access token",
            R::Json(200, json!({"access_token": "", "expires_in": 5})),
        ),
        (
            "a duplicated key",
            R::Text(200, r#"{"access_token":"first","access_token":"second"}"#),
        ),
        ("a 204", R::Status(204)),
        (
            "a 201 with a token",
            R::Json(201, json!({"access_token": "t"})),
        ),
        (
            "a body that is not UTF-8",
            R::Bytes(200, vec![0x7b, 0xff, 0xfe, 0x7d]),
        ),
        (
            "a body cut short",
            R::Truncated(200, 100, br#"{"access_token":"t""#.to_vec()),
        ),
        (
            "a chunked body",
            R::Chunked(
                200,
                vec![
                    br#"{"access_to"#.to_vec(),
                    br#"ken":"chunked","expires_in":7}"#.to_vec(),
                ],
            ),
        ),
        (
            "a body that ends with the connection",
            R::CloseDelimited(200, br#"{"access_token":"closed"}"#.to_vec()),
        ),
        ("a 3xx without a Location", R::Status(302)),
        ("a 400", R::Json(400, json!({"error": "invalid_request"}))),
        ("a 404", R::Status(404)),
        ("a 408", R::Status(408)),
        ("a 429", R::Status(429)),
        ("a 502", R::Status(502)),
        ("a 504", R::Status(504)),
    ];
    for (name, reply) in replies {
        let idp = Idp::start(move |_| reply.clone()).await;
        t.row(
            &format!("admin token / {name}"),
            format!(
                "{:?}",
                request_keycloak_admin_token(&with_service(&idp))
                    .await
                    .map_err(|e| err(&e))
            ),
        );
    }
    // a same-host redirect is followed, as it was
    let idp = Idp::start(|r: &Req| {
        if r.path == TOKEN_PATH {
            R::Redirect(307, "/moved/token".to_string())
        } else if r.path == "/moved/token" {
            ok_token()
        } else {
            R::Status(404)
        }
    })
    .await;
    t.row(
        "admin token / a 307 to another path of the same host",
        format!(
            "{:?} sent: {}",
            request_keycloak_admin_token(&with_service(&idp))
                .await
                .map_err(|e| err(&e)),
            idp.seen_lines()
        ),
    );
    let idp = Idp::start(|r: &Req| {
        if r.path == TOKEN_PATH {
            R::Redirect(302, "/moved/token".to_string())
        } else if r.path == "/moved/token" {
            ok_token()
        } else {
            R::Status(404)
        }
    })
    .await;
    t.row(
        "admin token / a 302 to another path of the same host",
        format!(
            "{:?} sent: {}",
            request_keycloak_admin_token(&with_service(&idp))
                .await
                .map_err(|e| err(&e)),
            idp.seen_lines()
        ),
    );
    let idp = Idp::start(|r: &Req| {
        if r.path == TOKEN_PATH {
            R::Redirect(301, TOKEN_PATH.to_string())
        } else {
            R::Status(404)
        }
    })
    .await;
    t.row(
        "admin token / a redirect loop",
        format!(
            "{:?} requests: {}",
            request_keycloak_admin_token(&with_service(&idp))
                .await
                .map_err(|e| err(&e)),
            idp.requests().len()
        ),
    );
    // a redirect to ANOTHER PORT of the same host and to ANOTHER HOST (`localhost` is not `127.0.0.1`): the reference followed both
    // and a 307 re-sent the client secret to the stranger; the migrated adapter follows neither
    for (name, host) in [
        ("another port of the same host", None),
        ("another host", Some("localhost")),
    ] {
        let target = Idp::start(|_| ok_token()).await;
        let port = target.addr.port();
        let to = match host {
            Some(h) => format!("http://{h}:{port}{TOKEN_PATH}"),
            None => format!("{}{TOKEN_PATH}", target.origin()),
        };
        let idp = Idp::start(move |r: &Req| {
            if r.path == TOKEN_PATH {
                R::Redirect(307, to.clone())
            } else {
                R::Status(404)
            }
        })
        .await;
        let got = request_keycloak_admin_token(&with_service(&idp))
            .await
            .map_err(|e| err(&e));
        t.row(
            &format!(
                "admin token / a 307 to {}",
                name.to_uppercase().replace(
                    "ANOTHER PORT OF THE SAME HOST",
                    "ANOTHER PORT of the same host"
                )
            ),
            format!(
                "{got:?} first saw: [{}] second saw: [{}]",
                idp.seen_lines(),
                target.seen_lines()
            ),
        );
    }
    // two tokens in a row on one handle (nothing is cached by the facade)
    let idp = Idp::start(|_| ok_token()).await;
    let h = with_service(&idp);
    let _ = get_keycloak_admin_token(&h).await;
    let _ = get_keycloak_admin_token(&h).await;
    t.row(
        "admin token / two calls on one handle",
        format!("requests: {}", idp.requests().len()),
    );
}

async fn create_user_rows(t: &mut Rows) {
    for (name, display) in [
        ("an empty name", ""),
        ("a blank name", " "),
        ("two spaces", "A  B"),
        ("a tab", "A\tB"),
        ("a leading space", " A B"),
        (
            "a long first name",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA B",
        ),
    ] {
        let idp = Idp::start(|r: &Req| match (r.method.as_str(), r.path.as_str()) {
            ("POST", p) if p.ends_with("/users") => {
                R::Created(format!("http://{}{ADMIN}/users/new-1", r.host))
            }
            _ => R::Status(204),
        })
        .await;
        let got = create_keycloak_user(
            &with_service(&idp),
            "admin-tok",
            "ada+tag@example.test",
            "p\"w\\\n€",
            display,
        )
        .await;
        t.row(
            &format!("create user / {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    let locations: Vec<(&str, String)> = vec![
        (
            "a Location with a query",
            "http://idp/admin/realms/vezha/users/abc?x=1".to_string(),
        ),
        (
            "a Location with a fragment",
            "http://idp/admin/realms/vezha/users/abc#frag".to_string(),
        ),
        (
            "a Location with an encoded slash",
            "http://idp/admin/realms/vezha/users/a%2Fb".to_string(),
        ),
        (
            "a Location with a space",
            "http://idp/admin/realms/vezha/users/a b".to_string(),
        ),
        (
            "a Location that is a dot",
            "http://idp/admin/realms/vezha/users/.".to_string(),
        ),
        (
            "a Location that is two dots",
            "http://idp/admin/realms/vezha/users/..".to_string(),
        ),
        (
            "a Location with a trailing id and a trailing slash pair",
            "users//".to_string(),
        ),
        (
            "a plain id",
            "http://idp/admin/realms/vezha/users/0b9d3f6e-1111-2222-3333-444455556666".to_string(),
        ),
    ];
    for (name, loc) in locations {
        let idp = Idp::start(move |r: &Req| {
            if r.method == "POST" && r.path.ends_with("/users") {
                R::Created(loc.clone())
            } else {
                R::Status(204)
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
        t.row(
            &format!("create user / {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    // the first call: other statuses
    for (name, reply) in [
        ("a 200 with a Location", R::Status(200)),
        ("a 204", R::Status(204)),
        ("a 400", R::Status(400)),
        ("a 404", R::Status(404)),
        ("a 429", R::Status(429)),
        ("a 502", R::Status(502)),
        ("a 3xx", R::Redirect(302, "/elsewhere".to_string())),
    ] {
        let idp = Idp::start(move |_| reply.clone()).await;
        let got = create_keycloak_user(
            &with_service(&idp),
            "admin-tok",
            "a@example.test",
            "pw",
            "A B",
        )
        .await;
        t.row(
            &format!("create user / first call: {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    // the password reset: other statuses
    for (name, reply) in [
        ("a 401", R::Status(401)),
        ("a 409", R::Status(409)),
        ("a 200", R::Status(200)),
        ("a 503", R::Status(503)),
    ] {
        let idp = Idp::start(move |r: &Req| {
            if r.method == "POST" {
                R::Created(format!("http://{}{ADMIN}/users/new-1", r.host))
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
        t.row(&format!("create user / password reset: {name}"), unit(got));
    }
}

async fn user_call_rows(t: &mut Rows) {
    let statuses = [
        200u16, 201, 202, 205, 400, 403, 405, 409, 410, 418, 429, 500, 502, 504, 599,
    ];
    for status in statuses {
        let idp = Idp::start(after_token(R::Status(status))).await;
        let h = with_service(&idp);
        t.row(
            &format!("status {status} / block, unblock, delete, exists"),
            format!(
                "{} | {} | {} | {}",
                unit(keycloak_set_user_enabled(&h, "tok", "user-1", false).await),
                unit(keycloak_set_user_enabled(&h, "tok", "user-1", true).await),
                unit(keycloak_delete_user(&h, "tok", "user-1").await),
                keycloak_user_exists(&h, "tok", "user-1")
                    .await
                    .map(|b| b.to_string())
                    .unwrap_or_else(|e| err(&e)),
            ),
        );
    }
    // an admin token that cannot be a header value
    let idp = Idp::start(after_token(R::Status(204))).await;
    let h = with_service(&idp);
    t.row(
        "an admin token with a newline",
        format!(
            "{} requests: {}",
            unit(keycloak_set_user_enabled(&h, "to\nken", "user-1", false).await),
            idp.requests().len()
        ),
    );
    t.row(
        "an admin token with a non-ASCII letter",
        format!(
            "{} requests: {}",
            unit(keycloak_delete_user(&h, "tökén", "user-1").await),
            idp.requests().len()
        ),
    );
    t.row(
        "an empty admin token",
        format!(
            "{} sent: {}",
            unit(keycloak_delete_user(&h, "", "user-1").await),
            idp.seen_lines()
        ),
    );
    // ordinary ids that are not plain letters (the same in both: a UUID, a name, an email-like id)
    for id in [
        "0b9d3f6e-1111-2222-3333-444455556666",
        "user_1.x~y",
        "a@b.test",
        "plus+sign",
    ] {
        let idp = Idp::start(after_token(R::Status(204))).await;
        let h = with_service(&idp);
        let _ = keycloak_delete_user(&h, "tok", id).await;
        t.row(&format!("delete / the id {id}"), idp.seen_lines());
    }
    // a same-host redirect on an admin call
    let idp = Idp::start(|r: &Req| {
        if r.path == format!("{ADMIN}/users/user-1") {
            R::Redirect(307, format!("{ADMIN}/users/moved-1"))
        } else {
            R::Status(204)
        }
    })
    .await;
    t.row(
        "delete / a 307 to another user path of the same host",
        format!(
            "{} sent: {}",
            unit(keycloak_delete_user(&with_service(&idp), "tok", "user-1").await),
            idp.seen_lines()
        ),
    );
}

async fn role_rows(t: &mut Rows) {
    let lookups: Vec<(&str, R)> = vec![
        ("an empty id", R::Json(200, json!({"id": ""}))),
        ("an array", R::Json(200, json!([{"id": "x"}]))),
        ("a null id", R::Json(200, json!({"id": null}))),
        ("a 204", R::Status(204)),
        ("a 401", R::Status(401)),
        ("a 403", R::Status(403)),
        (
            "a body cut short",
            R::Truncated(200, 50, br#"{"id":"x""#.to_vec()),
        ),
        ("an id with a quote", R::Json(200, json!({"id": "a\"b\\c"}))),
        ("a 3xx", R::Redirect(302, "/x".to_string())),
    ];
    for (name, lookup) in lookups {
        let idp = Idp::start(move |r: &Req| {
            if r.path.ends_with("/roles/platform-admin") {
                lookup.clone()
            } else {
                R::Status(204)
            }
        })
        .await;
        let got =
            keycloak_set_platform_admin_role(&with_service(&idp), "tok", "user-1", true).await;
        t.row(
            &format!("role / lookup: {name}"),
            format!("{} sent: {}", unit(got), idp.seen_lines()),
        );
    }
    for status in [200u16, 201, 204, 401, 403, 500, 502] {
        for grant in [true, false] {
            let idp = Idp::start(move |r: &Req| {
                if r.path.ends_with("/roles/platform-admin") {
                    R::Json(200, json!({"id": "role-id", "name": "platform-admin"}))
                } else {
                    R::Status(status)
                }
            })
            .await;
            let got =
                keycloak_set_platform_admin_role(&with_service(&idp), "tok", "user-1", grant).await;
            t.row(
                &format!(
                    "role / mapping {status}, {}",
                    if grant { "grant" } else { "remove" }
                ),
                unit(got),
            );
        }
    }
}

async fn token_endpoint_rows(t: &mut Rows) {
    let pw = |u: &str, p: &str| -> Vec<(String, String)> {
        vec![
            ("grant_type".into(), "password".into()),
            ("username".into(), u.into()),
            ("password".into(), p.into()),
            ("scope".into(), "openid profile email".into()),
        ]
    };
    let shown = |r: Result<OidcTokenResponse, ApiError>| match r {
        Ok(t) => format!(
            "ok access={} refresh={} expires_in={}",
            t.access_token, t.refresh_token, t.expires_in
        ),
        Err(e) => err(&e),
    };
    let replies: Vec<(&str, R)> = vec![
        (
            "extra fields and a type",
            R::Json(
                200,
                json!({"access_token": "a", "refresh_token": "r", "expires_in": 5, "token_type": "Bearer", "x": [1]}),
            ),
        ),
        (
            "a float expiry",
            R::Text(
                200,
                r#"{"access_token":"a","refresh_token":"r","expires_in":5.5}"#,
            ),
        ),
        (
            "an expiry above i64",
            R::Text(
                200,
                r#"{"access_token":"a","refresh_token":"r","expires_in":9223372036854775808}"#,
            ),
        ),
        (
            "an expiry that is a bool",
            R::Json(
                200,
                json!({"access_token": "a", "refresh_token": "r", "expires_in": true}),
            ),
        ),
        (
            "a null refresh token",
            R::Json(200, json!({"access_token": "a", "refresh_token": null})),
        ),
        (
            "a refresh token that is a number",
            R::Json(200, json!({"access_token": "a", "refresh_token": 5})),
        ),
        (
            "a padded access token",
            R::Json(
                200,
                json!({"access_token": "  a  ", "refresh_token": " r "}),
            ),
        ),
        ("a JSON array", R::Json(200, json!([]))),
        ("a 200 with an empty body", R::Status(200)),
        (
            "a 201",
            R::Json(201, json!({"access_token": "a", "refresh_token": "r"})),
        ),
        ("a 204", R::Status(204)),
        (
            "a 400 with a JSON error",
            R::Json(
                400,
                json!({"error": "invalid_grant", "error_description": "Invalid user credentials"}),
            ),
        ),
        ("a 401 with an empty body", R::Status(401)),
        ("a 403 with a body", R::Json(403, json!({"error": "x"}))),
        ("a 404", R::Status(404)),
        ("a 408", R::Status(408)),
        ("a 429", R::Status(429)),
        ("a 502", R::Status(502)),
        ("a 504", R::Status(504)),
        ("a 3xx without a Location", R::Status(303)),
        (
            "a body cut short",
            R::Truncated(200, 80, br#"{"access_token":"a""#.to_vec()),
        ),
        (
            "a chunked answer",
            R::Chunked(
                200,
                vec![
                    br#"{"access_token":"a","#.to_vec(),
                    br#""refresh_token":"r"}"#.to_vec(),
                ],
            ),
        ),
    ];
    for (name, reply) in replies {
        let idp = Idp::start(move |_| reply.clone()).await;
        let mut form = pw("ada@example.test", "pw");
        t.row(
            &format!("token endpoint / {name}"),
            shown(exchange_oidc_token(&with_service(&idp), &mut form, "caller text").await),
        );
    }
    // the form that is sent: special characters, an empty password, a confidential client
    for (name, user, pass, secret) in [
        (
            "special characters in the password",
            "ada@example.test",
            "p&w=%20+é\n",
            None,
        ),
        ("an empty password", "ada@example.test", "", None),
        ("an empty user name", "", "pw", None),
        (
            "a confidential client with special characters",
            "ada@example.test",
            "pw",
            Some("s&e=c%"),
        ),
        (
            "a long password",
            "ada@example.test",
            &*"x".repeat(5000).leak(),
            None,
        ),
    ] {
        let idp =
            Idp::start(|_| R::Json(200, json!({"access_token": "a", "refresh_token": "r"}))).await;
        let h = handle(settings_for(&idp.origin(), |s| {
            s.client_secret = secret.map(str::to_string);
        }));
        let mut form = pw(user, pass);
        let got = shown(exchange_oidc_token(&h, &mut form, "caller text").await);
        let sent = idp
            .requests()
            .first()
            .map(|r| r.body.clone())
            .unwrap_or_default();
        t.row(
            &format!("token endpoint form / {name}"),
            format!(
                "{got} sent: {} bytes, {}",
                sent.len(),
                if sent.len() < 300 {
                    sent.clone()
                } else {
                    String::from("(long)")
                }
            ),
        );
    }
    // MCP tokens: in the user name and in the redirect uri; with a blank and a quote in front
    for (name, field, value) in [
        (
            "the user name",
            "username",
            "vzm_0123456789abcdef0123456789abcdef0123456789ab",
        ),
        (
            "a blank in front",
            "password",
            " vzm_0123456789abcdef0123456789abcdef0123456789ab",
        ),
        (
            "a quote in front",
            "password",
            "\"vzm_0123456789abcdef0123456789abcdef0123456789ab\"",
        ),
        ("a word that only starts like one", "password", "vzm_short"),
        (
            "embedded in a longer word",
            "password",
            "xvzm_0123456789abcdef0123456789abcdef0123456789abx",
        ),
    ] {
        let idp =
            Idp::start(|_| R::Json(200, json!({"access_token": "a", "refresh_token": "r"}))).await;
        let mut form = pw("ada@example.test", "pw");
        for (k, v) in form.iter_mut() {
            if k == field {
                *v = value.to_string();
            }
        }
        let got = shown(exchange_oidc_token(&with_service(&idp), &mut form, "caller text").await);
        t.row(
            &format!("token endpoint MCP token / {name}"),
            format!("{got} requests: {}", idp.requests().len()),
        );
    }
    // the other grants with their fields in odd shapes
    for (name, form) in [
        (
            "a code grant without a verifier",
            vec![
                ("grant_type", "authorization_code"),
                ("code", "c"),
                ("redirect_uri", "http://x/cb"),
            ],
        ),
        (
            "a refresh grant with an empty token",
            vec![("grant_type", "refresh_token"), ("refresh_token", "")],
        ),
        (
            "a form with the grant fields twice",
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", "a"),
                ("refresh_token", "b"),
            ],
        ),
        (
            "a code grant with extra fields",
            vec![
                ("grant_type", "authorization_code"),
                ("code", "c"),
                ("code_verifier", "v"),
                ("redirect_uri", "u"),
                ("state", "s"),
            ],
        ),
    ] {
        let idp =
            Idp::start(|_| R::Json(200, json!({"access_token": "a", "refresh_token": "r"}))).await;
        let mut form: Vec<(String, String)> = form
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let got = shown(exchange_oidc_token(&with_service(&idp), &mut form, "caller text").await);
        t.row(
            &format!("token endpoint grant / {name}"),
            format!("{got} sent: {}", idp.seen_lines()),
        );
    }
    // a same-host redirect of the token endpoint: 303 turns the POST into a GET, 307 keeps it
    for status in [301u16, 302, 303, 307, 308] {
        let idp = Idp::start(move |r: &Req| {
            if r.path == TOKEN_PATH {
                R::Redirect(status, "/moved/token".to_string())
            } else {
                R::Json(200, json!({"access_token": "a", "refresh_token": "r"}))
            }
        })
        .await;
        let mut form = pw("ada@example.test", "pw");
        let got = shown(exchange_oidc_token(&with_service(&idp), &mut form, "caller text").await);
        t.row(
            &format!("token endpoint / a {status} to another path of the same host"),
            format!("{got} sent: {}", idp.seen_lines()),
        );
    }
}

async fn userinfo_rows(t: &mut Rows) {
    let shown = |r: Result<OidcUserInfoResponse, ApiError>| match r {
        Ok(p) => format!(
            "ok sub={} email={:?} name={:?} email_verified={}",
            p.sub, p.email, p.name, p.email_verified
        ),
        Err(e) => err(&e),
    };
    let replies: Vec<(&str, R)> = vec![
        (
            "an upper-case padded address",
            R::Json(200, json!({"sub": "s", "email": "  ADA@Example.TEST \n"})),
        ),
        (
            "a tab-only address",
            R::Json(200, json!({"sub": "s", "email": "\t"})),
        ),
        (
            "an address that is a number",
            R::Json(200, json!({"sub": "s", "email": 5})),
        ),
        (
            "a null address",
            R::Json(200, json!({"sub": "s", "email": null})),
        ),
        (
            "a null name",
            R::Json(200, json!({"sub": "s", "email": "a@b.test", "name": null})),
        ),
        (
            "a sub that is a number",
            R::Json(200, json!({"sub": 7, "email": "a@b.test"})),
        ),
        (
            "a null sub",
            R::Json(200, json!({"sub": null, "email": "a@b.test"})),
        ),
        (
            "an empty sub",
            R::Json(200, json!({"sub": "", "email": "a@b.test"})),
        ),
        (
            "email_verified TRUE",
            R::Json(
                200,
                json!({"sub": "s", "email": "a@b.test", "email_verified": "TRUE"}),
            ),
        ),
        (
            "email_verified padded true",
            R::Json(
                200,
                json!({"sub": "s", "email": "a@b.test", "email_verified": " true "}),
            ),
        ),
        (
            "email_verified 1",
            R::Json(
                200,
                json!({"sub": "s", "email": "a@b.test", "email_verified": 1}),
            ),
        ),
        (
            "email_verified an object",
            R::Json(
                200,
                json!({"sub": "s", "email": "a@b.test", "email_verified": {"v": true}}),
            ),
        ),
        (
            "email_verified an array",
            R::Json(
                200,
                json!({"sub": "s", "email": "a@b.test", "email_verified": [true]}),
            ),
        ),
        (
            "a unicode name",
            R::Json(
                200,
                json!({"sub": "s", "email": "Ä@Ö.TEST", "name": "Zoë \u{200b}Müller"}),
            ),
        ),
        ("a JSON array", R::Json(200, json!([]))),
        ("an empty body", R::Status(200)),
        ("a 204", R::Status(204)),
        (
            "a 201",
            R::Json(201, json!({"sub": "s", "email": "a@b.test"})),
        ),
        ("a 400", R::Status(400)),
        ("a 410", R::Status(410)),
        ("a 429", R::Status(429)),
        ("a 502", R::Status(502)),
        ("a 504", R::Status(504)),
        ("a 3xx without a Location", R::Status(302)),
        (
            "a body cut short",
            R::Truncated(200, 90, br#"{"sub":"s""#.to_vec()),
        ),
        (
            "a chunked body",
            R::Chunked(
                200,
                vec![
                    br#"{"sub":"s","#.to_vec(),
                    br#""email":"c@d.test"}"#.to_vec(),
                ],
            ),
        ),
        (
            "a body that is not UTF-8",
            R::Bytes(200, vec![0x7b, 0xff, 0x7d]),
        ),
    ];
    for (name, reply) in replies {
        let idp = Idp::start(move |_| reply.clone()).await;
        t.row(
            &format!("userinfo / {name}"),
            shown(fetch_oidc_profile(&with_service(&idp), "tok").await),
        );
    }
    // the token itself: what is sent, what cannot be sent
    for (name, token) in [
        ("a token with a newline", "to\nken"),
        ("a token with a non-ASCII letter", "tökén"),
        ("a token with spaces", "to ken"),
        ("a very long token", &*"x".repeat(70_000).leak()),
        ("an empty token", ""),
        (
            "a token that is an MCP token after a separator",
            "x:vzm_0123456789abcdef0123456789abcdef0123456789ab",
        ),
    ] {
        let idp = Idp::start(|_| R::Json(200, json!({"sub": "s", "email": "a@b.test"}))).await;
        t.row(
            &format!("userinfo token / {name}"),
            format!(
                "{} requests: {}",
                shown(fetch_oidc_profile(&with_service(&idp), token).await),
                idp.requests().len()
            ),
        );
    }
    // a same-host redirect of userinfo
    let idp = Idp::start(|r: &Req| {
        if r.path.ends_with("/userinfo") {
            R::Redirect(302, "/moved/ui".to_string())
        } else {
            R::Json(200, json!({"sub": "s", "email": "m@b.test"}))
        }
    })
    .await;
    t.row(
        "userinfo / a 302 to another path of the same host",
        format!(
            "{} sent: {}",
            shown(fetch_oidc_profile(&with_service(&idp), "tok").await),
            idp.seen_lines()
        ),
    );
}

// ---- C: the local check of a token -------------------------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The default claims of a platform admin of the stub's realm; `tweak` edits them (and the header).
fn claims(stub: &OidcStub) -> Value {
    let now = datetime::unix_now();
    json!({
        "iss": stub.issuer(), "aud": "account", "azp": "vezha",
        "sub": "11111111-1111-1111-1111-111111111111", "email": "qa@example.test",
        "iat": now, "exp": now + 3600,
        "realm_access": { "roles": ["default-roles-vezha", "platform-admin"] },
    })
}

fn header_for(alg: jsonwebtoken::Algorithm, kid: Option<&str>) -> jsonwebtoken::Header {
    let mut h = jsonwebtoken::Header::new(alg);
    h.kid = kid.map(str::to_string);
    h
}

fn sign(header: &jsonwebtoken::Header, claims: &Value) -> String {
    PRIMARY.qa_sign(header, claims)
}

fn verdict(v: AdminVerdict) -> String {
    format!("{v:?}")
}

/// A token `header.payload.signature` from raw parts (no signing library: the claims and header are text).
fn raw_token(header: &Value, claims: &Value, signature: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes()),
        b64(signature)
    )
}

async fn verdict_rows(t: &mut Rows) {
    let stub = OidcStub::start().await;
    let h = stub_handle(&stub, &[]);
    let rs = jsonwebtoken::Algorithm::RS256;
    let good = header_for(rs, Some(PRIMARY_KID));
    let now = datetime::unix_now();

    let mut cases: Vec<(&str, String)> = Vec::new();
    cases.push(("control: an admin", sign(&good, &claims(&stub))));
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut c = claims(&stub);
        edit(&mut c);
        sign(&good, &c)
    };
    cases.push((
        "exp 55 s ago (inside the leeway)",
        with(&|c| c["exp"] = json!(now - 55)),
    ));
    cases.push((
        "exp 70 s ago (outside the leeway)",
        with(&|c| c["exp"] = json!(now - 70)),
    ));
    cases.push((
        "exp absent",
        with(&|c| {
            c.as_object_mut().unwrap().remove("exp");
        }),
    ));
    cases.push(("exp a string", with(&|c| c["exp"] = json!("9999999999"))));
    cases.push((
        "exp a float in the future",
        with(&|c| c["exp"] = json!(now as f64 + 100.5)),
    ));
    cases.push((
        "nbf an hour ahead (not checked)",
        with(&|c| c["nbf"] = json!(now + 3600)),
    ));
    cases.push(("iat an hour ahead", with(&|c| c["iat"] = json!(now + 3600))));
    cases.push((
        "iss with a trailing slash",
        with(&|c| c["iss"] = json!(format!("{}/", stub.issuer()))),
    ));
    cases.push((
        "iss in another case",
        with(&|c| c["iss"] = json!(stub.issuer().to_uppercase())),
    ));
    cases.push((
        "iss a list with the right one",
        with(&|c| c["iss"] = json!([stub.issuer()])),
    ));
    cases.push(("iss a number", with(&|c| c["iss"] = json!(5))));
    cases.push(("iss empty", with(&|c| c["iss"] = json!(""))));
    cases.push(("iss null", with(&|c| c["iss"] = Value::Null)));
    cases.push((
        "realm_access.roles a string",
        with(&|c| c["realm_access"] = json!({"roles": "platform-admin"})),
    ));
    cases.push((
        "realm_access.roles with a number",
        with(&|c| c["realm_access"] = json!({"roles": ["platform-admin", 7]})),
    ));
    cases.push((
        "realm_access.roles null",
        with(&|c| c["realm_access"] = json!({"roles": null})),
    ));
    cases.push((
        "realm_access null",
        with(&|c| c["realm_access"] = Value::Null),
    ));
    cases.push((
        "realm_access an array",
        with(&|c| c["realm_access"] = json!([])),
    ));
    cases.push((
        "realm_access without roles",
        with(&|c| c["realm_access"] = json!({"x": 1})),
    ));
    cases.push((
        "role in another case",
        with(&|c| c["realm_access"] = json!({"roles": ["Platform-Admin"]})),
    ));
    cases.push((
        "role with a space",
        with(&|c| c["realm_access"] = json!({"roles": [" platform-admin"]})),
    ));
    cases.push((
        "role among many",
        with(&|c| c["realm_access"] = json!({"roles": ["a", "b", "platform-admin", "c"]})),
    ));
    cases.push(("azp a number", with(&|c| c["azp"] = json!(5))));
    cases.push(("aud a number", with(&|c| c["aud"] = json!(5))));
    cases.push((
        "extra claims and a deep object",
        with(&|c| c["x"] = json!({"a": {"b": [1, 2, {"c": null}]}})),
    ));
    cases.push((
        "a huge claim (200 KB)",
        with(&|c| c["blob"] = json!("x".repeat(200_000))),
    ));
    cases.push((
        "PS256 under the published kid",
        sign(
            &header_for(jsonwebtoken::Algorithm::PS256, Some(PRIMARY_KID)),
            &claims(&stub),
        ),
    ));
    cases.push((
        "RS384 under the published kid",
        sign(
            &header_for(jsonwebtoken::Algorithm::RS384, Some(PRIMARY_KID)),
            &claims(&stub),
        ),
    ));
    cases.push((
        "RS512 under the published kid",
        sign(
            &header_for(jsonwebtoken::Algorithm::RS512, Some(PRIMARY_KID)),
            &claims(&stub),
        ),
    ));
    cases.push((
        "alg none with the published kid",
        raw_token(
            &json!({"alg": "none", "typ": "JWT", "kid": PRIMARY_KID}),
            &claims(&stub),
            b"",
        ),
    ));
    cases.push((
        "alg None (capitalised)",
        raw_token(
            &json!({"alg": "None", "typ": "JWT", "kid": PRIMARY_KID}),
            &claims(&stub),
            b"",
        ),
    ));
    cases.push(("alg HS256 with the modulus as the secret", {
        let mut hh = header_for(jsonwebtoken::Algorithm::HS256, Some(PRIMARY_KID));
        hh.typ = Some("JWT".into());
        jsonwebtoken::encode(
            &hh,
            &claims(&stub),
            &jsonwebtoken::EncodingKey::from_secret(PRIMARY.public_modulus().as_bytes())
                .expect("hs256 key"),
        )
        .expect("hs256 token")
    }));
    cases.push((
        "alg ES256 with a garbage signature",
        raw_token(
            &json!({"alg": "ES256", "kid": PRIMARY_KID}),
            &claims(&stub),
            &[7u8; 64],
        ),
    ));
    cases.push((
        "alg missing in the header",
        raw_token(&json!({"kid": PRIMARY_KID}), &claims(&stub), &[7u8; 64]),
    ));
    cases.push((
        "kid a number",
        raw_token(
            &json!({"alg": "RS256", "kid": 5}),
            &claims(&stub),
            &[7u8; 64],
        ),
    ));
    cases.push((
        "kid null",
        raw_token(
            &json!({"alg": "RS256", "kid": null}),
            &claims(&stub),
            &[7u8; 64],
        ),
    ));
    cases.push(("kid empty", sign(&header_for(rs, Some("")), &claims(&stub))));
    cases.push((
        "a header with crit and jku",
        raw_token(&json!({"alg": "RS256", "kid": PRIMARY_KID, "jku": "http://127.0.0.1:1/x", "crit": ["x"]}), &claims(&stub), &[7u8; 64]),
    ));
    let valid = sign(&good, &claims(&stub));
    cases.push(("four segments", format!("{valid}.x")));
    cases.push((
        "two segments",
        valid.rsplit_once('.').unwrap().0.to_string(),
    ));
    cases.push(("a leading space", format!(" {valid}")));
    cases.push(("a trailing newline", format!("{valid}\n")));
    cases.push(("a Bearer prefix", format!("Bearer {valid}")));
    cases.push((
        "an empty signature",
        format!("{}.", valid.rsplit_once('.').unwrap().0),
    ));
    cases.push(("a flipped signature byte", {
        let (head, sig) = valid.rsplit_once('.').unwrap();
        let mut s = sig.to_string();
        let last = s.pop().unwrap();
        s.push(if last == 'A' { 'B' } else { 'A' });
        format!("{head}.{s}")
    }));
    cases.push(("a payload re-encoded with another role set", {
        let (head, _) = valid.rsplit_once('.').unwrap();
        let mut parts = head.split('.');
        let (h0, _p) = (parts.next().unwrap(), parts.next().unwrap());
        let mut c = claims(&stub);
        c["realm_access"] = json!({"roles": ["customer"]});
        format!(
            "{h0}.{}.{}",
            b64(c.to_string().as_bytes()),
            valid.rsplit_once('.').unwrap().1
        )
    }));
    cases.push(("garbage with dots", "a.b.c".to_string()));
    cases.push(("the unicode token", "töken.é.ü".to_string()));
    cases.push(("200 KB of text", "A".repeat(200_000)));
    cases.push((
        "the rogue key under the published kid",
        ROGUE.qa_sign(&good, &claims(&stub)),
    ));
    for (name, token) in &cases {
        // The one case that sits 5 s inside the 60 s leeway is signed NOW and not when the list was built: the list holds
        // ~130 RSA signatures made in a debug build, and on a loaded host they took longer than the 5 s of margin (G1e QA:
        // `exp 55 s ago` read NotAdmin under three parallel compiles). The recorded row and its label are unchanged.
        let fresh;
        let token = if *name == "exp 55 s ago (inside the leeway)" {
            fresh = with(&|c| c["exp"] = json!(datetime::unix_now() - 55));
            &fresh
        } else {
            token
        };
        t.row(
            &format!("verdict / {name}"),
            verdict(verify_admin_role(&h, token).await),
        );
    }
    t.row(
        "verdict / key set fetches over the list above",
        stub.jwks_hits(),
    );
    // no iss with the external issuer configured, no iss at all
    let h2 = stub_handle(
        &stub,
        &[(
            "OIDC_EXTERNAL_ISSUER_URL",
            "https://auth.example.test/realms/vezha",
        )],
    );
    let no_iss = with(&|c| {
        c.as_object_mut().unwrap().remove("iss");
    });
    t.row(
        "C / token without iss",
        verdict(verify_admin_role(&h, &no_iss).await),
    );
    t.row(
        "C / token without iss, external issuer configured",
        verdict(verify_admin_role(&h2, &no_iss).await),
    );
    let ext = with(&|c| c["iss"] = json!("https://auth.example.test/realms/vezha"));
    t.row(
        "verdict / the external issuer's token, external configured",
        verdict(verify_admin_role(&h2, &ext).await),
    );
    t.row(
        "verdict / the external issuer's token, none configured",
        verdict(verify_admin_role(&h, &ext).await),
    );
    // the leeway is only for exp: an exp at the edge
    for secs in [50i64, 56, 64, 70] {
        // signed just before it is checked, from the clock of this moment (the 56 s row is 4 s inside the leeway)
        let tok = with(&|c| c["exp"] = json!(datetime::unix_now() - secs));
        t.row(
            &format!("verdict / exp {secs} s ago"),
            verdict(verify_admin_role(&h, &tok).await),
        );
    }
}

/// The audience rule over claims and settings (`OIDC_AUDIENCE` read by the production parser).
async fn audience_rows(t: &mut Rows) {
    let stub = OidcStub::start().await;
    let now = datetime::unix_now();
    let key = |c: &Value| {
        sign(
            &header_for(jsonwebtoken::Algorithm::RS256, Some(PRIMARY_KID)),
            c,
        )
    };
    let base = json!({
        "iss": stub.issuer(), "sub": "s", "iat": now, "exp": now + 3600,
        "realm_access": {"roles": ["platform-admin"]},
    });
    let claim_sets: Vec<(&str, Value)> = vec![
        (
            "aud a string, azp a string",
            json!({"aud": "account", "azp": "vezha"}),
        ),
        (
            "aud a list",
            json!({"aud": ["x", "account"], "azp": "other"}),
        ),
        ("aud absent, azp present", json!({"azp": "vezha"})),
        ("aud present, azp absent", json!({"aud": "account"})),
        (
            "aud a list with a number",
            json!({"aud": [5, "account"], "azp": "o"}),
        ),
        ("aud an empty list", json!({"aud": [], "azp": "o"})),
        ("aud an object", json!({"aud": {"a": 1}, "azp": "o"})),
        ("aud padded", json!({"aud": " account ", "azp": "o"})),
        ("neither", json!({})),
    ];
    let settings_list = [
        "account",
        "vezha",
        " account , vezha ",
        ",account,",
        "other",
        "ACCOUNT",
        ",",
        "   ",
        "a,b,c,vezha",
        "account\n",
    ];
    for audience in settings_list {
        let h = stub_handle(&stub, &[("OIDC_AUDIENCE", audience)]);
        let mut results = Vec::new();
        for (_, set) in &claim_sets {
            let mut c = base.clone();
            for (k, v) in set.as_object().unwrap() {
                c[k] = v.clone();
            }
            results.push(verdict(verify_admin_role(&h, &key(&c)).await));
        }
        t.row(
            &format!("audience / OIDC_AUDIENCE={audience:?}"),
            results.join(","),
        );
    }
}

/// The two numeric / list settings through the production parser.
async fn setting_rows(t: &mut Rows) {
    let stub = OidcStub::start().await;
    for raw in [
        "0",
        "1",
        "59",
        "60",
        "61",
        "299",
        "3600",
        "3601",
        "99999999999999999999",
        "-5",
        "abc",
        " 120 ",
        "1e3",
        "",
        "+90",
        "0x10",
        "300.0",
    ] {
        let s = stub.settings(&[("OIDC_JWKS_TTL_SECONDS", raw)]);
        t.row(&format!("jwks ttl / {raw:?}"), format!("{:?}", s.jwks_ttl));
    }
    for raw in [
        "a", "a,b", " a , b ", ",,", "a,,b", "A,a", "a\tb", "a;b", " ", "α,β",
    ] {
        let s = stub.settings(&[("OIDC_AUDIENCE", raw)]);
        t.row(
            &format!("audiences / {raw:?}"),
            format!("{:?}", s.audiences),
        );
    }
}

/// The key set: rotation, withdrawal, outage and recovery, the flood, odd key sets, the clock.
async fn key_set_rows(t: &mut Rows) {
    let stub = OidcStub::start().await;
    let h = stub_handle(&stub, &[]);
    let now = datetime::unix_now();
    let tok = |kid: &str, signer: &crate::oidc_stub::TestKey| {
        let c = json!({
            "iss": stub.issuer(), "aud": "account", "azp": "vezha", "sub": "s",
            "iat": now, "exp": now + 7200,
            "realm_access": {"roles": ["platform-admin"]},
        });
        signer.qa_sign(&header_for(jsonwebtoken::Algorithm::RS256, Some(kid)), &c)
    };
    let primary = tok(PRIMARY_KID, &PRIMARY);
    let rogue = tok(ROGUE_KID, &ROGUE);
    let mut step = |name: &str, v: AdminVerdict, stub: &OidcStub, _h: &Handle| {
        t.row(
            &format!("key set / {name}"),
            format!("{v:?} stub fetches {}", stub.jwks_hits()),
        );
    };
    step(
        "1 warm up with the published key",
        verify_admin_role(&h, &primary).await,
        &stub,
        &h,
    );
    step(
        "2 a kid the fresh set lacks (the stub does not publish it)",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    stub.publish_only(vec![(PRIMARY_KID, &PRIMARY), (ROGUE_KID, &ROGUE)]);
    step(
        "3 the rotated-in key now published: a forced refetch finds it",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    step(
        "4 the first key from the cache",
        verify_admin_role(&h, &primary).await,
        &stub,
        &h,
    );
    stub.publish_only(vec![(ROGUE_KID, &ROGUE)]);
    step(
        "5 the first key withdrawn: the fresh cache still serves it",
        verify_admin_role(&h, &primary).await,
        &stub,
        &h,
    );
    age(&h, 301);
    step(
        "6 after the lifetime: refetched, the first key is gone",
        verify_admin_role(&h, &primary).await,
        &stub,
        &h,
    );
    step(
        "7 the new key from the fresh cache",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    stub.set_jwks_mode(JwksMode::Status(500));
    age(&h, 301);
    step(
        "8 the endpoint is down and the cache is stale",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    step(
        "9 again inside the back-off: no fetch",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    age(&h, 5);
    step(
        "10 5 s later, still inside the back-off",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    age(&h, 6);
    step(
        "11 11 s after the failure: asked again, fails again",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    stub.set_jwks_mode(JwksMode::Serve);
    step(
        "12 recovered but inside the new back-off: no fetch",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    age(&h, 11);
    step(
        "13 after the back-off: fetched, verified",
        verify_admin_role(&h, &rogue).await,
        &stub,
        &h,
    );
    // the flood of made-up kids
    let flood = stub_handle(&stub, &[]);
    let _ = verify_admin_role(&flood, &rogue).await;
    let mut seq = Vec::new();
    for i in 0..12 {
        let t_i = tok(&format!("made-up-{i}"), &PRIMARY);
        seq.push(verdict(verify_admin_role(&flood, &t_i).await));
    }
    t.row(
        "key set / 12 made-up kids on a fresh cache",
        format!("{} stub fetches {}", seq.join(","), stub.jwks_hits()),
    );
    age(&flood, 61);
    let t_a = tok("made-up-after-window", &PRIMARY);
    t.row(
        "key set / a made-up kid after the window (budget returned)",
        format!(
            "{} stub fetches {}",
            verdict(verify_admin_role(&flood, &t_a).await),
            stub.jwks_hits()
        ),
    );
    // odd key sets
    let odd: Vec<(&str, JwksMode)> = vec![
        ("an object without keys", JwksMode::Body(r#"{}"#)),
        ("keys a string", JwksMode::Body(r#"{"keys":"x"}"#)),
        ("a JSON array", JwksMode::Body(r#"[]"#)),
        (
            "keys with a null entry",
            JwksMode::Body(r#"{"keys":[null]}"#),
        ),
        (
            "an RSA key with no kid",
            JwksMode::Body(r#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#),
        ),
        (
            "an RSA key with an invalid modulus",
            JwksMode::Body(r#"{"keys":[{"kid":"k","kty":"RSA","n":"!!!","e":"AQAB"}]}"#),
        ),
        (
            "an empty modulus",
            JwksMode::Body(r#"{"keys":[{"kid":"k","kty":"RSA","n":"","e":"AQAB"}]}"#),
        ),
        ("a body that is empty", JwksMode::Body("")),
        ("a status 204", JwksMode::Status(204)),
        ("a status 404", JwksMode::Status(404)),
        ("a status 429", JwksMode::Status(429)),
        ("a status 503", JwksMode::Status(503)),
    ];
    for (name, mode) in odd {
        let stub = OidcStub::start().await;
        stub.set_jwks_mode(mode);
        let h = stub_handle(&stub, &[]);
        let token = tok_for(&stub, PRIMARY_KID);
        let a = verdict(verify_admin_role(&h, &token).await);
        let b = verdict(verify_admin_role(&h, &token).await);
        t.row(
            &format!("key set / odd answer: {name}"),
            format!("{a}, {b}, fetches {}", stub.jwks_hits()),
        );
    }
}

fn tok_for(stub: &OidcStub, kid: &str) -> String {
    let now = datetime::unix_now();
    let c = json!({
        "iss": stub.issuer(), "aud": "account", "azp": "vezha", "sub": "s",
        "iat": now, "exp": now + 7200,
        "realm_access": {"roles": ["platform-admin"]},
    });
    sign(&header_for(jsonwebtoken::Algorithm::RS256, Some(kid)), &c)
}

/// A key set served with a mix of good and bad entries, and big or odd transport shapes.
async fn key_set_transport_rows(t: &mut Rows) {
    // a hand-made key set server (a scripted provider): the real key plus junk
    let stub = OidcStub::start().await;
    let jwk = {
        let n = PRIMARY.public_modulus();
        json!({"kid": PRIMARY_KID, "kty": "RSA", "alg": "RS256", "use": "sig", "n": n, "e": "AQAB"})
    };
    let junk = json!({"kid": "junk", "kty": "RSA", "n": "!!", "e": "AQAB"});
    let ec = json!({"kid": "ec", "kty": "EC", "crv": "P-256", "x": "a", "y": "b"});
    let bodies: Vec<(&str, R)> = vec![
        (
            "the key among junk and an EC key",
            R::Json(
                200,
                json!({"keys": [junk.clone(), ec.clone(), jwk.clone()]}),
            ),
        ),
        (
            "the key twice (the later wins)",
            R::Json(200, json!({"keys": [jwk.clone(), jwk.clone()]})),
        ),
        (
            "a chunked key set",
            R::Chunked(
                200,
                vec![serde_json::to_vec(&json!({"keys": [jwk.clone()]})).unwrap()],
            ),
        ),
        (
            "a key set cut short",
            R::Truncated(
                200,
                500,
                serde_json::to_vec(&json!({"keys": [jwk.clone()]})).unwrap()[..20].to_vec(),
            ),
        ),
        (
            "a key set that ends with the connection",
            R::CloseDelimited(
                200,
                serde_json::to_vec(&json!({"keys": [jwk.clone()]})).unwrap(),
            ),
        ),
        ("a 300 KB key set with the key at the end", {
            let mut keys: Vec<Value> = (0..1500).map(|i| json!({"kid": format!("pad-{i}"), "kty": "EC", "crv": "P-256", "x": "a".repeat(100), "y": "b"})).collect();
            keys.push(jwk.clone());
            R::Json(200, json!({"keys": keys}))
        }),
        (
            "a key set with unknown extra members",
            R::Json(200, json!({"keys": [jwk.clone()], "extra": {"a": [1]}})),
        ),
        ("a 3xx without a Location", R::Status(302)),
    ];
    for (name, reply) in bodies {
        let idp = Idp::start(move |_| reply.clone()).await;
        let h = handle(settings_for(&idp.origin(), |s| {
            s.issuer_url = stub.issuer().to_string();
            s.jwks_url = Some(format!("{}/certs", idp.origin()));
        }));
        let token = tok_for(&stub, PRIMARY_KID);
        let a = verdict(verify_admin_role(&h, &token).await);
        t.row(
            &format!("key set transport / {name}"),
            format!("{a}, requests {}", idp.requests().len()),
        );
    }
    // a same-host redirect of the key set
    let idp = Idp::start({
        let jwk = jwk.clone();
        move |r: &Req| {
            if r.path == "/certs" {
                R::Redirect(302, "/moved/certs".to_string())
            } else {
                R::Json(200, json!({"keys": [jwk.clone()]}))
            }
        }
    })
    .await;
    let h = handle(settings_for(&idp.origin(), |s| {
        s.issuer_url = stub.issuer().to_string();
        s.jwks_url = Some(format!("{}/certs", idp.origin()));
    }));
    t.row(
        "key set transport / a 302 to another path of the same host",
        format!(
            "{} sent: {}",
            verdict(verify_admin_role(&h, &tok_for(&stub, PRIMARY_KID)).await),
            idp.seen_lines()
        ),
    );
}

// ---- D: the watchdog ------------------------------------------------------------------------------------------------------

fn standing(account: crate::idp_standing::IdpAccount) -> String {
    format!("{account:?}")
}

fn user(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

async fn watchdog_rows(t: &mut Rows) {
    use crate::idp_standing::IdpStanding;
    let bodies: Vec<(&str, R)> = vec![
        (
            "enabled true with extra fields",
            R::Json(200, json!({"id": "u", "enabled": true, "x": {"y": 1}})),
        ),
        ("enabled the number 1", R::Json(200, json!({"enabled": 1}))),
        (
            "enabled the text true",
            R::Json(200, json!({"enabled": "true"})),
        ),
        ("enabled an array", R::Json(200, json!({"enabled": [true]}))),
        ("a JSON array", R::Json(200, json!([{"enabled": true}]))),
        ("JSON null", R::Text(200, "null")),
        ("an empty body", R::Status(200)),
        ("a 204", R::Status(204)),
        ("a 201 with a user", R::Json(201, json!({"enabled": true}))),
        (
            "a body cut short",
            R::Truncated(200, 99, br#"{"enabled":tr"#.to_vec()),
        ),
        (
            "a chunked user",
            R::Chunked(200, vec![br#"{"enab"#.to_vec(), br#"led":false}"#.to_vec()]),
        ),
        ("a body that is not UTF-8", R::Bytes(200, vec![0xff, 0xfe])),
        ("a 400", R::Status(400)),
        ("a 405", R::Status(405)),
        ("a 408", R::Status(408)),
        ("a 502", R::Status(502)),
        ("a 3xx without a Location", R::Status(301)),
    ];
    for (name, reply) in bodies {
        let state = IdpStanding::new();
        let idp = Idp::start(after_token(reply)).await;
        let a = standing(state.account(&with_service(&idp), user(1)).await);
        t.row(
            &format!("watchdog / {name}"),
            format!(
                "{a} misconfiguration errors: {}",
                state.misconfiguration_errors()
            ),
        );
    }
    // sequences against the 404 ratio
    let sequences: Vec<(&str, Vec<u16>)> = vec![
        ("200 404 200 404", vec![200, 404, 200, 404]),
        ("404 x 6", vec![404; 6]),
        ("500 500 404 404", vec![500, 500, 404, 404]),
        (
            "200 x 8 then 404 x 8",
            [vec![200; 8], vec![404; 8]].concat(),
        ),
        ("404 204 404", vec![404, 204, 404]),
        ("401 404 404", vec![401, 404, 404]),
        (
            "200 404 404 404 404 404 404 404 404 404 404 404",
            [vec![200], vec![404; 11]].concat(),
        ),
    ];
    for (name, seq) in sequences {
        let counter = Arc::new(Mutex::new(0usize));
        let c = counter.clone();
        let seq2 = seq.clone();
        let idp = Idp::start(move |r: &Req| {
            if r.path == TOKEN_PATH {
                return ok_token();
            }
            let mut n = c.lock().unwrap();
            let status = seq2.get(*n).copied().unwrap_or(404);
            *n += 1;
            match status {
                200 => R::Json(200, json!({"enabled": true})),
                s => R::Status(s),
            }
        })
        .await;
        let state = IdpStanding::new();
        let h = with_service(&idp);
        let mut got = Vec::new();
        for n in 0..seq.len() {
            got.push(standing(state.account(&h, user(100 + n as u128)).await));
        }
        t.row(
            &format!("watchdog sequence / {name}"),
            format!(
                "{} misconfiguration errors: {}",
                got.join(","),
                state.misconfiguration_errors()
            ),
        );
    }
    // the admin token's own lifetime decides how long it is reused
    for expires in [None, Some(0u64), Some(5), Some(30), Some(61), Some(3600)] {
        let idp = Idp::start(move |r: &Req| {
            if r.path == TOKEN_PATH {
                match expires {
                    Some(e) => R::Json(200, json!({"access_token": "t", "expires_in": e})),
                    None => R::Json(200, json!({"access_token": "t"})),
                }
            } else {
                R::Json(200, json!({"enabled": true}))
            }
        })
        .await;
        let state = IdpStanding::new();
        let h = with_service(&idp);
        for n in 0..3 {
            state.account(&h, user(200 + n)).await;
        }
        let token_calls = idp
            .requests()
            .iter()
            .filter(|r| r.path == TOKEN_PATH)
            .count();
        t.row(
            &format!("watchdog admin token / expires_in {expires:?}"),
            format!("token requests: {token_calls}"),
        );
    }
    // the admin user flow
    let idp = Idp::start(|r: &Req| {
        if r.path.contains("/realms/master/") {
            ok_token()
        } else {
            R::Json(200, json!({"enabled": false}))
        }
    })
    .await;
    let h = handle(settings_for(&idp.origin(), |s| {
        s.service_client_id = None;
        s.service_client_secret = None;
        s.admin_username = "adm".to_string();
        s.admin_password = "pw".to_string();
    }));
    let state = IdpStanding::new();
    t.row(
        "watchdog / the admin user flow",
        format!(
            "{} sent: {}",
            standing(state.account(&h, user(300)).await),
            idp.seen_lines()
        ),
    );
    // a same-host redirect of the lookup
    let idp = Idp::start(|r: &Req| {
        if r.path == TOKEN_PATH {
            ok_token()
        } else if r.path.starts_with(&format!("{ADMIN}/users/")) {
            R::Redirect(302, "/moved/user".to_string())
        } else {
            R::Json(200, json!({"enabled": false}))
        }
    })
    .await;
    let state = IdpStanding::new();
    t.row(
        "watchdog / a 302 to another path of the same host",
        format!(
            "{} sent: {}",
            standing(state.account(&with_service(&idp), user(301)).await),
            idp.seen_lines()
        ),
    );
}

// ---- the tests ------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn qa_o3b_diff_a_the_urls_the_facades_call() {
    let mut t = Rows("A", Vec::new());
    url_rows(&mut t).await;
    t.finish();
}

#[tokio::test]
async fn qa_o3b_diff_b_the_facades_over_new_answers() {
    let mut t = Rows("B", Vec::new());
    admin_token_rows(&mut t).await;
    create_user_rows(&mut t).await;
    user_call_rows(&mut t).await;
    role_rows(&mut t).await;
    token_endpoint_rows(&mut t).await;
    userinfo_rows(&mut t).await;
    t.finish();
}

#[tokio::test]
async fn qa_o3b_diff_c_the_local_check_of_tokens() {
    let mut t = Rows("C", Vec::new());
    verdict_rows(&mut t).await;
    audience_rows(&mut t).await;
    setting_rows(&mut t).await;
    key_set_rows(&mut t).await;
    key_set_transport_rows(&mut t).await;
    t.finish();
}

#[tokio::test]
async fn qa_o3b_diff_d_the_watchdog() {
    let mut t = Rows("D", Vec::new());
    watchdog_rows(&mut t).await;
    t.finish();
}

include!("qa_o3b_trace_part.txt");
