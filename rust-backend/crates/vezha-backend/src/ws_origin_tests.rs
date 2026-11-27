//! VEZHA-144: no WebSocket handshake checked the `Origin` header, so a page of ANOTHER site could
//! open a socket with the visitor's credentials (cross-site WebSocket hijacking). The four upgrade
//! routes now call ONE check ([`require_allowed_ws_origin`], rule in [`ws_origin_allowed`]) first,
//! before the credential is read and before anything is audited, registered or started.
//!
//! Three tiers:
//!
//! * the rule itself, pure (`rule_*`): header sets against a configured base, a missing base
//!   (the `Host` fallback) and the dev mode;
//! * the configuration (`config_*`): the dev origins follow `INSECURE_DEV_COOKIES` and only
//!   without `PRODUCTION`;
//! * the four real routes over a real socket (`routes_*`, no database: the check comes before
//!   the credential, so a refusal is 403 whatever the credential is, and an accepted origin
//!   meets the route's own 401), and the same routes with VALID credentials against the cluster
//!   fixture (`db_*`, `#[ignore]`: they need `VEZHA_TEST_DATABASE_URL`), where a refusal must
//!   leave no audit row and no hub entry, and a right origin must still open the socket.
//!
//! The requests are written by hand over TCP (`handshake`): the tungstenite client of
//! `socket_harness` cannot send two `Origin` headers, a non-ASCII value or a chosen `Host`.

use std::net::SocketAddr;

use axum::http::{HeaderMap, HeaderValue, header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::characterization::{Fixture, Who, token_spec};
use super::fake_agent::{self, AgentScript, FakeAgent, Ingress};
use super::http_characterization_streaming_tests::SUITE;
use super::http_harness::{TestApp, next_client_ip};
use super::pg_test_harness::TestDb;
use super::socket_harness::{STEP, SocketServer, within};
use super::*;

const BASE: &str = "https://app.example.com";

/// The answer of a refused origin, byte for byte (keys in the order `serde_json` writes them).
const REFUSED_BODY: &str = r#"{"code":"0x000B0004","error":"WebSocket origin is not allowed"}"#;

/// `(label, path, the 401 of the route's own when no credential is sent)`.
const ROUTES: [(&str, &str, &str); 4] = [
    ("dashboard", "/api/platform-admin/dashboard", "0x0008000A"),
    (
        "terminal",
        "/api/clusters/{cluster_id}/servers/{server_id}/terminal",
        "0x000B0001",
    ),
    (
        "vnc",
        "/api/clusters/{cluster_id}/servers/{server_id}/vnc",
        "0x000B0002",
    ),
    (
        "docker exec",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/exec",
        "0x000B0003",
    ),
];

// ---------------------------------------------------------------------------
// The rule, pure
// ---------------------------------------------------------------------------

fn headers_of(pairs: &[(&str, &[u8])]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(
            header::HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
            HeaderValue::from_bytes(value).expect("a header value"),
        );
    }
    headers
}

fn origin(value: &str) -> HeaderMap {
    headers_of(&[("origin", value.as_bytes())])
}

fn allowed(headers: &HeaderMap, base: Option<&str>, dev: bool) -> bool {
    ws_origin_allowed(headers, base, dev)
}

#[test]
fn rule_no_origin_header_is_allowed_in_every_mode() {
    let none = HeaderMap::new();
    assert!(allowed(&none, Some(BASE), false));
    assert!(allowed(&none, None, false));
    assert!(allowed(&none, Some(BASE), true));
}

#[test]
fn rule_the_configured_origin_is_allowed_in_its_spellings() {
    for value in [
        "https://app.example.com",
        "https://APP.Example.COM",
        "HTTPS://app.example.com",
        "https://app.example.com:443",
    ] {
        assert!(allowed(&origin(value), Some(BASE), false), "{value}");
    }
    // a base with a port: only that port, and its default spelling does not matter
    let with_port = "https://app.example.com:8443";
    assert!(allowed(
        &origin("https://app.example.com:8443"),
        Some(with_port),
        false
    ));
    assert!(!allowed(
        &origin("https://app.example.com"),
        Some(with_port),
        false
    ));
    let plain_http = "http://app.example.com";
    assert!(allowed(
        &origin("http://app.example.com:80"),
        Some(plain_http),
        false
    ));
    assert!(!allowed(
        &origin("https://app.example.com"),
        Some(plain_http),
        false
    ));
}

#[test]
fn rule_everything_that_is_not_exactly_the_configured_origin_is_refused() {
    for value in [
        "https://evil.example",
        "null",
        "NULL",
        "",
        "*",
        "https://app.example.com.evil.test",
        "https://app.example.co",
        "https://app.example.c",
        "https://xapp.example.com",
        "https://evil-app.example.com",
        "https://example.com",
        "https://app.example.com.",
        "https://app.example.com:8443",
        "https://app.example.com:80",
        "http://app.example.com",
        "wss://app.example.com",
        "https://app.example.com/",
        "https://app.example.com/path",
        "https://app.example.com?x=1",
        "https://app.example.com#x",
        "https://user@app.example.com",
        "https://user:pw@app.example.com",
        "https://evil.test\\@app.example.com",
        "https://evil.test#@app.example.com",
        "https://app.example.com%2eevil.test",
        "https://app.example.com evil",
        " https://app.example.com",
        "https://app.example.com ",
        "https:///app.example.com",
        "https:/app.example.com",
        "https:app.example.com",
        "https:\\\\app.example.com",
        "https://\\app.example.com",
        "https://app.example.com\t",
        "app.example.com",
        "//app.example.com",
        "https://",
        "http://localhost:4200",
        "http://127.0.0.1:4200",
    ] {
        assert!(!allowed(&origin(value), Some(BASE), false), "{value:?}");
    }
}

#[test]
fn rule_two_origin_headers_are_refused_even_when_both_are_right() {
    let twice = headers_of(&[
        ("origin", b"https://app.example.com"),
        ("origin", b"https://app.example.com"),
    ]);
    assert!(!allowed(&twice, Some(BASE), false));
    let evil_second = headers_of(&[
        ("origin", b"https://app.example.com"),
        ("origin", b"https://evil.example"),
    ]);
    assert!(!allowed(&evil_second, Some(BASE), false));
    let evil_first = headers_of(&[
        ("origin", b"https://evil.example"),
        ("origin", b"https://app.example.com"),
    ]);
    assert!(!allowed(&evil_first, Some(BASE), false));
}

#[test]
fn rule_a_value_that_is_not_visible_ascii_is_refused() {
    for value in [
        &b"https://app.example.com\xff"[..],
        &b"https://app.exam\xc3\xa9ple.com"[..],
        &b"\xff"[..],
    ] {
        let headers = headers_of(&[("origin", value)]);
        assert!(!allowed(&headers, Some(BASE), false), "{value:?}");
    }
}

#[test]
fn rule_the_dev_origins_pass_only_in_dev_mode_and_only_those() {
    for value in [
        "http://localhost:4200",
        "http://127.0.0.1:4200",
        "HTTP://LOCALHOST:4200",
    ] {
        assert!(allowed(&origin(value), Some(BASE), true), "{value}");
        assert!(
            !allowed(&origin(value), Some(BASE), false),
            "{value} without dev mode"
        );
        assert!(
            allowed(&origin(value), None, true),
            "{value} without a base"
        );
        assert!(
            !allowed(&origin(value), None, false),
            "{value} without a base or dev mode"
        );
    }
    for value in [
        "http://localhost:4201",
        "http://localhost",
        "http://localhost:80",
        "https://localhost:4200",
        "http://localhost.evil.test:4200",
        "http://evil.localhost:4200",
        "http://[::1]:4200",
        "http://localhost:4200.evil.test",
        "http://0.0.0.0:4200",
        "https://evil.example",
        "null",
    ] {
        assert!(!allowed(&origin(value), Some(BASE), true), "{value}");
    }
    // the base keeps working in dev mode
    assert!(allowed(&origin(BASE), Some(BASE), true));
}

#[test]
fn rule_without_a_base_the_origin_must_be_the_host_of_the_request() {
    let with_host = |host: &str, value: &str| {
        headers_of(&[("host", host.as_bytes()), ("origin", value.as_bytes())])
    };
    for (host, value) in [
        ("app.example.com", "https://app.example.com"),
        ("app.example.com", "http://app.example.com"),
        ("app.example.com", "https://APP.example.com"),
        ("app.example.com", "https://app.example.com:443"),
        ("app.example.com:8443", "https://app.example.com:8443"),
        ("127.0.0.1:5100", "http://127.0.0.1:5100"),
    ] {
        assert!(
            allowed(&with_host(host, value), None, false),
            "{host} / {value}"
        );
    }
    for (host, value) in [
        ("app.example.com", "https://evil.example"),
        ("app.example.com", "https://app.example.com.evil.test"),
        ("app.example.com", "https://app.example.co"),
        ("app.example.com", "https://app.example.com:8443"),
        ("app.example.com", "null"),
        ("app.example.com:8443", "https://app.example.com"),
        ("app.example.com:8443", "https://app.example.com:443"),
        ("127.0.0.1:5100", "http://127.0.0.1"),
        ("127.0.0.1:5100", "http://127.0.0.1:5101"),
        ("evil.example", "https://app.example.com"),
    ] {
        assert!(
            !allowed(&with_host(host, value), None, false),
            "{host} / {value}"
        );
    }
    // no Host, or two of them, or a Host that is no authority: nothing to compare with
    let no_host = origin("https://app.example.com");
    assert!(!allowed(&no_host, None, false));
    let two_hosts = headers_of(&[
        ("host", b"app.example.com"),
        ("host", b"app.example.com"),
        ("origin", b"https://app.example.com"),
    ]);
    assert!(!allowed(&two_hosts, None, false));
    assert!(!allowed(
        &with_host("app.example.com/x", "https://app.example.com"),
        None,
        false
    ));
    assert!(!allowed(
        &with_host("user@app.example.com", "https://app.example.com"),
        None,
        false
    ));
    // a configured base wins over the Host: the Host decides nothing when a base is set
    assert!(!allowed(
        &with_host("evil.example", "https://evil.example"),
        Some(BASE),
        false
    ));
}

#[test]
fn rule_the_refusal_is_a_403_with_a_fixed_text_that_does_not_echo_the_origin() {
    let state_less = origin("https://evil.example/<script>alert(1)</script>");
    assert!(!allowed(&state_less, Some(BASE), false));
    let err = ApiError::forbidden(0x000B0004, WS_ORIGIN_REFUSED_TEXT);
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    assert_eq!(err.code, 0x000B0004);
    assert_eq!(err.message, "WebSocket origin is not allowed");
    assert!(!err.message.contains("evil"));
}

// ---------------------------------------------------------------------------
// The configuration
// ---------------------------------------------------------------------------

fn config_of(pairs: &'static [(&'static str, &'static str)]) -> AppConfig {
    AppConfig::from_lookup(&|key: &str| {
        pairs
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_string())
            .or_else(|| match key {
                "OIDC_ISSUER_URL" => Some("http://issuer.test/realms/x".to_string()),
                "OIDC_CLIENT_ID" => Some("vezha".to_string()),
                _ => None,
            })
    })
    .expect("a configuration")
}

#[test]
fn config_dev_origins_follow_insecure_dev_cookies_and_never_production() {
    assert!(!config_of(&[]).ws_dev_origins);
    assert!(!config_of(&[("INSECURE_DEV_COOKIES", "0")]).ws_dev_origins);
    assert!(!config_of(&[("INSECURE_DEV_COOKIES", "")]).ws_dev_origins);
    assert!(config_of(&[("INSECURE_DEV_COOKIES", "1")]).ws_dev_origins);
    assert!(config_of(&[("INSECURE_DEV_COOKIES", "true")]).ws_dev_origins);
    // the flag of the upgrade URL is not this flag
    assert!(!config_of(&[("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1")]).ws_dev_origins);
    // a production deployment never takes the dev origins, whatever the cookie flag says
    assert!(!config_of(&[("INSECURE_DEV_COOKIES", "1"), ("PRODUCTION", "true")]).ws_dev_origins);
}

#[test]
fn config_the_allowed_base_is_the_public_base_url_in_its_normal_form() {
    let config = config_of(&[("PUBLIC_BASE_URL", "https://APP.Example.com:443")]);
    assert_eq!(config.public_base_url.as_deref(), Some(BASE));
    assert!(ws_origin_allowed(
        &origin("https://app.example.com"),
        config.public_base_url.as_deref(),
        false
    ));
}

// ---------------------------------------------------------------------------
// The four real routes
// ---------------------------------------------------------------------------

/// One header: a name and the bytes of its value.
type Hdr<'a> = (&'a str, &'a [u8]);

fn h<'a>(name: &'a str, value: &'a str) -> Hdr<'a> {
    (name, value.as_bytes())
}

/// What a hand-written handshake got back.
#[derive(Debug)]
struct Reply {
    status: u16,
    body: String,
}

/// A WebSocket handshake written by hand: `extra` are the headers after the fixed ones (a `Host`
/// in it replaces the default one). A `101` returns at the end of the head and the socket is
/// dropped; any other answer is read to its `Content-Length`.
async fn handshake(addr: SocketAddr, path: &str, extra: &[Hdr<'_>]) -> Reply {
    let mut stream = within("the TCP connect", STEP, TcpStream::connect(addr))
        .await
        .expect("connect to the served router");
    let mut request: Vec<u8> = Vec::new();
    request.extend_from_slice(format!("GET {path} HTTP/1.1\r\n").as_bytes());
    if !extra
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        request.extend_from_slice(format!("Host: {addr}\r\n").as_bytes());
    }
    request.extend_from_slice(
        b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    );
    request.extend_from_slice(format!("X-Forwarded-For: {}\r\n", next_client_ip()).as_bytes());
    for (name, value) in extra {
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    stream
        .write_all(&request)
        .await
        .expect("send the handshake");

    let mut raw: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let mut chunk = [0u8; 4096];
        let n = within("the handshake answer", STEP, stream.read(&mut chunk))
            .await
            .expect("read the handshake answer");
        assert!(
            n > 0,
            "the server closed before the end of the answer head: {raw:?}"
        );
        raw.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {head:?}"));
    if status == 101 {
        return Reply {
            status,
            body: String::new(),
        };
    }
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0);
    while raw.len() < head_end + length {
        let mut chunk = [0u8; 4096];
        let n = within("the answer body", STEP, stream.read(&mut chunk))
            .await
            .expect("read the answer body");
        assert!(n > 0, "the body ended early: {raw:?}");
        raw.extend_from_slice(&chunk[..n]);
    }
    Reply {
        status,
        body: String::from_utf8_lossy(&raw[head_end..head_end + length]).to_string(),
    }
}

/// What the matrix expects of a request: let through the gate or refused by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    Passes,
    Refused,
}

/// One row of a matrix: a label, the headers to add, and the verdict.
type Row = (&'static str, Vec<(&'static str, Vec<u8>)>, Gate);

fn row(label: &'static str, headers: &[(&'static str, &str)], gate: Gate) -> Row {
    (
        label,
        headers
            .iter()
            .map(|(n, v)| (*n, v.as_bytes().to_vec()))
            .collect(),
        gate,
    )
}

fn row_bytes(label: &'static str, headers: &[(&'static str, &[u8])], gate: Gate) -> Row {
    (
        label,
        headers.iter().map(|(n, v)| (*n, v.to_vec())).collect(),
        gate,
    )
}

/// The matrix of a configured base ([`BASE`]).
fn configured_rows(dev: bool) -> Vec<Row> {
    use Gate::{Passes, Refused};
    // with the dev mode off the dev origins are refused, with it on they pass
    let dev_gate = if dev { Passes } else { Refused };
    vec![
        row("no Origin header", &[], Passes),
        row("the right origin", &[("origin", BASE)], Passes),
        row(
            "the right origin, upper-case host",
            &[("origin", "https://APP.Example.COM")],
            Passes,
        ),
        row(
            "the right origin, explicit default port",
            &[("origin", "https://app.example.com:443")],
            Passes,
        ),
        row(
            "a foreign origin",
            &[("origin", "https://evil.example")],
            Refused,
        ),
        row("origin null", &[("origin", "null")], Refused),
        row("an empty origin", &[("origin", "")], Refused),
        row(
            "suffix lookalike",
            &[("origin", "https://app.example.com.evil.test")],
            Refused,
        ),
        row(
            "prefix lookalike",
            &[("origin", "https://app.example.co")],
            Refused,
        ),
        row(
            "a host that ends like ours",
            &[("origin", "https://xapp.example.com")],
            Refused,
        ),
        row(
            "the right host over http",
            &[("origin", "http://app.example.com")],
            Refused,
        ),
        row(
            "the right host, another port",
            &[("origin", "https://app.example.com:8443")],
            Refused,
        ),
        row(
            "a trailing slash",
            &[("origin", "https://app.example.com/")],
            Refused,
        ),
        row(
            "user info before the host",
            &[("origin", "https://evil.example@app.example.com")],
            Refused,
        ),
        row(
            "dev origin localhost:4200",
            &[("origin", "http://localhost:4200")],
            dev_gate,
        ),
        row(
            "dev origin 127.0.0.1:4200",
            &[("origin", "http://127.0.0.1:4200")],
            dev_gate,
        ),
        row(
            "localhost on another port",
            &[("origin", "http://localhost:4201")],
            Refused,
        ),
        row(
            "localhost:4200 over https",
            &[("origin", "https://localhost:4200")],
            Refused,
        ),
        row(
            "a lookalike of the dev origin",
            &[("origin", "http://localhost.evil.test:4200")],
            Refused,
        ),
        row(
            "two Origin headers, both right",
            &[("origin", BASE), ("origin", BASE)],
            Refused,
        ),
        row(
            "two Origin headers, the foreign one second",
            &[("origin", BASE), ("origin", "https://evil.example")],
            Refused,
        ),
        row(
            "two Origin headers, the foreign one first",
            &[("origin", "https://evil.example"), ("origin", BASE)],
            Refused,
        ),
        row_bytes(
            "a non-ASCII value",
            &[("origin", b"https://app.example.com\xff")],
            Refused,
        ),
    ]
}

/// The word of a refusal on the wire: a 403 with exactly this body.
fn assert_refused(route: &str, label: &str, reply: &Reply) {
    assert_eq!(reply.status, 403, "{route} / {label}: {reply:?}");
    assert_eq!(reply.body, REFUSED_BODY, "{route} / {label}");
    assert!(
        !reply.body.contains("evil"),
        "{route} / {label}: the answer echoes the origin"
    );
}

/// A request that got past the gate: not the 403 of the origin (a route's own answer, 401 here
/// because no credential is sent).
fn assert_passed_without_credential(route: &str, label: &str, code: &str, reply: &Reply) {
    assert_eq!(reply.status, 401, "{route} / {label}: {reply:?}");
    let body: serde_json::Value = serde_json::from_str(&reply.body).expect("a JSON error body");
    assert_eq!(body["code"], code, "{route} / {label}");
}

async fn unconnected_server(config: &[(&str, &str)]) -> (SocketServer, TestApp) {
    let mut builder = TestApp::builder();
    for (key, value) in config {
        builder = builder.config_value(key, value);
    }
    let app = builder.build().await;
    let server = SocketServer::start(app.router.clone()).await;
    (server, app)
}

fn route_path(template: &str) -> String {
    template
        .replace("{cluster_id}", "11111111-1111-1111-1111-111111111111")
        .replace("{server_id}", "22222222-2222-2222-2222-222222222222")
}

#[tokio::test]
async fn routes_a_configured_base_gates_all_four_upgrade_routes() {
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    for (route, template, code) in ROUTES {
        let path = route_path(template);
        for (label, headers, gate) in configured_rows(false) {
            let extra: Vec<Hdr<'_>> = headers.iter().map(|(n, v)| (*n, v.as_slice())).collect();
            let reply = handshake(server.addr(), &path, &extra).await;
            match gate {
                Gate::Refused => assert_refused(route, label, &reply),
                Gate::Passes => assert_passed_without_credential(route, label, code, &reply),
            }
        }
    }
}

#[tokio::test]
async fn routes_the_dev_mode_adds_the_dev_origins_and_only_them() {
    let (server, _app) =
        unconnected_server(&[("PUBLIC_BASE_URL", BASE), ("INSECURE_DEV_COOKIES", "1")]).await;
    for (route, template, code) in ROUTES {
        let path = route_path(template);
        for (label, headers, gate) in configured_rows(true) {
            let extra: Vec<Hdr<'_>> = headers.iter().map(|(n, v)| (*n, v.as_slice())).collect();
            let reply = handshake(server.addr(), &path, &extra).await;
            match gate {
                Gate::Refused => assert_refused(route, label, &reply),
                Gate::Passes => assert_passed_without_credential(route, label, code, &reply),
            }
        }
    }
}

#[tokio::test]
async fn routes_the_dev_origins_are_refused_when_dev_mode_is_off_even_with_production_unset() {
    // (the matrix above has them in `configured_rows(false)`; this is the named pin of the rule
    // "only with INSECURE_DEV_COOKIES": the flag of the upgrade URL and a false cookie flag do not do it)
    for config in [
        vec![("PUBLIC_BASE_URL", BASE)],
        vec![("PUBLIC_BASE_URL", BASE), ("INSECURE_DEV_COOKIES", "0")],
        vec![
            ("PUBLIC_BASE_URL", BASE),
            ("INSECURE_DEV_UPGRADE_URL_FROM_HEADERS", "1"),
        ],
        vec![
            ("PUBLIC_BASE_URL", BASE),
            ("INSECURE_DEV_COOKIES", "1"),
            ("PRODUCTION", "true"),
        ],
        vec![],
    ] {
        let (server, _app) = unconnected_server(&config).await;
        for (route, template, _) in ROUTES {
            let reply = handshake(
                server.addr(),
                &route_path(template),
                &[h("origin", "http://localhost:4200")],
            )
            .await;
            assert_refused(route, &format!("{config:?}"), &reply);
        }
    }
}

#[tokio::test]
async fn routes_without_a_public_base_url_the_origin_must_be_the_host_of_the_request() {
    let (server, _app) = unconnected_server(&[]).await;
    let addr = server.addr();
    let own = format!("http://{addr}");
    let own_upper = format!("HTTP://{addr}");
    let own_https = format!("https://{addr}");
    let no_port = format!("http://{}", addr.ip());
    let next_port = format!("http://{}:{}", addr.ip(), addr.port().wrapping_add(1));
    for (route, template, code) in ROUTES {
        let path = route_path(template);
        for (label, headers, gate) in [
            ("no Origin header", vec![], Gate::Passes),
            ("the own origin", vec![h("origin", &own)], Gate::Passes),
            (
                "the own origin, upper case",
                vec![h("origin", &own_upper)],
                Gate::Passes,
            ),
            (
                "the own host over https (the scheme of a proxy)",
                vec![h("origin", &own_https)],
                Gate::Passes,
            ),
            (
                "a foreign origin",
                vec![h("origin", "https://evil.example")],
                Gate::Refused,
            ),
            ("origin null", vec![h("origin", "null")], Gate::Refused),
            (
                "the own host without its port",
                vec![h("origin", &no_port)],
                Gate::Refused,
            ),
            (
                "the own host, the next port",
                vec![h("origin", &next_port)],
                Gate::Refused,
            ),
            (
                "two Origin headers, both own",
                vec![h("origin", &own), h("origin", &own)],
                Gate::Refused,
            ),
            (
                "a named Host and its origin",
                vec![
                    h("host", "app.example.com"),
                    h("origin", "https://app.example.com"),
                ],
                Gate::Passes,
            ),
            (
                "a named Host and a foreign origin",
                vec![
                    h("host", "app.example.com"),
                    h("origin", "https://evil.example"),
                ],
                Gate::Refused,
            ),
            (
                "a named Host and its suffix lookalike",
                vec![
                    h("host", "app.example.com"),
                    h("origin", "https://app.example.com.evil.test"),
                ],
                Gate::Refused,
            ),
            (
                "a named Host and the origin of the loopback address",
                vec![h("host", "app.example.com"), h("origin", &own)],
                Gate::Refused,
            ),
        ] {
            let reply = handshake(addr, &path, &headers).await;
            match gate {
                Gate::Refused => assert_refused(route, label, &reply),
                Gate::Passes => assert_passed_without_credential(route, label, code, &reply),
            }
        }
    }
}

#[tokio::test]
async fn routes_a_refusal_is_the_same_for_a_valid_looking_credential_and_comes_before_it() {
    // the Origin is read BEFORE the credential: a bad token and a foreign origin is the 403 of
    // the origin (no oracle on the token from another site), a bad token and no origin is the
    // 401 of the route
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    for (route, template, _) in ROUTES {
        let path = route_path(template);
        let foreign = handshake(
            server.addr(),
            &path,
            &[
                h("origin", "https://evil.example"),
                h("authorization", "Bearer not-a-jwt"),
            ],
        )
        .await;
        assert_refused(route, "foreign origin, bad token", &foreign);
        let cookie = handshake(
            server.addr(),
            &path,
            &[
                h("origin", "https://evil.example"),
                h("cookie", "auth_token=not-a-jwt"),
            ],
        )
        .await;
        assert_refused(route, "foreign origin, cookie", &cookie);
        let own = handshake(
            server.addr(),
            &path,
            &[h("origin", BASE), h("authorization", "Bearer not-a-jwt")],
        )
        .await;
        assert_eq!(own.status, 401, "{route}: {own:?}");
    }
}

// ---------------------------------------------------------------------------
// The four real routes with valid credentials (database tier)
// ---------------------------------------------------------------------------

struct World {
    // dropped first: the server, then the agent and its ingress, then the app and its database
    server: SocketServer,
    _agent: FakeAgent,
    _ingress: Ingress,
    app: TestApp,
    fixture: Fixture,
}

async fn world(config: &[(&str, &str)]) -> World {
    let db = TestDb::create().await.expect("create the test database");
    let fixture = (SUITE.seed)(&db).await;
    let mut builder = TestApp::builder();
    for (key, value) in config {
        builder = builder.config_value(key, value);
    }
    let app = builder.database(db).build().await;
    let (ingress, agent) = fake_agent::connect_with_telemetry(
        &app.state,
        fixture.id("server_id"),
        AgentScript::Obliging,
    )
    .await;
    let server = SocketServer::start(app.router.clone()).await;
    World {
        server,
        _agent: agent,
        _ingress: ingress,
        app,
        fixture,
    }
}

impl World {
    fn path(&self, template: &str) -> String {
        self.fixture.resolve(template)
    }

    /// The bearer token of the one who may open `route`: a platform admin for the dashboard, the
    /// Owner of the cluster for the tunnels.
    fn token(&self, route: &str) -> String {
        let who = if route == "dashboard" {
            Who::Admin
        } else {
            Who::Owner
        };
        self.app.stub.mint(&token_spec(who, Some(&self.fixture)))
    }

    async fn audit_rows(&self) -> String {
        let client = crate::connect_postgres(
            self.app.db.as_ref().expect("a database").url(),
            "ws-origin-probe",
        )
        .await
        .expect("connect the probe");
        client
            .query_one("SELECT count(*)::text FROM audit_log", &[])
            .await
            .expect("count the audit rows")
            .get::<_, String>(0)
    }

    /// What the hub knows of open sessions: `(tunnels in the registry, counts by kind)`.
    async fn hub(&self) -> (usize, String) {
        let hub = &self.app.state.agent_hub;
        (
            hub.tunnel_count().await,
            format!("{:?}", hub.live_session_counts().await),
        )
    }
}

async fn db_matrix(world: &World, dev: bool) {
    // 1. every refusal first, on a quiet world: counts before and after
    let rows_before = world.audit_rows().await;
    let hub_before = world.hub().await;
    for (route, template, _) in ROUTES {
        let path = world.path(template);
        let token = world.token(route);
        let bearer = format!("Bearer {token}");
        let cookie = format!("auth_token={token}");
        for (label, headers, gate) in configured_rows(dev) {
            if gate != Gate::Refused {
                continue;
            }
            // with the credential in the header, and with it in the cookie (the carrier a browser sends)
            for (carrier, name, value) in [
                ("bearer", "authorization", &bearer),
                ("cookie", "cookie", &cookie),
            ] {
                let mut extra: Vec<Hdr<'_>> =
                    headers.iter().map(|(n, v)| (*n, v.as_slice())).collect();
                extra.push((name, value.as_bytes()));
                let reply = handshake(world.server.addr(), &path, &extra).await;
                assert_refused(route, &format!("{label} ({carrier})"), &reply);
            }
        }
    }
    assert_eq!(
        world.audit_rows().await,
        rows_before,
        "a refused handshake wrote an audit row"
    );
    assert_eq!(
        world.hub().await,
        hub_before,
        "a refused handshake registered something in the hub"
    );

    // 2. the rows that pass open the socket with a valid credential
    for (route, template, _) in ROUTES {
        let path = world.path(template);
        let token = world.token(route);
        let bearer = format!("Bearer {token}");
        let cookie = format!("auth_token={token}");
        for (label, headers, gate) in configured_rows(dev) {
            if gate != Gate::Passes {
                continue;
            }
            for (carrier, name, value) in [
                ("bearer", "authorization", &bearer),
                ("cookie", "cookie", &cookie),
            ] {
                let mut extra: Vec<Hdr<'_>> =
                    headers.iter().map(|(n, v)| (*n, v.as_slice())).collect();
                extra.push((name, value.as_bytes()));
                let reply = handshake(world.server.addr(), &path, &extra).await;
                assert_eq!(
                    reply.status, 101,
                    "{route} / {label} ({carrier}): {reply:?}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_valid_credentials_with_a_foreign_origin_are_refused_on_all_four_routes_without_a_trace()
{
    let world = world(&[("PUBLIC_BASE_URL", BASE)]).await;
    db_matrix(&world, false).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_dev_mode_lets_the_dev_origins_open_all_four_routes_with_valid_credentials() {
    let world = world(&[("PUBLIC_BASE_URL", BASE), ("INSECURE_DEV_COOKIES", "1")]).await;
    db_matrix(&world, true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_without_a_public_base_url_the_host_of_the_request_decides_on_all_four_routes() {
    let world = world(&[]).await;
    let addr = world.server.addr();
    let own = format!("http://{addr}");
    let rows_before = world.audit_rows().await;
    let hub_before = world.hub().await;
    for (route, template, _) in ROUTES {
        let path = world.path(template);
        let bearer = format!("Bearer {}", world.token(route));
        for origin in ["https://evil.example", "null", "http://localhost:4200"] {
            let reply = handshake(
                addr,
                &path,
                &[h("origin", origin), h("authorization", &bearer)],
            )
            .await;
            assert_refused(route, origin, &reply);
        }
    }
    assert_eq!(world.audit_rows().await, rows_before);
    assert_eq!(world.hub().await, hub_before);
    for (route, template, _) in ROUTES {
        let path = world.path(template);
        let bearer = format!("Bearer {}", world.token(route));
        for extra in [vec![], vec![h("origin", &own)]] {
            let mut extra = extra;
            extra.push(h("authorization", &bearer));
            let reply = handshake(addr, &path, &extra).await;
            assert_eq!(reply.status, 101, "{route}: {reply:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// QA additions (VEZHA-144 QA): spellings, IPv6, IDN, the wire (header-name case, control bytes,
// a very long value, a request that is no upgrade), the headers of a proxy
// ---------------------------------------------------------------------------

#[test]
fn rule_qa_spellings_a_browser_never_sends_are_refused_although_the_url_parser_reads_them() {
    // each of these normalises (by the URL parser) to the configured origin, and none of them is
    // what a browser serialises: the header must BE the normalised origin (the default port may
    // be spelled out, the case is free)
    for value in [
        "https://app.example.com:",
        "https://app%2eexample.com",
        "https://%61pp.example.com",
        "https://app.example.com:0443",
        "https://app.example.com:00443",
        "https://app.example.com:+443",
    ] {
        assert!(!allowed(&origin(value), Some(BASE), false), "{value}");
    }
    for value in [
        "http://2130706433:4200",
        "http://0x7f.0.0.1:4200",
        "http://127.1:4200",
        "http://127.0.0.1:04200",
        "http://127.0.0.1.:4200",
        "http://localhost.:4200",
        "http://localhost:",
    ] {
        assert!(!allowed(&origin(value), Some(BASE), true), "{value}");
    }
    // and the spellings of a browser keep passing
    for value in [
        "https://app.example.com",
        "https://APP.EXAMPLE.COM",
        "https://app.example.com:443",
    ] {
        assert!(allowed(&origin(value), Some(BASE), false), "{value}");
    }
    assert!(allowed(&origin("http://127.0.0.1:4200"), Some(BASE), true));
}

#[test]
fn rule_qa_an_ipv6_literal_is_compared_in_its_canonical_spelling() {
    let base = "http://[::1]:8080";
    assert!(allowed(&origin("http://[::1]:8080"), Some(base), false));
    assert!(allowed(&origin("HTTP://[::1]:8080"), Some(base), false));
    for value in [
        "http://[0:0:0:0:0:0:0:1]:8080",
        "http://[::0001]:8080",
        "http://[::1]",
        "http://[::1]:80",
        "http://[::1]:8081",
        "http://[::2]:8080",
        "http://::1:8080",
        "http://[::1",
        "http://::1]:8080",
    ] {
        assert!(!allowed(&origin(value), Some(base), false), "{value}");
    }
    // no base: the Host header decides, in its own bracketed form
    let with_host = |host: &str, value: &str| {
        headers_of(&[("host", host.as_bytes()), ("origin", value.as_bytes())])
    };
    assert!(allowed(
        &with_host("[::1]:8080", "http://[::1]:8080"),
        None,
        false
    ));
    assert!(!allowed(
        &with_host("[::1]", "http://[::1]:8080"),
        None,
        false
    ));
    assert!(!allowed(
        &with_host("[::1]:8080", "http://[::1]:8081"),
        None,
        false
    ));
}

#[test]
fn rule_qa_an_internationalised_host_is_the_punycode_a_browser_sends() {
    // PUBLIC_BASE_URL may be written with the Unicode host: it is stored as punycode (the parser's
    // normal form), which is what a browser puts in `Origin`
    let config = config_of(&[("PUBLIC_BASE_URL", "https://b\u{fc}cher.example")]);
    let base = config.public_base_url.as_deref();
    assert_eq!(base, Some("https://xn--bcher-kva.example"));
    assert!(allowed(
        &origin("https://xn--bcher-kva.example"),
        base,
        false
    ));
    assert!(allowed(
        &origin("https://XN--BCHER-KVA.EXAMPLE"),
        base,
        false
    ));
    // the raw Unicode spelling is not visible ASCII: refused, and so are the lookalikes
    let unicode = headers_of(&[("origin", "https://b\u{fc}cher.example".as_bytes())]);
    assert!(!allowed(&unicode, base, false));
    for value in [
        "https://xn--bcher-kva.example.evil.test",
        "https://xn--bcher-kvb.example",
        "https://bucher.example",
    ] {
        assert!(!allowed(&origin(value), base, false), "{value}");
    }
}

#[test]
fn rule_qa_a_trailing_dot_is_a_different_host_in_both_modes() {
    assert!(!allowed(
        &origin("https://app.example.com."),
        Some(BASE),
        false
    ));
    let with_host = |host: &str, value: &str| {
        headers_of(&[("host", host.as_bytes()), ("origin", value.as_bytes())])
    };
    // without a base: the host of the request, dot and all (a browser that was sent to
    // `https://app.example.com./` sends both with the dot)
    assert!(allowed(
        &with_host("app.example.com.", "https://app.example.com."),
        None,
        false
    ));
    assert!(!allowed(
        &with_host("app.example.com.", "https://app.example.com"),
        None,
        false
    ));
    assert!(!allowed(
        &with_host("app.example.com", "https://app.example.com."),
        None,
        false
    ));
    // the default port in the Host is the same host
    assert!(allowed(
        &with_host("app.example.com:443", "https://app.example.com"),
        None,
        false
    ));
    assert!(allowed(
        &with_host("app.example.com:80", "http://app.example.com"),
        None,
        false
    ));
}

#[test]
fn rule_qa_a_very_long_value_is_refused() {
    let long_host = format!("https://{}.example", "a".repeat(100_000));
    assert!(!allowed(&origin(&long_host), Some(BASE), false));
    assert!(!allowed(&origin(&long_host), None, true));
    let long_tail = format!("https://app.example.com{}", ":8".repeat(50_000));
    assert!(!allowed(&origin(&long_tail), Some(BASE), false));
}

#[test]
fn rule_qa_the_headers_of_a_proxy_decide_nothing() {
    // the Host is the request's own, and the origin must be that one: `X-Forwarded-Host` and
    // `X-Forwarded-Proto` (which a client of a naive proxy can set) are not read
    let headers = headers_of(&[
        ("host", b"10.0.0.7:8080"),
        ("x-forwarded-host", b"app.example.com"),
        ("x-forwarded-proto", b"https"),
        ("forwarded", b"host=app.example.com;proto=https"),
        ("origin", b"https://app.example.com"),
    ]);
    assert!(!allowed(&headers, None, false));
    // a configured base: neither the Host nor the forwarded headers matter
    let headers = headers_of(&[
        ("host", b"evil.example"),
        ("x-forwarded-host", b"evil.example"),
        ("origin", b"https://evil.example"),
    ]);
    assert!(!allowed(&headers, Some(BASE), false));
}

/// A request of any shape written by hand, answered to its end (`Connection: close`): the status
/// line and the whole body.
async fn exchange(addr: SocketAddr, head: &[u8]) -> Reply {
    let mut stream = within("the TCP connect", STEP, TcpStream::connect(addr))
        .await
        .expect("connect to the served router");
    stream.write_all(head).await.expect("send the request");
    let mut raw: Vec<u8> = Vec::new();
    within("the answer to its end", STEP, stream.read_to_end(&mut raw))
        .await
        .expect("read the answer");
    let text = String::from_utf8_lossy(&raw).to_string();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    Reply { status, body }
}

#[tokio::test]
async fn routes_qa_the_name_of_the_header_is_case_free_and_duplicates_in_any_case_are_refused() {
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    for (route, template, code) in ROUTES {
        let path = route_path(template);
        for name in ["ORIGIN", "Origin", "oRiGiN"] {
            let foreign = handshake(server.addr(), &path, &[h(name, "https://evil.example")]).await;
            assert_refused(route, &format!("{name}: foreign"), &foreign);
            let right = handshake(server.addr(), &path, &[h(name, BASE)]).await;
            assert_passed_without_credential(route, &format!("{name}: right"), code, &right);
        }
        for (first, second) in [
            ("Origin", "origin"),
            ("ORIGIN", "oRIGIN"),
            ("origin", "ORIGIN"),
        ] {
            let twice = handshake(server.addr(), &path, &[h(first, BASE), h(second, BASE)]).await;
            assert_refused(route, &format!("{first} + {second}"), &twice);
        }
    }
}

#[tokio::test]
async fn routes_qa_control_bytes_in_the_origin_are_never_an_upgrade() {
    // whatever hyper makes of a NUL, a bare CR or a bare LF in the value (a 400 of its own, or the
    // value as it is, which the rule refuses), the answer is not an upgrade and not the route's
    // own 401 of an accepted origin, and it never echoes the value
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    for (route, template, _) in ROUTES {
        let path = route_path(template);
        for (label, value) in [
            ("NUL at the end", &b"https://app.example.com\0"[..]),
            ("NUL in the middle", &b"https://app.exa\0mple.com"[..]),
            ("bare CR", &b"https://app.example.com\rX"[..]),
            ("bare LF then junk", &b"https://app.example.com\nevil"[..]),
            ("DEL", &b"https://app.example.com\x7f"[..]),
        ] {
            let reply = handshake(server.addr(), &path, &[("origin", value)]).await;
            assert!(
                reply.status == 400 || reply.status == 403,
                "{route} / {label}: {reply:?}"
            );
            assert!(!reply.body.contains("evil"), "{route} / {label}: {reply:?}");
            if reply.status == 403 {
                assert_eq!(reply.body, REFUSED_BODY, "{route} / {label}");
            }
        }
    }
}

#[tokio::test]
async fn routes_qa_a_very_long_origin_is_not_an_upgrade() {
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    let long = format!("https://{}.example", "a".repeat(60_000));
    for (route, template, _) in ROUTES {
        let reply = handshake(server.addr(), &route_path(template), &[h("origin", &long)]).await;
        assert!(
            matches!(reply.status, 400 | 403 | 431),
            "{route}: {reply:?}"
        );
        if reply.status == 403 {
            assert_eq!(reply.body, REFUSED_BODY, "{route}");
        }
    }
}

#[tokio::test]
async fn routes_qa_the_origin_of_a_request_that_is_no_upgrade_changes_nothing() {
    // the upgrade extractor answers first: with or without a foreign Origin the answer is the
    // same bytes (so the Origin is no oracle on a route, and a plain GET is not a 403 of ours)
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    for (route, template, _) in ROUTES {
        let path = route_path(template);
        let request = |origin: Option<&str>| {
            let mut head = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
                server.addr()
            );
            if let Some(origin) = origin {
                head.push_str(&format!("Origin: {origin}\r\n"));
            }
            head.push_str("\r\n");
            head.into_bytes()
        };
        let without = exchange(server.addr(), &request(None)).await;
        let foreign = exchange(server.addr(), &request(Some("https://evil.example"))).await;
        let right = exchange(server.addr(), &request(Some(BASE))).await;
        assert_ne!(without.status, 101, "{route}");
        assert_eq!(
            without.status, foreign.status,
            "{route}: {without:?} / {foreign:?}"
        );
        assert_eq!(without.body, foreign.body, "{route}");
        assert_eq!(without.status, right.status, "{route}");
        assert_ne!(foreign.body, REFUSED_BODY, "{route}");
    }
}

#[tokio::test]
async fn routes_qa_a_plain_http_route_ignores_the_origin() {
    // no CORS, no Origin rule outside the four upgrade routes: the health route answers the same
    // with a foreign Origin as without one
    let (server, _app) = unconnected_server(&[("PUBLIC_BASE_URL", BASE)]).await;
    let request = |origin: Option<&str>| {
        let mut head = format!(
            "GET /healthz HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            server.addr()
        );
        if let Some(origin) = origin {
            head.push_str(&format!("Origin: {origin}\r\n"));
        }
        head.push_str("\r\n");
        head.into_bytes()
    };
    let without = exchange(server.addr(), &request(None)).await;
    let foreign = exchange(server.addr(), &request(Some("https://evil.example"))).await;
    let null = exchange(server.addr(), &request(Some("null"))).await;
    assert_eq!(without.status, 200, "{without:?}");
    assert_eq!(foreign.status, 200, "{foreign:?}");
    assert_eq!(null.status, 200, "{null:?}");
    assert_eq!(without.body, foreign.body);
    assert_eq!(without.body, null.body);
}

#[tokio::test]
async fn routes_qa_without_a_base_the_forwarded_headers_and_the_scheme_of_a_proxy_decide_nothing() {
    let (server, _app) = unconnected_server(&[]).await;
    let addr = server.addr();
    for (route, template, code) in ROUTES {
        let path = route_path(template);
        // a proxy that forwards plain http and the public Host: the origin is https, the Host is
        // the public name, the scheme is not compared
        let behind_tls_proxy = handshake(
            addr,
            &path,
            &[
                h("host", "app.example.com"),
                h("origin", "https://app.example.com"),
                h("x-forwarded-proto", "http"),
            ],
        )
        .await;
        assert_passed_without_credential(route, "tls proxy", code, &behind_tls_proxy);
        // a proxy that rewrites the Host to the upstream: another origin than the Host is refused,
        // whatever X-Forwarded-Host says
        let rewritten = handshake(
            addr,
            &path,
            &[
                h("host", "business-api:8080"),
                h("x-forwarded-host", "app.example.com"),
                h("origin", "https://app.example.com"),
            ],
        )
        .await;
        assert_refused(route, "rewritten Host", &rewritten);
    }
}
