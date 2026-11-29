//! The smaller items of the VEZHA-22 fix batch (plain tier):
//!
//! * the SSE routes check the `Origin` as the WebSocket upgrades do (QA-4);
//! * the Content-Security-Policy `connect-src` is `'self'` (it was `'self' wss: https:`);
//! * the second use of `0x00010012` in `register` has its own code, and no `ERR_` code of
//!   `codes.rs` is used twice;
//! * the DEV realm (`docker/keycloak/vezha-realm.json`) has no wildcard redirect URI and the
//!   hardened settings; the realm file of `stack/` is not read here (owner-only);
//! * `LEGACY_HELLO_POLICY` parses as written, a typo is an error, the default admits.

use axum::http::StatusCode;

use crate::characterization::assert_clean_environment;
use crate::grpc_modes::LegacyHelloPolicy;
use crate::http_harness::{TestApp, TestRequest};

// ---------------------------------------------------------------------------
// SSE: the Origin check (QA-4)
// ---------------------------------------------------------------------------

const SSE_ROUTES: [(&str, &str); 2] = [
    ("live-telemetry", "0x000E0004"),
    ("historical-metrics-stream", "0x000E0001"),
];

fn sse(route: &str) -> TestRequest {
    let path = format!(
        "/api/clusters/{}/servers/{}/{route}",
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4()
    );
    TestRequest::new("GET", &path).header("host", "app.vezha.test")
}

#[tokio::test]
async fn a_foreign_origin_is_refused_on_both_sse_routes_before_the_credential_is_read() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    for (route, _) in SSE_ROUTES {
        for origin in [
            "https://evil.example",
            "https://app.vezha.test.evil.example",
            "http://app.vezha.test:9999",
            "null",
        ] {
            let r = app.fetch(sse(route).header("origin", origin)).await;
            assert_eq!(
                r.status,
                StatusCode::FORBIDDEN,
                "{route} {origin}: {}",
                r.text()
            );
            assert_eq!(r.json()["code"], "0x000B0004", "{route} {origin}");
        }
        // two Origin headers, even when both are right
        let r = app
            .fetch(
                sse(route)
                    .header("origin", "https://app.vezha.test")
                    .header("origin", "https://app.vezha.test"),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{route}: two origins");
        // and with a credential the answer is the same refusal (nothing is read, nothing started)
        let token = app
            .stub
            .mint(&crate::oidc_stub::TokenSpec::user("sse@vezha.test"));
        let r = app
            .fetch(
                sse(route)
                    .header("origin", "https://evil.example")
                    .bearer(&token),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{route} with a token");
    }
}

#[tokio::test]
async fn no_origin_or_the_own_origin_passes_the_check_and_meets_the_credential_gate() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    for (route, missing_token_code) in SSE_ROUTES {
        // a non-browser client sends no Origin: allowed, and then it has no credential
        let r = app.fetch(sse(route)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{route}: {}", r.text());
        assert_eq!(r.json()["code"], missing_token_code, "{route}");
        // the application's own origin (the Host of the request)
        for origin in ["https://app.vezha.test", "http://app.vezha.test"] {
            let r = app.fetch(sse(route).header("origin", origin)).await;
            assert_eq!(
                r.status,
                StatusCode::UNAUTHORIZED,
                "{route} {origin}: {}",
                r.text()
            );
            assert_eq!(r.json()["code"], missing_token_code, "{route} {origin}");
        }
    }
}

// ---------------------------------------------------------------------------
// CSP
// ---------------------------------------------------------------------------

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

fn csp_of_html() -> String {
    let mut response = axum::response::Response::new(axum::body::Body::empty());
    crate::apply_security_headers(&mut response, true);
    response
        .headers()
        .get("content-security-policy")
        .expect("an HTML response carries a CSP")
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn connect_src_is_self_only_and_the_rest_of_the_policy_is_unchanged() {
    let csp = csp_of_html();
    assert_eq!(csp, CSP);
    let connect = csp
        .split(';')
        .map(str::trim)
        .find(|directive| directive.starts_with("connect-src"))
        .expect("a connect-src directive");
    assert_eq!(connect, "connect-src 'self'");
    for loose in ["wss:", "https:", "ws:", "http:", "*", "data:"] {
        assert!(
            !connect.split_whitespace().any(|source| source == loose),
            "connect-src allows {loose}"
        );
    }
    // a response that is not HTML carries no CSP
    let mut other = axum::response::Response::new(axum::body::Body::empty());
    crate::apply_security_headers(&mut other, false);
    assert!(other.headers().get("content-security-policy").is_none());
}

/// What the SPA needs from `connect-src`, read from the frontend source: every `fetch` is a
/// relative `/api/...` URL and the sockets are built from `window.location.host`; the identity
/// provider is only navigated to. A new absolute URL in those files fails here, so the CSP and the
/// SPA stay in step. (Skipped where the frontend is not checked out.)
#[test]
fn the_spa_talks_to_its_own_origin_only() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../frontend/src/app");
    let read = |file: &str| std::fs::read_to_string(format!("{root}/{file}")).ok();
    let (Some(auth), Some(sockets)) = (
        read("core/auth/auth.service.ts"),
        read("core/services/websocket.service.ts"),
    ) else {
        return;
    };
    for line in auth.lines().filter(|l| l.contains("fetch(")) {
        assert!(line.contains("fetch('/api/"), "an absolute fetch: {line}");
    }
    assert!(
        sockets.contains("window.location.host"),
        "the sockets are built from the page's host"
    );
    assert!(!sockets.contains("wss://") || sockets.contains("`${protocol}//${host}${path}`"));
}

// ---------------------------------------------------------------------------
// error codes
// ---------------------------------------------------------------------------

fn code_values() -> Vec<(String, u64)> {
    include_str!("codes.rs")
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("pub(crate) const ERR_")?;
            let (name, value) = rest.split_once(": u64 = 0x")?;
            let value = u64::from_str_radix(value.trim_end_matches(';'), 16).ok()?;
            Some((format!("ERR_{name}"), value))
        })
        .collect()
}

#[test]
fn no_error_code_of_codes_rs_is_used_twice() {
    let codes = code_values();
    assert!(codes.len() > 40, "the scanner found {} codes", codes.len());
    let mut seen = std::collections::HashMap::new();
    for (name, value) in &codes {
        if let Some(other) = seen.insert(*value, name.clone()) {
            panic!("{name} and {other} are both 0x{value:08X}");
        }
    }
}

/// The finding of the QA: `register` answered 0x00010012 for two different refusals (403 "disabled"
/// and 400 "password too short"). The 403 keeps the code, the 400 has its own, and no other
/// `ApiError` of the crate spells a code of `codes.rs` as a literal for a different meaning.
#[test]
fn register_answers_two_refusals_with_two_codes() {
    let main = crate::source_corpus::MAIN;
    let register = main
        .split("\nasync fn register(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("register");
    let code: String = register
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(code.matches("0x00010012").count(), 1, "the 403 only");
    assert!(code.contains("codes::ERR_REGISTER_PASSWORD_TOO_SHORT"));
    assert_eq!(crate::codes::ERR_REGISTER_PASSWORD_TOO_SHORT, 0x00010037);
    // no other literal of the file spells either of the two
    let literal = |needle: &str| {
        main.lines()
            .filter(|line| !line.trim_start().starts_with("//") && line.contains(needle))
            .count()
    };
    assert_eq!(literal("0x00010037"), 0);
    assert_eq!(
        literal("0x00010038") + literal("0x00010039") + literal("0x0001003A"),
        0
    );
    // the new codes of the batch are in the family of the auth limiter's 429
    for (value, expected) in [
        (crate::codes::ERR_STATE_CHANGE_RATE_LIMITED, 0x00010038u64),
        (crate::codes::ERR_STREAM_LIMIT_REACHED, 0x00010039),
        (crate::codes::ERR_DOWNLOAD_RATE_LIMITED, 0x0001003A),
    ] {
        assert_eq!(value, expected);
        assert_eq!(value >> 4, 0x0001003);
    }
}

// ---------------------------------------------------------------------------
// the DEV realm
// ---------------------------------------------------------------------------

const DEV_REALM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../docker/keycloak/vezha-realm.json"
));

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v.as_str().expect("a string").to_string())
        .collect()
}

/// A redirect URI of the DEV realm: `http(s)://localhost|127.0.0.1`, an optional EXPLICIT numeric
/// port (never `:*`: Keycloak turns `:*` into a pattern over everything that follows the host, so
/// `http://localhost:1@evil.example/` would match, VEZHA-22 TL notes finding 6), an optional path.
/// Nothing else: no bare `*`, no wildcard host or port, no other host.
fn is_a_local_dev_origin_pattern(uri: &str) -> bool {
    let Some(rest) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    else {
        return false;
    };
    let (host_port, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host_port, None),
    };
    let host_ok = host == "localhost" || host == "127.0.0.1";
    let port_ok = match port {
        None => true,
        Some(digits) => !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()),
    };
    host_ok && port_ok && !path.contains('@') && !path.contains("//")
}

#[test]
fn the_dev_realm_has_no_wildcard_redirect_uri() {
    let realm: serde_json::Value = serde_json::from_str(DEV_REALM).expect("the realm is JSON");
    let clients = realm["clients"].as_array().expect("clients");
    assert!(!clients.is_empty());
    for client in clients {
        let id = client["clientId"].as_str().unwrap_or("?");
        for uri in strings(&client["redirectUris"]) {
            assert_ne!(uri, "*", "{id}: a bare wildcard redirect URI");
            assert!(
                is_a_local_dev_origin_pattern(&uri),
                "{id}: redirect URI {uri:?} is not a local development origin"
            );
        }
        for origin in strings(&client["webOrigins"]) {
            assert!(
                !origin.contains('*'),
                "{id}: web origin {origin:?} is a wildcard"
            );
            assert_ne!(origin, "+", "{id}: `+` would copy a wildcard redirect URI");
            assert!(
                is_a_local_dev_origin_pattern(&origin),
                "{id}: web origin {origin:?}"
            );
        }
    }
    // the checker itself rejects what it must
    for bad in [
        "*",
        "https://*",
        "http://*",
        "http://evil.example/*",
        "http://localhost.evil.example:8080",
        "http://localhost@evil.example/",
        "http://localhost:8080@evil.example/",
        "https://evil.example",
        "localhost:8080",
        "http://*.localhost:8080",
        // the wildcard PORT: `http://localhost:*` matches `http://localhost:1@evil.example`
        "http://localhost:*",
        "http://127.0.0.1:*",
        "http://localhost:*/*",
        "http://localhost:1@evil.example/",
        "http://localhost:",
    ] {
        assert!(!is_a_local_dev_origin_pattern(bad), "{bad}");
    }
    for good in [
        "http://localhost:4200",
        "http://localhost",
        "http://localhost:5100/*",
        "http://127.0.0.1:8080/*",
    ] {
        assert!(is_a_local_dev_origin_pattern(good), "{good}");
    }
}

/// The dev stack's origins are listed one by one (the SPA's `redirect_uri` is its own origin plus
/// `/auth/callback`): `ng serve` 4200, the backend that serves the SPA 5100 (`docker-compose.yml`)
/// and the e2e stack's 8080 (`tests/e2e/fixtures/stack.ts`, `BASE_URL`), each on both loopback
/// names, each with `/*` for the callback path. No `*` in a host or a port.
#[test]
fn the_dev_realm_lists_the_dev_stack_origins_explicitly_and_the_e2e_callback_matches() {
    let realm: serde_json::Value = serde_json::from_str(DEV_REALM).unwrap();
    let client = realm["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["clientId"] == "vezha-api")
        .expect("the vezha-api client");
    let mut uris = strings(&client["redirectUris"]);
    uris.sort();
    let mut expected: Vec<String> = ["localhost", "127.0.0.1"]
        .iter()
        .flat_map(|host| {
            [4200, 5100, 8080]
                .iter()
                .map(move |port| format!("http://{host}:{port}/*"))
        })
        .collect();
    expected.sort();
    assert_eq!(uris, expected);
    // the e2e login: `http://localhost:8080/auth/callback` is under a listed `/*` pattern
    let e2e_callback = "http://localhost:8080/auth/callback";
    assert!(
        uris.iter().any(|pattern| {
            pattern
                .strip_suffix('*')
                .is_some_and(|prefix| e2e_callback.starts_with(prefix))
        }),
        "the e2e callback {e2e_callback} matches no redirect URI"
    );
    // and what an attacker would write after a wildcard port matches nothing here
    for hostile in [
        "http://localhost:1@evil.example/auth/callback",
        "http://localhost:8080@evil.example/auth/callback",
        "http://localhost:80801/auth/callback",
    ] {
        assert!(
            !uris.iter().any(|pattern| {
                pattern
                    .strip_suffix('*')
                    .is_some_and(|prefix| hostile.starts_with(prefix))
            }),
            "{hostile} matches a redirect URI"
        );
    }
}

#[test]
fn the_dev_realm_is_hardened_and_the_backends_flows_still_work() {
    let realm: serde_json::Value = serde_json::from_str(DEV_REALM).unwrap();
    assert_eq!(realm["realm"], "vezha");
    assert_eq!(
        realm["registrationAllowed"], false,
        "no self-registration at the identity provider"
    );
    assert_eq!(realm["sslRequired"], "external");
    assert_eq!(
        realm["bruteForceProtected"], true,
        "the password grant needs it"
    );
    assert_eq!(
        realm["permanentLockout"], false,
        "a temporary lockout, not a denial of service"
    );
    assert!(
        realm["failureFactor"]
            .as_u64()
            .is_some_and(|n| (1..=30).contains(&n))
    );
    // verifyEmail stays off: the backend's password grant would be refused for an unverified account
    // and the dev stack has no mail server (TESTING.md, "VEZHA-22 fix batch")
    assert_eq!(realm["verifyEmail"], false);
    let client = realm["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "vezha-api")
        .expect("the public client");
    assert_eq!(client["publicClient"], true);
    assert_eq!(client["implicitFlowEnabled"], false);
    // the login route of the backend uses the password grant: it must stay on
    assert_eq!(client["directAccessGrantsEnabled"], true);
    assert_eq!(client["attributes"]["pkce.code.challenge.method"], "S256");
    assert_eq!(realm["duplicateEmailsAllowed"], false);
}

// ---------------------------------------------------------------------------
// LEGACY_HELLO_POLICY
// ---------------------------------------------------------------------------

#[test]
fn the_legacy_hello_policy_parses_as_written_defaults_to_admit_and_refuses_a_typo() {
    assert_eq!(LegacyHelloPolicy::default(), LegacyHelloPolicy::Admit);
    assert_eq!(LegacyHelloPolicy::parse(None), Ok(LegacyHelloPolicy::Admit));
    assert_eq!(
        LegacyHelloPolicy::parse(Some("")),
        Ok(LegacyHelloPolicy::Admit)
    );
    assert_eq!(
        LegacyHelloPolicy::parse(Some("  ")),
        Ok(LegacyHelloPolicy::Admit)
    );
    assert_eq!(
        LegacyHelloPolicy::parse(Some("admit")),
        Ok(LegacyHelloPolicy::Admit)
    );
    assert_eq!(
        LegacyHelloPolicy::parse(Some(" Admit ")),
        Ok(LegacyHelloPolicy::Admit)
    );
    assert_eq!(
        LegacyHelloPolicy::parse(Some("refuse")),
        Ok(LegacyHelloPolicy::Refuse)
    );
    assert_eq!(
        LegacyHelloPolicy::parse(Some("REFUSE")),
        Ok(LegacyHelloPolicy::Refuse)
    );
    for typo in [
        "refused",
        "reject",
        "1",
        "true",
        "deny",
        "refuse,admit",
        "admit refuse",
    ] {
        let err = LegacyHelloPolicy::parse(Some(typo)).expect_err(typo);
        assert!(err.contains("LEGACY_HELLO_POLICY"), "{err}");
    }
}

/// The ingress refuses to start on a typo (the source pin: the check is in `run_ingress_server`,
/// before the listener), and the hello path reads the same parser.
#[test]
fn the_ingress_start_checks_the_policy_and_the_hello_path_reads_it() {
    let source = crate::source_corpus::GRPC_MODES;
    let start = source
        .split("pub async fn run_ingress_server<F>(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("run_ingress_server");
    assert!(start.contains("LegacyHelloPolicy::parse("));
    assert!(
        start.find("LegacyHelloPolicy::parse(").unwrap() < start.find("Server::builder()").unwrap(),
        "the policy is checked before the listener starts"
    );
    assert!(
        source
            .contains("verify_hello_identity(db, server_id, hello, LegacyHelloPolicy::from_env())")
            || source.contains("LegacyHelloPolicy::from_env()")
    );
}

/// VEZHA-22 fix batch 2 (mutant M33 of the run-8 QA: the start ignored a typo and the test above
/// still passed because the text `LegacyHelloPolicy::parse(` was there): the result of the parse
/// must be PROPAGATED (`?`) out of `run_ingress_server`, not dropped or defaulted.
#[test]
fn the_ingress_start_propagates_a_typo_of_the_policy_and_does_not_drop_or_default_it() {
    let source = crate::source_corpus::GRPC_MODES;
    let start = source
        .split("pub async fn run_ingress_server<F>(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("run_ingress_server");
    let from = start
        .find("LegacyHelloPolicy::parse(")
        .expect("the policy is parsed at the start");
    let statement = start[from..].split(';').next().unwrap();
    assert!(
        statement.trim_end().ends_with('?'),
        "the parse of LEGACY_HELLO_POLICY must end in `?` (a typo stops the start): {statement}"
    );
    let binding = start[..from].rsplit('\n').next().unwrap_or("");
    assert!(
        !binding.contains("let _ ") && !binding.contains("let _="),
        "the parsed policy is bound, not thrown away: {binding}"
    );
    for forbidden in [".unwrap_or", ".unwrap_or_default", ".unwrap()", ".expect("] {
        assert!(
            !statement.contains(forbidden),
            "the parse must not default or swallow the typo (`{forbidden}`): {statement}"
        );
    }
}

/// Mutant M32 (the legacy refusal is uniform): every refused hello, the legacy one included, is
/// answered by the SAME `identity_refusal()`; the cause is for the server log only. The pin reads
/// the branch of the ingress and the places `LegacyRefused` is named: nothing may answer it
/// differently.
#[test]
fn a_refused_legacy_hello_gets_the_one_uniform_refusal_and_its_cause_stays_in_the_log() {
    let source = crate::source_corpus::GRPC_MODES;
    let block_start = source
        .find("if let HelloIdentity::Refused(cause) = identity {")
        .expect("the refusal branch of the hello");
    let block = source[block_start..].split("\n    }\n").next().unwrap();
    assert!(
        block.contains("return Ok((None, identity_refusal()));"),
        "{block}"
    );
    for forbidden in ["LegacyRefused", "match cause", "if cause", "Status::"] {
        assert!(
            !block.contains(forbidden),
            "the refusal branch must not tell causes apart (`{forbidden}`): {block}"
        );
    }
    // `LegacyRefused` is named only where it is made, logged (throttled and worded) and defined:
    // never in a place that builds an answer. Whole-line comments are not counted (the tests of this file are in modules of their own).
    let production = source;
    let uses: Vec<&str> = production
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .filter(|line| line.contains("LegacyRefused"))
        .collect();
    assert_eq!(
        uses.len(),
        4,
        "LegacyRefused is made once, throttled once, defined once and worded once: {uses:#?}"
    );
}
