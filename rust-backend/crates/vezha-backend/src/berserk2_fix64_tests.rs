//! BERSERK run 2, TL review fix batch for VEZHA-64 (the HTTP edge). Plain tier (no database).
//!
//! F1: the auth limiter keys the cookie routes on the same client-key policy as the other limiters
//! (a caller that cannot be told apart is not limited there). The limiter's map is process-global:
//! every test uses an address (or a route label) no other test uses, and every assertion holds for
//! either outcome of a race with the other tests.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};

use crate::characterization::assert_clean_environment;
use crate::client_ip::{INDISTINCT_HEADER, IndistinctPeer, RESOLVED_HEADER};
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::log_gate::IntervalGate;
use crate::oidc_stub::TokenSpec;

/// A request as the server hands it to the router: the given header lines, and the peer as the
/// `ConnectInfo` extension (none = a request that did not come over a socket).
fn request(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
    peer: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder
        .body(Body::from(body.to_string()))
        .expect("build a request");
    if let Some(peer) = peer {
        let peer: SocketAddr = SocketAddr::new(peer.parse().expect("an address"), 40_000);
        request.extensions_mut().insert(ConnectInfo(peer));
    }
    request
}

async fn app_with_proxy_count(count: &str) -> TestApp {
    assert_clean_environment();
    TestApp::builder()
        .config_value("TRUSTED_PROXY_COUNT", count)
        .build()
        .await
}

/// The three cookie routes with a body that reaches their handler's first answer.
const COOKIE_ROUTES: [(&str, &str, StatusCode); 3] = [
    ("/api/auth/refresh-cookie", "", StatusCode::UNAUTHORIZED),
    (
        "/api/auth/oidc-exchange",
        r#"{"code":"","code_verifier":"","redirect_uri":""}"#,
        StatusCode::BAD_REQUEST,
    ),
    ("/api/auth/logout", "", StatusCode::NO_CONTENT),
];

async fn post(
    app: &TestApp,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
    peer: Option<&str>,
) -> HttpResponse {
    let mut all = vec![("content-type", "application/json")];
    all.extend_from_slice(headers);
    app.send(request("POST", path, &all, body, peer)).await
}

// ---------------------------------------------------------------------------
// F1: behind a shared proxy the cookie routes are not limited
// ---------------------------------------------------------------------------

/// TRUSTED_PROXY_COUNT is 0 (the committed stack), every caller arrives from the proxy's address
/// and carries X-Forwarded-For: 30 requests per route, as ONE anonymous client posting past the
/// burst of 20 would, must not make the next caller's silent refresh a 429.
#[tokio::test]
async fn behind_an_untrusted_proxy_the_cookie_routes_are_not_limited() {
    let app = app_with_proxy_count("0").await;
    for (path, body, expected) in COOKIE_ROUTES {
        // the proxy's address: one per route, so no other test shares the bucket
        let proxy = next_client_ip();
        for n in 1..=30 {
            let r = post(
                &app,
                path,
                body,
                &[("x-forwarded-for", "203.0.113.7")],
                Some(&proxy),
            )
            .await;
            assert_eq!(r.status, expected, "{path} request {n}: {}", r.text());
        }
        // another caller through the same proxy
        let r = post(
            &app,
            path,
            body,
            &[("x-forwarded-for", "198.51.100.9")],
            Some(&proxy),
        )
        .await;
        assert_eq!(r.status, expected, "{path} (another caller): {}", r.text());
    }
}

/// TRUSTED_PROXY_COUNT is 1 but the call carries no client entry (it did not pass the proxy, or the
/// count is wrong): the TCP peer is the proxy, shared by everybody: no limit on the cookie routes.
#[tokio::test]
async fn a_missing_client_entry_behind_a_trusted_count_is_not_limited_on_the_cookie_routes() {
    let app = app_with_proxy_count("1").await;
    for (path, body, expected) in COOKIE_ROUTES {
        let proxy = next_client_ip();
        for n in 1..=30 {
            let r = post(&app, path, body, &[], Some(&proxy)).await;
            assert_eq!(r.status, expected, "{path} request {n}: {}", r.text());
        }
    }
}

/// The caller that is told apart (TRUSTED_PROXY_COUNT 0 and a direct peer, no X-Forwarded-For; or
/// count 1 and the client entry the proxy wrote) is still limited: the twenty-first request of a
/// window is the first 429, and another caller is not affected.
#[tokio::test]
async fn a_distinct_caller_is_still_limited_on_the_cookie_routes() {
    for (count, headers_for) in [
        ("0", None),
        ("1", Some(())), // the proxy writes the client entry
    ] {
        let app = app_with_proxy_count(count).await;
        for (path, body, expected) in COOKIE_ROUTES {
            let client = next_client_ip();
            let (headers, peer): (Vec<(&str, &str)>, Option<&str>) = match headers_for {
                None => (vec![], Some(client.as_str())),
                Some(()) => (
                    vec![("x-forwarded-for", client.as_str())],
                    Some("10.254.0.1"),
                ),
            };
            for n in 1..=20 {
                let r = post(&app, path, body, &headers, peer).await;
                assert_eq!(r.status, expected, "count {count} {path} request {n}");
            }
            let r = post(&app, path, body, &headers, peer).await;
            assert_eq!(
                r.status,
                StatusCode::TOO_MANY_REQUESTS,
                "count {count} {path} request 21: {}",
                r.text()
            );
            // another distinct caller is untouched
            let other = next_client_ip();
            let (headers, peer): (Vec<(&str, &str)>, Option<&str>) = match headers_for {
                None => (vec![], Some(other.as_str())),
                Some(()) => (
                    vec![("x-forwarded-for", other.as_str())],
                    Some("10.254.0.1"),
                ),
            };
            let r = post(&app, path, body, &headers, peer).await;
            assert_eq!(r.status, expected, "count {count} {path} (another caller)");
        }
    }
}

/// login, refresh and register keep their one request per window behind the same shared proxy
/// (they carry a secret the caller must know; the proxy address is their key as before).
#[tokio::test]
async fn the_password_routes_keep_their_limit_behind_a_shared_proxy() {
    let app = app_with_proxy_count("0").await;
    for (path, body) in [
        ("/api/auth/refresh", r#"{"refreshToken":"x"}"#),
        (
            "/api/auth/register",
            r#"{"email":"a@vezha.test","password":"long enough pw","name":"A"}"#,
        ),
    ] {
        let proxy = next_client_ip();
        let headers = [("x-forwarded-for", "203.0.113.7")];
        let first = post(&app, path, body, &headers, Some(&proxy)).await;
        assert_ne!(first.status, StatusCode::TOO_MANY_REQUESTS, "{path} first");
        let second = post(&app, path, body, &headers, Some(&proxy)).await;
        assert_eq!(
            second.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{path} second"
        );
    }
}

/// A caller cannot plant the marker: the layer strips it, so a direct caller who sends it is still
/// limited (and does not get the skip).
#[tokio::test]
async fn a_caller_cannot_plant_the_indistinct_marker() {
    let app = app_with_proxy_count("0").await;
    let client = next_client_ip();
    let headers = [(INDISTINCT_HEADER, "client-entry-not-found")];
    for n in 1..=20 {
        let r = post(
            &app,
            "/api/auth/refresh-cookie",
            "",
            &headers,
            Some(&client),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "request {n}");
    }
    let r = post(
        &app,
        "/api/auth/refresh-cookie",
        "",
        &headers,
        Some(&client),
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
}

/// A request with no address at all (no peer, no entry) stays in the shared `unknown` bucket and
/// is NOT mistaken for a shared proxy: the cookie route is still counted (VEZHA-64 (5), fail closed).
#[tokio::test]
async fn a_request_with_no_address_is_not_taken_for_a_proxy() {
    let app = app_with_proxy_count("0").await;
    // no header, no peer. The `unknown` bucket is process-global: a parallel test may have used part
    // of the window, so what holds either way is that at most twenty are let in and the answers
    // end in a refusal.
    let mut statuses = Vec::new();
    for _ in 0..24 {
        statuses.push(post(&app, "/api/auth/logout", "", &[], None).await.status);
    }
    let allowed = statuses
        .iter()
        .filter(|s| **s == StatusCode::NO_CONTENT)
        .count();
    assert!(allowed <= 20, "{statuses:?}");
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
}

// --- the wrapper and the warning, without the router ---

fn headers_with_marker(address: Option<&str>, marker: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(address) = address {
        headers.insert(RESOLVED_HEADER, HeaderValue::from_str(address).unwrap());
    }
    headers.insert(INDISTINCT_HEADER, HeaderValue::from_str(marker).unwrap());
    headers
}

#[test]
fn the_wrapper_skips_only_the_cookie_routes_when_the_marker_is_stamped() {
    let marked = headers_with_marker(Some("10.250.250.1"), "forwarded-header-without-trust");
    for _ in 0..50 {
        assert!(crate::enforce_auth_rate_limit(&marked, "logout").is_ok());
        assert!(crate::enforce_auth_rate_limit(&marked, "refresh-cookie").is_ok());
        assert!(crate::enforce_auth_rate_limit(&marked, "oidc-exchange").is_ok());
    }
    // the skipped requests were not counted: the route's bucket for the address stays empty
    {
        let map = crate::auth_rate_limit_map()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        assert!(!map.contains_key(&("logout", "10.250.250.1".to_string())));
    }
    // the password routes keep their one request per window, keyed on the resolved address
    let marked = headers_with_marker(Some("10.250.250.2"), "client-entry-not-found");
    assert!(crate::enforce_auth_rate_limit(&marked, "fix64-label-a").is_ok());
    assert!(crate::enforce_auth_rate_limit(&marked, "fix64-label-a").is_err());
    let login = headers_with_marker(Some("10.250.250.3"), "client-entry-not-found");
    assert!(crate::enforce_auth_rate_limit(&login, "login").is_ok());
    assert!(crate::enforce_auth_rate_limit(&login, "login").is_err());
    // an unknown marker word is no marker
    let odd = headers_with_marker(Some("10.250.250.4"), "something-else");
    assert!(crate::client_ip::indistinct_peer(&odd).is_none());
}

#[test]
fn the_skip_is_logged_once_per_interval() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let gate = IntervalGate::new(Duration::from_secs(600));
    let logged = AtomicUsize::new(0);
    let t0 = Instant::now();
    let note = |at: Instant| {
        crate::note_cookie_route_unlimited(
            &gate,
            &logged,
            "logout",
            IndistinctPeer::ForwardedHeaderWithoutTrust,
            at,
        )
    };
    assert!(note(t0), "the first one is logged at once");
    for second in 1..500 {
        assert!(
            !note(t0 + Duration::from_secs(second)),
            "no second line inside the interval ({second} s)"
        );
    }
    assert!(note(t0 + Duration::from_secs(601)), "one per interval");
    assert_eq!(logged.load(Ordering::Relaxed), 2);
}

// ---------------------------------------------------------------------------
// F9: the 429 of the auth limiter has a code of its own
// ---------------------------------------------------------------------------

/// The limiter's 429 is `0x00010036`, not `0x00010013` (which `get_user` answers "user not found"
/// with), and no two constants of `codes.rs` share a value.
#[test]
fn the_auth_rate_limit_code_is_its_own() {
    assert_eq!(crate::codes::ERR_AUTH_RATE_LIMITED, 0x00010036);
    let source = include_str!("codes.rs");
    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("pub(crate) const ERR_") else {
            continue;
        };
        let (name, value) = rest.split_once(": u64 = ").expect("a u64 constant");
        let value = value.trim_end_matches(';').to_string();
        if let Some(other) = seen.insert(value.clone(), name.to_string()) {
            panic!("ERR_{name} and ERR_{other} share the code {value}");
        }
    }
    assert!(
        !seen.contains_key("0x00010013"),
        "0x00010013 is not named here"
    );
}

/// The limiter's answer carries the new code; `get_user`'s 404 keeps the old one.
#[tokio::test]
async fn the_limiter_answers_with_the_new_code() {
    assert_clean_environment();
    let app = app_with_proxy_count("1").await;
    let ip = next_client_ip();
    let first = post(
        &app,
        "/api/auth/refresh",
        r#"{"refreshToken":"x"}"#,
        &[("x-forwarded-for", &ip)],
        None,
    )
    .await;
    assert_ne!(first.status, StatusCode::TOO_MANY_REQUESTS);
    let second = post(
        &app,
        "/api/auth/refresh",
        r#"{"refreshToken":"x"}"#,
        &[("x-forwarded-for", &ip)],
        None,
    )
    .await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.json()["code"], "0x00010036");
}

// ---------------------------------------------------------------------------
// F6: only a Bearer Authorization header exempts a request from the CSRF check
// ---------------------------------------------------------------------------

const CSRF_REFUSED: &str = "0x00010027";

/// `Authorization: Basic x` is ignored by authentication, which then falls back to the cookie:
/// the request is cookie auth and must be CSRF-checked (it skipped the check before).
#[tokio::test]
async fn a_non_bearer_authorization_header_does_not_skip_the_csrf_check() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    for scheme in ["Basic eDp4", "Digest x", "bearer lower", "Bearer"] {
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .header("authorization", scheme)
                    .cookie("auth_token", "abc")
                    .json_body(r#"{"name":"x"}"#),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{scheme}: {}", r.text());
        assert_eq!(r.json()["code"], CSRF_REFUSED, "{scheme}");
    }
    // with the synchroniser the request goes on (to the authentication, which refuses the junk)
    let r = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .header("authorization", "Basic eDp4")
                .cookie("auth_token", "abc")
                .csrf("sync")
                .json_body(r#"{"name":"x"}"#),
        )
        .await;
    assert_ne!(r.json()["code"], CSRF_REFUSED, "{}", r.text());
}

/// A Bearer header IS the programmatic caller: no CSRF check, with or without a cookie.
#[tokio::test]
async fn a_bearer_authorization_header_still_skips_the_csrf_check() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let r = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .bearer("junk")
                .cookie("auth_token", "abc")
                .json_body(r#"{"name":"x"}"#),
        )
        .await;
    assert_ne!(r.json()["code"], CSRF_REFUSED, "{}", r.text());
}

// ---------------------------------------------------------------------------
// F7: every Cookie header line is read
// ---------------------------------------------------------------------------

fn two_cookie_lines(first: &str, second: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.append("cookie", HeaderValue::from_str(first).unwrap());
    headers.append("cookie", HeaderValue::from_str(second).unwrap());
    headers
}

#[test]
fn a_cookie_in_a_later_cookie_line_is_found() {
    let headers = two_cookie_lines("theme=dark", "auth_token=tok; csrf_token=sync");
    assert_eq!(
        crate::extract_cookie_token(&headers, "auth_token"),
        Some("tok")
    );
    assert_eq!(
        crate::extract_cookie_token(&headers, "csrf_token"),
        Some("sync")
    );
    // crumbs, one pair per line
    let crumbs = two_cookie_lines("auth_token=tok", "csrf_token=sync");
    assert_eq!(
        crate::extract_cookie_token(&crumbs, "csrf_token"),
        Some("sync")
    );
    assert_eq!(
        crate::extract_cookie_token(&crumbs, "auth_token"),
        Some("tok")
    );
    // the first line still wins when both lines carry the name, and an empty value is not a value
    let both = two_cookie_lines("auth_token=first", "auth_token=second");
    assert_eq!(
        crate::extract_cookie_token(&both, "auth_token"),
        Some("first")
    );
    let empty_first = two_cookie_lines("auth_token=", "auth_token=second");
    assert_eq!(
        crate::extract_cookie_token(&empty_first, "auth_token"),
        Some("second")
    );
    assert_eq!(crate::extract_cookie_token(&headers, "missing"), None);
}

/// The CSRF guard sees a cookie session sent as two lines: without the synchroniser it is refused
/// (it was let through as "no cookie"), with both halves (one in each line) it goes on.
#[tokio::test]
async fn the_csrf_guard_reads_both_cookie_lines() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let refused = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .header("cookie", "theme=dark")
                .header("cookie", "auth_token=abc")
                .json_body(r#"{"name":"x"}"#),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert_eq!(refused.json()["code"], CSRF_REFUSED);
    let passed = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .header("cookie", "auth_token=abc")
                .header("cookie", "csrf_token=sync")
                .header("x-csrf-token", "sync")
                .json_body(r#"{"name":"x"}"#),
        )
        .await;
    assert_ne!(passed.json()["code"], CSRF_REFUSED, "{}", passed.text());
}

/// A browser session whose token is in the second Cookie line authenticates.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_session_cookie_in_the_second_cookie_line_authenticates() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    let token = app.stub.mint(&TokenSpec::user("crumbs@vezha.test"));
    let r = app
        .fetch(
            TestRequest::new("GET", "/api/auth/me")
                .header("cookie", "theme=dark")
                .header("cookie", &format!("auth_token={token}")),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

// ---------------------------------------------------------------------------
// F5: /metrics reads its credential from the Authorization header only
// ---------------------------------------------------------------------------

/// An admin session in the cookie is refused on /metrics (401 `0x000A0001`, "missing bearer
/// token": the structure of the route answers a missing credential with 401, not 403); the same
/// token as a Bearer header is accepted; the browser endpoints still take the cookie.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn metrics_ignores_the_cookie_and_takes_the_bearer_header() {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    let admin = app
        .stub
        .mint(&TokenSpec::user("metrics-admin@vezha.test").admin());
    let by_cookie = app
        .fetch(TestRequest::new("GET", "/metrics").cookie("auth_token", &admin))
        .await;
    assert_eq!(
        by_cookie.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        by_cookie.text()
    );
    assert_eq!(by_cookie.json()["code"], "0x000A0001");
    // a non-Bearer Authorization header next to the cookie is the same refusal
    let basic = app
        .fetch(
            TestRequest::new("GET", "/metrics")
                .header("authorization", "Basic eDp4")
                .cookie("auth_token", &admin),
        )
        .await;
    assert_eq!(basic.status, StatusCode::UNAUTHORIZED, "{}", basic.text());
    let by_header = app
        .fetch(TestRequest::new("GET", "/metrics").bearer(&admin))
        .await;
    assert_eq!(by_header.status, StatusCode::OK, "{}", by_header.text());
    // the browser endpoints are unchanged: the cookie authenticates there
    let me = app
        .fetch(TestRequest::new("GET", "/api/auth/me").cookie("auth_token", &admin))
        .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
}

// ---------------------------------------------------------------------------
// F3: a self-serve registrant's address is not verified
// ---------------------------------------------------------------------------

/// The Keycloak user that a self-serve registration creates carries `emailVerified: false`
/// (the registrant never proved the address; the VEZHA-70 invitation gate reads the claim), and
/// nothing else about the representation changed.
#[test]
fn the_registered_keycloak_user_has_an_unverified_email() {
    let payload = vezha_adapter_keycloak::registration_payload("new@vezha.test", "New", "Person");
    assert_eq!(payload["emailVerified"], serde_json::json!(false));
    assert_eq!(
        payload,
        serde_json::json!({
            "username": "new@vezha.test",
            "email": "new@vezha.test",
            "emailVerified": false,
            "enabled": true,
            "firstName": "New",
            "lastName": "Person",
        })
    );
}
