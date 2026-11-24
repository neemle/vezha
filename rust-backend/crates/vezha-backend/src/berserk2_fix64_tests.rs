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
use crate::http_harness::{HttpResponse, TestApp, next_client_ip};
use crate::log_gate::IntervalGate;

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
                Some(()) => (vec![("x-forwarded-for", client.as_str())], Some("10.254.0.1")),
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
                Some(()) => (vec![("x-forwarded-for", other.as_str())], Some("10.254.0.1")),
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
// F3: a self-serve registrant's address is not verified
// ---------------------------------------------------------------------------

/// The Keycloak user that a self-serve registration creates carries `emailVerified: false`
/// (the registrant never proved the address; the VEZHA-70 invitation gate reads the claim), and
/// nothing else about the representation changed.
#[test]
fn the_registered_keycloak_user_has_an_unverified_email() {
    let payload = crate::keycloak_registration_payload("new@vezha.test", "New", "Person");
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
