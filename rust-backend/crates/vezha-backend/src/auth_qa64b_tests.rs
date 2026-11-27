//! BERSERK run 2, stage 2 (group B), VEZHA-64 items (5) and (7): the auth rate limiter and the
//! two spellings of the refresh token. Plain tier (no database).
//!
//! The limiter's state is a process-global map and its clock is `Instant::now()`; the tests of the
//! COUNTING hand `auth_rate_limit_check` their own map and a synthetic clock (the test seam of this
//! stage), so the burst, the window and its reset, the sweep and the entry cap are exact and
//! independent of the parallel tests. The tests of the WRAPPER (`enforce_auth_rate_limit`, which
//! resolves the key from the stamped header) and of the routes use the global map with an address or
//! a route label no other test uses.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, HeaderValue, StatusCode};

use crate::characterization::assert_clean_environment;
use crate::client_ip::{RESOLVED_HEADER, UNKNOWN_THROTTLE_KEY};
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::{TokenMode, TokenSpec};
use crate::{
    AUTH_RATE_LIMIT_MAX_ENTRIES, AUTH_RATE_LIMIT_WINDOW, ApiError, AuthRateBucket,
    auth_rate_limit_allowance, auth_rate_limit_check, enforce_auth_rate_limit,
};

type Map = HashMap<(&'static str, String), AuthRateBucket>;

const RATE_LIMITED_CODE: u64 = 0x00010036;

fn ms(base: Instant, millis: u64) -> Instant {
    base + Duration::from_millis(millis)
}

fn run(map: &mut Map, route: &'static str, client: &str, now: Instant) -> Result<(), ApiError> {
    auth_rate_limit_check(map, route, client.to_string(), now)
}

fn refused(result: Result<(), ApiError>) -> bool {
    match result {
        Ok(()) => false,
        Err(e) => {
            assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(e.code, RATE_LIMITED_CODE);
            assert_eq!(e.message, "rate limit: try again in a few seconds");
            true
        }
    }
}

fn headers_with_address(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(RESOLVED_HEADER, HeaderValue::from_str(value).unwrap());
    headers
}

// ---------------------------------------------------------------------------
// The allowance of each route label
// ---------------------------------------------------------------------------

#[test]
fn the_three_cookie_flow_routes_take_a_burst_of_twenty_and_every_other_label_takes_one() {
    for route in ["refresh-cookie", "oidc-exchange", "logout"] {
        assert_eq!(auth_rate_limit_allowance(route), 20, "{route}");
    }
    for route in [
        "login",
        "register",
        "refresh",
        "",
        "Logout",
        "refresh-cookies",
    ] {
        assert_eq!(auth_rate_limit_allowance(route), 1, "{route:?}");
    }
}

#[test]
fn the_window_is_five_seconds_and_the_unknown_bucket_is_named_unknown() {
    // the numbers the tests below are built on (a change of either is a conscious decision)
    assert_eq!(AUTH_RATE_LIMIT_WINDOW, Duration::from_secs(5));
    assert_eq!(AUTH_RATE_LIMIT_MAX_ENTRIES, 10_000);
    assert_eq!(UNKNOWN_THROTTLE_KEY, "unknown");
}

// ---------------------------------------------------------------------------
// The counting: burst, window, reset
// ---------------------------------------------------------------------------

#[test]
fn a_burst_route_lets_twenty_requests_in_per_window_and_refuses_the_twenty_first() {
    let base = Instant::now();
    for route in ["refresh-cookie", "oidc-exchange", "logout"] {
        let mut map = Map::new();
        for n in 1..=20 {
            assert!(
                !refused(run(&mut map, route, "198.51.100.7", base)),
                "{route} #{n}"
            );
        }
        assert!(
            refused(run(&mut map, route, "198.51.100.7", base)),
            "{route} #21"
        );
        assert!(
            refused(run(&mut map, route, "198.51.100.7", ms(base, 4_999))),
            "{route} #22"
        );
        // the bucket is the client's: another client has its own burst
        assert!(
            !refused(run(&mut map, route, "198.51.100.8", base)),
            "{route} other client"
        );
    }
}

#[test]
fn a_password_route_lets_one_request_in_per_window() {
    let base = Instant::now();
    for route in ["login", "register", "refresh"] {
        let mut map = Map::new();
        assert!(
            !refused(run(&mut map, route, "198.51.100.7", base)),
            "{route} #1"
        );
        assert!(
            refused(run(&mut map, route, "198.51.100.7", base)),
            "{route} #2"
        );
    }
}

#[test]
fn the_bucket_is_per_route_and_per_client() {
    let base = Instant::now();
    let mut map = Map::new();
    assert!(!refused(run(&mut map, "login", "198.51.100.7", base)));
    // the same client on another route: its own bucket
    assert!(!refused(run(&mut map, "register", "198.51.100.7", base)));
    assert!(!refused(run(&mut map, "refresh", "198.51.100.7", base)));
    // another client on the same route: its own bucket
    assert!(!refused(run(&mut map, "login", "198.51.100.8", base)));
    // and each of them is spent now
    assert!(refused(run(&mut map, "login", "198.51.100.7", base)));
    assert!(refused(run(&mut map, "register", "198.51.100.7", base)));
    assert!(refused(run(&mut map, "login", "198.51.100.8", base)));
}

#[test]
fn the_window_resets_after_five_seconds_and_not_before() {
    let base = Instant::now();
    let mut map = Map::new();
    assert!(!refused(run(&mut map, "login", "198.51.100.7", base)));
    assert!(refused(run(
        &mut map,
        "login",
        "198.51.100.7",
        ms(base, 4_999)
    )));
    // exactly the window after it opened: a new window (the first request counts 1 again)
    assert!(!refused(run(
        &mut map,
        "login",
        "198.51.100.7",
        ms(base, 5_000)
    )));
    assert!(refused(run(
        &mut map,
        "login",
        "198.51.100.7",
        ms(base, 5_001)
    )));
    // ...and that window runs five seconds from ITS opening
    assert!(refused(run(
        &mut map,
        "login",
        "198.51.100.7",
        ms(base, 9_999)
    )));
    assert!(!refused(run(
        &mut map,
        "login",
        "198.51.100.7",
        ms(base, 10_000)
    )));
}

#[test]
fn a_burst_route_gets_a_whole_new_burst_in_the_next_window() {
    let base = Instant::now();
    let mut map = Map::new();
    for _ in 0..20 {
        assert!(!refused(run(&mut map, "logout", "198.51.100.7", base)));
    }
    assert!(refused(run(
        &mut map,
        "logout",
        "198.51.100.7",
        ms(base, 100)
    )));
    for n in 1..=20 {
        assert!(
            !refused(run(&mut map, "logout", "198.51.100.7", ms(base, 5_000))),
            "#{n} of the next window"
        );
    }
    assert!(refused(run(
        &mut map,
        "logout",
        "198.51.100.7",
        ms(base, 5_000)
    )));
}

#[test]
fn a_refused_request_does_not_extend_the_window() {
    // the window runs from the request that opened it: a caller that keeps hammering is let in
    // again five seconds after its first request, not five seconds after its last
    let base = Instant::now();
    let mut map = Map::new();
    assert!(!refused(run(&mut map, "login", "198.51.100.7", base)));
    for at in [1_000, 2_000, 3_000, 4_000, 4_900] {
        assert!(
            refused(run(&mut map, "login", "198.51.100.7", ms(base, at))),
            "at {at}"
        );
    }
    assert!(!refused(run(
        &mut map,
        "login",
        "198.51.100.7",
        ms(base, 5_000)
    )));
}

// ---------------------------------------------------------------------------
// The sweep and the entry cap
// ---------------------------------------------------------------------------

fn filled(count: usize, opened: impl Fn(usize) -> Instant) -> Map {
    let mut map = Map::new();
    for n in 0..count {
        map.insert(("login", format!("filler-{n}")), (opened(n), 1));
    }
    map
}

#[test]
fn every_hundredth_call_drops_the_buckets_older_than_two_windows() {
    let base = Instant::now();
    let now = ms(base, 20_000);
    // 100 entries: 60 opened 11 s ago (stale: older than 2 windows), 40 opened 1 s ago
    let mut map = filled(100, |n| {
        if n < 60 {
            ms(base, 9_000)
        } else {
            ms(base, 19_000)
        }
    });
    assert_eq!(map.len(), 100);
    assert!(!refused(run(&mut map, "login", "swept", now)));
    assert_eq!(
        map.len(),
        41,
        "the 60 stale buckets are gone, the 40 fresh ones and the new one stay"
    );
    assert!(!map.contains_key(&("login", "filler-0".to_string())));
    assert!(map.contains_key(&("login", "filler-60".to_string())));
    assert!(map.contains_key(&("login", "swept".to_string())));
}

#[test]
fn a_bucket_exactly_two_windows_old_is_stale_and_one_a_nanosecond_younger_is_not() {
    let base = Instant::now();
    let now = ms(base, 20_000);
    let mut map = filled(100, |n| match n {
        0 => ms(base, 10_000),                           // exactly 10 s old
        1 => ms(base, 10_000) + Duration::from_nanos(1), // 10 s minus 1 ns
        _ => now,
    });
    assert!(!refused(run(&mut map, "login", "probe", now)));
    assert!(
        !map.contains_key(&("login", "filler-0".to_string())),
        "exactly 2 windows: stale"
    );
    assert!(
        map.contains_key(&("login", "filler-1".to_string())),
        "a nanosecond younger: kept"
    );
}

#[test]
fn between_the_hundredth_calls_nothing_is_swept() {
    let base = Instant::now();
    let now = ms(base, 20_000);
    // 110 entries (a multiple of 10, not of 100): no sweep, the stale buckets stay
    let mut map = filled(110, |n| {
        if n < 70 {
            ms(base, 9_000)
        } else {
            ms(base, 19_000)
        }
    });
    assert!(!refused(run(&mut map, "login", "not-swept", now)));
    assert_eq!(map.len(), 111);
    assert!(map.contains_key(&("login", "filler-0".to_string())));
}

#[test]
fn an_empty_map_is_swept_without_harm_and_counts_the_first_request() {
    let base = Instant::now();
    let mut map = Map::new();
    assert!(!refused(run(&mut map, "logout", "198.51.100.7", base)));
    assert_eq!(
        map.get(&("logout", "198.51.100.7".to_string())),
        Some(&(base, 1))
    );
}

#[test]
fn at_the_cap_the_oldest_bucket_is_evicted_to_make_room_for_the_new_one() {
    let base = Instant::now();
    let now = ms(base, 1_000);
    // exactly the cap, all fresh (a length of 10 000 is a multiple of 100, so the call sweeps)
    let mut map = filled(AUTH_RATE_LIMIT_MAX_ENTRIES, |n| {
        base + Duration::from_micros(n as u64)
    });
    assert!(!refused(run(&mut map, "login", "newcomer", now)));
    assert_eq!(map.len(), AUTH_RATE_LIMIT_MAX_ENTRIES, "one out, one in");
    assert!(
        !map.contains_key(&("login", "filler-0".to_string())),
        "the OLDEST is evicted"
    );
    assert!(map.contains_key(&("login", "filler-1".to_string())));
    assert!(map.contains_key(&(
        "login",
        format!("filler-{}", AUTH_RATE_LIMIT_MAX_ENTRIES - 1)
    )));
    assert!(map.contains_key(&("login", "newcomer".to_string())));
}

#[test]
fn a_map_over_the_cap_is_cut_back_to_it_oldest_first() {
    let base = Instant::now();
    let now = ms(base, 1_000);
    let over = AUTH_RATE_LIMIT_MAX_ENTRIES + 100;
    let mut map = filled(over, |n| base + Duration::from_micros(n as u64));
    assert!(!refused(run(&mut map, "login", "newcomer", now)));
    assert_eq!(map.len(), AUTH_RATE_LIMIT_MAX_ENTRIES);
    // 101 oldest evicted (the loop runs until the length is below the cap), the newest 9 999 stay
    assert!(!map.contains_key(&("login", "filler-100".to_string())));
    assert!(map.contains_key(&("login", "filler-101".to_string())));
    assert!(map.contains_key(&("login", format!("filler-{}", over - 1))));
    assert!(map.contains_key(&("login", "newcomer".to_string())));
}

#[test]
fn just_under_the_cap_nothing_is_evicted() {
    let base = Instant::now();
    let mut map = filled(AUTH_RATE_LIMIT_MAX_ENTRIES - 100, |_| base);
    assert!(!refused(run(&mut map, "login", "newcomer", ms(base, 100))));
    assert_eq!(map.len(), AUTH_RATE_LIMIT_MAX_ENTRIES - 99);
    assert!(map.contains_key(&("login", "filler-0".to_string())));
}

// ---------------------------------------------------------------------------
// The wrapper: the key is the stamped address; no address is the shared `unknown` bucket
// ---------------------------------------------------------------------------

#[test]
fn a_request_without_an_address_is_counted_in_one_shared_bucket_not_let_through() {
    // routes no other test uses (a label is any static text, its allowance is 1)
    let none = HeaderMap::new();
    assert!(!refused(enforce_auth_rate_limit(&none, "qa64b-no-address")));
    assert!(refused(enforce_auth_rate_limit(&none, "qa64b-no-address")));
    assert!(refused(enforce_auth_rate_limit(&none, "qa64b-no-address")));
    // the bucket is the route's: another route's no-address bucket is its own
    assert!(!refused(enforce_auth_rate_limit(
        &none,
        "qa64b-no-address-b"
    )));
    // and it is SHARED: the global map holds it under the one key `unknown`
    let map = crate::auth_rate_limit_map()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    assert!(map.contains_key(&("qa64b-no-address", UNKNOWN_THROTTLE_KEY.to_string())));
}

#[test]
fn a_header_that_is_no_address_is_the_unknown_bucket_too() {
    for (route, planted) in [
        ("qa64b-garbage", "not-an-address"),
        ("qa64b-empty", ""),
        ("qa64b-list", "10.0.0.1, 10.0.0.2"),
    ] {
        let headers = headers_with_address(planted);
        assert!(
            !refused(enforce_auth_rate_limit(&headers, route)),
            "{route}"
        );
        assert!(
            refused(enforce_auth_rate_limit(&headers, route)),
            "{route} (second)"
        );
        // a different unparsable value is the same bucket: still refused
        let other = headers_with_address("also-not-an-address");
        assert!(
            refused(enforce_auth_rate_limit(&other, route)),
            "{route} (other garbage)"
        );
    }
}

#[test]
fn the_key_is_the_stamped_address_and_an_ipv6_client_is_keyed_on_its_64() {
    let (a, b) = (next_client_ip(), next_client_ip());
    assert!(!refused(enforce_auth_rate_limit(
        &headers_with_address(&a),
        "qa64b-keyed"
    )));
    assert!(refused(enforce_auth_rate_limit(
        &headers_with_address(&a),
        "qa64b-keyed"
    )));
    assert!(!refused(enforce_auth_rate_limit(
        &headers_with_address(&b),
        "qa64b-keyed"
    )));
    // an IPv4-mapped IPv6 spelling is the same client as the IPv4 address
    assert!(refused(enforce_auth_rate_limit(
        &headers_with_address(&format!("::ffff:{a}")),
        "qa64b-keyed"
    )));
    // IPv6: one /64 is one client, however the low 64 bits change
    assert!(!refused(enforce_auth_rate_limit(
        &headers_with_address("2001:db8:64:b::1"),
        "qa64b-v6"
    )));
    assert!(refused(enforce_auth_rate_limit(
        &headers_with_address("2001:db8:64:b:ffff:eeee:dddd:cccc"),
        "qa64b-v6"
    )));
    // the next /64 is another client
    assert!(!refused(enforce_auth_rate_limit(
        &headers_with_address("2001:db8:64:c::1"),
        "qa64b-v6"
    )));
}

#[test]
fn a_poisoned_limiter_lock_keeps_counting_it_does_not_let_requests_through() {
    // a thread dies holding the global lock: the std mutex is poisoned for the rest of the process
    let _ = std::thread::spawn(|| {
        let _guard = crate::auth_rate_limit_map().lock().unwrap();
        panic!("qa64b: poison the limiter lock on purpose");
    })
    .join();
    assert!(crate::auth_rate_limit_map().is_poisoned());
    let headers = headers_with_address(&next_client_ip());
    assert!(!refused(enforce_auth_rate_limit(
        &headers,
        "qa64b-poisoned"
    )));
    assert!(refused(enforce_auth_rate_limit(&headers, "qa64b-poisoned")));
}

// ---------------------------------------------------------------------------
// The routes: the three cookie-flow routes are counted (429 on the twenty-first)
// ---------------------------------------------------------------------------

async fn hammer(
    app: &TestApp,
    request: impl Fn() -> TestRequest,
    expected_first: (StatusCode, Option<&str>),
) {
    for n in 1..=20 {
        let r = app.fetch(request()).await;
        assert_eq!(
            (r.status, r.json()["code"].as_str().map(str::to_string)),
            (expected_first.0, expected_first.1.map(str::to_string)),
            "request {n}: {}",
            r.text()
        );
    }
    let r = app.fetch(request()).await;
    assert_eq!(
        r.status,
        StatusCode::TOO_MANY_REQUESTS,
        "request 21: {}",
        r.text()
    );
    assert_eq!(
        r.json(),
        serde_json::json!({"code": "0x00010036", "error": "rate limit: try again in a few seconds"})
    );
}

#[tokio::test]
async fn refresh_cookie_is_counted_twenty_per_window_per_address() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let ip = next_client_ip();
    hammer(
        &app,
        || TestRequest::new("POST", "/api/auth/refresh-cookie").client_ip(&ip),
        (StatusCode::UNAUTHORIZED, Some("0x00010026")),
    )
    .await;
    // another address is not affected
    let other = app
        .fetch(TestRequest::new("POST", "/api/auth/refresh-cookie").client_ip(&next_client_ip()))
        .await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
    // the refused request did not reach the identity provider
    assert_eq!(app.stub.token_hits(), 0);
}

#[tokio::test]
async fn logout_is_counted_twenty_per_window_per_address() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let ip = next_client_ip();
    for n in 1..=20 {
        let r = app
            .fetch(TestRequest::new("POST", "/api/auth/logout").client_ip(&ip))
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "request {n}");
    }
    let r = app
        .fetch(TestRequest::new("POST", "/api/auth/logout").client_ip(&ip))
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    // the cookies are NOT cleared by a refused logout (the handler did not run)
    assert!(r.header_all("set-cookie").is_empty());
    let other = app
        .fetch(TestRequest::new("POST", "/api/auth/logout").client_ip(&next_client_ip()))
        .await;
    assert_eq!(other.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn oidc_exchange_is_counted_twenty_per_window_per_address() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let ip = next_client_ip();
    hammer(
        &app,
        || {
            TestRequest::new("POST", "/api/auth/oidc-exchange")
                .json_body(r#"{"code":"","code_verifier":"","redirect_uri":""}"#)
                .client_ip(&ip)
        },
        (StatusCode::BAD_REQUEST, Some("0x00010025")),
    )
    .await;
    assert_eq!(app.stub.token_hits(), 0);
}

#[tokio::test]
async fn the_burst_is_per_route_so_logout_does_not_spend_the_refresh_cookie_bucket() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    let ip = next_client_ip();
    for _ in 0..20 {
        app.fetch(TestRequest::new("POST", "/api/auth/logout").client_ip(&ip))
            .await;
    }
    let r = app
        .fetch(TestRequest::new("POST", "/api/auth/refresh-cookie").client_ip(&ip))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
}

#[tokio::test]
async fn refresh_and_register_keep_one_request_per_window() {
    assert_clean_environment();
    let app = TestApp::unconnected().await;
    for (path, body) in [
        ("/api/auth/refresh", r#"{"refreshToken":"x"}"#),
        (
            "/api/auth/register",
            r#"{"email":"a@vezha.test","password":"long enough pw","name":"A"}"#,
        ),
    ] {
        let ip = next_client_ip();
        let first = app
            .fetch(
                TestRequest::new("POST", path)
                    .json_body(body)
                    .client_ip(&ip),
            )
            .await;
        assert_ne!(first.status, StatusCode::TOO_MANY_REQUESTS, "{path} first");
        let second = app
            .fetch(
                TestRequest::new("POST", path)
                    .json_body(body)
                    .client_ip(&ip),
            )
            .await;
        assert_eq!(
            second.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{path} second"
        );
    }
}

#[tokio::test]
async fn a_logout_without_any_address_is_counted_in_the_shared_bucket_and_ends_up_refused() {
    assert_clean_environment();
    // no header, no peer (a request that did not come over a socket): the route's `unknown` bucket.
    // It is process-global; a parallel test may have used part of the window, so what holds either
    // way: at most twenty are let in, and the refusals are a suffix of the answers.
    let app = TestApp::unconnected().await;
    let mut statuses = Vec::new();
    for _ in 0..24 {
        let r = app
            .fetch(TestRequest::new("POST", "/api/auth/logout").no_client_ip())
            .await;
        statuses.push(r.status);
    }
    let allowed = statuses
        .iter()
        .filter(|s| **s == StatusCode::NO_CONTENT)
        .count();
    assert!(allowed <= 20, "{statuses:?}");
    assert_eq!(
        statuses.last(),
        Some(&StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
    let first_refusal = statuses
        .iter()
        .position(|s| *s == StatusCode::TOO_MANY_REQUESTS)
        .unwrap();
    assert!(
        statuses[first_refusal..]
            .iter()
            .all(|s| *s == StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
}

// ---------------------------------------------------------------------------
// Item (7): refreshToken and refresh_token
// ---------------------------------------------------------------------------

fn refresh_form_token(form: &str) -> String {
    form.split('&')
        .find_map(|pair| pair.strip_prefix("refresh_token="))
        .unwrap_or_default()
        .to_string()
}

async fn refresh_with(body: &str) -> (crate::http_harness::HttpResponse, Option<String>) {
    assert_clean_environment();
    let app = TestApp::on_database().await;
    app.stub
        .set_token_mode(TokenMode::Issue(TokenSpec::user("user@vezha.test")));
    let r = app
        .fetch(
            TestRequest::new("POST", "/api/auth/refresh")
                .json_body(body)
                .client_ip(&next_client_ip()),
        )
        .await;
    let sent = app
        .stub
        .last_token_form()
        .map(|form| refresh_form_token(&form));
    (r, sent)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn refresh_reads_the_camel_case_spelling_and_sends_that_token_to_the_idp() {
    let (r, sent) = refresh_with(r#"{"refreshToken":"camel-token"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(sent.as_deref(), Some("camel-token"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn refresh_reads_the_snake_case_spelling_and_sends_that_token_to_the_idp() {
    let (r, sent) = refresh_with(r#"{"refresh_token":"snake-token"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(sent.as_deref(), Some("snake-token"));
}

/// DEFINED here (the ticket left it open): a body that carries BOTH spellings is refused, neither
/// wins. serde reads the alias as the same field, so the second occurrence is a duplicate field:
/// 422 (the envelope `0x00FF0013`), and the identity provider is never asked.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_body_with_both_spellings_is_refused_and_neither_token_is_used() {
    for body in [
        r#"{"refreshToken":"camel-token","refresh_token":"snake-token"}"#,
        r#"{"refresh_token":"snake-token","refreshToken":"camel-token"}"#,
        r#"{"refreshToken":"same","refresh_token":"same"}"#,
    ] {
        let (r, sent) = refresh_with(body).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            r.text()
        );
        assert_eq!(r.json()["code"], "0x00FF0013", "{body}");
        assert_eq!(sent, None, "{body}: the identity provider was not called");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn other_spellings_of_the_refresh_token_are_not_read() {
    for body in [
        r#"{"RefreshToken":"x"}"#,
        r#"{"refreshtoken":"x"}"#,
        r#"{"refresh-token":"x"}"#,
        r#"{"token":"x"}"#,
    ] {
        let (r, sent) = refresh_with(body).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(sent, None, "{body}");
    }
}
