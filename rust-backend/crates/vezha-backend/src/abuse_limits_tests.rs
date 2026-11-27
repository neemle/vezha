//! The abuse limits of the VEZHA-22 fix batch (finding G, `abuse_limits`). Plain tier (no
//! database): every app is its own `AppState`, so every limiter below is private to its test.
//!
//! * the settings (`STATE_CHANGE_RATE_PER_MIN`, `STREAM_MAX_PER_USER`, `AGENT_DOWNLOAD_RATE_PER_MIN`,
//!   `WS_MAX_SESSION_SECS`): defaults, 0 = off, a typo stops the start;
//! * the windows and the stream counter on their own (an explicit clock, no sleeping);
//! * the router layer on the real stack: the verified user is charged, a forged token charges
//!   nobody, an unauthenticated caller is charged per address, a caller that cannot be told apart is
//!   not charged per address, the exemptions, 0 = off, one charge per request;
//! * the agent download limit per address;
//! * the stream cap: refusal with the 429 envelope, release on every exit path (200 open/close
//!   cycles leave nothing behind, also concurrent ones and a stream dropped before it was polled).

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures_util::StreamExt;
use uuid::Uuid;

use crate::abuse_limits::*;
use crate::characterization::assert_clean_environment;
use crate::http_harness::{HttpResponse, TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;

const STATE_CHANGE_CODE: &str = "0x00010038";
const STREAM_CODE: &str = "0x00010039";
const DOWNLOAD_CODE: &str = "0x0001003A";
const DOWNLOAD_CONCURRENCY_CODE: &str = "0x0001003B";

fn settings_from(pairs: &[(&str, &str)]) -> Result<AbuseSettings, String> {
    let map: std::collections::HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    AbuseSettings::from_lookup(&move |key: &str| map.get(key).cloned())
}

fn code(response: &HttpResponse) -> String {
    response.json()["code"].as_str().unwrap_or("").to_string()
}

// ---------------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------------

#[test]
fn the_defaults_are_240_32_30_16_and_eight_hours() {
    let defaults = settings_from(&[]).unwrap();
    assert_eq!(defaults, AbuseSettings::default());
    assert_eq!(defaults.state_change_per_min, 240);
    assert_eq!(defaults.stream_max_per_user, 32);
    assert_eq!(defaults.download_per_min, 30);
    assert_eq!(defaults.download_max_concurrent, 16);
    assert_eq!(defaults.ws_max_session, Some(Duration::from_secs(28_800)));
    // blank is unset
    let blank = settings_from(&[
        ("STATE_CHANGE_RATE_PER_MIN", "  "),
        ("WS_MAX_SESSION_SECS", ""),
    ])
    .unwrap();
    assert_eq!(blank, defaults);
}

#[test]
fn zero_switches_each_limit_off_and_a_value_is_taken_as_written() {
    let off = settings_from(&[
        ("STATE_CHANGE_RATE_PER_MIN", "0"),
        ("STREAM_MAX_PER_USER", "0"),
        ("AGENT_DOWNLOAD_RATE_PER_MIN", "0"),
        ("AGENT_DOWNLOAD_MAX_CONCURRENT", "0"),
        ("WS_MAX_SESSION_SECS", "0"),
    ])
    .unwrap();
    assert_eq!(off.state_change_per_min, 0);
    assert_eq!(off.stream_max_per_user, 0);
    assert_eq!(off.download_per_min, 0);
    assert_eq!(off.download_max_concurrent, 0);
    assert_eq!(off.ws_max_session, None);
    let set = settings_from(&[
        ("STATE_CHANGE_RATE_PER_MIN", " 17 "),
        ("STREAM_MAX_PER_USER", "3"),
        ("AGENT_DOWNLOAD_RATE_PER_MIN", "5"),
        ("AGENT_DOWNLOAD_MAX_CONCURRENT", "77"),
        ("WS_MAX_SESSION_SECS", "90"),
    ])
    .unwrap();
    assert_eq!(set.state_change_per_min, 17);
    assert_eq!(set.stream_max_per_user, 3);
    assert_eq!(set.download_per_min, 5);
    assert_eq!(set.download_max_concurrent, 77);
    assert_eq!(set.ws_max_session, Some(Duration::from_secs(90)));
}

#[test]
fn a_typo_stops_the_start_and_names_the_variable() {
    for (name, bad) in [
        ("STATE_CHANGE_RATE_PER_MIN", "-1"),
        ("STATE_CHANGE_RATE_PER_MIN", "many"),
        ("STATE_CHANGE_RATE_PER_MIN", "1000001"),
        ("STREAM_MAX_PER_USER", "3.5"),
        ("AGENT_DOWNLOAD_RATE_PER_MIN", "30x"),
        ("AGENT_DOWNLOAD_MAX_CONCURRENT", "many"),
        ("AGENT_DOWNLOAD_MAX_CONCURRENT", "1000001"),
        ("WS_MAX_SESSION_SECS", "8h"),
        ("WS_MAX_SESSION_SECS", "31536001"),
    ] {
        let err = settings_from(&[(name, bad)]).expect_err(bad);
        assert!(err.contains(name), "{err}");
    }
}

// ---------------------------------------------------------------------------
// the windows and the stream counter
// ---------------------------------------------------------------------------

#[test]
fn a_window_admits_its_allowance_then_refuses_until_it_is_over() {
    let windows = KeyedWindows::new(Duration::from_secs(60), 100);
    let start = Instant::now();
    for n in 1..=3 {
        assert!(windows.admit("a", 3, start), "request {n}");
    }
    assert!(!windows.admit("a", 3, start), "the fourth is refused");
    assert!(!windows.admit("a", 3, start + Duration::from_secs(59)));
    // another key has its own window
    assert!(windows.admit("b", 3, start));
    // the window is over: the key starts again
    assert!(windows.admit("a", 3, start + Duration::from_secs(60)));
}

#[test]
fn an_allowance_of_zero_admits_nothing_and_the_key_set_is_bounded() {
    let windows = KeyedWindows::new(Duration::from_secs(60), 5);
    let start = Instant::now();
    assert!(!windows.admit("x", 0, start));
    // a rotating-key flood cannot grow the map past its cap
    for n in 0..50 {
        assert!(windows.admit(&format!("k{n}"), 1, start + Duration::from_millis(n)));
        assert!(windows.keys() <= 5, "{} keys", windows.keys());
    }
}

fn limits(max_streams: u32) -> AbuseLimits {
    AbuseLimits::new(AbuseSettings {
        stream_max_per_user: max_streams,
        ..AbuseSettings::default()
    })
}

#[test]
fn the_stream_cap_refuses_with_the_429_envelope_and_a_release_frees_a_slot() {
    let limits = limits(2);
    let user = Uuid::new_v4();
    let first = limits.acquire_stream(user).expect("first");
    let second = limits.acquire_stream(user).expect("second");
    assert_eq!(limits.stream_counts().held_by(user), 2);
    let refused = limits.acquire_stream(user).err().expect("the cap");
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(format!("0x{:08X}", refused.code), STREAM_CODE);
    // a refusal counted nothing
    assert_eq!(limits.stream_counts().held_by(user), 2);
    // another user is not affected
    let other = Uuid::new_v4();
    let _theirs = limits.acquire_stream(other).expect("another user");
    drop(first);
    assert_eq!(limits.stream_counts().held_by(user), 1);
    let _third = limits.acquire_stream(user).expect("the freed slot");
    drop(second);
}

#[test]
fn a_cap_of_zero_counts_nothing() {
    let limits = limits(0);
    let user = Uuid::new_v4();
    let permits: Vec<_> = (0..500)
        .map(|_| limits.acquire_stream(user).expect("no cap"))
        .collect();
    assert_eq!(limits.stream_counts().users_holding(), 0);
    drop(permits);
}

/// The leak test: 200 open / close cycles (sequential, then concurrent, with a cap that refuses
/// some of the concurrent ones) leave no user in the table.
#[tokio::test]
async fn two_hundred_open_and_close_cycles_leave_no_stream_held() {
    let limits = std::sync::Arc::new(limits(4));
    let user = Uuid::new_v4();
    for _ in 0..200 {
        let permit = limits.acquire_stream(user).expect("a free slot");
        assert_eq!(limits.stream_counts().held_by(user), 1);
        drop(permit);
    }
    assert_eq!(limits.stream_counts().users_holding(), 0);
    assert_eq!(limits.stream_counts().held_by(user), 0);

    let mut tasks = Vec::new();
    let mut refused = 0usize;
    for round in 0..200u32 {
        let limits = limits.clone();
        tasks.push(tokio::spawn(async move {
            match limits.acquire_stream(user) {
                Ok(permit) => {
                    tokio::task::yield_now().await;
                    if round % 3 == 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    drop(permit);
                    false
                }
                Err(_) => true,
            }
        }));
    }
    for task in tasks {
        refused += usize::from(task.await.unwrap());
    }
    // (how many were refused depends on the interleaving; the point is that nothing is left)
    let _ = refused;
    assert_eq!(limits.stream_counts().users_holding(), 0, "a permit leaked");
    assert!(limits.acquire_stream(user).is_ok());
}

/// A permit held by a stream is released whichever way the stream ends: completed, dropped half
/// way, dropped before the first poll (a response nobody read), or wrapped by `take_until` whose
/// watchdog fires first.
#[tokio::test]
async fn a_stream_releases_its_permit_on_every_exit_path() {
    let limits = limits(8);
    let user = Uuid::new_v4();
    let items = || futures_util::stream::iter(0..5);

    // completed
    let mut stream = Box::pin(crate::hold_permit(
        items(),
        limits.acquire_stream(user).unwrap(),
    ));
    assert_eq!(limits.stream_counts().held_by(user), 1);
    while stream.next().await.is_some() {}
    drop(stream);
    assert_eq!(limits.stream_counts().held_by(user), 0);

    // dropped half way
    let mut stream = Box::pin(crate::hold_permit(
        items(),
        limits.acquire_stream(user).unwrap(),
    ));
    stream.next().await;
    assert_eq!(limits.stream_counts().held_by(user), 1);
    drop(stream);
    assert_eq!(limits.stream_counts().held_by(user), 0);

    // dropped before it was polled
    let stream = crate::hold_permit(items(), limits.acquire_stream(user).unwrap());
    assert_eq!(limits.stream_counts().held_by(user), 1);
    drop(stream);
    assert_eq!(limits.stream_counts().held_by(user), 0);

    // ended by a watchdog, as the SSE handlers build it
    let watchdog = async {};
    let ended = crate::hold_permit(
        futures_util::stream::pending::<u8>().take_until(watchdog),
        limits.acquire_stream(user).unwrap(),
    );
    let collected: Vec<u8> = ended.collect().await;
    assert!(collected.is_empty());
    assert_eq!(limits.stream_counts().held_by(user), 0);
    assert_eq!(limits.stream_counts().users_holding(), 0);
}

// ---------------------------------------------------------------------------
// the router layer on the real stack
// ---------------------------------------------------------------------------

async fn app_with(pairs: &[(&str, &str)]) -> TestApp {
    assert_clean_environment();
    let mut builder = TestApp::builder();
    for (key, value) in pairs {
        builder = builder.config_value(key, value);
    }
    builder.build().await
}

/// `app_with` over a disposable database (VEZHA-33 F1: the tests that sign a user in need one).
async fn app_with_db(pairs: &[(&str, &str)]) -> TestApp {
    assert_clean_environment();
    let db = crate::pg_test_harness::TestDb::create()
        .await
        .expect("create the test database");
    let mut builder = TestApp::builder().database(db);
    for (key, value) in pairs {
        builder = builder.config_value(key, value);
    }
    builder.build().await
}

/// A state-changing request that reaches the handler's authentication and then answers 404 (no
/// such cluster): whatever it answers, it is not a 429 while the caller is inside the limit.
fn delete_cluster(token: &str) -> TestRequest {
    TestRequest::new("DELETE", &format!("/api/clusters/{}", Uuid::new_v4())).bearer(token)
}

#[tokio::test]
async fn a_verified_user_is_limited_per_minute_with_the_429_envelope() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "5")]).await;
    let token = app.stub.mint(&TokenSpec::user("busy@vezha.test"));
    for n in 1..=5 {
        let r = app.fetch(delete_cluster(&token)).await;
        assert_ne!(
            r.status,
            StatusCode::TOO_MANY_REQUESTS,
            "request {n}: {}",
            r.text()
        );
    }
    let sixth = app.fetch(delete_cluster(&token)).await;
    assert_eq!(
        sixth.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        sixth.text()
    );
    assert_eq!(code(&sixth), STATE_CHANGE_CODE);
    assert!(
        sixth.json()["error"]
            .as_str()
            .is_some_and(|e| !e.is_empty()),
        "the {{code, error}} envelope"
    );
    // the refusal is the same envelope as the auth limiter's: two keys, JSON
    assert_eq!(sixth.json().as_object().unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn another_user_and_the_safe_methods_are_not_counted() {
    let app = app_with_db(&[("STATE_CHANGE_RATE_PER_MIN", "3")]).await;
    let busy = app.stub.mint(&TokenSpec::user("busy2@vezha.test"));
    let calm = app.stub.mint(&TokenSpec::user("calm2@vezha.test"));
    for _ in 0..3 {
        app.fetch(delete_cluster(&busy)).await;
    }
    assert_eq!(
        app.fetch(delete_cluster(&busy)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // another user, same address, same app
    let r = app.fetch(delete_cluster(&calm)).await;
    assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    // reads are never counted, even for the user who is out of allowance
    for n in 0..20 {
        let r = app
            .fetch(TestRequest::new("GET", "/api/auth/me").bearer(&busy))
            .await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "GET {n}");
    }
}

/// A token that names somebody else but is not signed by the identity provider is a 401 and
/// charges nobody: it must not use up the victim's allowance.
#[tokio::test]
async fn a_forged_token_never_charges_the_user_it_names() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "4")]).await;
    let victim = Uuid::new_v4();
    let forged = app.stub.mint(
        &TokenSpec::user("victim@vezha.test")
            .sub(victim)
            .signed_by_rogue_key(),
    );
    for n in 0..30 {
        // (every forged request from an address of its own: since fix batch 2 a forged credential
        // IS charged, to the ADDRESS it came from; this test is about the USER buckets)
        let r = app
            .fetch(delete_cluster(&forged).client_ip(&next_client_ip()))
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "forged request {n}: {}",
            r.text()
        );
    }
    let genuine = app
        .stub
        .mint(&TokenSpec::user("victim@vezha.test").sub(victim));
    for n in 1..=4 {
        let r = app.fetch(delete_cluster(&genuine)).await;
        assert_ne!(
            r.status,
            StatusCode::TOO_MANY_REQUESTS,
            "the victim's request {n} was refused: the forged ones were counted"
        );
    }
    assert_eq!(
        app.fetch(delete_cluster(&genuine)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// An extractor refuses the body, so the handler never runs; the request is still charged (once),
/// or a malformed body would be a free request.
#[tokio::test]
async fn a_request_the_extractor_refuses_is_charged_once() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "2")]).await;
    let token = app.stub.mint(&TokenSpec::user("sloppy@vezha.test"));
    for n in 0..2 {
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .bearer(&token)
                    .json_body("{not json"),
            )
            .await;
        assert!(
            r.status.is_client_error() && r.status != StatusCode::TOO_MANY_REQUESTS,
            "malformed request {n}: {} {}",
            r.status,
            r.text()
        );
    }
    let well_formed = app.fetch(delete_cluster(&token)).await;
    assert_eq!(
        well_formed.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the two malformed requests were not charged: {}",
        well_formed.text()
    );
}

#[tokio::test]
async fn an_unauthenticated_caller_is_limited_per_address() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "4")]).await;
    let post = |ip: &str| {
        TestRequest::new("POST", "/api/clusters")
            .json_body(r#"{"name":"x"}"#)
            .client_ip(ip)
    };
    let ip = next_client_ip();
    for n in 1..=4 {
        let r = app.fetch(post(&ip)).await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "request {n}: {}",
            r.text()
        );
    }
    let fifth = app.fetch(post(&ip)).await;
    assert_eq!(fifth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&fifth), STATE_CHANGE_CODE);
    // another address is not affected
    let other = app.fetch(post(&next_client_ip())).await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
    // the login family is counted too (no exemption but health and metrics)
    let login = app
        .fetch(
            TestRequest::new("POST", "/api/auth/refresh")
                .json_body(r#"{"refreshToken":""}"#)
                .client_ip(&ip),
        )
        .await;
    assert_eq!(login.status, StatusCode::TOO_MANY_REQUESTS);
}

/// No address at all fails closed: the requests share the one `unknown` bucket.
#[tokio::test]
async fn a_request_with_no_address_shares_the_unknown_bucket() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "3")]).await;
    let post = || {
        TestRequest::new("POST", "/api/clusters")
            .json_body(r#"{"name":"x"}"#)
            .no_client_ip()
    };
    for n in 1..=3 {
        let r = app.fetch(post()).await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "request {n}: {}",
            r.text()
        );
    }
    assert_eq!(
        app.fetch(post()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// TRUSTED_PROXY_COUNT is 0 behind a proxy (the committed stack): the callers cannot be told
/// apart, the per-address bucket is not applied (one caller would lock everybody out), the
/// per-user bucket still is.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn behind_an_untrusted_proxy_the_address_bucket_is_skipped_and_the_user_bucket_is_not() {
    let app = app_with_db(&[
        ("STATE_CHANGE_RATE_PER_MIN", "3"),
        ("TRUSTED_PROXY_COUNT", "0"),
    ])
    .await;
    let proxy = next_client_ip();
    let anonymous = || {
        TestRequest::new("POST", "/api/clusters")
            .json_body(r#"{"name":"x"}"#)
            .header("x-forwarded-for", "203.0.113.9")
            .no_client_ip()
    };
    let _ = proxy;
    for n in 0..20 {
        let r = app.fetch(anonymous()).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "anonymous {n}");
    }
    let token = app.stub.mint(&TokenSpec::user("proxied@vezha.test"));
    let authed = || {
        delete_cluster(&token)
            .header("x-forwarded-for", "203.0.113.9")
            .no_client_ip()
    };
    for _ in 0..3 {
        assert_ne!(
            app.fetch(authed()).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        app.fetch(authed()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn zero_switches_the_state_change_limit_off() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "0")]).await;
    let token = app.stub.mint(&TokenSpec::user("free@vezha.test"));
    for n in 0..60 {
        let r = app.fetch(delete_cluster(&token)).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "request {n}");
        let r = app
            .fetch(
                TestRequest::new("POST", "/api/clusters")
                    .json_body(r#"{"name":"x"}"#)
                    .client_ip("10.250.250.250"),
            )
            .await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "anonymous {n}");
    }
}

/// The exemptions: health and everything outside `/api` (metrics, the SPA, the Swagger UI), and
/// every safe method. With an allowance of one, a hundred of each never meet the limit.
#[tokio::test]
async fn health_metrics_and_the_spa_are_exempt() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "1")]).await;
    let ip = next_client_ip();
    for n in 0..100 {
        for (method, path) in [
            ("GET", "/api/health"),
            ("POST", "/api/health"),
            ("POST", "/metrics"),
            ("POST", "/some/spa/route"),
        ] {
            let r = app
                .fetch(TestRequest::new(method, path).client_ip(&ip))
                .await;
            assert_ne!(
                r.status,
                StatusCode::TOO_MANY_REQUESTS,
                "{method} {path} #{n}: {}",
                r.text()
            );
        }
    }
    // ...while a state-changing route of the API under the same address is limited at once
    let post = || {
        TestRequest::new("POST", "/api/clusters")
            .json_body(r#"{"name":"x"}"#)
            .client_ip(&ip)
    };
    assert_eq!(app.fetch(post()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.fetch(post()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

// ---------------------------------------------------------------------------
// the agent download
// ---------------------------------------------------------------------------

fn download_dir() -> (std::path::PathBuf, &'static str) {
    let dir = std::env::temp_dir().join(format!("vezha-22-dl-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let name = crate::AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(name), b"agent-bytes").unwrap();
    (dir, name)
}

#[tokio::test]
async fn the_agent_download_is_limited_per_address() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "3")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let get = |ip: &str| TestRequest::new("GET", &format!("/api/downloads/{name}")).client_ip(ip);
    let ip = next_client_ip();
    for n in 1..=3 {
        let r = app.fetch(get(&ip)).await;
        assert_eq!(r.status, StatusCode::OK, "download {n}: {}", r.text());
    }
    let fourth = app.fetch(get(&ip)).await;
    assert_eq!(fourth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&fourth), DOWNLOAD_CODE);
    assert_retry_after(&fourth);
    // another address downloads
    assert_eq!(
        app.fetch(get(&next_client_ip())).await.status,
        StatusCode::OK
    );
    // the limit is only about this route: the health route of the same address is untouched
    let health = app
        .fetch(TestRequest::new("GET", "/api/health").client_ip(&ip))
        .await;
    assert_ne!(health.status, StatusCode::TOO_MANY_REQUESTS);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A refusal of the download route carries `Retry-After`: whole seconds until the window of the
/// refused bucket is over (1 to 60, a minute window).
fn assert_retry_after(response: &HttpResponse) {
    let wait: u64 = response
        .header("retry-after")
        .unwrap_or_else(|| panic!("no Retry-After on {}", response.text()))
        .parse()
        .expect("Retry-After is a whole number of seconds");
    assert!((1..=60).contains(&wait), "Retry-After {wait}");
}

/// Behind an untrusted proxy (`TRUSTED_PROXY_COUNT` unset: the committed stack) every caller looks
/// like ONE address. The per-address bucket would then be one bucket for the whole fleet, which
/// anyone keeps full and a fleet upgrade of more than 30 agents exhausts: it is NOT applied (VEZHA-22
/// fix batch 2, finding 2). Only the cap on the downloads in flight bounds the route, with its own
/// code and a `Retry-After`; a finished download frees its slot.
#[tokio::test]
async fn behind_an_untrusted_proxy_only_the_concurrency_cap_bounds_the_download() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "2")
        .config_value("AGENT_DOWNLOAD_MAX_CONCURRENT", "3")
        .config_value("TRUSTED_PROXY_COUNT", "0")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let get = |forwarded: &str| {
        TestRequest::new("GET", &format!("/api/downloads/{name}"))
            .header("x-forwarded-for", forwarded)
            .no_client_ip()
    };
    // three downloads open at once, more than the per-address 2: that bucket is not applied
    let mut open = Vec::new();
    for n in 1..=3 {
        let r = app.open(get(&format!("203.0.113.{n}"))).await;
        assert_eq!(r.status(), StatusCode::OK, "download {n}");
        open.push(r);
    }
    assert_eq!(app.state.abuse.download_slots().active(), 3);
    let fourth = app.fetch(get("203.0.113.4")).await;
    assert_eq!(
        fourth.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        fourth.text()
    );
    assert_eq!(code(&fourth), DOWNLOAD_CONCURRENCY_CODE);
    assert_retry_after(&fourth);
    // a download that ends frees its slot: the next caller is served
    drop(open.remove(0));
    assert_eq!(app.state.abuse.download_slots().active(), 2);
    assert_eq!(app.fetch(get("203.0.113.5")).await.status, StatusCode::OK);
    drop(open);
    assert_eq!(app.state.abuse.download_slots().active(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A fleet upgrade behind the committed stack: more agents than the per-address default of 30 all
/// download within one minute (the old shared bucket refused the 31st).
#[tokio::test]
async fn a_fleet_of_a_hundred_agents_behind_an_untrusted_proxy_all_download() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("TRUSTED_PROXY_COUNT", "0")
        .agent_binary_dir(&dir)
        .build()
        .await;
    for n in 0..100 {
        let r = app
            .fetch(
                TestRequest::new("GET", &format!("/api/downloads/{name}"))
                    .header("x-forwarded-for", &format!("198.51.100.{n}"))
                    .no_client_ip(),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "agent {n}: {}", r.text());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// With proxy information the bounds are two: a bucket per address and the cap on the downloads in
/// flight for everybody. One caller cannot hold more than its own allowance, a refusal by the
/// address bucket holds no slot, and with every slot taken every address is refused (with the cap's
/// own code), whatever it used itself.
#[tokio::test]
async fn the_concurrency_cap_bounds_all_addresses_together_when_the_callers_can_be_told_apart() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "2")
        .config_value("AGENT_DOWNLOAD_MAX_CONCURRENT", "4")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let get = |ip: &str| TestRequest::new("GET", &format!("/api/downloads/{name}")).client_ip(ip);
    let hog = next_client_ip();
    let mut open = Vec::new();
    for _ in 0..2 {
        let r = app.open(get(&hog)).await;
        assert_eq!(r.status(), StatusCode::OK);
        open.push(r);
    }
    // the hog is held at its own allowance, and the refusal took no slot
    let third = app.fetch(get(&hog)).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&third), DOWNLOAD_CODE);
    assert_retry_after(&third);
    assert_eq!(app.state.abuse.download_slots().active(), 2);
    // two other addresses take the rest of the slots...
    for _ in 0..2 {
        let r = app.open(get(&next_client_ip())).await;
        assert_eq!(r.status(), StatusCode::OK);
        open.push(r);
    }
    // ...and a fifth address, which has used nothing, meets the cap
    let late = app.fetch(get(&next_client_ip())).await;
    assert_eq!(
        late.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        late.text()
    );
    assert_eq!(code(&late), DOWNLOAD_CONCURRENCY_CODE);
    assert_retry_after(&late);
    assert_eq!(
        app.state.abuse.download_slots().active(),
        4,
        "the refusal took no slot"
    );
    drop(open);
    assert_eq!(app.state.abuse.download_slots().active(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// VEZHA-22 TL notes finding 1 (a cheap lock-out). A request whose name gets no file is a 404 that
/// costs NOTHING: not a slot, not the caller's address bucket. Before, every request to
/// `/api/downloads/*` was charged before the name was looked at, so one unauthenticated caller
/// sending garbage names kept the global ceiling full and every agent install was refused.
#[tokio::test]
async fn garbage_names_and_absent_files_charge_nothing_so_they_cannot_lock_the_fleet_out() {
    let (dir, name) = download_dir();
    // two deployments, both with limits a garbage flood would exhaust at once: the committed stack
    // (no proxy information: only the cap applies) and one where the callers can be told apart
    // (the address bucket applies too)
    for distinct in [false, true] {
        let label = if distinct {
            "addresses told apart"
        } else {
            "no proxy information"
        };
        let mut builder = TestApp::builder()
            .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "3")
            .config_value("AGENT_DOWNLOAD_MAX_CONCURRENT", "2")
            .agent_binary_dir(&dir);
        if !distinct {
            builder = builder.config_value("TRUSTED_PROXY_COUNT", "0");
        }
        let app = builder.build().await;
        let caller = next_client_ip();
        let get = |path: &str| {
            let request = TestRequest::new("GET", path);
            if distinct {
                request.client_ip(&caller)
            } else {
                request.header("x-forwarded-for", &caller).no_client_ip()
            }
        };
        // a known binary name whose file is absent in this directory
        let absent = crate::AGENT_BINARY_FILENAMES[1];
        assert_ne!(absent, name);
        for n in 0..200 {
            for path in [
                format!("/api/downloads/garbage-{n}"),
                format!("/api/downloads/..%2f..%2fetc%2fpasswd{n}"),
                format!("/api/downloads/{absent}"),
            ] {
                let r = app.fetch(get(&path)).await;
                assert_eq!(r.status, StatusCode::NOT_FOUND, "{label}: {path}");
            }
        }
        assert_eq!(
            app.state.abuse.download_slots().active(),
            0,
            "{label}: a 404 held a slot"
        );
        // the same caller still downloads: nothing was spent by the 600 requests
        let real = format!("/api/downloads/{name}");
        let mut open = Vec::new();
        for n in 0..2 {
            let r = app.open(get(&real)).await;
            assert_eq!(r.status(), StatusCode::OK, "{label}: download {n}");
            open.push(r);
        }
        assert_eq!(app.state.abuse.download_slots().active(), 2, "{label}");
        drop(open);
        if distinct {
            // the address bucket counted the real downloads only: a third is served (3 allowed),
            // the fourth is refused
            assert_eq!(app.fetch(get(&real)).await.status, StatusCode::OK);
            let fourth = app.fetch(get(&real)).await;
            assert_eq!(fourth.status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(code(&fourth), DOWNLOAD_CODE);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The permit of a download is released whichever way the download ends: the last chunk read (while
/// the body is still held), the body dropped half way, the response never polled, and a refusal by
/// the address bucket never held one. A leak would end in a server that refuses every download.
#[tokio::test]
async fn a_download_releases_its_slot_on_every_path() {
    use axum::body::Body;
    // a file of several 64 KiB chunks
    let dir = std::env::temp_dir().join(format!("vezha-22-dl-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let name = crate::AGENT_BINARY_FILENAMES[0];
    std::fs::write(dir.join(name), vec![7u8; 200_000]).unwrap();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_MAX_CONCURRENT", "1")
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "1000")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let slots = || app.state.abuse.download_slots().active();
    let get = || TestRequest::new("GET", &format!("/api/downloads/{name}"));

    // finished: the slot is free when the last chunk was read, before the body is dropped
    let response = app.open(get()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(slots(), 1);
    let mut stream = response.into_body().into_data_stream();
    let mut bytes = 0;
    while let Some(chunk) = stream.next().await {
        bytes += chunk.expect("a chunk").len();
    }
    assert_eq!(bytes, 200_000);
    assert_eq!(slots(), 0, "the body ended but the slot is still held");
    drop(stream);

    // the client leaves half way
    let response = app.open(get()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    assert!(stream.next().await.is_some());
    assert_eq!(slots(), 1);
    // the only slot is taken: the next caller is refused, and the refusal holds nothing
    assert_eq!(app.fetch(get()).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(slots(), 1);
    drop(stream);
    assert_eq!(slots(), 0, "a body dropped half way kept its slot");

    // the response is never polled
    let response = app.open(get()).await;
    assert_eq!(slots(), 1);
    drop(response);
    assert_eq!(slots(), 0, "a response never polled kept its slot");

    // many cycles leave nothing behind, and a body that is only taken into a buffer ends too
    for _ in 0..50 {
        let response = app.open(get()).await;
        let body: Body = response.into_body();
        let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        assert_eq!(bytes.len(), 200_000);
    }
    assert_eq!(slots(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The start-up warning: only when the per-address limit is on and the proxy count is unset.
#[test]
fn the_start_up_warning_says_the_per_address_download_limit_degenerates_without_a_proxy_count() {
    let on = AbuseSettings::default();
    let warning = download_startup_warning(&on, 0).expect("a warning");
    assert!(
        warning.contains("TRUSTED_PROXY_COUNT")
            && warning.contains("degenerates")
            && warning.contains("AGENT_DOWNLOAD_MAX_CONCURRENT"),
        "{warning}"
    );
    assert_eq!(download_startup_warning(&on, 1), None, "the count is set");
    let off = AbuseSettings {
        download_per_min: 0,
        ..on
    };
    assert_eq!(
        download_startup_warning(&off, 0),
        None,
        "no per-address limit, nothing degenerates"
    );
}

#[tokio::test]
async fn zero_switches_the_download_limit_off() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "0")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let ip = next_client_ip();
    for n in 0..40 {
        let r = app
            .fetch(TestRequest::new("GET", &format!("/api/downloads/{name}")).client_ip(&ip))
            .await;
        assert_eq!(r.status, StatusCode::OK, "download {n}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn zero_switches_the_concurrency_cap_off_too() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "0")
        .config_value("AGENT_DOWNLOAD_MAX_CONCURRENT", "0")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let ip = next_client_ip();
    // far more open at once than the default cap of 16; nothing is counted
    let mut open = Vec::new();
    for n in 0..60 {
        let r = app
            .open(TestRequest::new("GET", &format!("/api/downloads/{name}")).client_ip(&ip))
            .await;
        assert_eq!(r.status(), StatusCode::OK, "download {n}");
        open.push(r);
    }
    assert_eq!(app.state.abuse.download_slots().active(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// the windows: the wait, the work per insert, the order of eviction (VEZHA-22 fix batch 2, finding 5)
// ---------------------------------------------------------------------------

#[test]
fn a_refusal_says_how_long_the_window_has_left() {
    let windows = KeyedWindows::new(Duration::from_secs(60), 100);
    let start = Instant::now();
    assert_eq!(windows.admit_or_wait("a", 1, start), Ok(()));
    assert_eq!(
        windows.admit_or_wait("a", 1, start + Duration::from_secs(20)),
        Err(Duration::from_secs(40))
    );
    assert_eq!(
        windows.admit_or_wait("a", 1, start + Duration::from_millis(59_500)),
        Err(Duration::from_millis(500))
    );
    // a refusal counted nothing and did not move the window
    assert_eq!(
        windows.admit_or_wait("a", 1, start + Duration::from_secs(60)),
        Ok(())
    );
    // a zero allowance waits a whole window
    assert_eq!(
        windows.admit_or_wait("z", 0, start),
        Err(Duration::from_secs(60))
    );
}

/// The eviction at the cap takes the oldest window first and costs one queue step per insert, not a
/// scan of the table: 5 000 new keys into a full table of 1 000 touch 5 000 entries (a table scan
/// would touch 5 million), the table never grows past its cap, and the keys that stay are the newest.
#[test]
fn eviction_at_the_cap_is_oldest_first_and_costs_one_step_per_insert() {
    let cap = 1_000;
    let windows = KeyedWindows::new(Duration::from_secs(60), cap);
    let start = Instant::now();
    for n in 0..cap {
        assert!(windows.admit(&format!("k{n}"), 1, start + Duration::from_millis(n as u64)));
    }
    assert_eq!(windows.keys(), cap);
    let before = windows.steps();
    for n in cap..cap + 5_000 {
        assert!(windows.admit(&format!("k{n}"), 1, start + Duration::from_millis(n as u64)));
        assert!(windows.keys() <= cap, "{} keys", windows.keys());
    }
    assert_eq!(
        windows.steps() - before,
        5_000,
        "one queue entry examined per insert"
    );
    let held = windows.held_keys();
    assert_eq!(held.len(), cap);
    assert_eq!(held.first().map(String::as_str), Some("k5000"));
    assert_eq!(held.last().map(String::as_str), Some("k5999"));
    // an evicted key starts a new window (its count is gone); a held one keeps its count
    assert!(windows.admit("k0", 1, start + Duration::from_secs(6)));
    assert!(!windows.admit("k5999", 1, start + Duration::from_secs(6)));
}

/// VEZHA-22 TL notes finding 7: what a rotating-key flood evicts at the cap is DETERMINED, not
/// arbitrary: the oldest windows, in the order they opened (the ones closest to expiring anyway),
/// one per new key. A flood of N new keys into a full table removes exactly the N oldest and
/// nothing newer; recent activity of a key does not move its window (a fixed window), so a hot key
/// that opened early goes first. The residual (documented in the module comment): an attacker with
/// as many distinct keys as the table holds (a /48 of /64s, a botnet) can still wipe the windows of
/// others within one minute, which resets their counts; it needs 10 000 keys per minute, which is
/// already 10 000 times the allowance of each.
#[test]
fn a_rotating_key_flood_evicts_exactly_the_oldest_windows_in_the_order_they_opened() {
    let cap = 100;
    let windows = KeyedWindows::new(Duration::from_secs(60), cap);
    let start = Instant::now();
    for n in 0..cap {
        assert!(windows.admit(
            &format!("old{n}"),
            1,
            start + Duration::from_millis(n as u64)
        ));
    }
    // the oldest key is hot: it is refused over and over (that does not move its window)
    for _ in 0..5 {
        assert!(!windows.admit("old0", 1, start + Duration::from_secs(5)));
    }
    // a flood of 30 rotating keys
    for n in 0..30 {
        assert!(windows.admit(
            &format!("flood{n}"),
            1,
            start + Duration::from_secs(10) + Duration::from_millis(n as u64)
        ));
    }
    let held = windows.held_keys();
    assert_eq!(held.len(), cap);
    // exactly old0..old29 are gone, old30..old99 and the 30 flood keys are held, in opening order
    let expected: Vec<String> = (30..cap)
        .map(|n| format!("old{n}"))
        .chain((0..30).map(|n| format!("flood{n}")))
        .collect();
    assert_eq!(held, expected);
    // the hot key lost its window (its count is gone); a key that was not evicted keeps its count
    assert!(windows.admit("old0", 1, start + Duration::from_secs(11)));
    assert!(!windows.admit("old99", 1, start + Duration::from_secs(11)));
}

/// Expired windows leave without cap pressure and every queue entry is examined once in its life:
/// the work is the number of inserts, however the keys are reused. A key that returns every minute
/// does not grow the queue.
#[test]
fn the_queue_does_not_grow_with_reused_keys_and_every_entry_is_examined_once() {
    let windows = KeyedWindows::new(Duration::from_secs(60), 10_000);
    let start = Instant::now();
    for minute in 0..1_000u64 {
        let now = start + Duration::from_secs(61 * minute);
        assert!(windows.admit("only", 1, now), "minute {minute}");
        assert_eq!(windows.keys(), 1);
        assert!(windows.queued() <= 2, "{} queued", windows.queued());
    }
    // 500 keys, then a long quiet time: one insert drops them all, once
    let windows = KeyedWindows::new(Duration::from_secs(60), 10_000);
    for n in 0..500 {
        assert!(windows.admit(&format!("k{n}"), 1, start));
    }
    assert_eq!(windows.keys(), 500);
    assert!(windows.admit("late", 1, start + Duration::from_secs(600)));
    assert_eq!(windows.keys(), 1, "the expired windows were dropped");
    assert_eq!(windows.queued(), 1);
    assert_eq!(
        windows.steps(),
        500,
        "each of the 500 entries was examined once"
    );
}

// ---------------------------------------------------------------------------
// the dashboard counter
// ---------------------------------------------------------------------------

/// Decision (VEZHA-22 fix batch 2, finding 4): the dashboard has its own counter with the same
/// cap. A user at the cap of the other streams can still open a dashboard and the other way round;
/// each counter refuses at the cap with the 429 of the stream limit and frees its slot on release.
#[test]
fn the_dashboard_has_its_own_counter_with_the_same_cap() {
    let limits = limits(2);
    let user = Uuid::new_v4();
    let first = limits.acquire_stream(user).expect("stream 1");
    let _second = limits.acquire_stream(user).expect("stream 2");
    assert!(
        limits.acquire_stream(user).is_err(),
        "the streams are at their cap"
    );
    // the dashboard is not refused by the streams...
    let d1 = limits.acquire_dashboard(user).expect("dashboard 1");
    let _d2 = limits.acquire_dashboard(user).expect("dashboard 2");
    assert_eq!(limits.dashboard_counts().held_by(user), 2);
    assert_eq!(limits.stream_counts().held_by(user), 2);
    // ...and has the same cap of its own
    let refused = limits
        .acquire_dashboard(user)
        .err()
        .expect("the dashboard cap");
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(format!("0x{:08X}", refused.code), STREAM_CODE);
    // a release frees a slot of ITS counter only
    drop(d1);
    assert_eq!(limits.dashboard_counts().held_by(user), 1);
    assert_eq!(limits.stream_counts().held_by(user), 2);
    assert!(limits.acquire_stream(user).is_err());
    let _d3 = limits
        .acquire_dashboard(user)
        .expect("the freed dashboard slot");
    drop(first);
    assert!(limits.acquire_stream(user).is_ok());
}

#[test]
fn a_cap_of_zero_counts_no_dashboard_either() {
    let limits = limits(0);
    let user = Uuid::new_v4();
    let permits: Vec<_> = (0..100)
        .map(|_| limits.acquire_dashboard(user).expect("no cap"))
        .collect();
    assert_eq!(limits.dashboard_counts().users_holding(), 0);
    drop(permits);
}

// ---------------------------------------------------------------------------
// credentials nobody vouched for are charged to the ADDRESS (VEZHA-22 fix batch 2, finding 1)
// ---------------------------------------------------------------------------

fn forged_token(app: &TestApp) -> String {
    app.stub.mint(
        &TokenSpec::user("nobody@vezha.test")
            .sub(Uuid::new_v4())
            .signed_by_rogue_key(),
    )
}

/// A bogus `Authorization: Bearer` flood used to skip the address bucket (a credential was
/// present) and cost one identity-provider userinfo call per request. Now it is charged to the
/// address until the bucket is full, and the request that meets the full bucket is refused
/// BEFORE the identity provider is asked.
#[tokio::test]
async fn a_bogus_bearer_flood_is_limited_per_address_and_stops_costing_userinfo_calls() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "4")]).await;
    let forged = forged_token(&app);
    let ip = next_client_ip();
    for n in 1..=4 {
        let r = app.fetch(delete_cluster(&forged).client_ip(&ip)).await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "bogus {n}: {}",
            r.text()
        );
    }
    let asked = app.stub.userinfo_hits();
    for n in 5..=9 {
        let r = app.fetch(delete_cluster(&forged).client_ip(&ip)).await;
        assert_eq!(
            r.status,
            StatusCode::TOO_MANY_REQUESTS,
            "bogus {n}: {}",
            r.text()
        );
        assert_eq!(code(&r), STATE_CHANGE_CODE);
    }
    assert_eq!(
        app.stub.userinfo_hits(),
        asked,
        "a refused request must not cost a userinfo call"
    );
    // another address is not affected
    let other = app
        .fetch(delete_cluster(&forged).client_ip(&next_client_ip()))
        .await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
}

/// The same with the `auth_token` cookie (with a matching CSRF pair so that the guard lets it in).
#[tokio::test]
async fn a_bogus_auth_cookie_flood_is_limited_per_address() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "3")]).await;
    let ip = next_client_ip();
    let request = || {
        TestRequest::new("DELETE", &format!("/api/clusters/{}", Uuid::new_v4()))
            .cookie("auth_token", "not-a-token")
            .csrf("pair")
            .client_ip(&ip)
    };
    for n in 1..=3 {
        let r = app.fetch(request()).await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "bogus {n}: {}",
            r.text()
        );
    }
    let fourth = app.fetch(request()).await;
    assert_eq!(
        fourth.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        fourth.text()
    );
    assert_eq!(code(&fourth), STATE_CHANGE_CODE);
}

/// A user the identity provider vouched for is charged to the USER, never to the address: far more
/// requests than the address allowance from one address (the user's own limit is higher) leave the
/// address bucket empty, and a second user at the same address is not touched.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_valid_user_is_not_charged_by_address() {
    let app = app_with_db(&[("STATE_CHANGE_RATE_PER_MIN", "5")]).await;
    let ip = next_client_ip();
    let first = app.stub.mint(&TokenSpec::user("first@vezha.test"));
    let second = app.stub.mint(&TokenSpec::user("second@vezha.test"));
    for who in [&first, &second] {
        for n in 1..=5 {
            let r = app.fetch(delete_cluster(who).client_ip(&ip)).await;
            assert_ne!(
                r.status,
                StatusCode::TOO_MANY_REQUESTS,
                "request {n}: {}",
                r.text()
            );
        }
    }
    // ten valid requests from one address: the address bucket holds nothing
    assert_eq!(
        app.state.abuse.address_windows().keys(),
        0,
        "a vouched-for request must not be charged to the address"
    );
    // each user is out of allowance now (their own bucket), the address is not
    assert_eq!(
        app.fetch(delete_cluster(&first).client_ip(&ip))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // and bogus credentials from that address still get their five
    let forged = forged_token(&app);
    for n in 1..=5 {
        let r = app.fetch(delete_cluster(&forged).client_ip(&ip)).await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "bogus {n}: {}",
            r.text()
        );
    }
}

/// Valid and bogus requests of one address: only what nobody vouched for fills the address
/// bucket. The residual is pinned too: once it is full, a valid user behind the same address is
/// refused until the window is over (a request with a credential cannot be told apart before the
/// identity provider is asked, and asking is what the bucket protects).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn only_what_nobody_vouched_for_fills_the_address_bucket_and_a_full_bucket_refuses_that_address()
 {
    let app = app_with_db(&[("STATE_CHANGE_RATE_PER_MIN", "4")]).await;
    let ip = next_client_ip();
    let token = app.stub.mint(&TokenSpec::user("mixed@vezha.test"));
    let forged = forged_token(&app);
    for _ in 0..3 {
        assert_eq!(
            app.fetch(delete_cluster(&forged).client_ip(&ip))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    // four valid requests in between: not counted by the address
    for n in 1..=4 {
        let r = app.fetch(delete_cluster(&token).client_ip(&ip)).await;
        assert_ne!(
            r.status,
            StatusCode::TOO_MANY_REQUESTS,
            "valid {n}: {}",
            r.text()
        );
    }
    // the fourth bogus one is still inside the allowance, the fifth meets the full bucket
    assert_eq!(
        app.fetch(delete_cluster(&forged).client_ip(&ip))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let refused = app.fetch(delete_cluster(&forged).client_ip(&ip)).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    // residual: a valid user of the same address is refused by the full bucket too (a user who has
    // not used their own allowance: another one)
    let neighbour = app.stub.mint(&TokenSpec::user("neighbour@vezha.test"));
    let r = app.fetch(delete_cluster(&neighbour).client_ip(&ip)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    // from another address the neighbour is served
    let r = app
        .fetch(delete_cluster(&neighbour).client_ip(&next_client_ip()))
        .await;
    assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
}

/// The committed stack leaves `TRUSTED_PROXY_COUNT` unset: the callers cannot be told apart, so
/// the address bucket is not applied to credentials either (one flooding caller would lock every
/// browser out). Pinned: this is why the owner must set the count for finding 1 to be in force.
#[tokio::test]
async fn behind_an_untrusted_proxy_a_bogus_bearer_is_not_charged_by_address() {
    let app = app_with(&[
        ("STATE_CHANGE_RATE_PER_MIN", "3"),
        ("TRUSTED_PROXY_COUNT", "0"),
    ])
    .await;
    let forged = forged_token(&app);
    for n in 0..20 {
        let r = app
            .fetch(
                delete_cluster(&forged)
                    .header("x-forwarded-for", "203.0.113.9")
                    .no_client_ip(),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "bogus {n}: {}",
            r.text()
        );
    }
}

/// M14: an IPv6 caller is its /64. Two addresses of one /64 share one address bucket; another /64
/// has its own. (An IPv6 client normally holds a whole /64: a new address per request would
/// otherwise never meet its own bucket.)
#[tokio::test]
async fn two_addresses_of_one_ipv6_slash_64_share_a_bucket_and_another_slash_64_does_not() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "2")]).await;
    let post = |ip: &str| {
        TestRequest::new("POST", "/api/clusters")
            .json_body(r#"{"name":"x"}"#)
            .client_ip(ip)
    };
    assert_eq!(
        app.fetch(post("2001:db8:aaaa:1::1")).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.fetch(post("2001:db8:aaaa:1:ffff:ffff:ffff:ffff"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // a third address of the same /64 meets the shared bucket
    let third = app.fetch(post("2001:db8:aaaa:1:1234::7")).await;
    assert_eq!(
        third.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        third.text()
    );
    assert_eq!(code(&third), STATE_CHANGE_CODE);
    // the neighbouring /64 and an IPv4 address are other buckets
    assert_eq!(
        app.fetch(post("2001:db8:aaaa:2::1")).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.fetch(post(&next_client_ip())).await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ---------------------------------------------------------------------------
// the end of a session at its maximum age (VEZHA-22 fix batch 2, finding 3)
// ---------------------------------------------------------------------------

#[test]
fn the_close_frame_of_the_maximum_age_is_1008_with_a_fixed_reason() {
    assert_eq!(MAX_AGE_CLOSE_CODE, 1008);
    assert_eq!(MAX_AGE_CLOSE_REASON, "max session age");
}

#[test]
fn the_close_row_names_the_maximum_age_and_only_it() {
    let base = || serde_json::json!({"user_email": "a@b.test"});
    assert_eq!(
        with_end_reason(base(), SessionEnd::MaxAge),
        serde_json::json!({"user_email": "a@b.test", "ended_by": "max_age"})
    );
    assert_eq!(with_end_reason(base(), SessionEnd::Withdrawn), base());
    assert_eq!(with_end_reason(base(), SessionEnd::SessionOver), base());
}

/// The real relay (`run_tunnel_session` on a borrowed socket), the real watchdog and the real
/// close of the handlers' pattern, behind a real WebSocket: a VNC session that reaches
/// `WS_MAX_SESSION_SECS` is closed with 1008 / "max session age" (not dropped without a frame), and
/// the watchdog says `MaxAge`. A browser that leaves first is `SessionOver` and gets no age frame.
#[tokio::test]
async fn a_tunnel_that_reaches_its_maximum_age_is_closed_with_a_frame_and_a_reason() {
    use crate::socket_harness::{STEP, SocketServer, WsEvent, WsOutcome, within, ws_connect};
    use axum::extract::{State, ws::WebSocketUpgrade};
    use axum::routing::get;

    #[derive(Clone)]
    struct Rig {
        state: std::sync::Arc<crate::AppState>,
        server: Uuid,
        user: Uuid,
        ended: tokio::sync::mpsc::UnboundedSender<SessionEnd>,
    }
    async fn vnc(State(rig): State<Rig>, ws: WebSocketUpgrade) -> axum::response::Response {
        ws.on_upgrade(move |mut socket| async move {
            let recheck = crate::SessionRecheck::RemoteControl {
                server_id: rig.server,
                auth: crate::AuthContext {
                    user_id: rig.user,
                    is_admin: false,
                },
            };
            // exactly the pattern of `ws_vnc`
            let ended = crate::run_ws_with_session_watchdog(
                rig.state.clone(),
                rig.user,
                recheck,
                crate::run_tunnel_session(
                    rig.state.agent_hub.clone(),
                    None,
                    rig.server,
                    &mut socket,
                    3,
                    4,
                    "vnc",
                ),
            )
            .await;
            if ended == SessionEnd::MaxAge {
                tell_browser_max_age(&mut socket).await;
            }
            let _ = rig.ended.send(ended);
        })
    }

    for (age, browser_leaves_first) in [("1", false), ("0", true)] {
        let app = app_with(&[("WS_MAX_SESSION_SECS", age)]).await;
        let (server, user) = (Uuid::new_v4(), Uuid::new_v4());
        // an agent of this node: the relay keeps the session open until something ends it
        let (agent_tx, _agent_rx) = tokio::sync::mpsc::channel(256);
        let _registration = app.state.agent_hub.register(server, agent_tx).await;
        let (ended_tx, mut ended_rx) = tokio::sync::mpsc::unbounded_channel();
        let http =
            SocketServer::start(axum::Router::new().route("/vnc", get(vnc)).with_state(Rig {
                state: app.state.clone(),
                server,
                user,
                ended: ended_tx,
            }))
            .await;
        let WsOutcome::Open(mut ws, _) = ws_connect(http.addr(), "/vnc", &[]).await else {
            panic!("the handshake was refused");
        };
        if browser_leaves_first {
            // WS_MAX_SESSION_SECS=0: no age; the browser's own close ends the session
            ws.send_close(1000, "bye").await;
            let end = within("the end of the session", STEP, ended_rx.recv())
                .await
                .expect("a verdict");
            assert_eq!(end, SessionEnd::SessionOver);
            continue;
        }
        let end = ws
            .expect_end(
                "the close of a session at its maximum age",
                Duration::from_secs(60),
            )
            .await;
        assert_eq!(
            end,
            WsEvent::Close(Some((1008, "max session age".to_string()))),
            "the browser must be told why"
        );
        let verdict = within("the verdict", STEP, ended_rx.recv())
            .await
            .expect("a verdict");
        assert_eq!(verdict, SessionEnd::MaxAge);
    }
}
