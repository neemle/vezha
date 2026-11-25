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
fn the_defaults_are_240_32_30_and_eight_hours() {
    let defaults = settings_from(&[]).unwrap();
    assert_eq!(defaults, AbuseSettings::default());
    assert_eq!(defaults.state_change_per_min, 240);
    assert_eq!(defaults.stream_max_per_user, 32);
    assert_eq!(defaults.download_per_min, 30);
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
        ("WS_MAX_SESSION_SECS", "0"),
    ])
    .unwrap();
    assert_eq!(off.state_change_per_min, 0);
    assert_eq!(off.stream_max_per_user, 0);
    assert_eq!(off.download_per_min, 0);
    assert_eq!(off.ws_max_session, None);
    let set = settings_from(&[
        ("STATE_CHANGE_RATE_PER_MIN", " 17 "),
        ("STREAM_MAX_PER_USER", "3"),
        ("AGENT_DOWNLOAD_RATE_PER_MIN", "5"),
        ("WS_MAX_SESSION_SECS", "90"),
    ])
    .unwrap();
    assert_eq!(set.state_change_per_min, 17);
    assert_eq!(set.stream_max_per_user, 3);
    assert_eq!(set.download_per_min, 5);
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
async fn another_user_and_the_safe_methods_are_not_counted() {
    let app = app_with(&[("STATE_CHANGE_RATE_PER_MIN", "3")]).await;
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
        let r = app.fetch(delete_cluster(&forged)).await;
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
async fn behind_an_untrusted_proxy_the_address_bucket_is_skipped_and_the_user_bucket_is_not() {
    let app = app_with(&[
        ("STATE_CHANGE_RATE_PER_MIN", "3"),
        ("TRUSTED_PROXY_COUNT", "0"),
    ])
    .await;
    let proxy = format!("{}", next_client_ip());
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

/// The download is the one place that fails CLOSED when the callers cannot be told apart: behind
/// an untrusted proxy everybody shares ONE bucket (a bandwidth lever must not be limitless).
#[tokio::test]
async fn behind_an_untrusted_proxy_the_download_shares_one_bucket() {
    let (dir, name) = download_dir();
    let app = TestApp::builder()
        .config_value("AGENT_DOWNLOAD_RATE_PER_MIN", "2")
        .config_value("TRUSTED_PROXY_COUNT", "0")
        .agent_binary_dir(&dir)
        .build()
        .await;
    let get = |forwarded: &str| {
        TestRequest::new("GET", &format!("/api/downloads/{name}"))
            .header("x-forwarded-for", forwarded)
            .no_client_ip()
    };
    assert_eq!(app.fetch(get("203.0.113.1")).await.status, StatusCode::OK);
    assert_eq!(app.fetch(get("203.0.113.2")).await.status, StatusCode::OK);
    let third = app.fetch(get("203.0.113.3")).await;
    assert_eq!(
        third.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        third.text()
    );
    let _ = std::fs::remove_dir_all(&dir);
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
