//! The client and the fourteen channels over the wire (VEZHA-208 S7a), against the loopback stub of `stub.rs`: delivery, the status table,
//! redirects, timeouts, oversize answers, the address rules on names (a scripted resolver stands in for DNS: rebinding, mixed answers),
//! no secret in errors or logs, and the contract suites of the port for every channel.

use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Url;
use vezha_application::testing::{
    ManualClock, port_contract_notification_channel, port_contract_notification_channel_delivery,
    port_contract_notification_channel_failure, sample_message,
};
use vezha_application::{
    ChannelConfig, ChannelError, ChannelErrorKind, NotificationChannel, SendLimits, Severity,
};

use crate::channels::{Endpoints, all_channels_at};
use crate::client::{Body, HttpClient, HttpRequest, HttpResponse, Method};
use crate::resolver::HostResolver;
use crate::ssrf::{Cidr, HttpPolicy};
use crate::stub::{Recorded, Reply, Stub};

pub(crate) const KEY32: &str = "0123456789abcdef0123456789abcdef";

pub(crate) fn limits() -> SendLimits {
    SendLimits {
        connect_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_secs(5),
    }
}

pub(crate) fn quick(total_ms: u64) -> SendLimits {
    SendLimits {
        connect_timeout: Duration::from_millis(500),
        total_timeout: Duration::from_millis(total_ms),
    }
}

pub(crate) fn post(url: Url) -> HttpRequest {
    HttpRequest {
        method: Method::Post,
        url,
        headers: vec![("X-Test", "1".to_string())],
        basic_auth: None,
        body: Body::Json(br#"{"a":1}"#.to_vec()),
    }
}

fn local() -> HttpClient {
    HttpClient::new(HttpPolicy::local_test())
}

pub(crate) async fn kind_of(client: &HttpClient, url: Url, limits: SendLimits) -> ChannelErrorKind {
    client
        .exchange(post(url), limits)
        .await
        .expect_err("an error")
        .kind
}

/// A resolver that answers from a script and remembers what it was asked.
pub(crate) struct Scripted {
    answers: Mutex<VecDeque<io::Result<Vec<IpAddr>>>>,
    fallback: Vec<IpAddr>,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    pub(crate) fn always(ips: &[&str]) -> Arc<Scripted> {
        Arc::new(Scripted {
            answers: Mutex::new(VecDeque::new()),
            fallback: ips.iter().map(|i| i.parse().expect("an address")).collect(),
            asked: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn then(answers: Vec<io::Result<Vec<IpAddr>>>) -> Arc<Scripted> {
        Arc::new(Scripted {
            answers: Mutex::new(answers.into()),
            fallback: Vec::new(),
            asked: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl HostResolver for Scripted {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(host.to_string());
        match self
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
        {
            Some(answer) => answer,
            None => Ok(self.fallback.clone()),
        }
    }
}

/// The signature a receiver computes: `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<body>` (written here from the documented recipe
/// of `channels/webhook.rs`, not by calling it).
fn hmac_hex(key: &str, timestamp: i64, body: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).expect("a key");
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

// ---- delivery ----

#[tokio::test]
async fn a_post_arrives_with_its_headers_and_body_and_the_answer_comes_back() {
    let stub = Stub::always(Reply::with_body(200, "ok")).await;
    let response = local()
        .exchange(post(stub.url("/hook?x=1")), limits())
        .await
        .expect("delivered");
    assert_eq!(
        (response.status, response.body.as_slice()),
        (200, b"ok".as_slice())
    );
    let seen = stub.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("POST", "/hook?x=1")
    );
    assert_eq!(seen[0].header("content-type"), Some("application/json"));
    assert_eq!(seen[0].header("x-test"), Some("1"));
    assert_eq!(seen[0].header("user-agent"), Some("vezha-notify/1"));
    assert_eq!(seen[0].text(), r#"{"a":1}"#);
}

#[tokio::test]
async fn a_put_and_a_form_and_basic_authentication_are_sent_as_asked() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let mut put = post(stub.url("/put"));
    put.method = Method::Put;
    local().exchange(put, limits()).await.expect("put");
    let form = HttpRequest {
        method: Method::Post,
        url: stub.url("/form"),
        headers: Vec::new(),
        basic_auth: Some(("user".to_string(), "pass".to_string())),
        body: Body::Form(vec![
            ("To".to_string(), "+123".to_string()),
            ("Body".to_string(), "a b&c".to_string()),
        ]),
    };
    local().exchange(form, limits()).await.expect("form");
    let seen = stub.requests();
    assert_eq!(seen[0].method, "PUT");
    assert_eq!(
        seen[1].header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(seen[1].text(), "To=%2B123&Body=a+b%26c");
    assert_eq!(seen[1].header("authorization"), Some("Basic dXNlcjpwYXNz"));
}

#[tokio::test]
async fn a_header_value_that_cannot_be_sent_is_an_invalid_config_and_nothing_is_sent() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let mut request = post(stub.url("/x"));
    request.headers = vec![("Authorization", "Bearer a\r\nX-Injected: yes".to_string())];
    let error = local()
        .exchange(request, limits())
        .await
        .expect_err("refused");
    assert_eq!(error.kind, ChannelErrorKind::InvalidConfig);
    assert_eq!(stub.connections(), 0, "the exchange never started");
}

#[tokio::test]
async fn a_request_over_the_cap_is_refused_before_it_is_sent() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let mut request = post(stub.url("/x"));
    request.body = Body::Json(vec![b'x'; 300 * 1024]);
    let error = local()
        .exchange(request, limits())
        .await
        .expect_err("too large");
    assert_eq!(error.kind, ChannelErrorKind::Rejected);
    assert_eq!(stub.connections(), 0);
}

// ---- the status table ----

#[tokio::test]
async fn the_status_of_an_answer_decides_what_the_caller_does() {
    let stub = Stub::scripted(|req, _| {
        let code: u16 = req.target.trim_start_matches("/s/").parse().unwrap_or(500);
        match code {
            429 => Reply::with_header(429, "Retry-After", "7"),
            301 | 302 | 303 | 307 | 308 => {
                Reply::with_header(code, "Location", "http://127.0.0.1:9/elsewhere")
            }
            _ => Reply::status(code),
        }
    })
    .await;
    let client = local();
    let cases: &[(u16, Option<(ChannelErrorKind, bool)>)] = &[
        (200, None),
        (201, None),
        (202, None),
        (204, None),
        (301, Some((ChannelErrorKind::Redirected, false))),
        (302, Some((ChannelErrorKind::Redirected, false))),
        (303, Some((ChannelErrorKind::Redirected, false))),
        (307, Some((ChannelErrorKind::Redirected, false))),
        (308, Some((ChannelErrorKind::Redirected, false))),
        (400, Some((ChannelErrorKind::Rejected, false))),
        (401, Some((ChannelErrorKind::Unauthorized, false))),
        (403, Some((ChannelErrorKind::Unauthorized, false))),
        (404, Some((ChannelErrorKind::Rejected, false))),
        (410, Some((ChannelErrorKind::Rejected, false))),
        (422, Some((ChannelErrorKind::Rejected, false))),
        (408, Some((ChannelErrorKind::Unavailable, true))),
        (
            429,
            Some((
                ChannelErrorKind::RateLimited {
                    retry_after: Some(Duration::from_secs(7)),
                },
                true,
            )),
        ),
        (500, Some((ChannelErrorKind::Unavailable, true))),
        (502, Some((ChannelErrorKind::Unavailable, true))),
        (503, Some((ChannelErrorKind::Unavailable, true))),
        (504, Some((ChannelErrorKind::Unavailable, true))),
    ];
    for (code, expected) in cases {
        let response = client
            .exchange(post(stub.url(&format!("/s/{code}"))), limits())
            .await
            .expect("an answer");
        assert_eq!(response.status, *code);
        match (crate::classify::failure_of(&response), expected) {
            (None, None) => {}
            (Some(error), Some((kind, retryable))) => {
                assert_eq!(error.kind, *kind, "{code}");
                assert_eq!(error.kind.is_retryable(), *retryable, "{code}");
                assert!(
                    error.detail.starts_with(&format!("http {code}")),
                    "{}",
                    error.detail
                );
            }
            (got, want) => panic!("{code}: got {got:?}, wanted {want:?}"),
        }
    }
}

#[tokio::test]
async fn retry_after_is_read_as_seconds_capped_and_absent_means_no_advice() {
    for (header, expected) in [
        (Some("7"), Some(Duration::from_secs(7))),
        (Some(" 30 "), Some(Duration::from_secs(30))),
        (Some("0"), Some(Duration::ZERO)),
        (Some("999999"), Some(Duration::from_secs(3600))),
        (Some("Wed, 21 Oct 2026 07:28:00 GMT"), None),
        (Some("-5"), None),
        (Some("soon"), None),
        (None, None),
    ] {
        let stub = Stub::always(match header {
            Some(v) => Reply::with_header(429, "Retry-After", v),
            None => Reply::status(429),
        })
        .await;
        let response = local()
            .exchange(post(stub.url("/x")), limits())
            .await
            .expect("an answer");
        assert_eq!(response.retry_after, expected, "{header:?}");
    }
}

#[tokio::test]
async fn only_a_bare_lowercase_error_word_of_the_reply_reaches_the_detail() {
    let cases = [
        ("invalid_payload", "http 400 (invalid_payload)"),
        ("no_text", "http 400 (no_text)"),
        ("  invalid_token\n", "http 400 (invalid_token)"),
        ("Invalid payload with SECRETTEXT", "http 400"),
        ("<html>SECRETTEXT</html>", "http 400"),
        ("SECRETTEXT", "http 400"),
        ("secret_text_that_is_much_too_long_to_be_a_word", "http 400"),
        ("{\"error\":\"SECRETTEXT\"}", "http 400"),
        ("", "http 400"),
    ];
    for (body, detail) in cases {
        let stub = Stub::always(Reply::with_body(400, body)).await;
        let response = local()
            .exchange(post(stub.url("/x")), limits())
            .await
            .expect("an answer");
        let error = crate::classify::failure_of(&response).expect("a failure");
        assert_eq!(error.detail, detail, "{body:?}");
        assert!(!error.to_string().contains("SECRETTEXT"));
    }
}

// ---- redirects are never followed ----

#[tokio::test]
async fn a_redirect_is_not_followed_to_the_stub_next_door_or_anywhere() {
    let target = Stub::always(Reply::ok("reached")).await;
    let to = target.url_text("/secret");
    for code in [301, 302, 303, 307, 308] {
        let first = Stub::always(Reply::with_header(code, "Location", &to)).await;
        let response = local()
            .exchange(post(first.url("/x")), limits())
            .await
            .expect("the redirect answer itself");
        assert_eq!(response.status, code);
        assert!(
            response.body.is_empty(),
            "the body of a redirect is not read"
        );
        let error = crate::classify::failure_of(&response).expect("a failure");
        assert_eq!(error.kind, ChannelErrorKind::Redirected, "{code}");
        assert_eq!(
            first.requests().len(),
            1,
            "{code}: one request, not a second one to the same host either"
        );
    }
    assert_eq!(
        target.connections(),
        0,
        "no redirect target was ever connected to"
    );
    assert!(target.requests().is_empty());
}

#[tokio::test]
async fn a_redirect_to_a_private_or_metadata_address_is_just_as_dead() {
    for to in [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://10.0.0.1/admin",
        "http://[::1]:9/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_FLUSHALL",
    ] {
        let first = Stub::always(Reply::with_header(302, "Location", to)).await;
        let error = local()
            .exchange(post(first.url("/x")), limits())
            .await
            .expect("answer");
        assert_eq!(
            crate::classify::failure_of(&error).map(|e| e.kind),
            Some(ChannelErrorKind::Redirected),
            "{to}"
        );
        assert_eq!(first.requests().len(), 1);
    }
}

// ---- timeouts, hang-ups, refusals ----

#[tokio::test]
async fn a_destination_that_never_answers_ends_with_the_total_timeout() {
    let stub = Stub::always(Reply::Hang).await;
    let started = tokio::time::Instant::now();
    assert_eq!(
        kind_of(&local(), stub.url("/x"), quick(300)).await,
        ChannelErrorKind::Timeout
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(ChannelErrorKind::Timeout.is_retryable());
}

#[tokio::test]
async fn a_destination_that_answers_too_slowly_ends_with_the_total_timeout() {
    let stub = Stub::always(Reply::Slow(
        Duration::from_secs(5),
        Box::new(Reply::ok("late")),
    ))
    .await;
    assert_eq!(
        kind_of(&local(), stub.url("/x"), quick(300)).await,
        ChannelErrorKind::Timeout
    );
}

#[tokio::test]
async fn a_body_that_trickles_past_the_total_timeout_is_cut_by_it_too() {
    // headers at once, then a body that never ends: the cap would stop it (see below), so lift the cap and let the clock do it
    let stub = Stub::always(Reply::Endless).await;
    let client = HttpClient::new(HttpPolicy::local_test().with_max_response_bytes(usize::MAX / 2));
    let started = tokio::time::Instant::now();
    assert_eq!(
        kind_of(&client, stub.url("/x"), quick(400)).await,
        ChannelErrorKind::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn a_connection_that_is_dropped_or_refused_is_a_network_error() {
    let stub = Stub::always(Reply::Drop).await;
    assert_eq!(
        kind_of(&local(), stub.url("/x"), limits()).await,
        ChannelErrorKind::Network
    );
    // nothing listens on this port any more
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        listener.local_addr().expect("addr")
    };
    let url = Url::parse(&format!("http://{closed}/x")).expect("url");
    assert_eq!(
        kind_of(&local(), url, limits()).await,
        ChannelErrorKind::Network
    );
    assert!(ChannelErrorKind::Network.is_retryable());
}

// ---- the cap on the answer ----

#[tokio::test]
async fn an_answer_over_the_cap_is_refused_by_its_declared_length_or_while_it_streams() {
    let client = HttpClient::new(HttpPolicy::local_test().with_max_response_bytes(1024));
    let sized = Stub::always(Reply::Sized(10 * 1024 * 1024)).await;
    assert_eq!(
        kind_of(&client, sized.url("/x"), limits()).await,
        ChannelErrorKind::ResponseTooLarge
    );
    let endless = Stub::always(Reply::Endless).await;
    let started = tokio::time::Instant::now();
    assert_eq!(
        kind_of(&client, endless.url("/x"), limits()).await,
        ChannelErrorKind::ResponseTooLarge
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the stream was cut at the cap, not at the timeout"
    );
    assert!(
        !ChannelErrorKind::ResponseTooLarge.is_retryable(),
        "the delivery may have happened: not retried blind"
    );
}

#[tokio::test]
async fn an_answer_of_exactly_the_cap_passes_and_one_byte_more_does_not() {
    let client = HttpClient::new(HttpPolicy::local_test().with_max_response_bytes(2048));
    let exact = Stub::always(Reply::Sized(2048)).await;
    let response = client
        .exchange(post(exact.url("/x")), limits())
        .await
        .expect("at the cap");
    assert_eq!(response.body.len(), 2048);
    let over = Stub::always(Reply::Sized(2049)).await;
    assert_eq!(
        kind_of(&client, over.url("/x"), limits()).await,
        ChannelErrorKind::ResponseTooLarge
    );
}

// ---- the address rules, over the wire ----

#[tokio::test]
async fn a_strict_client_never_connects_to_loopback_whatever_the_spelling() {
    let stub = Stub::always(Reply::ok("reached")).await;
    let port = stub.addr.port();
    let client = HttpClient::new(HttpPolicy::strict());
    for url in [
        format!("https://127.0.0.1:{port}/x"),
        format!("https://[::1]:{port}/x"),
        format!("https://2130706433:{port}/x"),
        format!("https://0x7f000001:{port}/x"),
        format!("https://017700000001:{port}/x"),
        format!("https://127.1:{port}/x"),
        format!("https://[::ffff:127.0.0.1]:{port}/x"),
        format!("https://[::ffff:7f00:1]:{port}/x"),
        format!("https://localhost:{port}/x"),
        format!("https://a.localhost:{port}/x"),
        format!("https://user:pass@127.0.0.1:{port}/x"),
        format!("https://hooks.slack.com@127.0.0.1:{port}/x"),
        format!("http://127.0.0.1:{port}/x"),
    ] {
        let kind = kind_of(&client, Url::parse(&url).expect("url"), limits()).await;
        assert_eq!(kind, ChannelErrorKind::Blocked, "{url}");
    }
    assert_eq!(stub.connections(), 0, "not one connection was made");
}

#[tokio::test]
async fn a_name_is_judged_by_every_address_it_resolves_to() {
    let stub = Stub::always(Reply::ok("reached")).await;
    let port = stub.addr.port();
    let url = Url::parse(&format!("https://hooks.example.test:{port}/x")).expect("url");
    for answer in [
        vec!["127.0.0.1"],
        vec!["10.0.0.5"],
        vec!["172.16.0.1"],
        vec!["192.168.1.1"],
        vec!["169.254.169.254"],
        vec!["100.100.100.200"],
        vec!["0.0.0.0"],
        vec!["224.0.0.1"],
        vec!["::1"],
        vec!["::ffff:127.0.0.1"],
        vec!["fd00:ec2::254"],
        vec!["fe80::1"],
        vec!["64:ff9b::7f00:1"],
        // a public address next to a refused one: the whole name is refused (a rebinding probe), in either order
        vec!["93.184.216.34", "10.0.0.5"],
        vec!["10.0.0.5", "93.184.216.34"],
        vec!["93.184.216.34", "127.0.0.1", "93.184.216.35"],
        vec!["2606:4700:4700::1111", "::1"],
    ] {
        let resolver = Scripted::always(&answer);
        let client = HttpClient::with_resolver(HttpPolicy::strict(), resolver.clone());
        let kind = kind_of(&client, url.clone(), limits()).await;
        assert_eq!(kind, ChannelErrorKind::Blocked, "{answer:?}");
        assert_eq!(
            resolver.asked(),
            vec!["hooks.example.test"],
            "{answer:?}: the name was looked up once"
        );
    }
    assert_eq!(stub.connections(), 0);
}

#[tokio::test]
async fn the_error_of_a_refused_address_says_the_class_and_never_the_address() {
    let resolver = Scripted::always(&["10.1.2.3"]);
    let client = HttpClient::with_resolver(HttpPolicy::strict(), resolver);
    let error = client
        .exchange(
            post(
                Url::parse(
                    "https://hooks.example.test:8443/services/SECRETPATH123?token=SECRETQUERY",
                )
                .expect("url"),
            ),
            limits(),
        )
        .await
        .expect_err("refused");
    assert_eq!(error.kind, ChannelErrorKind::Blocked);
    assert_eq!(error.detail, "the address is refused (private)");
    for shown in [error.to_string(), format!("{error:?}")] {
        for secret in [
            "10.1.2.3",
            "SECRETPATH123",
            "SECRETQUERY",
            "hooks.example.test",
            "8443",
        ] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}

#[tokio::test]
async fn a_name_that_changes_its_answer_is_checked_again_on_the_next_request() {
    // DNS rebinding: the first answer is allowed (loopback, under the test override), the next one is private
    let stub = Stub::always(Reply::ok("reached")).await;
    let port = stub.addr.port();
    let resolver = Scripted::then(vec![
        Ok(vec![ip("127.0.0.1")]),
        Ok(vec![ip("10.0.0.5")]),
        Ok(vec![ip("127.0.0.1")]),
    ]);
    let client = HttpClient::with_resolver(HttpPolicy::local_test(), resolver.clone());
    let url = Url::parse(&format!("http://rebind.example.test:{port}/x")).expect("url");
    client
        .exchange(post(url.clone()), limits())
        .await
        .expect("the first answer is allowed");
    assert_eq!(
        kind_of(&client, url.clone(), limits()).await,
        ChannelErrorKind::Blocked,
        "the second answer is private"
    );
    client
        .exchange(post(url), limits())
        .await
        .expect("and the third is allowed again: no verdict was remembered");
    assert_eq!(
        stub.requests().len(),
        2,
        "the blocked request never reached the stub"
    );
    assert_eq!(resolver.asked().len(), 3, "one lookup per request");
}

#[tokio::test]
async fn the_connection_goes_to_the_address_that_was_checked_for_the_name() {
    let stub = Stub::always(Reply::ok("reached")).await;
    let resolver = Scripted::always(&["127.0.0.1"]);
    let client = HttpClient::with_resolver(HttpPolicy::local_test(), resolver.clone());
    let url = Url::parse(&format!(
        "http://stub.example.test:{}/via-name",
        stub.addr.port()
    ))
    .expect("url");
    client
        .exchange(post(url), limits())
        .await
        .expect("delivered through the name");
    assert_eq!(stub.requests()[0].target, "/via-name");
    assert_eq!(
        stub.requests()[0].header("host"),
        Some(format!("stub.example.test:{}", stub.addr.port()).as_str())
    );
    assert_eq!(resolver.asked(), vec!["stub.example.test"]);
}

#[tokio::test]
async fn the_test_override_still_refuses_private_and_metadata_answers() {
    for answer in [
        "10.0.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "fe80::1",
    ] {
        let client =
            HttpClient::with_resolver(HttpPolicy::local_test(), Scripted::always(&[answer]));
        let kind = kind_of(
            &client,
            Url::parse("http://x.example.test:9/").expect("url"),
            limits(),
        )
        .await;
        assert_eq!(kind, ChannelErrorKind::Blocked, "{answer}");
    }
}

#[tokio::test]
async fn an_operators_private_network_is_reachable_and_the_rest_still_is_not() {
    let policy = HttpPolicy::strict()
        .with_allowed_private_networks(vec![Cidr::parse("10.20.0.0/16").expect("cidr")]);
    // inside the list: past the guard (the connect then fails or times out: nothing listens at 10.20.0.5 here)
    let inside = HttpClient::with_resolver(policy.clone(), Scripted::always(&["10.20.0.5"]));
    let kind = kind_of(
        &inside,
        Url::parse("https://mm.example.test:9/x").expect("url"),
        quick(400),
    )
    .await;
    assert!(
        matches!(kind, ChannelErrorKind::Network | ChannelErrorKind::Timeout),
        "{kind:?}"
    );
    // outside the list, and the metadata address, with a list in force
    for answer in ["10.21.0.5", "192.168.0.1", "169.254.169.254", "127.0.0.1"] {
        let client = HttpClient::with_resolver(policy.clone(), Scripted::always(&[answer]));
        let kind = kind_of(
            &client,
            Url::parse("https://mm.example.test:9/x").expect("url"),
            quick(400),
        )
        .await;
        assert_eq!(kind, ChannelErrorKind::Blocked, "{answer}");
    }
}

#[tokio::test]
async fn a_name_with_no_address_or_a_failed_lookup_is_a_network_error_not_a_hang() {
    let none = HttpClient::with_resolver(HttpPolicy::local_test(), Scripted::always(&[]));
    assert_eq!(
        kind_of(
            &none,
            Url::parse("http://nothing.example.test:9/").expect("url"),
            limits()
        )
        .await,
        ChannelErrorKind::Network
    );
    let failed = HttpClient::with_resolver(
        HttpPolicy::local_test(),
        Scripted::then(vec![Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no such host SECRETHOST",
        ))]),
    );
    let error = failed
        .exchange(
            post(Url::parse("http://x.example.test:9/").expect("url")),
            limits(),
        )
        .await
        .expect_err("fails");
    assert_eq!(error.kind, ChannelErrorKind::Network);
    assert!(
        !error.to_string().contains("SECRETHOST"),
        "the resolver's own text is dropped"
    );
}

// ---- no secret in an error or a log line ----

/// The destination's reply echoes everything it was sent back at the caller.
fn echoing() -> impl Fn(&Recorded, usize) -> Reply + Send + Sync + 'static {
    |req, _| {
        let echo = format!(
            "{} {} {} {}",
            req.target,
            req.header("authorization").unwrap_or(""),
            req.header("x-gotify-key").unwrap_or(""),
            req.text()
        );
        Reply::with_body(500, &echo)
    }
}

#[derive(Clone)]
pub(crate) struct Capture(pub(crate) Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_failed_delivery_logs_a_class_and_a_status_and_no_secret_no_url_no_reply_text() {
    // QA: the two log-capturing tests run one at a time (tracing's global callsite-interest bookkeeping lost the capture of one of
    // them now and then when both ran in parallel: 1 run in 10 of the whole crate failed here)
    let _serial = crate::qa_tests::CAPTURE_LOCK.lock().await;
    let stub = Stub::scripted(echoing()).await;
    let capture = Capture(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let capture = capture.clone();
            move || capture.clone()
        })
        .with_ansi(false)
        .without_time()
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    crate::qa_tests::arm_capture(&capture).await;

    let client = Arc::new(HttpClient::new(HttpPolicy::local_test()));
    let channels = all_channels_at(
        client,
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &endpoints(&stub),
    );
    let slack = channels
        .iter()
        .find(|c| c.kind() == "slack")
        .expect("slack");
    let config = ChannelConfig::new().with(
        "url",
        &stub.url_text("/services/T000/B000/SECRETPATH123?token=SECRETQUERY"),
    );
    let error = slack
        .send(&config, &sample_message(Severity::Critical), limits())
        .await
        .expect_err("a 500");
    assert_eq!(error.kind, ChannelErrorKind::Unavailable);

    let logged = String::from_utf8_lossy(&capture.0.lock().unwrap_or_else(PoisonError::into_inner))
        .into_owned();
    assert!(logged.contains("notification delivery failed"), "{logged}");
    assert!(
        logged.contains("slack") && logged.contains("unavailable") && logged.contains("http 500"),
        "{logged}"
    );
    for secret in [
        "SECRETPATH123",
        "SECRETQUERY",
        "T000",
        "127.0.0.1",
        &stub.addr.port().to_string(),
        "token=",
        "CPU above",
    ] {
        assert!(
            !logged.contains(secret),
            "{secret} reached the log: {logged}"
        );
        assert!(
            !error.to_string().contains(secret),
            "{secret} reached the error: {error}"
        );
    }
}

// ---- the fourteen channels over the wire ----

pub(crate) fn endpoints(stub: &Stub) -> Endpoints {
    Endpoints {
        pagerduty: stub.url_text("/pagerduty"),
        opsgenie_us: stub.url_text(""),
        opsgenie_eu: stub.url_text("/eu"),
        pushover: stub.url_text("/pushover"),
        pushbullet: stub.url_text("/pushbullet"),
        twilio: stub.url_text(""),
    }
}

pub(crate) struct Fixture {
    pub(crate) kind: &'static str,
    pub(crate) valid: ChannelConfig,
    pub(crate) invalid: Vec<ChannelConfig>,
    pub(crate) secrets: Vec<String>,
    /// The method and the path prefix the stub must see.
    pub(crate) expect: (&'static str, String),
}

pub(crate) fn cfg(pairs: &[(&str, &str)]) -> ChannelConfig {
    pairs
        .iter()
        .fold(ChannelConfig::new(), |c, (k, v)| c.with(k, v))
}

pub(crate) fn fixtures(stub: &Stub) -> Vec<Fixture> {
    let u = |path: &str| stub.url_text(path);
    let host = stub.addr.to_string();
    let url_invalid = |extra: &[(&str, &str)]| -> Vec<ChannelConfig> {
        let mut out = vec![
            cfg(extra),
            cfg(&[("url", "not a url")]),
            cfg(&[("url", "http://10.0.0.1/hook")]),
            cfg(&[("url", "http://user:pw@127.0.0.1:9/hook")]),
            cfg(&[("url", "ftp://127.0.0.1:9/hook")]),
        ];
        out.push(cfg(&[("url", "")]));
        out
    };
    vec![
        Fixture {
            kind: "webhook",
            valid: cfg(&[
                ("url", &u("/webhook/SECRETPATH123")),
                ("secret", KEY32),
                ("bearer_token", "SECRETBEARER123"),
            ]),
            invalid: {
                let mut v = url_invalid(&[]);
                v.push(cfg(&[("url", &u("/x")), ("secret", "short")]));
                v.push(cfg(&[("url", &u("/x")), ("body_template", "{{nope}}")]));
                v
            },
            secrets: vec![
                "SECRETPATH123".into(),
                KEY32.into(),
                "SECRETBEARER123".into(),
                host.clone(),
            ],
            expect: ("POST", "/webhook/".into()),
        },
        Fixture {
            kind: "slack",
            valid: cfg(&[("url", &u("/services/T000/B000/SECRETPATH123"))]),
            invalid: url_invalid(&[]),
            secrets: vec!["SECRETPATH123".into(), host.clone()],
            expect: ("POST", "/services/".into()),
        },
        Fixture {
            kind: "teams",
            valid: cfg(&[(
                "url",
                &u("/workflows/SECRETPATH123/invoke?sig=SECRETSIG123"),
            )]),
            invalid: url_invalid(&[]),
            secrets: vec!["SECRETPATH123".into(), "SECRETSIG123".into(), host.clone()],
            expect: ("POST", "/workflows/".into()),
        },
        Fixture {
            kind: "discord",
            valid: cfg(&[("url", &u("/api/webhooks/123/SECRETPATH123"))]),
            invalid: url_invalid(&[("username", "x")]),
            secrets: vec!["SECRETPATH123".into(), host.clone()],
            expect: ("POST", "/api/webhooks/".into()),
        },
        Fixture {
            kind: "mattermost",
            valid: cfg(&[
                ("url", &u("/hooks/SECRETPATH123")),
                ("channel", "town-square"),
            ]),
            invalid: url_invalid(&[("channel", "x")]),
            secrets: vec!["SECRETPATH123".into(), host.clone()],
            expect: ("POST", "/hooks/".into()),
        },
        Fixture {
            kind: "rocketchat",
            valid: cfg(&[("url", &u("/hooks/ID/SECRETPATH123"))]),
            invalid: url_invalid(&[("alias", "x")]),
            secrets: vec!["SECRETPATH123".into(), host.clone()],
            expect: ("POST", "/hooks/".into()),
        },
        Fixture {
            kind: "matrix",
            valid: cfg(&[
                ("homeserver", &u("")),
                ("room_id", "!room:example.test"),
                ("access_token", "syt_SECRETTOKEN123"),
            ]),
            invalid: vec![
                cfg(&[]),
                cfg(&[
                    ("homeserver", &u("")),
                    ("room_id", "#alias:example.test"),
                    ("access_token", "syt_SECRETTOKEN123"),
                ]),
                cfg(&[("homeserver", &u("")), ("room_id", "!room:example.test")]),
                cfg(&[
                    ("homeserver", "http://10.0.0.1"),
                    ("room_id", "!room:example.test"),
                    ("access_token", "syt_SECRETTOKEN123"),
                ]),
                cfg(&[
                    ("homeserver", &u("")),
                    ("room_id", "!room:example.test"),
                    ("access_token", "has space 123"),
                ]),
            ],
            secrets: vec!["syt_SECRETTOKEN123".into(), host.clone()],
            expect: ("PUT", "/_matrix/client/v3/rooms/".into()),
        },
        Fixture {
            kind: "ntfy",
            valid: cfg(&[
                ("server", &u("")),
                ("topic", "secrettopic123"),
                ("token", "tk_SECRETTOKEN123"),
            ]),
            invalid: vec![
                cfg(&[]),
                cfg(&[("server", &u("")), ("topic", "a/b")]),
                cfg(&[("server", "http://10.0.0.1"), ("topic", "t")]),
                cfg(&[
                    ("server", &u("")),
                    ("topic", "t"),
                    ("token", "a b c d e f g"),
                ]),
            ],
            secrets: vec![
                "secrettopic123".into(),
                "tk_SECRETTOKEN123".into(),
                host.clone(),
            ],
            expect: ("POST", "/".into()),
        },
        Fixture {
            kind: "pushover",
            valid: cfg(&[
                ("app_token", "azGDORePK8gMaC0QOYAMyEEuzJnyUi"),
                ("user_key", "uQiRzpo4DXghDmr9QzzfQu27cmVRsG"),
            ]),
            invalid: vec![
                cfg(&[]),
                cfg(&[
                    ("app_token", "short"),
                    ("user_key", "uQiRzpo4DXghDmr9QzzfQu27cmVRsG"),
                ]),
                cfg(&[("app_token", "azGDORePK8gMaC0QOYAMyEEuzJnyUi")]),
            ],
            secrets: vec![
                "azGDORePK8gMaC0QOYAMyEEuzJnyUi".into(),
                "uQiRzpo4DXghDmr9QzzfQu27cmVRsG".into(),
                host.clone(),
            ],
            expect: ("POST", "/pushover".into()),
        },
        Fixture {
            kind: "gotify",
            valid: cfg(&[("server", &u("")), ("app_token", "ASECRETTOKEN123")]),
            invalid: vec![
                cfg(&[]),
                cfg(&[("server", &u(""))]),
                cfg(&[
                    ("server", "http://10.0.0.1"),
                    ("app_token", "ASECRETTOKEN123"),
                ]),
                cfg(&[("server", &u("")), ("app_token", "has a space")]),
            ],
            secrets: vec!["ASECRETTOKEN123".into(), host.clone()],
            expect: ("POST", "/message".into()),
        },
        Fixture {
            kind: "pushbullet",
            valid: cfg(&[("access_token", "o.SECRETTOKEN123")]),
            invalid: vec![
                cfg(&[]),
                cfg(&[
                    ("access_token", "o.SECRETTOKEN123"),
                    ("device_iden", "a"),
                    ("email", "a@b.test"),
                ]),
                cfg(&[("access_token", "bad token")]),
            ],
            secrets: vec!["o.SECRETTOKEN123".into(), host.clone()],
            expect: ("POST", "/pushbullet".into()),
        },
        Fixture {
            kind: "pagerduty",
            valid: cfg(&[("routing_key", "R0123456789abcdef0123456789abcde")]),
            invalid: vec![
                cfg(&[]),
                cfg(&[("routing_key", "short")]),
                cfg(&[("routing_key", "R0123456789abcdef0123456789abcd-")]),
            ],
            secrets: vec!["R0123456789abcdef0123456789abcde".into(), host.clone()],
            expect: ("POST", "/pagerduty".into()),
        },
        Fixture {
            kind: "opsgenie",
            valid: cfg(&[("api_key", "11111111-2222-3333-4444-SECRET5555")]),
            invalid: vec![
                cfg(&[]),
                cfg(&[
                    ("api_key", "11111111-2222-3333-4444-SECRET5555"),
                    ("region", "mars"),
                ]),
                cfg(&[("api_key", "bad key 1234")]),
            ],
            secrets: vec!["11111111-2222-3333-4444-SECRET5555".into(), host.clone()],
            expect: ("POST", "/v2/alerts".into()),
        },
        Fixture {
            kind: "twilio",
            valid: cfg(&[
                ("account_sid", "AC0123456789abcdef0123456789abcdef"),
                ("auth_token", "SECRETAUTHTOKEN123"),
                ("from", "+15005550006"),
                ("to", "+380441234567"),
            ]),
            invalid: vec![
                cfg(&[]),
                cfg(&[
                    ("account_sid", "AC0123456789abcdef0123456789abcdef"),
                    ("auth_token", "SECRETAUTHTOKEN123"),
                    ("from", "+15005550006"),
                    ("to", "not a number"),
                ]),
                cfg(&[
                    ("account_sid", "AC123"),
                    ("auth_token", "SECRETAUTHTOKEN123"),
                    ("from", "+15005550006"),
                    ("to", "+380441234567"),
                ]),
            ],
            secrets: vec![
                "SECRETAUTHTOKEN123".into(),
                "+380441234567".into(),
                "+15005550006".into(),
                host,
            ],
            expect: ("POST", "/2010-04-01/Accounts/".into()),
        },
    ]
}

fn registry(stub: &Stub) -> Vec<Arc<dyn NotificationChannel>> {
    let client = Arc::new(HttpClient::new(HttpPolicy::local_test()));
    all_channels_at(
        client,
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &endpoints(stub),
    )
}

fn channel_of(
    channels: &[Arc<dyn NotificationChannel>],
    kind: &str,
) -> Arc<dyn NotificationChannel> {
    channels
        .iter()
        .find(|c| c.kind() == kind)
        .cloned()
        .unwrap_or_else(|| panic!("channel {kind}"))
}

#[tokio::test]
async fn every_channel_passes_the_validation_contract_over_the_real_client() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let channels = registry(&stub);
    for fixture in fixtures(&stub) {
        let channel = channel_of(&channels, fixture.kind);
        port_contract_notification_channel(channel.as_ref(), &fixture.valid, &fixture.invalid)
            .await;
    }
    assert_eq!(
        stub.connections(),
        0,
        "validation and the refused sends touched no network"
    );
}

#[tokio::test]
async fn every_channel_delivers_every_severity_and_every_hostile_message_over_the_wire() {
    let stub = Stub::scripted(|_, _| Reply::ok("{}")).await;
    let channels = registry(&stub);
    let mut sent = 0;
    for fixture in fixtures(&stub) {
        let channel = channel_of(&channels, fixture.kind);
        let before = stub.requests().len();
        port_contract_notification_channel_delivery(channel.as_ref(), &fixture.valid).await;
        let seen = stub.requests();
        assert_eq!(
            seen.len() - before,
            7,
            "{}: three severities and four hostile messages, one request each",
            fixture.kind
        );
        for request in &seen[before..] {
            assert_eq!(request.method, fixture.expect.0, "{}", fixture.kind);
            assert!(
                request.target.starts_with(&fixture.expect.1),
                "{}: {}",
                fixture.kind,
                request.target
            );
            assert!(
                request.body.len() < 64 * 1024,
                "{}: a request of {} bytes",
                fixture.kind,
                request.body.len()
            );
        }
        sent += seen.len() - before;
    }
    assert_eq!(sent, 14 * 7);
}

#[tokio::test]
async fn every_channel_that_fails_leaks_no_secret_even_when_the_destination_echoes_them() {
    let stub = Stub::scripted(echoing()).await;
    let channels = registry(&stub);
    for fixture in fixtures(&stub) {
        let channel = channel_of(&channels, fixture.kind);
        let secrets: Vec<&str> = fixture.secrets.iter().map(String::as_str).collect();
        port_contract_notification_channel_failure(channel.as_ref(), &fixture.valid, &secrets)
            .await;
        let error = channel
            .send(
                &fixture.valid,
                &sample_message(Severity::Critical),
                limits(),
            )
            .await
            .expect_err("a 500");
        assert_eq!(
            error.kind,
            ChannelErrorKind::Unavailable,
            "{}",
            fixture.kind
        );
        assert_eq!(error.detail, "http 500", "{}", fixture.kind);
    }
}

#[tokio::test]
async fn every_channel_maps_the_same_statuses_the_same_way() {
    for (code, kind) in [
        (401, ChannelErrorKind::Unauthorized),
        (403, ChannelErrorKind::Unauthorized),
        (404, ChannelErrorKind::Rejected),
        (400, ChannelErrorKind::Rejected),
        (
            429,
            ChannelErrorKind::RateLimited {
                retry_after: Some(Duration::from_secs(3)),
            },
        ),
        (503, ChannelErrorKind::Unavailable),
        (302, ChannelErrorKind::Redirected),
    ] {
        let stub = Stub::scripted(move |_, _| match code {
            429 => Reply::with_header(429, "Retry-After", "3"),
            302 => Reply::with_header(302, "Location", "http://169.254.169.254/"),
            c => Reply::status(c),
        })
        .await;
        let channels = registry(&stub);
        for fixture in fixtures(&stub) {
            let channel = channel_of(&channels, fixture.kind);
            let error = channel
                .send(&fixture.valid, &sample_message(Severity::Warning), limits())
                .await
                .expect_err("a failure");
            assert_eq!(error.kind, kind, "{} on {code}", fixture.kind);
        }
    }
}

#[tokio::test]
async fn a_refused_destination_is_blocked_by_every_channel_that_takes_an_address() {
    // the strict client: the stub (http, loopback) is refused before any connection
    let stub = Stub::always(Reply::ok("{}")).await;
    let client = Arc::new(HttpClient::new(HttpPolicy::strict()));
    let channels = all_channels_at(
        client,
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &endpoints(&stub),
    );
    for fixture in fixtures(&stub) {
        let channel = channel_of(&channels, fixture.kind);
        let error = channel
            .send(
                &fixture.valid,
                &sample_message(Severity::Critical),
                limits(),
            )
            .await
            .expect_err("refused");
        // the fixed-address services were pointed at the stub through `Endpoints`: the client's rule applies to them as well
        assert_eq!(error.kind, ChannelErrorKind::Blocked, "{}", fixture.kind);
    }
    assert_eq!(stub.connections(), 0);
}

// ---- what a success leaves behind ----

#[tokio::test]
async fn the_remote_id_of_a_delivery_is_read_where_the_destination_puts_it() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "matrix",
            r#"{"event_id":"$abc:example.test"}"#,
            "$abc:example.test",
        ),
        ("pushover", r#"{"status":1,"request":"req-123"}"#, "req-123"),
        ("pushbullet", r#"{"iden":"push-1","type":"note"}"#, "push-1"),
        (
            "pagerduty",
            r#"{"status":"success","message":"Event processed","dedup_key":"dk-1"}"#,
            "dk-1",
        ),
        (
            "opsgenie",
            r#"{"result":"Request will be processed","requestId":"op-9"}"#,
            "op-9",
        ),
        ("twilio", r#"{"sid":"SM0123","status":"queued"}"#, "SM0123"),
    ];
    for (kind, body, expected) in cases {
        let stub = Stub::always(Reply::with_body(200, body)).await;
        let channels = registry(&stub);
        let fixture = fixtures(&stub)
            .into_iter()
            .find(|f| f.kind == *kind)
            .expect("fixture");
        let delivery = channel_of(&channels, kind)
            .send(
                &fixture.valid,
                &sample_message(Severity::Critical),
                limits(),
            )
            .await
            .expect("delivered");
        assert_eq!(delivery.remote_id.as_deref(), Some(*expected), "{kind}");
    }
    // a channel that has none says so
    let stub = Stub::always(Reply::ok("ok")).await;
    let channels = registry(&stub);
    let fixture = fixtures(&stub)
        .into_iter()
        .find(|f| f.kind == "slack")
        .expect("fixture");
    let delivery = channel_of(&channels, "slack")
        .send(
            &fixture.valid,
            &sample_message(Severity::Critical),
            limits(),
        )
        .await
        .expect("ok");
    assert_eq!(delivery.remote_id, None);
}

#[tokio::test]
async fn a_remote_id_the_destination_makes_up_is_bounded() {
    let body = format!(r#"{{"event_id":"{}"}}"#, "x".repeat(5000));
    let stub = Stub::always(Reply::with_body(200, &body)).await;
    let channels = registry(&stub);
    let fixture = fixtures(&stub)
        .into_iter()
        .find(|f| f.kind == "matrix")
        .expect("fixture");
    let delivery = channel_of(&channels, "matrix")
        .send(
            &fixture.valid,
            &sample_message(Severity::Critical),
            limits(),
        )
        .await
        .expect("ok");
    assert_eq!(delivery.remote_id.map(|id| id.chars().count()), Some(200));
}

// ---- the secrets of a webhook go on the wire exactly where they should ----

#[tokio::test]
async fn the_webhook_signature_on_the_wire_verifies_with_the_secret_and_not_without_it() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let channels = registry(&stub);
    let fixture = fixtures(&stub)
        .into_iter()
        .find(|f| f.kind == "webhook")
        .expect("fixture");
    channel_of(&channels, "webhook")
        .send(
            &fixture.valid,
            &sample_message(Severity::Critical),
            limits(),
        )
        .await
        .expect("delivered");
    let seen = stub.requests().remove(0);
    let timestamp: i64 = seen
        .header("x-vezha-timestamp")
        .expect("timestamp")
        .parse()
        .expect("seconds");
    assert_eq!(timestamp, 1_798_761_600);
    let expected = hmac_hex(KEY32, timestamp, &seen.body);
    assert_eq!(seen.header("x-vezha-signature"), Some(expected.as_str()));
    assert_ne!(
        seen.header("x-vezha-signature"),
        Some(hmac_hex("0123456789abcdef0123456789abcdee", timestamp, &seen.body).as_str())
    );
    assert_eq!(seen.header("authorization"), Some("Bearer SECRETBEARER123"));
    assert_eq!(
        seen.header("x-vezha-event-id"),
        Some(sample_message(Severity::Critical).id.to_string().as_str())
    );
}

#[test]
fn http_response_is_plain_data() {
    // a compile-time check that the type the tests compare stays comparable
    let a = HttpResponse {
        status: 200,
        retry_after: None,
        body: Vec::new(),
    };
    assert_eq!(a.clone(), a);
    let _: ChannelError = ChannelError::invalid_config("x");
}
