//! Who is calling: the client address of an HTTP request (VEZHA-209).
//!
//! `extract_client_ip` used to take the FIRST `X-Forwarded-For` entry as sent, else
//! `X-Real-IP`. The audit log stored whatever that was (QA stored 8000 characters) and the
//! login throttle keyed on it, so a caller could forge the audited address and get a fresh
//! throttle bucket on every request by rotating the header. See `client_ip.rs` for the rule
//! that replaced it: the TCP peer, or the `TRUSTED_PROXY_COUNT`th entry from the RIGHT of
//! `X-Forwarded-For`, parsed as an address, NULL when there is none.
//!
//! * `unit_*`: the extraction as a function (no app).
//! * `http_*`: the real router, in memory, through the login throttle and the log.
//! * `db_*` (`#[ignore]`, see `rust-backend/TESTING.md`): the audit rows over a disposable
//!   Postgres, written by the real handlers of the incident acknowledgement and of the
//!   integrity watch write (`audit_server_write`).
//!
//! The peer of an in-process request is the `ConnectInfo` extension the test adds, as the
//! server does; the harness runs with `TRUSTED_PROXY_COUNT=1` unless a test says otherwise.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};

use crate::characterization::{
    AgentReply, Env, TestDirs, Who, assert_clean_environment, build_database_app, scalar,
    token_spec,
};
use crate::client_ip::{
    ClientIpPolicy, IGNORED_HEADER_WARNING, MAX_TRUSTED_PROXY_COUNT, RESOLVED_HEADER,
    extract_client_ip, parse_address, parse_trusted_proxy_count,
};
use crate::http_characterization_alerts_tests::SUITE;
use crate::http_harness::{HttpResponse, TestApp, next_client_ip};
use crate::{AppConfig, build_router};

/// The independent QA of VEZHA-209: raw bytes over real sockets, the limits, the wire.
mod qa;

/// QA (independent) of VEZHA-161: boundaries, `none`, IPv4-mapped peers, header lines, non-addresses.
mod qa_vezha161;

/// The tech lead review of VEZHA-209: the IPv6 /64 throttle key, the no-peer and the
/// production-without-a-count warnings.
mod tl;

/// VEZHA-161: the trusted-proxy set (`TRUSTED_PROXY_CIDRS`) and the right-most-untrusted rule.
mod trusted_proxies;

/// VEZHA-161 TL review: the /0 refusal and the two start-up warnings.
mod trusted_proxies_review;

const EMPTY_LOGIN: &str = r#"{"email":"","password":""}"#;

fn ip(text: &str) -> IpAddr {
    text.parse().expect("a test address")
}

/// A header map with one `X-Forwarded-For` LINE per element.
fn forwarded(lines: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_str(line).expect("a header value"),
        );
    }
    headers
}

fn peer_of(text: &str) -> SocketAddr {
    SocketAddr::new(ip(text), 40_000)
}

/// A request as the server hands it to the router: the given header lines, and the peer as the
/// `ConnectInfo` extension (none = a request that did not come over a socket).
fn request(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
    peer: Option<SocketAddr>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder
        .body(Body::from(body.to_string()))
        .expect("build a request");
    if let Some(peer) = peer {
        request.extensions_mut().insert(ConnectInfo(peer));
    }
    request
}

async fn login(app: &TestApp, headers: &[(&str, &str)], peer: Option<SocketAddr>) -> HttpResponse {
    let mut all = vec![("content-type", "application/json")];
    all.extend_from_slice(headers);
    app.send(request("POST", "/api/auth/login", &all, EMPTY_LOGIN, peer))
        .await
}

/// What an unthrottled login with empty credentials answers (pinned by the characterization
/// suite); a throttled one is 429.
const NOT_THROTTLED: StatusCode = StatusCode::BAD_REQUEST;
const THROTTLED: StatusCode = StatusCode::TOO_MANY_REQUESTS;

// ---------------------------------------------------------------------------
// the extraction as a function
// ---------------------------------------------------------------------------

#[test]
fn unit_the_default_count_of_zero_ignores_every_forwarded_header_and_uses_the_peer() {
    let policy = ClientIpPolicy::new(0);
    let mut headers = forwarded(&["203.0.113.5", "198.51.100.1, 203.0.113.6"]);
    headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.7"));
    headers.insert("forwarded", HeaderValue::from_static("for=203.0.113.8"));
    assert_eq!(
        policy.resolve(&headers, Some(ip("192.0.2.1"))),
        Some(ip("192.0.2.1"))
    );
    // no peer: nothing, never a header value
    assert_eq!(policy.resolve(&headers, None), None);
    // and no header: the peer, an IPv4-mapped peer as the IPv4 address
    assert_eq!(
        policy.resolve(&HeaderMap::new(), Some(ip("::ffff:192.0.2.9"))),
        Some(ip("192.0.2.9"))
    );
}

#[test]
fn unit_a_forged_first_entry_is_ignored_with_one_trusted_hop() {
    let policy = ClientIpPolicy::new(1);
    let peer = Some(ip("10.0.0.1"));
    // the proxy appended the address it saw; everything to its left is the client's own text
    assert_eq!(
        policy.resolve(&forwarded(&["6.6.6.6, 203.0.113.5"]), peer),
        Some(ip("203.0.113.5"))
    );
    assert_eq!(
        policy.resolve(
            &forwarded(&["6.6.6.6, 7.7.7.7, 8.8.8.8, 203.0.113.5"]),
            peer
        ),
        Some(ip("203.0.113.5"))
    );
    // a lone entry is the proxy's
    assert_eq!(
        policy.resolve(&forwarded(&["203.0.113.5"]), peer),
        Some(ip("203.0.113.5"))
    );
}

#[test]
fn unit_with_several_hops_the_nth_entry_from_the_right_is_the_client() {
    let chain = forwarded(&["6.6.6.6, 198.51.100.7, 10.1.1.1"]);
    let peer = Some(ip("10.0.0.1"));
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&chain, peer),
        Some(ip("10.1.1.1"))
    );
    assert_eq!(
        ClientIpPolicy::new(2).resolve(&chain, peer),
        Some(ip("198.51.100.7")),
        "two proxies: the second from the right is the client; the forged 6.6.6.6 is left of it"
    );
    assert_eq!(
        ClientIpPolicy::new(3).resolve(&chain, peer),
        Some(ip("6.6.6.6")),
        "three hops trust the third entry, whatever it holds: that is what the count says"
    );
}

#[test]
fn unit_a_count_larger_than_the_chain_falls_back_to_the_peer() {
    let peer = Some(ip("10.0.0.1"));
    let two = forwarded(&["203.0.113.5, 10.1.1.1"]);
    assert_eq!(ClientIpPolicy::new(3).resolve(&two, peer), peer);
    // no header at all with a trusted hop: the peer
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&HeaderMap::new(), peer),
        peer
    );
    // and nothing when there is no peer either
    assert_eq!(ClientIpPolicy::new(3).resolve(&two, None), None);
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&HeaderMap::new(), None),
        None
    );
}

#[test]
fn unit_addresses_are_parsed_in_every_form_a_proxy_writes_and_stored_canonically() {
    let forms = [
        ("2001:db8::1", "2001:db8::1"),
        ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("198.51.100.7", "198.51.100.7"),
        ("198.51.100.7:8080", "198.51.100.7"),
        ("  198.51.100.7  ", "198.51.100.7"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("[::ffff:198.51.100.7]:80", "198.51.100.7"),
        ("::1", "::1"),
        ("::", "::"),
    ];
    for (written, canonical) in forms {
        let chain = format!("6.6.6.6, {written}");
        let resolved = ClientIpPolicy::new(1).resolve(&forwarded(&[chain.as_str()]), None);
        assert_eq!(
            resolved.map(|a| a.to_string()).as_deref(),
            Some(canonical),
            "{written:?}"
        );
        assert!(canonical.len() <= 45, "the stored form fits 45 characters");
    }
}

#[test]
fn unit_anything_that_is_not_an_address_is_not_one() {
    let not_addresses = [
        "",
        " ",
        "garbage",
        "example.com",
        "1.2.3.4.5",
        "256.1.1.1",
        "1.2.3",
        "198.51.100.7:99999",
        "198.51.100.7:",
        "[2001:db8::1",
        "2001:db8::1]",
        "[198.51.100.7]",
        "fe80::1%eth0",
        "0x7f.1",
        "1e3",
        "198.51.100.7;for=x",
        "for=198.51.100.7",
        "198.51.100.7 198.51.100.8",
        "<script>alert(1)</script>",
        "unknown",
        "-1",
    ];
    for garbage in not_addresses {
        assert_eq!(parse_address(garbage), None, "{garbage:?}");
        // as the hop the count trusts: the peer when there is one, NULL otherwise; never the text
        let chain = format!("203.0.113.5, {garbage}");
        let headers = forwarded(&[chain.as_str()]);
        let policy = ClientIpPolicy::new(1);
        assert_eq!(policy.resolve(&headers, None), None, "{garbage:?}");
        assert_eq!(
            policy.resolve(&headers, Some(ip("10.0.0.1"))),
            Some(ip("10.0.0.1")),
            "{garbage:?}"
        );
    }
}

#[test]
fn unit_an_oversized_header_is_bounded_and_never_stored_raw() {
    let policy = ClientIpPolicy::new(1);
    let peer = Some(ip("10.0.0.1"));
    // one entry of 8000 characters, the QA case: not an address, so the peer / NULL
    for filler in ["a", "1", "9.", ":"] {
        let huge = filler.repeat(8000);
        let headers = forwarded(&[huge.as_str()]);
        assert_eq!(policy.resolve(&headers, None), None, "{filler:?}");
        assert_eq!(policy.resolve(&headers, peer), peer, "{filler:?}");
    }
    // an entry longer than any address can be is not parsed, whatever it holds
    let padded_address = format!("{}198.51.100.7", " ".repeat(100));
    assert_eq!(parse_address(&padded_address), None);
    assert_eq!(
        parse_address(&format!("{}198.51.100.7", " ".repeat(40))),
        Some(ip("198.51.100.7"))
    );
    assert_eq!(
        policy.resolve(&forwarded(&[padded_address.as_str()]), peer),
        peer
    );
    // a long header whose LAST entry is the proxy's: only the tail is looked at, so the
    // padding cannot push the real address out
    let padded = format!("{}203.0.113.5", "9.9.9.9, ".repeat(900));
    assert!(padded.len() > 7000);
    assert_eq!(
        policy.resolve(&forwarded(&[padded.as_str()]), peer),
        Some(ip("203.0.113.5"))
    );
    // hundreds of header lines: the same
    let lines: Vec<String> = (0..300)
        .map(|n| format!("9.9.{}.{}", n / 250, n % 250))
        .collect();
    let mut many: Vec<&str> = lines.iter().map(String::as_str).collect();
    many.push("203.0.113.5");
    assert_eq!(
        policy.resolve(&forwarded(&many), peer),
        Some(ip("203.0.113.5"))
    );
}

#[test]
fn unit_x_real_ip_and_the_forwarded_header_are_never_read() {
    let mut headers = HeaderMap::new();
    headers.insert("x-real-ip", HeaderValue::from_static("6.6.6.6"));
    headers.insert("forwarded", HeaderValue::from_static("for=7.7.7.7"));
    headers.insert("x-client-ip", HeaderValue::from_static("8.8.8.8"));
    headers.insert("cf-connecting-ip", HeaderValue::from_static("9.9.9.9"));
    for count in [0, 1, 2] {
        assert_eq!(
            ClientIpPolicy::new(count).resolve(&headers, Some(ip("10.0.0.1"))),
            Some(ip("10.0.0.1")),
            "count {count}"
        );
    }
}

#[test]
fn unit_the_header_lines_of_a_request_are_one_chain() {
    let peer = Some(ip("10.0.0.1"));
    // a proxy that adds its entry as a new line instead of extending the last one
    let lines = forwarded(&["6.6.6.6", "203.0.113.5"]);
    assert_eq!(
        ClientIpPolicy::new(1).resolve(&lines, peer),
        Some(ip("203.0.113.5"))
    );
    assert_eq!(
        ClientIpPolicy::new(2).resolve(&lines, peer),
        Some(ip("6.6.6.6"))
    );
    let mixed = forwarded(&["6.6.6.6, 7.7.7.7", "203.0.113.5"]);
    assert_eq!(
        ClientIpPolicy::new(2).resolve(&mixed, peer),
        Some(ip("7.7.7.7"))
    );
    // a last line that is not text is one entry that is not an address
    let mut binary = forwarded(&["203.0.113.5"]);
    binary.append(
        "x-forwarded-for",
        HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
    );
    assert_eq!(ClientIpPolicy::new(1).resolve(&binary, peer), peer);
    assert_eq!(
        ClientIpPolicy::new(2).resolve(&binary, peer),
        Some(ip("203.0.113.5"))
    );
}

#[test]
fn unit_the_count_setting_is_read_strictly() {
    for (raw, want) in [
        (None, 0),
        (Some(""), 0),
        (Some("   "), 0),
        (Some("0"), 0),
        (Some("1"), 1),
        (Some(" 2 "), 2),
        (Some("16"), MAX_TRUSTED_PROXY_COUNT),
    ] {
        assert_eq!(parse_trusted_proxy_count(raw), Ok(want), "{raw:?}");
    }
    for raw in [
        "17",
        "-1",
        "one",
        "1.5",
        "1,2",
        "0x1",
        "99999999999999999999",
        "+",
    ] {
        let error = parse_trusted_proxy_count(Some(raw)).expect_err(raw);
        assert!(error.contains("TRUSTED_PROXY_COUNT"), "{error}");
    }
}

#[test]
fn unit_the_warning_about_an_ignored_header_is_due_once_per_ten_minutes() {
    let policy = ClientIpPolicy::new(0);
    let start = Instant::now();
    assert!(policy.warning_due(start), "the first one at once");
    assert!(!policy.warning_due(start));
    assert!(!policy.warning_due(start + Duration::from_secs(1)));
    assert!(!policy.warning_due(start + Duration::from_secs(599)));
    assert!(policy.warning_due(start + Duration::from_secs(600)));
    assert!(!policy.warning_due(start + Duration::from_secs(601)));
}

#[test]
fn unit_the_handlers_read_only_the_stamped_address_and_as_canonical_text() {
    // what a caller sends is not an address of the request
    let mut headers = forwarded(&["6.6.6.6"]);
    headers.insert("x-real-ip", HeaderValue::from_static("7.7.7.7"));
    assert_eq!(extract_client_ip(&headers), None);
    let name = HeaderName::from_static(RESOLVED_HEADER);
    headers.insert(&name, HeaderValue::from_static("2001:DB8:0:0:0:0:0:1"));
    assert_eq!(extract_client_ip(&headers).as_deref(), Some("2001:db8::1"));
    headers.insert(&name, HeaderValue::from_static("::ffff:198.51.100.7"));
    assert_eq!(extract_client_ip(&headers).as_deref(), Some("198.51.100.7"));
    // even a tampered stamped value is checked, never passed on as text
    for bad in ["garbage", "198.51.100.7:80", "1.2.3.4, 5.6.7.8", ""] {
        headers.insert(&name, HeaderValue::from_str(bad).unwrap());
        assert_eq!(extract_client_ip(&headers), None, "{bad:?}");
    }
    headers.insert(&name, HeaderValue::from_str(&"9".repeat(8000)).unwrap());
    assert_eq!(extract_client_ip(&headers), None);
}

#[test]
fn unit_the_setting_reaches_the_state_and_a_bad_one_stops_the_start() {
    let lookup = |count: Option<&'static str>| {
        move |key: &str| match key {
            "OIDC_ISSUER_URL" => Some("http://127.0.0.1:1/realms/x".to_string()),
            "OIDC_CLIENT_ID" => Some("vezha".to_string()),
            "KEYCLOAK_ADMIN" => Some("admin".to_string()),
            "TRUSTED_PROXY_COUNT" => count.map(str::to_string),
            _ => None,
        }
    };
    let unset = AppConfig::from_lookup(&lookup(None)).expect("a config without the setting");
    assert_eq!(unset.trusted_proxy_count, 0, "the default trusts no header");
    let two = AppConfig::from_lookup(&lookup(Some("2"))).expect("a config with 2");
    assert_eq!(two.trusted_proxy_count, 2);
    for bad in ["17", "x", "-1"] {
        let error = AppConfig::from_lookup(&lookup(Some(bad)))
            .err()
            .unwrap_or_else(|| panic!("{bad:?} must stop the start"));
        assert!(error.to_string().contains("TRUSTED_PROXY_COUNT"), "{error}");
    }
}

// ---------------------------------------------------------------------------
// the real router: the login throttle and the log
// ---------------------------------------------------------------------------

async fn app_with_count(count: &str) -> TestApp {
    TestApp::builder()
        .config_value("TRUSTED_PROXY_COUNT", count)
        .build()
        .await
}

#[tokio::test]
async fn http_rotating_the_forwarded_header_cannot_dodge_the_login_throttle() {
    assert_clean_environment();
    let app = app_with_count("0").await;
    assert_eq!(app.state.client_ip.trusted_proxy_count(), 0);
    let peer = peer_of(&next_client_ip());
    // the same caller, a different forged address in every request: one bucket, the peer's
    let first = next_client_ip();
    let r = login(&app, &[("x-forwarded-for", first.as_str())], Some(peer)).await;
    assert_eq!(r.status, NOT_THROTTLED);
    for _ in 0..5 {
        let forged = next_client_ip();
        let real_ip = next_client_ip();
        let r = login(
            &app,
            &[
                ("x-forwarded-for", forged.as_str()),
                ("x-real-ip", real_ip.as_str()),
            ],
            Some(peer),
        )
        .await;
        assert_eq!(r.status, THROTTLED, "forged {forged}");
    }
    // another caller (another peer) has a bucket of its own
    let other = peer_of(&next_client_ip());
    let r = login(&app, &[("x-forwarded-for", first.as_str())], Some(other)).await;
    assert_eq!(
        r.status, NOT_THROTTLED,
        "the first caller's header is not another's key"
    );
}

#[tokio::test]
async fn http_behind_one_trusted_proxy_the_throttle_keys_on_the_entry_the_proxy_appended() {
    assert_clean_environment();
    let app = app_with_count("1").await;
    let proxy = peer_of(&next_client_ip());
    let (client_a, client_b) = (next_client_ip(), next_client_ip());
    let chain = |forged: &str, client: &str| format!("{forged}, {client}");
    let go = |chain: String| {
        let app = &app;
        async move {
            login(app, &[("x-forwarded-for", chain.as_str())], Some(proxy))
                .await
                .status
        }
    };
    assert_eq!(go(chain("6.6.6.1", &client_a)).await, NOT_THROTTLED);
    // the client rotates the part it controls: the same client, the same bucket
    assert_eq!(go(chain("6.6.6.2", &client_a)).await, THROTTLED);
    assert_eq!(go(chain("6.6.6.3", &client_a)).await, THROTTLED);
    assert_eq!(go(client_a.clone()).await, THROTTLED);
    // a different client behind the same proxy is not throttled by it
    assert_eq!(go(chain("6.6.6.1", &client_b)).await, NOT_THROTTLED);
    assert_eq!(go(chain("6.6.6.4", &client_b)).await, THROTTLED);
}

#[tokio::test]
async fn http_with_two_trusted_hops_the_client_is_the_second_entry_from_the_right() {
    assert_clean_environment();
    let app = app_with_count("2").await;
    let edge = peer_of(&next_client_ip());
    let (client_a, client_b) = (next_client_ip(), next_client_ip());
    let go = |chain: String| {
        let app = &app;
        async move {
            login(app, &[("x-forwarded-for", chain.as_str())], Some(edge))
                .await
                .status
        }
    };
    assert_eq!(
        go(format!("6.6.6.1, {client_a}, 10.9.0.1")).await,
        NOT_THROTTLED
    );
    // another forged prefix and another inner hop address: still the same client
    assert_eq!(
        go(format!("6.6.6.2, {client_a}, 10.9.0.2")).await,
        THROTTLED
    );
    assert_eq!(go(format!("{client_a}, 10.9.0.3")).await, THROTTLED);
    assert_eq!(
        go(format!("6.6.6.1, {client_b}, 10.9.0.1")).await,
        NOT_THROTTLED
    );
}

#[tokio::test]
async fn http_a_caller_cannot_send_the_internal_address_header() {
    assert_clean_environment();
    // no trusted proxy and no peer (no socket): there is no address, the throttle FAILS CLOSED
    // (VEZHA-64 (5): the shared `unknown` bucket, process-global, so the first request may have
    // been refused by another test's use of the window: all after it are refused).
    let app = app_with_count("0").await;
    let planted = next_client_ip();
    let mut statuses = Vec::new();
    for _ in 0..3 {
        let r = login(&app, &[(RESOLVED_HEADER, planted.as_str())], None).await;
        statuses.push(r.status);
    }
    assert!(
        statuses[1..].iter().all(|s| *s == THROTTLED),
        "{statuses:?}"
    );
    // with a peer, the planted value is not the key either: two different values, one bucket
    let peer = peer_of(&next_client_ip());
    let (one, two) = (next_client_ip(), next_client_ip());
    let r = login(&app, &[(RESOLVED_HEADER, one.as_str())], Some(peer)).await;
    assert_eq!(r.status, NOT_THROTTLED);
    let r = login(&app, &[(RESOLVED_HEADER, two.as_str())], Some(peer)).await;
    assert_eq!(
        r.status, THROTTLED,
        "the peer is the key, whatever the caller planted"
    );
    // many values of the header at once
    let (three, four) = (next_client_ip(), next_client_ip());
    let r = login(
        &app,
        &[
            (RESOLVED_HEADER, three.as_str()),
            (RESOLVED_HEADER, four.as_str()),
        ],
        Some(peer),
    )
    .await;
    assert_eq!(r.status, THROTTLED);
}

/// The warning that a forwarded header is ignored is counted by the policy (a log capture is
/// not used: the `warn!` call site is shared by every test thread and its cached interest
/// makes a per-thread capture racy). The text itself is a constant checked below, and was
/// read from the real process's log in the real-stack run.
#[tokio::test]
async fn http_a_forwarded_header_with_a_count_of_zero_is_logged_once() {
    assert_clean_environment();
    let app = app_with_count("0").await;
    let policy = app.state.client_ip.clone();
    let peer = peer_of(&next_client_ip());
    // no header: nothing to say
    login(&app, &[], Some(peer)).await;
    assert_eq!(policy.warnings_logged(), 0);
    // headers: one warning for any number of requests (the window is ten minutes)
    for _ in 0..4 {
        let forwarded = next_client_ip();
        login(&app, &[("x-forwarded-for", forwarded.as_str())], Some(peer)).await;
    }
    assert_eq!(policy.warnings_logged(), 1);
    // with a trusted hop the header is read, not ignored: no warning at all
    let trusting = app_with_count("1").await;
    let forwarded = next_client_ip();
    login(
        &trusting,
        &[("x-forwarded-for", forwarded.as_str())],
        Some(peer),
    )
    .await;
    assert_eq!(trusting.state.client_ip.warnings_logged(), 0);
    // what the warning says: the setting, the fix and where it is written down; no caller text
    assert!(IGNORED_HEADER_WARNING.contains("TRUSTED_PROXY_COUNT is 0"));
    assert!(IGNORED_HEADER_WARNING.contains("stack/DEPLOY.md"));
    assert!(IGNORED_HEADER_WARNING.contains("every client then shares the proxy's address"));
}

// ---------------------------------------------------------------------------
// the audit rows over a database
// ---------------------------------------------------------------------------

/// One request of the audit test: (X-Forwarded-For, X-Real-IP, peer, the stored `ip`, `-` = NULL).
type AuditCase<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, &'a str);

const WATCHES: &str = "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches";
const ACKNOWLEDGE: &str = "/api/clusters/{cluster_id}/incidents/{incident_id}/acknowledge";

/// The fixture incident acknowledged again by the next call (VEZHA-124: a second acknowledge of an
/// incident writes no audit row, so a test of the row's address makes each call a first one).
pub(super) async fn reopen_incident(built: &crate::characterization::Built) {
    scalar(
        built,
        "WITH reopened AS (UPDATE incidents SET acknowledged_at = NULL, acknowledged_by = NULL \
         WHERE id = '{incident_id}' RETURNING id) SELECT count(*)::text FROM reopened",
    )
    .await;
}

/// The `ip` column of every row of `action`, oldest first, NULL as `-`.
async fn stored_ips(built: &crate::characterization::Built, action: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT COALESCE(string_agg(COALESCE(ip, '-'), '|' ORDER BY created_at, id), '') \
             FROM audit_log WHERE action = '{action}'"
        ),
    )
    .await
}

fn owner_request(
    built: &crate::characterization::Built,
    template: &str,
    body: &str,
    headers: &[(&str, &str)],
    peer: Option<SocketAddr>,
) -> Request<Body> {
    let fixture = built.fixture.as_ref().expect("a database app");
    let token = built.app.stub.mint(&token_spec(Who::Owner, Some(fixture)));
    let authorization = format!("Bearer {token}");
    let mut all = vec![
        ("authorization", authorization.as_str()),
        ("content-type", "application/json"),
    ];
    all.extend_from_slice(headers);
    request("POST", &fixture.resolve(template), &all, body, peer)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_audit_row_of_a_server_write_stores_the_trusted_address_and_nothing_the_caller_wrote()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    assert_eq!(built.app.state.client_ip.trusted_proxy_count(), 1);
    let huge = "a".repeat(8000);
    let huge_then_proxy = format!("{huge}, 203.0.113.12");
    let padded_chain = format!("{}203.0.113.14", "9.9.9.9, ".repeat(900));
    // (X-Forwarded-For, X-Real-IP, peer, what the row must hold)
    let cases: Vec<AuditCase> = vec![
        (Some("203.0.113.9"), None, None, "203.0.113.9"),
        (Some("6.6.6.6, 203.0.113.10"), None, None, "203.0.113.10"),
        (
            Some("[2001:db8:0:0:0:0:0:11]:443"),
            None,
            None,
            "2001:db8::11",
        ),
        (Some("garbage"), None, None, "-"),
        (Some(huge.as_str()), None, None, "-"),
        (Some(huge_then_proxy.as_str()), None, None, "203.0.113.12"),
        (
            Some("6.6.6.6, 203.0.113.13"),
            Some("7.7.7.7"),
            None,
            "203.0.113.13",
        ),
        (Some(padded_chain.as_str()), None, None, "203.0.113.14"),
        (None, Some("7.7.7.7"), None, "-"),
        (None, None, None, "-"),
        (None, None, Some("192.0.2.77"), "192.0.2.77"),
        (Some("garbage"), None, Some("192.0.2.78"), "192.0.2.78"),
        (
            Some(huge.as_str()),
            None,
            Some("::ffff:192.0.2.79"),
            "192.0.2.79",
        ),
    ];
    let mut expected = Vec::new();
    for (index, (forwarded, real, peer, row)) in cases.iter().enumerate() {
        let mut headers = Vec::new();
        if let Some(value) = forwarded {
            headers.push(("x-forwarded-for", *value));
        }
        if let Some(value) = real {
            headers.push(("x-real-ip", *value));
        }
        let body = format!(r#"{{"path":"/watched/{index}"}}"#);
        let response = built
            .app
            .send(owner_request(
                &built,
                WATCHES,
                &body,
                &headers,
                peer.map(|p| SocketAddr::new(p.parse().expect("a peer"), 5000)),
            ))
            .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "case {index}: {}",
            response.text()
        );
        expected.push(*row);
    }
    assert_eq!(
        stored_ips(&built, "IntegrityWatchCreate").await,
        expected.join("|")
    );
    let longest = scalar(
        &built,
        "SELECT COALESCE(max(length(ip)), 0)::text FROM audit_log WHERE action = 'IntegrityWatchCreate'",
    )
    .await;
    assert!(
        longest.parse::<usize>().unwrap() <= 45,
        "longest ip {longest}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_audit_row_of_an_acknowledgement_stores_the_trusted_address_or_null() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = stored_ips(&built, "AcknowledgeIncident").await;
    // the fixture's own row has no address
    assert_eq!(before, "-", "the fixture's own row");
    let huge = "b".repeat(8000);
    for (forwarded, want) in [
        ("6.6.6.6, 203.0.113.20", "203.0.113.20"),
        (huge.as_str(), "-"),
        ("not an address", "-"),
        ("[2001:db8::21]:8443", "2001:db8::21"),
    ] {
        reopen_incident(&built).await;
        let response = built
            .app
            .send(owner_request(
                &built,
                ACKNOWLEDGE,
                "",
                &[("x-forwarded-for", forwarded)],
                None,
            ))
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let all = stored_ips(&built, "AcknowledgeIncident").await;
        assert_eq!(all.rsplit('|').next(), Some(want), "{all}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_with_no_trusted_proxy_the_audit_row_carries_the_peer_whatever_the_header_says() {
    assert_clean_environment();
    let mut built =
        build_database_app(&SUITE, Env::Nats(AgentReply::Json), &TestDirs::create()).await;
    // the production default: the same app with no trusted hop
    let mut state = (*built.app.state).clone();
    state.client_ip = Arc::new(ClientIpPolicy::new(0));
    let state = Arc::new(state);
    built.app = TestApp {
        router: build_router(state.clone(), false),
        state,
        ..built.app
    };
    let huge = "c".repeat(8000);
    let peer = Some(peer_of("192.0.2.90"));
    for (index, forwarded) in ["6.6.6.6", "6.6.6.6, 203.0.113.30", huge.as_str()]
        .into_iter()
        .enumerate()
    {
        let body = format!(r#"{{"path":"/forged/{index}"}}"#);
        let response = built
            .app
            .send(owner_request(
                &built,
                WATCHES,
                &body,
                &[("x-forwarded-for", forwarded), ("x-real-ip", "7.7.7.7")],
                peer,
            ))
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    }
    assert_eq!(
        stored_ips(&built, "IntegrityWatchCreate").await,
        "192.0.2.90|192.0.2.90|192.0.2.90"
    );
    // no socket, no peer: NULL, never the header
    let body = r#"{"path":"/no-peer"}"#;
    let response = built
        .app
        .send(owner_request(
            &built,
            WATCHES,
            body,
            &[("x-forwarded-for", "6.6.6.6")],
            None,
        ))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert!(
        stored_ips(&built, "IntegrityWatchCreate")
            .await
            .ends_with("|-")
    );
}
