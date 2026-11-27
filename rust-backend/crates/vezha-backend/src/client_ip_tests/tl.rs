//! Tech lead review of VEZHA-209: what the review added to the dev's and the QA's tests.
//!
//! * the login throttle keys an IPv6 client on its /64 (a client holds a whole /64 and could
//!   otherwise take a new address for every request); the audit log keeps the full address;
//! * a request that reaches the layer with no peer address is warned about (rate limited): the
//!   fail-open of a server that lost its connect info becomes visible;
//! * PRODUCTION with the count left at 0 is advised against at start (and nothing else is).
//!
//! A child of `client_ip_tests` (its helpers are used as they are).

use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::{
    ACKNOWLEDGE, NOT_THROTTLED, THROTTLED, app_with_count, login, owner_request, peer_of,
    reopen_incident, stored_ips,
};
use crate::characterization::{Env, TestDirs, assert_clean_environment, build_database_app};
use crate::client_ip::{
    ClientIpPolicy, NO_PEER_WARNING, PRODUCTION_WITHOUT_PROXY_COUNT_WARNING, startup_advice,
    throttle_key,
};
use crate::http_characterization_alerts_tests::SUITE;
use crate::http_harness::next_client_ip;

#[test]
fn unit_an_ipv6_address_is_throttled_by_its_64_prefix_and_an_ipv4_address_by_itself() {
    assert_eq!(throttle_key("203.0.113.5"), "203.0.113.5");
    assert_eq!(throttle_key("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
    assert_eq!(
        throttle_key("2001:db8:1:2:ffff:ffff:ffff:ffff"),
        "2001:db8:1:2::/64"
    );
    assert_eq!(throttle_key("2001:db8:1:2::"), "2001:db8:1:2::/64");
    assert_eq!(throttle_key("::1"), "::/64");
    // the neighbouring /64 is another client
    assert_ne!(
        throttle_key("2001:db8:1:2::1"),
        throttle_key("2001:db8:1:3::1")
    );
    // an IPv4 address and an IPv6 prefix never share a key; what is not an address is left
    // alone (the stamped value is always an address, but the function must not panic)
    assert_ne!(throttle_key("0.0.0.0"), throttle_key("::"));
    assert_eq!(throttle_key("garbage"), "garbage");
    assert_eq!(throttle_key(""), "");
    // two neighbouring IPv4 addresses are two clients (no coarser key for IPv4)
    assert_ne!(throttle_key("203.0.113.5"), throttle_key("203.0.113.6"));
}

#[tokio::test]
async fn http_an_ipv6_client_cannot_dodge_the_login_throttle_by_rotating_inside_its_64() {
    assert_clean_environment();
    // no proxy: the peer is the client
    let app = app_with_count("0").await;
    let first = peer_of("2001:db8:209:a1::1");
    assert_eq!(login(&app, &[], Some(first)).await.status, NOT_THROTTLED);
    for rotated in [
        "2001:db8:209:a1::2",
        "2001:db8:209:a1:ffff:ffff:ffff:ffff",
        "2001:db8:209:a1:1:2:3:4",
    ] {
        let r = login(&app, &[], Some(peer_of(rotated))).await;
        assert_eq!(
            r.status, THROTTLED,
            "{rotated} is the same /64 as the first"
        );
    }
    // another /64 is another client, and so is an IPv4 address
    let r = login(&app, &[], Some(peer_of("2001:db8:209:a2::1"))).await;
    assert_eq!(r.status, NOT_THROTTLED);
    let r = login(&app, &[], Some(peer_of(&next_client_ip()))).await;
    assert_eq!(r.status, NOT_THROTTLED);

    // one trusted hop: the entry the proxy appended is the client, whatever the caller wrote
    // to its left and whichever address of its /64 it uses
    let behind = app_with_count("1").await;
    let proxy = Some(peer_of(&next_client_ip()));
    let forwarded = |entry: &str| format!("6.6.6.6, {entry}");
    let line = forwarded("2001:db8:209:b1::1");
    let r = login(&behind, &[("x-forwarded-for", line.as_str())], proxy).await;
    assert_eq!(r.status, NOT_THROTTLED);
    for rotated in ["2001:db8:209:b1::2", "[2001:db8:209:b1::3]:443"] {
        let line = forwarded(rotated);
        let r = login(&behind, &[("x-forwarded-for", line.as_str())], proxy).await;
        assert_eq!(r.status, THROTTLED, "{rotated}");
    }
    let line = forwarded("2001:db8:209:b2::1");
    let r = login(&behind, &[("x-forwarded-for", line.as_str())], proxy).await;
    assert_eq!(r.status, NOT_THROTTLED);
}

#[tokio::test]
async fn http_a_request_with_no_peer_is_warned_about_once_per_ten_minutes() {
    assert_clean_environment();
    let app = app_with_count("1").await;
    let policy = app.state.client_ip.clone();
    // a request over a socket has a peer: nothing to say
    login(&app, &[], Some(peer_of(&next_client_ip()))).await;
    assert_eq!(policy.no_peer_warnings_logged(), 0);
    // requests without one: one warning for any number of them
    for _ in 0..4 {
        let forwarded = next_client_ip();
        login(&app, &[("x-forwarded-for", forwarded.as_str())], None).await;
    }
    assert_eq!(policy.no_peer_warnings_logged(), 1);
    // the gate: due at once, then every ten minutes, with a memory of its own
    let policy = ClientIpPolicy::new(1);
    let start = Instant::now();
    assert!(policy.no_peer_warning_due(start));
    assert!(!policy.no_peer_warning_due(start + Duration::from_secs(599)));
    assert!(
        policy.warning_due(start),
        "the other warning has its own memory"
    );
    assert!(policy.no_peer_warning_due(start + Duration::from_secs(600)));
    // what the warning says, and nothing of the caller's
    assert!(NO_PEER_WARNING.contains("no peer address"));
    assert!(NO_PEER_WARNING.contains("connect info"));
}

#[test]
fn unit_production_with_no_trusted_proxy_count_is_advised_at_start_and_nothing_else_is() {
    assert_eq!(
        startup_advice(true, 0),
        Some(PRODUCTION_WITHOUT_PROXY_COUNT_WARNING)
    );
    assert_eq!(startup_advice(true, 1), None);
    assert_eq!(startup_advice(true, 2), None);
    assert_eq!(
        startup_advice(false, 0),
        None,
        "a development start is quiet"
    );
    assert_eq!(startup_advice(false, 1), None);
    for needle in [
        "PRODUCTION is set",
        "TRUSTED_PROXY_COUNT is 0",
        "every client shares the proxy's address",
        "stack/DEPLOY.md",
    ] {
        assert!(
            PRODUCTION_WITHOUT_PROXY_COUNT_WARNING.contains(needle),
            "{needle}"
        );
    }
    // the real start calls it with the real flag, and the throttle keys through `throttle_key`
    let main = crate::source_corpus::MAIN;
    let start = main
        .find("async fn run_business_api()")
        .expect("run_business_api");
    let end = main[start..].find("\n}\n").expect("end") + start;
    assert!(
        main[start..end]
            .contains("client_ip::startup_advice(!expose_swagger, trusted_proxy_count)"),
        "run_business_api must log the advice for PRODUCTION without a count"
    );
    let limiter = main
        .find("fn enforce_auth_rate_limit(")
        .expect("enforce_auth_rate_limit");
    let limiter_end = main[limiter..].find("\n}\n").expect("end") + limiter;
    assert!(
        main[limiter..limiter_end].contains("client_ip::throttle_key(&ip)"),
        "the login throttle must key on throttle_key (the /64 of an IPv6 address)"
    );
}

/// The throttle is coarser for IPv6, the audit log is not: the row holds the full address.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_audit_row_keeps_the_full_ipv6_address_the_throttle_keys_on_its_64() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(built.app.state.client_ip.trusted_proxy_count(), 1);
    for forwarded in [
        "6.6.6.6, 2001:db8:209:c1::1",
        "6.6.6.6, 2001:db8:209:c1:aaaa:bbbb:cccc:dddd",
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
    }
    let all = stored_ips(&built, "AcknowledgeIncident").await;
    assert!(
        all.ends_with("2001:db8:209:c1::1|2001:db8:209:c1:aaaa:bbbb:cccc:dddd"),
        "{all}"
    );
}
