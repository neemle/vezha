//! VEZHA-161: the trusted-proxy set (`TRUSTED_PROXY_CIDRS`) and the rule that finds the client
//! behind it (`TrustedProxies::client_address`), as functions: the address of a hello is the TCP
//! peer, or, when the peer is a trusted proxy, the right-most `X-Forwarded-For` entry that is
//! not one. The end-to-end proof over the real ingress is in
//! `grpc_ingress_tests/geo_fail_closed_tests.rs`.

use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderValue};

use crate::client_ip::{
    DEFAULT_TRUSTED_PROXY_CIDRS, MAX_FORWARDED_ENTRIES, TRUSTED_PROXY_CIDRS_KEY, TrustedProxies,
};

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn headers(lines: &[&str]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for line in lines {
        map.append(
            "x-forwarded-for",
            HeaderValue::from_str(line).expect("a header value"),
        );
    }
    map
}

fn client(set: &TrustedProxies, lines: &[&str], peer: &str) -> Option<IpAddr> {
    set.client_address(&headers(lines), Some(ip(peer)))
}

#[test]
fn the_default_set_is_loopback_rfc1918_and_unique_local() {
    let set = TrustedProxies::default();
    assert_eq!(
        set,
        TrustedProxies::parse(DEFAULT_TRUSTED_PROXY_CIDRS).unwrap()
    );
    for trusted in [
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "fc00::1",
        "fd12:3456::1",
        // an IPv4-mapped address is the IPv4 address
        "::ffff:10.1.2.3",
        "::ffff:127.0.0.1",
    ] {
        assert!(set.trusts(ip(trusted)), "{trusted} is trusted by default");
    }
    for untrusted in [
        "8.8.8.8",
        "11.0.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "192.169.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "198.51.100.7",
        "2001:db8::1",
        "fe80::1",
        "fb00::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(!set.trusts(ip(untrusted)), "{untrusted} is not trusted");
    }
}

#[test]
fn unset_and_blank_are_the_default_and_none_trusts_nobody() {
    assert_eq!(
        TrustedProxies::from_env_value(None).unwrap(),
        TrustedProxies::default()
    );
    assert_eq!(
        TrustedProxies::from_env_value(Some("  ")).unwrap(),
        TrustedProxies::default()
    );
    let none = TrustedProxies::from_env_value(Some("none")).unwrap();
    assert_eq!(none.len(), 0);
    assert!(!none.trusts(ip("127.0.0.1")));
    // with nobody trusted the TCP peer is the client, whatever the header says
    assert_eq!(
        client(&none, &["198.51.100.7"], "127.0.0.1"),
        Some(ip("127.0.0.1"))
    );
}

#[test]
fn a_list_is_networks_and_single_addresses() {
    let set = TrustedProxies::from_env_value(Some(" 203.0.113.0/24 , 2001:db8::/32,198.51.100.9 "))
        .unwrap();
    assert_eq!(set.len(), 3);
    assert!(set.trusts(ip("203.0.113.200")));
    assert!(!set.trusts(ip("203.0.114.1")));
    assert!(set.trusts(ip("2001:db8:ffff::1")));
    assert!(!set.trusts(ip("2001:db9::1")));
    assert!(set.trusts(ip("198.51.100.9")));
    assert!(!set.trusts(ip("198.51.100.10")));
    // the default ranges are NOT in a list that does not name them
    assert!(!set.trusts(ip("127.0.0.1")));
    // VEZHA-161 TL review (F3): /0 used to be accepted ("everything of its family"), which made
    // every peer a proxy and the client-written left-most entry the judge. It is refused now; a
    // single address is /32 or /128 and stays valid
    for all in ["0.0.0.0/0", "::/0", "10.0.0.0/0", "10.0.0.1 / 0"] {
        let error = TrustedProxies::parse(all).expect_err(&format!("{all:?} must not parse"));
        assert!(error.contains(TRUSTED_PROXY_CIDRS_KEY), "{error}");
    }
    assert!(TrustedProxies::parse("10.0.0.0/1").is_ok());
    assert!(TrustedProxies::parse("198.51.100.9/32").is_ok());
    assert!(TrustedProxies::parse("2001:db8::1/128").is_ok());
}

#[test]
fn a_malformed_list_is_an_error_not_a_silent_default() {
    for bad in [
        "garbage",
        "10.0.0.0/33",
        "::1/129",
        "10.0.0.0/",
        "10.0.0.0/x",
        "10.0.0.0/8,,192.168.0.0/16",
        "10.0.0.0/8,",
        "10.0.0.0/-1",
        "10.0.0.0/8 192.168.0.0/16",
    ] {
        let error = TrustedProxies::from_env_value(Some(bad))
            .expect_err(&format!("{bad:?} must not parse"));
        assert!(error.contains(TRUSTED_PROXY_CIDRS_KEY), "{error}");
    }
}

#[test]
fn startup_reads_the_variable_through_the_lookup() {
    let default = crate::trusted_proxies_from_lookup(&|_| None).expect("the default");
    assert_eq!(*default, TrustedProxies::default());
    let lookup = |key: &str| (key == "TRUSTED_PROXY_CIDRS").then(|| "192.0.2.0/24".to_string());
    let set = crate::trusted_proxies_from_lookup(&lookup).expect("a list");
    assert!(set.trusts(ip("192.0.2.8")) && !set.trusts(ip("10.0.0.1")));
    let bad = |key: &str| (key == "TRUSTED_PROXY_CIDRS").then(|| "not-a-network".to_string());
    assert!(crate::trusted_proxies_from_lookup(&bad).is_err());
}

#[test]
fn an_untrusted_peer_is_the_client_and_its_header_is_ignored() {
    let set = TrustedProxies::default();
    for lines in [
        &[][..],
        &["10.0.0.1"][..],
        &["198.51.100.7"][..],
        &["198.51.100.7, 10.0.0.1"][..],
        &["garbage"][..],
    ] {
        assert_eq!(
            client(&set, lines, "203.0.113.50"),
            Some(ip("203.0.113.50")),
            "{lines:?}"
        );
    }
    // an IPv4-mapped peer is its IPv4 address
    assert_eq!(
        client(&set, &["198.51.100.7"], "::ffff:203.0.113.50"),
        Some(ip("203.0.113.50"))
    );
}

#[test]
fn a_trusted_peer_gives_the_right_most_untrusted_entry() {
    let set = TrustedProxies::default();
    // one entry
    assert_eq!(
        client(&set, &["198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    // several entries: what the client wrote to the LEFT is never read once an entry to its right
    // is not ours
    assert_eq!(
        client(&set, &["1.1.1.1, 2.2.2.2, 198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    assert_eq!(
        client(&set, &["198.51.100.7, 2.2.2.2"], "10.0.0.2"),
        Some(ip("2.2.2.2")),
        "the right-most untrusted entry, not the first one"
    );
    // proxies of ours at the right end are skipped
    assert_eq!(
        client(
            &set,
            &["9.9.9.9, 198.51.100.7, 10.1.1.1, 172.16.5.5"],
            "10.0.0.2"
        ),
        Some(ip("198.51.100.7"))
    );
    // a forged trusted-looking entry to the left changes nothing
    assert_eq!(
        client(&set, &["10.0.0.99, 198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    // ports, brackets and IPv4-mapped IPv6 are read as addresses
    assert_eq!(
        client(&set, &["198.51.100.7:4433"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    assert_eq!(
        client(&set, &["[2001:db8::5]:443"], "10.0.0.2"),
        Some(ip("2001:db8::5"))
    );
    assert_eq!(
        client(&set, &["::ffff:198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    // several header lines count as one list, the last line is the right end
    assert_eq!(
        client(&set, &["1.1.1.1", "198.51.100.7, 10.0.0.3"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    assert_eq!(
        client(&set, &["198.51.100.7, 10.0.0.3", "2.2.2.2"], "10.0.0.2"),
        Some(ip("2.2.2.2"))
    );
}

#[test]
fn a_trusted_peer_with_no_entry_or_only_trusted_entries() {
    let set = TrustedProxies::default();
    // nothing to read: the peer is the client
    assert_eq!(client(&set, &[], "127.0.0.1"), Some(ip("127.0.0.1")));
    // every entry is ours: the left-most one is the client (a client inside the private ranges)
    assert_eq!(
        client(&set, &["10.9.9.9, 10.1.1.1"], "10.0.0.2"),
        Some(ip("10.9.9.9"))
    );
}

#[test]
fn an_entry_that_is_not_an_address_is_not_guessed() {
    let set = TrustedProxies::default();
    // the right-most entry is the one our proxy wrote: if it is not an address nothing is trusted
    assert_eq!(client(&set, &["198.51.100.7, garbage"], "10.0.0.2"), None);
    assert_eq!(client(&set, &["198.51.100.7, "], "10.0.0.2"), None);
    assert_eq!(client(&set, &["unknown"], "10.0.0.2"), None);
    // junk to the LEFT of an untrusted entry is never reached
    assert_eq!(
        client(&set, &["garbage, 198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    // an entry longer than any address
    let long = "9".repeat(80);
    assert_eq!(client(&set, &[long.as_str()], "10.0.0.2"), None);
    // bytes outside ASCII in an entry that is not read do not throw the line away
    let mut map = HeaderMap::new();
    map.insert(
        "x-forwarded-for",
        HeaderValue::from_bytes(b"\xff\xfe, 198.51.100.7").expect("opaque bytes are a value"),
    );
    assert_eq!(
        set.client_address(&map, Some(ip("10.0.0.2"))),
        Some(ip("198.51.100.7"))
    );
}

#[test]
fn a_chain_of_only_our_proxies_longer_than_the_bound_gives_no_address() {
    let set = TrustedProxies::default();
    let chain = vec!["10.0.0.1"; MAX_FORWARDED_ENTRIES + 1].join(", ");
    assert_eq!(client(&set, &[chain.as_str()], "10.0.0.2"), None);
    let ok = vec!["10.0.0.1"; MAX_FORWARDED_ENTRIES].join(", ");
    assert_eq!(
        client(&set, &[ok.as_str()], "10.0.0.2"),
        Some(ip("10.0.0.1"))
    );
}

#[test]
fn no_peer_is_no_address() {
    let set = TrustedProxies::default();
    assert_eq!(set.client_address(&headers(&["198.51.100.7"]), None), None);
}
