//! QA (independent), VEZHA-161: what `trusted_proxies.rs` does not pin. Found by mutating the
//! production code (see `rust-backend/TESTING.md`, section VEZHA-161, "QA"): `none` is read
//! case-insensitively and ONLY alone (a list that mixes it with networks is an error, never a
//! silent "trust nobody"), the networks of a list end exactly at their prefix (a boundary on each
//! side, IPv4 and IPv6), the unique-local range is `fc00::/7` (both halves), host bits of a
//! network are ignored, an IPv4-mapped trusted peer is its IPv4 address, header lines are one
//! list, and what a trusted proxy can write that is NOT an address is never guessed.

use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderValue};

use crate::client_ip::{TRUSTED_PROXY_CIDRS_KEY, TrustedProxies};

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

fn set(list: &str) -> TrustedProxies {
    TrustedProxies::from_env_value(Some(list)).unwrap_or_else(|e| panic!("{list:?}: {e}"))
}

#[test]
fn none_is_read_in_any_case_and_only_when_it_is_the_whole_value() {
    for none in ["none", "NONE", "None", "  nOnE  "] {
        let proxies = set(none);
        assert_eq!(proxies.len(), 0, "{none:?}");
        assert!(!proxies.trusts(ip("127.0.0.1")), "{none:?}");
        assert_eq!(
            client(&proxies, &["198.51.100.7"], "10.0.0.2"),
            Some(ip("10.0.0.2")),
            "{none:?}: the peer is the client"
        );
    }
    // `none` next to a network, or a word that only starts with it: an error naming the variable,
    // never a set that silently trusts nobody (or something else)
    for bad in [
        "none,10.0.0.0/8",
        "10.0.0.0/8,none",
        "none, none",
        "none 10.0.0.0/8",
        "nonexistent",
        "nones",
        "no",
    ] {
        let error = TrustedProxies::from_env_value(Some(bad))
            .expect_err(&format!("{bad:?} must not parse"));
        assert!(error.contains(TRUSTED_PROXY_CIDRS_KEY), "{bad:?}: {error}");
    }
}

#[test]
fn a_network_ends_exactly_at_its_prefix_on_both_sides() {
    // (list, inside, outside)
    for (list, inside, outside) in [
        ("10.0.0.0/9", "10.127.255.255", "10.128.0.0"),
        ("10.0.0.0/9", "10.0.0.0", "9.255.255.255"),
        ("0.0.0.0/1", "127.255.255.255", "128.0.0.0"),
        ("128.0.0.0/1", "128.0.0.0", "127.255.255.255"),
        ("192.0.2.4/31", "192.0.2.5", "192.0.2.6"),
        ("192.0.2.4/31", "192.0.2.4", "192.0.2.3"),
        ("192.0.2.4/32", "192.0.2.4", "192.0.2.5"),
        ("192.0.2.4", "192.0.2.4", "192.0.2.3"),
        ("172.16.0.0/12", "172.31.255.255", "172.32.0.0"),
        ("172.16.0.0/12", "172.16.0.0", "172.15.255.255"),
        ("2001:db8::/127", "2001:db8::1", "2001:db8::2"),
        ("2001:db8::/33", "2001:db8:7fff::1", "2001:db8:8000::"),
        ("2001:db8::1/128", "2001:db8::1", "2001:db8::2"),
        ("2001:db8::1", "2001:db8::1", "2001:db8::"),
        ("8000::/1", "ffff::1", "7fff::1"),
    ] {
        let proxies = set(list);
        assert!(proxies.trusts(ip(inside)), "{list}: {inside} is inside");
        assert!(!proxies.trusts(ip(outside)), "{list}: {outside} is outside");
    }
    // the family of a network is the family of its addresses: an IPv4 /0 says nothing of IPv6
    assert!(!set("0.0.0.0/0").trusts(ip("::1")));
    assert!(!set("::/0").trusts(ip("127.0.0.1")));
    assert!(set("::/0").trusts(ip("2001:db8::1")));
}

#[test]
fn the_unique_local_range_is_fc00_slash_7_both_halves() {
    let default = TrustedProxies::default();
    for inside in [
        "fc00::",
        "fc00::1",
        "fcff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fd00::",
        "fd00::1",
        "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(default.trusts(ip(inside)), "{inside}");
    }
    for outside in [
        "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fe00::",
        "fe80::1",
        "2001:db8::1",
        "::2",
        "::",
    ] {
        assert!(!default.trusts(ip(outside)), "{outside}");
    }
}

#[test]
fn the_host_bits_of_a_network_are_ignored_and_spaces_around_the_slash_are_allowed() {
    let proxies = set("10.1.2.3/8, 192.0.2.77/24 , 2001:db8:1:2::9/64, 203.0.113.0 / 24");
    assert!(proxies.trusts(ip("10.200.0.1")));
    assert!(proxies.trusts(ip("192.0.2.1")) && !proxies.trusts(ip("192.0.3.1")));
    assert!(proxies.trusts(ip("2001:db8:1:2:ffff::1")) && !proxies.trusts(ip("2001:db8:1:3::1")));
    assert!(proxies.trusts(ip("203.0.113.9")) && !proxies.trusts(ip("203.0.114.9")));
}

#[test]
fn an_ipv4_mapped_peer_or_proxy_is_its_ipv4_address() {
    let default = TrustedProxies::default();
    // a trusted proxy that reaches us over a dual-stack socket as ::ffff:10.0.0.2 is trusted, its
    // header is read
    for peer in ["::ffff:10.0.0.2", "::ffff:127.0.0.1", "::ffff:192.168.1.1"] {
        assert_eq!(
            client(&default, &["198.51.100.7"], peer),
            Some(ip("198.51.100.7")),
            "{peer}"
        );
    }
    // an untrusted mapped peer is the client, as its IPv4 address (never the mapped form)
    assert_eq!(
        client(&default, &["198.51.100.7"], "::ffff:203.0.113.5"),
        Some(ip("203.0.113.5"))
    );
    // a mapped single address in the list is the IPv4 address
    let listed = set("::ffff:10.0.0.1");
    assert!(listed.trusts(ip("10.0.0.1")) && listed.trusts(ip("::ffff:10.0.0.1")));
    assert!(!listed.trusts(ip("10.0.0.2")));
    // an entry written in the mapped form to the right of the client is one of our proxies
    assert_eq!(
        client(&default, &["198.51.100.7, ::ffff:10.0.0.9"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    // a mapped NETWORK is not a thing: an error, not a silent no-match
    let error = TrustedProxies::from_env_value(Some("::ffff:10.0.0.0/104")).expect_err("mapped");
    assert!(error.contains(TRUSTED_PROXY_CIDRS_KEY), "{error}");
}

#[test]
fn several_header_lines_are_one_list_and_the_last_line_is_the_right_end() {
    let default = TrustedProxies::default();
    assert_eq!(
        client(
            &default,
            &["198.51.100.7, 10.0.0.3", "10.0.0.4"],
            "10.0.0.2"
        ),
        Some(ip("198.51.100.7")),
        "a proxy line after the client's line"
    );
    assert_eq!(
        client(
            &default,
            &["198.51.100.7", "10.0.0.3", "10.0.0.4"],
            "10.0.0.2"
        ),
        Some(ip("198.51.100.7")),
        "one line per proxy"
    );
    assert_eq!(
        client(&default, &["10.0.0.4", "198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7")),
        "the client's line last"
    );
    // a forged line written FIRST by the caller never outranks what our proxy appended
    assert_eq!(
        client(&default, &["192.0.2.1", "198.51.100.7"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
    // the same through an untrusted peer: nothing is read
    assert_eq!(
        client(&default, &["198.51.100.7", "10.0.0.3"], "203.0.113.5"),
        Some(ip("203.0.113.5"))
    );
}

#[test]
fn what_a_trusted_proxy_can_write_that_is_not_an_address_is_not_guessed() {
    let default = TrustedProxies::default();
    for entry in [
        // an empty value, only spaces, a lone comma
        "",
        "   ",
        ",",
        ", ,",
        // a zone, an unclosed bracket, a bracket with garbage, a port alone, a name
        "fe80::1%eth0",
        "[2001:db8::5",
        "[garbage]",
        "[2001:db8::5]:",
        ":443",
        "localhost",
        "198.51.100.7:",
        "198.51.100.7:70000",
        "198.51.100.7/32",
        "198.51.100.256",
        "0x7f.0.0.1",
        "198.051.100.7",
    ] {
        assert_eq!(
            client(&default, &[entry], "10.0.0.2"),
            None,
            "{entry:?} must give no address"
        );
    }
    // a bracketed IPv6 without a port is an address
    assert_eq!(
        client(&default, &["[2001:db8::5]"], "10.0.0.2"),
        Some(ip("2001:db8::5"))
    );
    // tabs around an entry are white space too
    assert_eq!(
        client(&default, &["\t198.51.100.7\t"], "10.0.0.2"),
        Some(ip("198.51.100.7"))
    );
}

#[test]
fn a_client_behind_two_proxies_needs_the_second_proxy_to_be_listed() {
    // proxy 1 (203.0.113.9) is a public CDN edge, proxy 2 (10.0.0.2) is ours
    let line = ["198.51.100.7, 203.0.113.9"];
    assert_eq!(
        client(&TrustedProxies::default(), &line, "10.0.0.2"),
        Some(ip("203.0.113.9")),
        "an unlisted edge is the client: the edge's country is judged, never an address to its left"
    );
    let listed = set("10.0.0.0/8, 203.0.113.0/24");
    assert_eq!(
        client(&listed, &line, "10.0.0.2"),
        Some(ip("198.51.100.7")),
        "the listed edge is skipped"
    );
    // a loopback peer (the default set) is not trusted once the list does not name it
    assert_eq!(client(&listed, &line, "127.0.0.1"), Some(ip("127.0.0.1")));
    // an entry equal to the peer, peer untrusted: the header is not read at all
    assert_eq!(
        client(&listed, &["127.0.0.1"], "127.0.0.1"),
        Some(ip("127.0.0.1"))
    );
}

/// The two places where a process builds the runtime of the agent ingress (`MODE=ingress` and the
/// embedded one of the all-in-one process) read `TRUSTED_PROXY_CIDRS` once at start. No test starts
/// either (both need the environment of a deployment), so a build that forgot the call in one of
/// them would run the default set whatever the operator wrote and every other test would stay
/// green (found by removing the call, see TESTING.md). This pins the wiring in the source of both.
#[test]
fn both_processes_that_serve_the_ingress_read_the_trusted_proxy_variable() {
    let source = include_str!("../main.rs");
    let body_of = |start: &str| -> &str {
        let from = source
            .find(start)
            .unwrap_or_else(|| panic!("{start} is gone: update this pin"));
        let rest = &source[from..];
        let end = rest.find("\n}\n").expect("the end of the function");
        &rest[..end]
    };
    for function in [
        "async fn build_grpc_runtime_state(",
        "async fn start_embedded_grpc(",
    ] {
        let body = body_of(function);
        assert!(
            body.contains(".with_trusted_proxies("),
            "{function} does not give its runtime the trusted-proxy set"
        );
        assert!(
            body.contains("trusted_proxies_from_lookup(&env_lookup)"),
            "{function} does not read TRUSTED_PROXY_CIDRS through the environment lookup"
        );
    }
    // a malformed value stops the start: the error is propagated, not defaulted
    assert!(
        !body_of("async fn build_grpc_runtime_state(").contains("unwrap_or_default()"),
        "a bad TRUSTED_PROXY_CIDRS must stop the start"
    );
}
