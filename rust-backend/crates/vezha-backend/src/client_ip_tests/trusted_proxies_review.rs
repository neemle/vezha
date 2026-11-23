//! VEZHA-161 TL review: F3 (a `/0` network is refused at parse time and a public network is
//! named by one start-up WARN) and F4 (a proxy chain count above 1 with `TRUSTED_PROXY_CIDRS`
//! unset is named by one start-up WARN).

use std::net::IpAddr;

use crate::client_ip::{TRUSTED_PROXY_CIDRS_KEY, TrustedProxies, proxy_chain_warning};

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// F3: a prefix of 0, for both families, in any list position, stops the start and the message
/// names the value. The /0 that made every peer a trusted proxy can no longer be configured.
#[test]
fn a_zero_prefix_is_refused_for_both_families_and_the_error_names_the_value() {
    for (list, named) in [
        ("0.0.0.0/0", "0.0.0.0/0"),
        ("::/0", "::/0"),
        ("10.0.0.0/8, 0.0.0.0/0", "0.0.0.0/0"),
        ("::/0, 10.0.0.0/8", "::/0"),
        ("192.0.2.0/0", "192.0.2.0/0"),
        // an IPv4-mapped network is its IPv4 network
        ("::ffff:0.0.0.0/0", "::ffff:0.0.0.0/0"),
    ] {
        let error = TrustedProxies::from_env_value(Some(list))
            .expect_err(&format!("{list:?} must stop the start"));
        assert!(error.contains(TRUSTED_PROXY_CIDRS_KEY), "{error}");
        assert!(error.contains(named), "the error names the value: {error}");
    }
    // the smallest accepted network of each family, and the single addresses
    let wide = TrustedProxies::parse("128.0.0.0/1, 8000::/1").unwrap();
    assert!(wide.trusts(ip("200.1.1.1")) && !wide.trusts(ip("100.1.1.1")));
    assert!(wide.trusts(ip("8001::1")) && !wide.trusts(ip("2001:db8::1")));
    let single = TrustedProxies::parse("192.0.2.7, 2001:db8::7").unwrap();
    assert!(single.trusts(ip("192.0.2.7")) && !single.trusts(ip("192.0.2.8")));
    assert!(single.trusts(ip("2001:db8::7")) && !single.trusts(ip("2001:db8::8")));
}

/// F3: the start-up reads the variable through the lookup, so a /0 stops the start there too.
#[test]
fn startup_stops_on_a_zero_prefix() {
    let lookup = |key: &str| (key == "TRUSTED_PROXY_CIDRS").then(|| "0.0.0.0/0".to_string());
    let error = crate::trusted_proxies_from_lookup(&lookup).expect_err("a /0 stops the start");
    assert!(error.contains("0.0.0.0/0"), "{error}");
}

/// F3: the one WARN names every configured network that is not inside the default private set,
/// and nothing else; the default set, `none` and private lists say nothing.
#[test]
fn a_network_outside_the_private_set_is_named_and_a_private_one_is_not() {
    for quiet in [
        "none",
        "10.0.0.0/8",
        "10.1.2.0/24, 192.168.4.5, 172.16.0.0/12, 127.0.0.1",
        "fd00::/8, ::1",
        "fc00::/7",
    ] {
        let set = TrustedProxies::parse(quiet).unwrap();
        assert_eq!(set.public_networks_warning(), None, "{quiet}");
    }
    assert_eq!(TrustedProxies::default().public_networks_warning(), None);

    let set =
        TrustedProxies::parse("10.0.0.0/8, 203.0.113.0/24, 2001:db8::/32, 192.168.1.1").unwrap();
    assert_eq!(
        set.networks_outside_the_private_set(),
        ["203.0.113.0/24", "2001:db8::/32"]
    );
    let warning = set.public_networks_warning().expect("a warning");
    assert!(warning.contains("203.0.113.0/24") && warning.contains("2001:db8::/32"));
    assert!(
        !warning.contains("10.0.0.0/8") && !warning.contains("192.168.1.1"),
        "private networks are not named: {warning}"
    );
    // a network that only partly overlaps a private range is outside it: 10.0.0.0/7 holds 11.x
    // and 192.168.0.0/15 holds 192.169.x
    let wide = TrustedProxies::parse("10.0.0.0/7, 192.168.0.0/15").unwrap();
    assert_eq!(
        wide.networks_outside_the_private_set(),
        ["10.0.0.0/7", "192.168.0.0/15"]
    );
    // no secret and no list the operator did not write
    assert!(!warning.contains("127.0.0.0"), "{warning}");
}

/// F4: more than one hop with no `TRUSTED_PROXY_CIDRS` is named once; one hop, no hop, or a list
/// that is set (even blank is "unset") are as they were.
#[test]
fn a_proxy_chain_with_the_default_networks_is_named() {
    for count in [2usize, 3, 16] {
        for unset in [None, Some(""), Some("   ")] {
            let line = proxy_chain_warning(count, unset)
                .unwrap_or_else(|| panic!("count {count}, {unset:?}: a warning"));
            assert!(line.contains(&count.to_string()), "{line}");
            assert!(line.contains(TRUSTED_PROXY_CIDRS_KEY), "{line}");
        }
    }
    for (count, set) in [
        (0usize, None),
        (1, None),
        (2, Some("10.0.0.0/8")),
        (3, Some("none")),
        (16, Some("203.0.113.0/24")),
    ] {
        assert_eq!(proxy_chain_warning(count, set), None, "{count} {set:?}");
    }
}

/// F4 through the start-up function: the lookup decides (nothing here reads the environment).
#[test]
fn startup_reads_the_count_and_the_list_for_the_chain_warning() {
    let lookup = |count: &'static str, cidrs: Option<&'static str>| {
        move |key: &str| match key {
            "TRUSTED_PROXY_COUNT" => Some(count.to_string()),
            "TRUSTED_PROXY_CIDRS" => cidrs.map(str::to_string),
            _ => None,
        }
    };
    assert!(crate::proxy_chain_warning_from_lookup(&lookup("2", None)).is_some());
    assert!(crate::proxy_chain_warning_from_lookup(&lookup("1", None)).is_none());
    assert!(crate::proxy_chain_warning_from_lookup(&lookup("2", Some("10.0.0.0/8"))).is_none());
    // a malformed count is reported by the guards, not here: no warning, no panic
    assert!(crate::proxy_chain_warning_from_lookup(&lookup("many", None)).is_none());
}
