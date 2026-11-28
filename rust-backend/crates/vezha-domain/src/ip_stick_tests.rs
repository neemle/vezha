//! VEZHA-34 D4: the pure rules of `ip_stick_mode` (`ip_stick`) and the address parser they read (`client_address`), over
//! `core::net` values. The cases of the backend's old inline tests and of its QA file (`ip_stick_qa_tests.rs`), plus a grid
//! against a reference written from the module text.

use core::net::IpAddr;

use super::client_address::{MAX_ENTRY_LEN, parse_address};
use super::ip_stick::*;

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().expect("an address"))
}

fn addr(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

#[test]
fn only_a_server_that_must_stick_and_is_elsewhere_mismatches() {
    assert!(is_mismatch(false, "203.0.113.50", ip("198.51.100.9")));
    assert!(!is_mismatch(false, "203.0.113.50", ip("203.0.113.50")));
    // the stick is ON: never
    assert!(!is_mismatch(true, "203.0.113.50", ip("198.51.100.9")));
    // no pinned address yet (NULL is read as '' by the policy statement)
    assert!(!is_mismatch(false, "", ip("198.51.100.9")));
    // a pinned text that is no address (never written by the hub), or a list
    assert!(!is_mismatch(false, "not-an-address", ip("198.51.100.9")));
    assert!(!is_mismatch(
        false,
        "203.0.113.50, 198.51.100.9",
        ip("198.51.100.9")
    ));
    // no effective address: nothing to compare
    assert!(!is_mismatch(false, "203.0.113.50", None));
}

#[test]
fn addresses_are_compared_as_addresses_not_as_text() {
    let same: [(&str, &str); 12] = [
        ("203.0.113.50", "203.0.113.50"),
        (" 203.0.113.50 ", "203.0.113.50"),
        ("203.0.113.50", "::ffff:203.0.113.50"),
        ("::ffff:203.0.113.50", "203.0.113.50"),
        ("::ffff:cb00:7132", "203.0.113.50"),
        ("203.0.113.50:443", "203.0.113.50"),
        ("[::1]:8080", "::1"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("2001:DB8:0:0:0:0:0:ABCD", "2001:db8::abcd"),
        ("[2001:db8::abcd]", "2001:db8::abcd"),
        ("[2001:db8::abcd]:1", "2001:db8:0::abcd"),
        ("::", "0:0:0:0:0:0:0:0"),
    ];
    for (pinned, effective) in same {
        assert!(
            !is_mismatch(false, pinned, ip(effective)),
            "{pinned} and {effective} are one address"
        );
    }
    let different: [(&str, &str); 7] = [
        ("203.0.113.50", "203.0.113.51"),
        ("203.0.113.50", "::ffff:203.0.113.51"),
        // IPv4-compatible (deprecated) is not IPv4-mapped
        ("203.0.113.50", "::203.0.113.50"),
        ("203.0.113.50", "64:ff9b::203.0.113.50"),
        ("::1", "127.0.0.1"),
        ("2001:db8::1", "2001:db8:0:1::1"),
        ("203.0.113.50", "2001:db8::1"),
    ];
    for (pinned, effective) in different {
        assert!(
            is_mismatch(false, pinned, ip(effective)),
            "{pinned} and {effective} are two addresses"
        );
        assert!(!is_mismatch(true, pinned, ip(effective)), "stick ON");
    }
}

#[test]
fn the_pinned_text_is_the_canonical_one_and_a_fixed_point() {
    assert_eq!(pinned_text(addr("203.0.113.50")), "203.0.113.50");
    assert_eq!(pinned_text(addr("::ffff:203.0.113.50")), "203.0.113.50");
    assert_eq!(pinned_text(addr("2001:0db8:0:0:0:0:0:1")), "2001:db8::1");
    for sample in ["0.0.0.0", "255.255.255.255", "::", "::1", "2001:db8::1"] {
        let once = pinned_text(addr(sample));
        assert_eq!(parse_address(&once), Some(addr(sample)), "{sample}");
        assert_eq!(pinned_text(parse_address(&once).unwrap()), once, "{sample}");
    }
}

#[test]
fn the_pin_is_written_only_when_the_row_would_change_and_never_for_a_geo_blocked_address() {
    // mode TRUE: only when the canonical text differs from the stored pin
    assert!(!pin_wanted(
        true,
        "203.0.113.50",
        addr("203.0.113.50"),
        false
    ));
    assert!(pin_wanted(
        true,
        "203.0.113.50",
        addr("198.51.100.9"),
        false
    ));
    assert!(pin_wanted(true, "", addr("198.51.100.9"), false));
    assert!(!pin_wanted(
        true,
        "203.0.113.50",
        addr("::ffff:203.0.113.50"),
        false
    ));
    // mode FALSE: only while no pin is known, never to replace one (a pin that is no address is still a pin)
    assert!(pin_wanted(false, "", addr("198.51.100.9"), false));
    assert!(!pin_wanted(
        false,
        "203.0.113.50",
        addr("198.51.100.9"),
        false
    ));
    assert!(!pin_wanted(false, "junk", addr("198.51.100.9"), false));
    // F3: a geo-blocked address is never pinned, whatever the mode and the pin
    for mode in [true, false] {
        for stored in ["", "203.0.113.50"] {
            assert!(!pin_wanted(mode, stored, addr("198.51.100.9"), true));
        }
    }
}

#[test]
fn the_hello_re_decides_against_what_stands_after_the_pin() {
    let state = |pinned: &str, mode| PinState {
        pinned_ip: pinned.to_string(),
        ip_stick_mode: mode,
    };
    assert!(mismatch_after_pin(
        &state("203.0.113.50", false),
        ip("198.51.100.9")
    ));
    assert!(!mismatch_after_pin(
        &state("203.0.113.50", false),
        ip("203.0.113.50")
    ));
    assert!(!mismatch_after_pin(
        &state("203.0.113.50", true),
        ip("198.51.100.9")
    ));
    assert!(!mismatch_after_pin(&state("", false), ip("198.51.100.9")));
}

#[test]
fn the_decisions_over_a_grid_follow_the_reference() {
    let addresses = [
        "203.0.113.50",
        "198.51.100.9",
        "::ffff:203.0.113.50",
        "2001:db8::1",
        "2001:0db8:0:0:0:0:0:1",
        "::1",
    ];
    let pins = [
        "",
        "203.0.113.50",
        "::ffff:203.0.113.50",
        "[2001:db8::1]:443",
        "203.0.113.50:8443",
        " 203.0.113.50 ",
        "2001:DB8::1",
        "not-an-address",
        "203.0.113.50, 198.51.100.9",
        "999.1.1.1",
        "203.0.113.50%eth0",
        "::1",
        "localhost",
    ];
    for mode in [false, true] {
        for pinned in pins {
            for eff in addresses {
                let effective = addr(eff);
                let want =
                    !mode && parse_address(pinned).is_some_and(|p| p != effective.to_canonical());
                assert_eq!(
                    is_mismatch(mode, pinned, Some(effective)),
                    want,
                    "{mode} {pinned:?} {eff}"
                );
                let base = if mode {
                    pinned != pinned_text(effective)
                } else {
                    pinned.is_empty()
                };
                assert_eq!(pin_wanted(mode, pinned, effective, false), base);
                assert!(!pin_wanted(mode, pinned, effective, true));
            }
            assert!(!is_mismatch(mode, pinned, None));
        }
    }
}

#[test]
fn an_address_is_read_as_a_proxy_writes_it_and_nothing_else_is() {
    // the cap (64 bytes) is applied BEFORE the padding is trimmed
    let at_limit = format!("{}1.1.1.1", " ".repeat(MAX_ENTRY_LEN - 7));
    let over_limit = format!("{}1.1.1.1", " ".repeat(MAX_ENTRY_LEN - 6));
    assert_eq!(MAX_ENTRY_LEN, 64);
    let table: Vec<(&str, Option<IpAddr>)> = vec![
        ("192.0.2.1", ip("192.0.2.1")),
        ("192.0.2.1:443", ip("192.0.2.1")),
        (" 192.0.2.1 ", ip("192.0.2.1")),
        ("2001:db8::1", ip("2001:db8::1")),
        ("[2001:db8::1]", ip("2001:db8::1")),
        ("[2001:db8::1]:443", ip("2001:db8::1")),
        ("::ffff:192.0.2.1", ip("192.0.2.1")),
        ("[::ffff:192.0.2.1]", ip("192.0.2.1")),
        ("::ffff:c000:201", ip("192.0.2.1")),
        ("0.0.0.0", ip("0.0.0.0")),
        (at_limit.as_str(), ip("1.1.1.1")),
        (over_limit.as_str(), None),
        ("", None),
        ("   ", None),
        ("example.com", None),
        ("example.com:443", None),
        ("192.0.2.1:", None),
        ("192.0.2.1:99999", None),
        ("192.0.2.1, 192.0.2.2", None),
        ("256.0.0.1", None),
        ("192.0.2", None),
        ("fe80::1%eth0", None),
        ("[fe80::1%eth0]", None),
        ("[2001:db8::1", None),
        ("2001:db8::1]", None),
        ("[192.0.2.1]", None),
        ("[[::1]]", None),
        ("\u{ff11}92.0.2.1", None),
        ("0x7f.0.0.1", None),
        ("0177.0.0.1", None),
        ("1", None),
    ];
    for (token, want) in table {
        assert_eq!(parse_address(token), want, "{token:?}");
    }
}
