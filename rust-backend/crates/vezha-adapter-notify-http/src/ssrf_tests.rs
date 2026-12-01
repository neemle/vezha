//! The SSRF corpus (VEZHA-208 S7a): the address table and the URL rules, with the spellings an attacker uses. Pure: no socket.

use std::net::IpAddr;

use reqwest::Url;
use vezha_application::ChannelErrorKind;

use crate::ssrf::{BlockClass, Cidr, HttpPolicy, check_url, classify_ip};

fn ip(text: &str) -> IpAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("{text} is an address"))
}

fn class(text: &str) -> Option<BlockClass> {
    classify_ip(ip(text))
}

fn strict_verdict(url: &str) -> Result<(), ChannelErrorKind> {
    let parsed = Url::parse(url).unwrap_or_else(|e| panic!("{url} parses: {e}"));
    check_url(&parsed, &HttpPolicy::strict(), "url").map_err(|e| e.kind)
}

#[test]
fn every_range_of_the_table_is_refused_at_both_ends_and_public_neighbours_pass() {
    use BlockClass::*;
    let refused: &[(&str, BlockClass)] = &[
        ("0.0.0.0", Unspecified),
        ("0.255.255.255", Unspecified),
        ("10.0.0.0", Private),
        ("10.255.255.255", Private),
        ("172.16.0.0", Private),
        ("172.31.255.255", Private),
        ("192.168.0.0", Private),
        ("192.168.255.255", Private),
        ("100.64.0.0", CarrierGrade),
        ("100.100.100.200", Metadata), // the Alibaba metadata address (inside the carrier-grade range: never re-allowable)
        ("168.63.129.16", Metadata),   // the Azure wire server (a public address)
        ("100.127.255.255", CarrierGrade),
        ("127.0.0.1", Loopback),
        ("127.255.255.254", Loopback),
        ("169.254.0.1", LinkLocal),
        ("169.254.169.254", LinkLocal), // AWS, GCP, Azure, DigitalOcean metadata
        ("169.254.255.255", LinkLocal),
        ("192.0.0.0", Reserved),
        ("192.0.0.192", Reserved), // the Oracle Cloud metadata address
        ("192.0.2.1", Reserved),
        ("192.88.99.1", Reserved),
        ("198.18.0.1", Reserved),
        ("198.19.255.255", Reserved),
        ("198.51.100.1", Reserved),
        ("203.0.113.1", Reserved),
        ("224.0.0.1", Multicast),
        ("239.255.255.255", Multicast),
        ("240.0.0.1", Reserved),
        ("255.255.255.254", Reserved),
        ("255.255.255.255", Reserved),
        ("::", Unspecified),
        ("::1", Loopback),
        ("fc00::1", Private),
        ("fd00:ec2::254", Metadata), // the AWS IPv6 metadata address (inside unique-local: never re-allowable)
        ("fdff:ffff::1", Private),
        ("fe80::1", LinkLocal),
        ("febf::1", LinkLocal),
        ("fec0::1", Reserved),
        ("ff02::1", Multicast),
        ("100::1", Reserved),
        ("2001:db8::1", Reserved),
        ("2001::1", Reserved),      // Teredo
        ("2001:10::1", Reserved),   // ORCHID
        ("2001:20::1", Reserved),   // ORCHIDv2
        ("64:ff9b:1::1", Reserved), // local-use NAT64
    ];
    for (text, expected) in refused {
        assert_eq!(class(text), Some(*expected), "{text}");
    }
    let public = [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.1",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "223.255.255.255",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2a00:1450:4001::1",
        "fbff::1",
        "fe7f::1",
    ];
    for text in public {
        assert_eq!(class(text), None, "{text} is a public address");
    }
}

#[test]
fn ipv6_forms_that_carry_an_ipv4_address_are_judged_by_it() {
    use BlockClass::*;
    let cases: &[(&str, Option<BlockClass>)] = &[
        // IPv4-mapped
        ("::ffff:127.0.0.1", Some(Loopback)),
        ("::ffff:7f00:1", Some(Loopback)),
        ("::ffff:10.1.2.3", Some(Private)),
        ("::ffff:169.254.169.254", Some(LinkLocal)),
        ("::ffff:192.168.0.1", Some(Private)),
        ("::ffff:8.8.8.8", None),
        // IPv4-compatible (deprecated)
        ("::127.0.0.1", Some(Loopback)),
        ("::10.0.0.1", Some(Private)),
        ("::8.8.8.8", None),
        // NAT64
        ("64:ff9b::7f00:1", Some(Loopback)),
        ("64:ff9b::a9fe:a9fe", Some(LinkLocal)),
        ("64:ff9b::808:808", None),
        // IPv4-translated (SIIT, RFC 2765: a translator turns it into the IPv4 address)
        ("::ffff:0:7f00:1", Some(Loopback)),
        ("::ffff:0:a9fe:a9fe", Some(LinkLocal)),
        ("::ffff:0:a00:1", Some(Private)),
        ("::ffff:0:808:808", None),
        // 6to4 (2002:AABB:CCDD::/48 carries AA.BB.CC.DD)
        ("2002:7f00:1::1", Some(Loopback)),
        ("2002:a00:1::1", Some(Private)),
        ("2002:a9fe:a9fe::1", Some(LinkLocal)),
        ("2002:808:808::1", None),
    ];
    for (text, expected) in cases {
        assert_eq!(class(text), *expected, "{text}");
    }
}

#[test]
fn the_url_parser_reads_every_spelling_of_a_loopback_or_private_address_as_that_address() {
    // decimal, octal, hexadecimal, short and mixed spellings of the same addresses: the parsed host is what is checked
    let spellings = [
        "https://127.0.0.1/",
        "https://2130706433/",       // 127.0.0.1 as one decimal number
        "https://017700000001/",     // octal
        "https://0x7f000001/",       // hexadecimal
        "https://0x7f.0x0.0x0.0x1/", // dotted hexadecimal
        "https://0177.0.0.1/",       // dotted octal
        "https://127.1/",            // short
        "https://127.0.1/",          // short
        "https://0/",                // 0.0.0.0
        "https://0.0.0.0/",
        "https://2852039166/",          // 169.254.169.254 as one decimal number
        "https://0xa9fea9fe/",          // 169.254.169.254 in hex
        "https://0251.0376.0251.0376/", // 169.254.169.254 in octal
        "https://169.254.169.254/",
        "https://169.254.43.2/",
        "https://10.0.0.1/",
        "https://167772161/", // 10.0.0.1
        "https://0xa000001/", // 10.0.0.1
        "https://012.0.0.1/", // 10.0.0.1 (octal first octet)
        "https://192.168.1.1/",
        "https://3232235777/", // 192.168.1.1
        "https://172.16.0.1/",
        "https://[::1]/",
        "https://[0:0:0:0:0:0:0:1]/",
        "https://[0000:0000:0000:0000:0000:0000:0000:0001]/",
        "https://[::]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:7f00:1]/",
        "https://[0:0:0:0:0:ffff:7f00:1]/",
        "https://[::ffff:a9fe:a9fe]/",
        "https://[fe80::1]/",
        "https://[fd00:ec2::254]/",
        "https://[fc00::1]:8443/",
        "https://[64:ff9b::7f00:1]/",
        "https://[2002:7f00:1::]/",
        "https://[::127.0.0.1]/",
        "https://127.0.0.1:8443/path?x=1",
        "https://127.0.0.1./", // a trailing dot after an address
        "https://localhost/",
        "https://LOCALHOST/",
        "https://localhost./",
        "https://foo.localhost/",
        "https://a.b.localhost./",
        "https://metadata.google.internal/",
        "https://metadata.goog/",
        "https://instance-data/",
    ];
    for url in spellings {
        let verdict = Url::parse(url).map(|u| check_url(&u, &HttpPolicy::strict(), "url"));
        match verdict {
            // a spelling the parser refuses never reaches a connection either
            Err(_) => {}
            Ok(Err(e)) => assert_eq!(e.kind, ChannelErrorKind::Blocked, "{url}"),
            Ok(Ok(())) => panic!("{url} was let through"),
        }
    }
}

#[test]
fn spellings_the_parser_refuses_are_not_urls_at_all() {
    // the dotted forms with a part past the range, and the ones with letters in a decimal part: not an address, not a name that
    // could be looked up either
    for text in [
        "https://256.256.256.256/",
        "https://1.2.3.4.5/",
        "https://0xZZ/",
        "https://[::1/",
        "https://[1:2:3]/",
    ] {
        // either the URL parser refuses it (not reaching a connection), or it is a name that the resolver will judge by its answers
        if let Ok(url) = Url::parse(text) {
            assert!(
                !matches!(url.host_str(), Some(h) if h.parse::<IpAddr>().is_ok_and(|a| classify_ip(a).is_none())),
                "{text}"
            );
        }
    }
}

#[test]
fn userinfo_and_authority_tricks_are_refused_on_the_parsed_host() {
    let blocked = [
        "https://hooks.slack.com@127.0.0.1/services/T/B/X",
        "https://hooks.slack.com:443@169.254.169.254/",
        "https://user:pass@example.test/",
        "https://user@example.test/",
        "https://:pass@example.test/",
        "https://127.0.0.1#@hooks.slack.com/", // the fragment starts at the #: the host is 127.0.0.1
        "https://127.0.0.1?@hooks.slack.com/",
        "https://127.0.0.1/@hooks.slack.com/",
        "https://127.0.0.1\\@hooks.slack.com/", // a backslash is a slash in a special scheme: the host is 127.0.0.1
        "https://hooks.slack.com%40127.0.0.1/", // an encoded @ is part of the host name here, not a userinfo separator
    ];
    for url in blocked {
        match Url::parse(url) {
            Err(_) => {} // not a URL: never connected to
            Ok(parsed) => {
                // userinfo or a refused address: Blocked. An encoded `@` the parser keeps in the host is a (bad) name: the parser
                // refuses `%` in a host, so this arm is not reached for it.
                let verdict = check_url(&parsed, &HttpPolicy::strict(), "url");
                assert!(
                    matches!(&verdict, Err(e) if e.kind == ChannelErrorKind::Blocked),
                    "{url}: {verdict:?} (host {:?})",
                    parsed.host_str()
                );
            }
        }
    }
    // the parsed host of the first spoof is the real one
    let spoof = Url::parse("https://hooks.slack.com@evil.example/services/T/B/X").expect("parses");
    assert_eq!(spoof.host_str(), Some("evil.example"));
    assert!(strict_verdict("https://hooks.slack.com@evil.example/services/T/B/X").is_err());
}

#[test]
fn only_https_passes_the_scheme_rule_and_names_are_left_to_the_resolver() {
    assert_eq!(strict_verdict("https://hooks.example.test/x"), Ok(()));
    assert_eq!(
        strict_verdict("https://hooks.example.test:8443/x?y=1"),
        Ok(())
    );
    assert_eq!(strict_verdict("https://8.8.8.8/"), Ok(()));
    assert_eq!(strict_verdict("https://[2606:4700:4700::1111]/"), Ok(()));
    for url in [
        "http://hooks.example.test/x",
        "ftp://hooks.example.test/x",
        "file:///etc/passwd",
        "gopher://hooks.example.test/",
        "ws://hooks.example.test/",
        "wss://hooks.example.test/",
        "http://8.8.8.8/",
    ] {
        let parsed = Url::parse(url).expect("a URL");
        assert_eq!(
            check_url(&parsed, &HttpPolicy::strict(), "url").map_err(|e| e.kind),
            Err(ChannelErrorKind::Blocked),
            "{url}"
        );
    }
    assert_eq!(
        strict_verdict("https://hooks.example.test:0/x"),
        Err(ChannelErrorKind::Blocked)
    );
}

#[test]
fn the_local_test_override_widens_http_and_loopback_and_nothing_else() {
    let local = HttpPolicy::local_test();
    let pass =
        |url: &str| check_url(&Url::parse(url).expect("parses"), &local, "url").map_err(|e| e.kind);
    assert_eq!(pass("http://127.0.0.1:9/"), Ok(()));
    assert_eq!(pass("http://[::1]:9/"), Ok(()));
    assert_eq!(pass("https://127.0.0.1:9/"), Ok(()));
    assert_eq!(pass("http://localhost:9/"), Ok(()));
    assert_eq!(pass("http://foo.localhost:9/"), Ok(()));
    for url in [
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]/",
        "http://100.100.100.200/",
        "http://0.0.0.0/",
        "http://metadata.google.internal/",
        "http://user:pw@127.0.0.1/",
        "ftp://127.0.0.1/",
    ] {
        assert_eq!(pass(url), Err(ChannelErrorKind::Blocked), "{url}");
    }
}

#[test]
fn an_operators_allow_list_re_allows_private_ranges_and_only_those() {
    let policy = HttpPolicy::strict().with_allowed_private_networks(vec![
        Cidr::parse("10.20.0.0/16").expect("cidr"),
        Cidr::parse("fd12:3456::/32").expect("cidr"),
        // an operator who lists the dangerous ranges anyway gets nothing for them
        Cidr::parse("127.0.0.0/8").expect("cidr"),
        Cidr::parse("169.254.0.0/16").expect("cidr"),
    ]);
    let allowed = [
        "10.20.0.1",
        "10.20.255.255",
        "fd12:3456::1",
        "::ffff:10.20.1.1",
    ];
    for text in allowed {
        assert_eq!(policy.check_ip(ip(text)), Ok(()), "{text}");
    }
    let refused = [
        ("10.21.0.1", BlockClass::Private),
        ("10.19.255.255", BlockClass::Private),
        ("192.168.0.1", BlockClass::Private),
        ("127.0.0.1", BlockClass::Loopback),
        ("169.254.169.254", BlockClass::LinkLocal),
        ("::1", BlockClass::Loopback),
        ("fe80::1", BlockClass::LinkLocal),
        ("fd00:ec2::254", BlockClass::Metadata),
        ("224.0.0.1", BlockClass::Multicast),
        ("0.0.0.0", BlockClass::Unspecified),
    ];
    for (text, class) in refused {
        assert_eq!(policy.check_ip(ip(text)), Err(class), "{text}");
    }
    // a public address never needed the list
    assert_eq!(policy.check_ip(ip("8.8.8.8")), Ok(()));

    // the widest list there is still re-allows the private ranges only
    let everything = HttpPolicy::strict().with_allowed_private_networks(vec![
        Cidr::parse("0.0.0.0/0").expect("cidr"),
        Cidr::parse("::/0").expect("cidr"),
    ]);
    for text in [
        "10.1.2.3",
        "192.168.1.1",
        "100.64.0.1",
        "fd00::1",
        "::ffff:10.0.0.1",
    ] {
        assert_eq!(everything.check_ip(ip(text)), Ok(()), "{text}");
    }
    for text in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
        "192.0.0.192",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        // the metadata services that sit inside a range an operator may re-allow, and a public one
        "100.100.100.200",
        "::ffff:100.100.100.200",
        "fd00:ec2::254",
        "168.63.129.16",
        // the IPv4-translated form of a refused address
        "::ffff:0:7f00:1",
    ] {
        assert!(everything.check_ip(ip(text)).is_err(), "{text}");
    }
}

#[test]
fn a_cidr_is_parsed_strictly() {
    assert!(Cidr::parse("10.0.0.0/8").is_some());
    assert!(Cidr::parse("10.0.0.1/32").is_some());
    assert!(Cidr::parse("::/0").is_some());
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "::/129",
        "10.0.0.0/-1",
        "10.0.0/8",
        "x/8",
        "",
        "/8",
        "10.0.0.0/8/8",
        "10.0.0.0/ 8",
    ] {
        assert!(Cidr::parse(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn block_class_words_are_fixed_and_distinct() {
    let all = [
        BlockClass::Loopback,
        BlockClass::Unspecified,
        BlockClass::Private,
        BlockClass::CarrierGrade,
        BlockClass::LinkLocal,
        BlockClass::Multicast,
        BlockClass::Reserved,
        BlockClass::Name,
        BlockClass::Metadata,
    ];
    let words: std::collections::BTreeSet<_> = all.iter().map(|c| c.as_str()).collect();
    assert_eq!(words.len(), all.len());
}
