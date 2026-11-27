//! The rule for the container id, the service name and `tail` of the docker and service routes
//! (VEZHA-196), tested directly (plain tier). The HTTP behaviour (400 and its code after the role
//! check, nothing sent to the agent, local stream and NATS relay) is in
//! `http_characterization_streaming_tests.rs`.
//!
//! `CONTAINER_IDS` is the same table, value for value, as `CASES` in the agent's
//! `process/docker_input.rs`: the two crates share no code, so the rule is written twice and the
//! same cases keep both honest. The values are what the handler sees, after the router has
//! percent-decoded the path.

use super::*;

/// `(what, value, valid)`; keep in step with `CASES` of the agent.
pub(crate) const CONTAINER_IDS: &[(&str, &str, bool)] = &[
    ("a short hex id", "c0ffee0123", true),
    (
        "a 64-hex id",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        true,
    ),
    ("a name with ._-", "my-app_1.web", true),
    ("a compose name", "Stack-Web_1", true),
    ("one letter", "a", true),
    ("one digit", "0", true),
    ("a dot inside", "a.b", true),
    ("a dash at the end", "a-", true),
    ("inspect query (reads Env)", "web/json?x=", false),
    (
        "archive query (reads a file)",
        "web/archive?path=/etc/hostname&x=",
        false,
    ),
    ("pause query (restart becomes pause)", "web/pause?x=", false),
    ("kill through the path", "web/kill?signal=9&x=", false),
    ("empty", "", false),
    ("a leading dash option", "--privileged", false),
    ("a single dash", "-", false),
    ("a leading dash short option", "-it", false),
    ("a space and an option", "web --privileged $(id)", false),
    ("a space", "a b", false),
    ("a tab", "a\tb", false),
    ("a trailing newline", "web\n", false),
    ("a NUL inside", "a\0b", false),
    ("a NUL alone", "\0", false),
    ("unicode", "caf\u{e9}", false),
    ("a non-ASCII digit", "\u{661}", false),
    ("dot", ".", false),
    ("dot dot", "..", false),
    ("a leading dot", ".hidden", false),
    ("a leading underscore", "_x", false),
    ("dot dot slash", "../../etc", false),
    ("a slash", "a/b", false),
    ("a backslash", "a\\b", false),
    ("a question mark", "a?b", false),
    ("an ampersand", "a&b", false),
    ("a hash", "a#b", false),
    ("an equals sign", "a=b", false),
    ("a semicolon", "a;b", false),
    ("a plus", "a+b", false),
    ("a percent sign", "a%b", false),
    ("an encoded slash left in the text", "a%2Fb", false),
    ("an image tag", "web:latest", false),
    ("an at sign", "a@sha256", false),
    ("a quote", "a'b", false),
];

#[test]
fn the_container_id_rule_matches_the_shared_table() {
    for (what, value, valid) in CONTAINER_IDS {
        assert_eq!(is_valid_container_id(value), *valid, "{what}: {value:?}");
        assert_eq!(
            validate_container_id(value).is_ok(),
            *valid,
            "{what}: {value:?}"
        );
    }
    // the limit is 128 characters, the 129th is refused
    assert!(is_valid_container_id(&"a".repeat(128)));
    assert!(!is_valid_container_id(&"a".repeat(129)));
    assert!(!is_valid_container_id(&"a".repeat(100_000)));
}

#[test]
fn the_service_name_rule_is_the_unit_name_charset() {
    for valid in [
        "nginx.service",
        "vezha-agent.service",
        "systemd-journald.service",
        "getty@tty1.service",
        "user@1000.service",
        "systemd-fsck@dev-disk-by\\x2duuid-1234.service",
        "dbus-org.freedesktop.resolve1.service",
        "a:b.service",
        "com.apple.metadata.mds",
        "_a",
        "a",
        "0",
    ] {
        assert!(is_valid_service_name(valid), "{valid:?}");
        assert!(validate_service_name(valid).is_ok(), "{valid:?}");
    }
    for invalid in [
        "",
        "nginx; rm -rf /",
        "nginx;rm",
        "--now",
        "-",
        "-x",
        "a b",
        "a\tb",
        "a\nb",
        "a\0b",
        "caf\u{e9}",
        "a/b",
        "../../etc/passwd",
        "a?b",
        "a$(id)",
        "a`id`",
        "a|b",
        "a&b",
        "a\"b",
        "a'b",
        "a%b",
        "a%2Fb",
        ".a",
        ":a",
        "@a",
        "a\u{661}",
    ] {
        assert!(!is_valid_service_name(invalid), "{invalid:?}");
        assert!(validate_service_name(invalid).is_err(), "{invalid:?}");
    }
    assert!(is_valid_service_name(&"a".repeat(256)));
    assert!(!is_valid_service_name(&"a".repeat(257)));
}

#[test]
fn tail_is_a_whole_number_from_0_to_10000_and_a_missing_one_is_1000() {
    assert_eq!(parse_log_tail(None), Some(1000));
    for (raw, want) in [
        ("0", 0),
        ("1", 1),
        ("25", 25),
        ("1000", 1000),
        ("007", 7),
        ("0000000010", 10),
        ("10000", 10_000),
    ] {
        assert_eq!(parse_log_tail(Some(raw)), Some(want), "{raw:?}");
    }
    for raw in [
        "",
        "-1",
        "+5",
        "1.5",
        "1e3",
        "0x10",
        " 5",
        "5 ",
        "5\n",
        "5\0",
        "all",
        "-1; all",
        "5&follow=true",
        "\u{661}",
        "10001",
        "4294967295",
        "4294967296",
        "99999999999999999999",
        "00000000000",
    ] {
        assert_eq!(parse_log_tail(Some(raw)), None, "{raw:?}");
    }
}

#[test]
fn a_refusal_is_a_400_with_its_own_code_in_the_servers_group_and_names_nothing_it_was_sent() {
    let hostile = "web/json?x=SECRET";
    let container = validate_container_id(hostile).unwrap_err();
    let service = validate_service_name(hostile).unwrap_err();
    let tail = validate_log_tail(Some("SECRET")).unwrap_err();
    assert_eq!(
        [container.code, service.code, tail.code],
        [0x00030027, 0x00030028, 0x00030029]
    );
    for error in [&container, &service, &tail] {
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert!(!error.message.contains("SECRET"), "{}", error.message);
        assert!(!error.message.contains("web/json"), "{}", error.message);
    }
    // each code is written once in the backend (no other error shares it)
    let source = crate::source_corpus::MAIN;
    for code in ["0x00030027", "0x00030028", "0x00030029"] {
        assert_eq!(source.matches(code).count(), 1, "{code}");
    }
    assert_eq!(validate_log_tail(Some("5")).unwrap(), 5);
    assert_eq!(validate_log_tail(None).unwrap(), 1000);
}

/// The tables above are samples: a rule that also let through one character nobody listed
/// (`$`, `*`, `(`, `<`, `|` ...) would still pass them. This judges EVERY ASCII character, in the
/// first place and after a letter, against the charset spelled out here, and a few non-ASCII ones
/// (the router has already percent-decoded the path, so these are what a `%C3%A9` becomes).
#[test]
fn every_ascii_character_is_judged_by_the_charset_not_only_the_characters_the_tables_list() {
    for byte in 0u8..=127 {
        let c = byte as char;
        let id_first = c.is_ascii_alphanumeric();
        let id_rest = id_first || matches!(c, '_' | '.' | '-');
        let svc_first = id_first || c == '_';
        let svc_rest = id_first || matches!(c, ':' | '_' | '.' | '@' | '\\' | '-');
        assert_eq!(
            is_valid_container_id(&format!("{c}")),
            id_first,
            "id {byte:#04x} first"
        );
        assert_eq!(
            is_valid_container_id(&format!("a{c}")),
            id_rest,
            "id {byte:#04x} last"
        );
        assert_eq!(
            is_valid_container_id(&format!("a{c}b")),
            id_rest,
            "id {byte:#04x} inside"
        );
        assert_eq!(
            is_valid_service_name(&format!("{c}")),
            svc_first,
            "service {byte:#04x} first"
        );
        assert_eq!(
            is_valid_service_name(&format!("a{c}")),
            svc_rest,
            "service {byte:#04x} last"
        );
        assert_eq!(
            is_valid_service_name(&format!("a{c}b")),
            svc_rest,
            "service {byte:#04x} inside"
        );
        // `tail`: digits only, wherever they sit
        assert_eq!(
            parse_log_tail(Some(&format!("1{c}"))).is_some(),
            c.is_ascii_digit(),
            "tail {byte:#04x}"
        );
        assert_eq!(
            parse_log_tail(Some(&format!("{c}1"))).is_some(),
            c.is_ascii_digit(),
            "tail {byte:#04x} first"
        );
    }
    for c in [
        '\u{80}',
        '\u{a0}',
        '\u{e9}',
        '\u{ff}',
        '\u{100}',
        '\u{661}',
        '\u{2215}',
        '\u{ff0f}',
        '\u{1f600}',
    ] {
        for value in [format!("{c}"), format!("a{c}"), format!("a{c}b")] {
            assert!(!is_valid_container_id(&value), "id {value:?}");
            assert!(!is_valid_service_name(&value), "service {value:?}");
        }
        assert_eq!(parse_log_tail(Some(&format!("1{c}"))), None, "tail {c:?}");
    }
}

/// VEZHA-140 QA: the edges of the three bounds and every character U+0080..U+00FF (a percent-decoded
/// byte 0x80..0xFF that is valid UTF-8 only as a pair; the lone bytes are not text and the router
/// refuses them, see the HTTP sweep of `http_characterization_streaming_tests.rs`), in the first
/// place and inside; and EVERY `tail` from 0 to the cap + 1, written plainly and with leading zeros.
#[test]
fn the_length_edges_the_latin1_range_and_every_tail_up_to_the_cap_are_judged() {
    // container id: 127, 128 pass, 129 fails (also with a bad last character at the limit)
    for (len, ok) in [
        (1, true),
        (127, true),
        (128, true),
        (129, false),
        (130, false),
    ] {
        assert_eq!(is_valid_container_id(&"a".repeat(len)), ok, "id {len}");
    }
    assert!(!is_valid_container_id(&format!("{}/", "a".repeat(127))));
    // service name: 255, 256 pass, 257 fails
    for (len, ok) in [
        (1, true),
        (255, true),
        (256, true),
        (257, false),
        (258, false),
    ] {
        assert_eq!(is_valid_service_name(&"a".repeat(len)), ok, "service {len}");
    }
    assert!(!is_valid_service_name(&format!("{}/", "a".repeat(255))));
    assert!(is_valid_service_name(&format!("_{}", "a".repeat(255))));
    assert!(!is_valid_service_name(&format!("_{}", "a".repeat(256))));
    // U+0080..=U+00FF: never part of a valid id, name or tail
    for code in 0x80u32..=0xFF {
        let c = char::from_u32(code).unwrap();
        for value in [
            format!("{c}"),
            format!("a{c}"),
            format!("{c}a"),
            format!("a{c}b"),
        ] {
            assert!(!is_valid_container_id(&value), "id {code:#x}");
            assert!(!is_valid_service_name(&value), "service {code:#x}");
        }
        assert_eq!(
            parse_log_tail(Some(&format!("1{c}"))),
            None,
            "tail {code:#x}"
        );
        assert_eq!(
            parse_log_tail(Some(&format!("{c}1"))),
            None,
            "tail {code:#x}"
        );
    }
    // tail: every number from 0 to the cap is accepted as itself (also with 1..3 leading zeros),
    // everything from the cap + 1 on is refused, the sign, a space and a unicode digit never help
    for n in 0u32..=10_001 {
        let want = (n <= 10_000).then_some(n);
        for zeros in 0..=3 {
            let raw = format!("{}{n}", "0".repeat(zeros));
            assert_eq!(parse_log_tail(Some(&raw)), want, "{raw:?}");
        }
        if n > 0 {
            for raw in [
                format!("+{n}"),
                format!("-{n}"),
                format!(" {n}"),
                format!("{n} "),
            ] {
                assert_eq!(parse_log_tail(Some(&raw)), None, "{raw:?}");
            }
        }
    }
    for raw in [
        "-0",
        "+0",
        "\u{ff15}",
        "\u{0665}",
        "\u{2075}",
        "5\u{200b}",
        "05\n",
    ] {
        assert_eq!(parse_log_tail(Some(raw)), None, "{raw:?}");
    }
}
