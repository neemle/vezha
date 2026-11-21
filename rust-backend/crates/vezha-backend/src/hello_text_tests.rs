//! Unit tests of the hello text sanitiser (VEZHA-169). The database tier is
//! `grpc_ingress_tests::hello_text_db_tests`.

use super::hello_text::{
    AGENT_VERSION_MAX_BYTES, HOSTNAME_MAX_BYTES, OTHER_TEXT_MAX_BYTES, SERVER_LABEL_MAX_BYTES,
    sanitize_hello_text, stored_hello_text,
};

#[test]
fn the_documented_limits_are_the_agreed_numbers() {
    // a raise of a limit is a decision, not an accident: this test and the database tier
    // (which writes the numbers literally) change together
    assert_eq!(HOSTNAME_MAX_BYTES, 253);
    assert_eq!(AGENT_VERSION_MAX_BYTES, 64);
    assert_eq!(OTHER_TEXT_MAX_BYTES, 128);
    // an admin's rename (name, alias) is held to the same bound as the hostname it replaces
    assert_eq!(SERVER_LABEL_MAX_BYTES, 253);
}

#[test]
fn ordinary_text_is_returned_unchanged() {
    for text in [
        "web-01.example.com",
        "v0.9.14+build.5",
        "Windows Server 2022 Datacenter",
        "x86_64",
        "сервер-1",
        "例え.jp",
        "naïve host",
        "a b  c",
    ] {
        assert_eq!(sanitize_hello_text(text, 253), text);
    }
}

#[test]
fn an_empty_value_stays_empty() {
    assert_eq!(sanitize_hello_text("", 253), "");
}

#[test]
fn a_value_is_cut_to_the_limit_in_bytes() {
    let long = "h".repeat(100_000);
    let clean = sanitize_hello_text(&long, 253);
    assert_eq!(clean.len(), 253);
    assert_eq!(clean, "h".repeat(253));
    // exactly at the limit and one over
    assert_eq!(sanitize_hello_text(&"h".repeat(64), 64).len(), 64);
    assert_eq!(sanitize_hello_text(&"h".repeat(65), 64).len(), 64);
    assert_eq!(sanitize_hello_text(&"h".repeat(63), 64).len(), 63);
    // a zero limit keeps nothing
    assert_eq!(sanitize_hello_text("abc", 0), "");
}

#[test]
fn the_cut_is_on_a_character_boundary_for_every_character_width() {
    // 2, 3 and 4 bytes per character: the result is valid UTF-8 (a String) of whole characters,
    // never longer than the limit and as long as the whole characters allow
    for (unit, width) in [("é", 2usize), ("€", 3), ("😀", 4)] {
        for max in 1..=40usize {
            let clean = sanitize_hello_text(&unit.repeat(200), max);
            assert!(clean.len() <= max, "{unit} at {max}: {} bytes", clean.len());
            assert_eq!(clean.len() % width, 0, "{unit} at {max}: half a character");
            assert_eq!(clean.len(), (max / width) * width, "{unit} at {max}");
            assert!(clean.chars().all(|c| unit.starts_with(c)));
        }
    }
    // the mixed case that bites: a 1-byte character after a multi-byte one that did not fit is
    // NOT pulled in (the value is a prefix, not a selection)
    assert_eq!(sanitize_hello_text("ab€cd", 4), "ab");
    assert_eq!(sanitize_hello_text("ab€cd", 5), "ab€");
}

#[test]
fn control_characters_nul_and_newlines_are_dropped() {
    assert_eq!(sanitize_hello_text("a\u{0}b", 253), "ab");
    assert_eq!(sanitize_hello_text("a\nb\r\nc", 253), "abc");
    assert_eq!(sanitize_hello_text("a\tb", 253), "ab");
    assert_eq!(
        sanitize_hello_text("a\u{7}b\u{1b}[31mc\u{7f}d", 253),
        "ab[31mcd"
    );
    // C1 controls
    assert_eq!(sanitize_hello_text("a\u{80}b\u{9f}c", 253), "abc");
    // every control character of the Latin-1 range, one by one
    for c in (0u8..=0x1f).map(char::from).chain(['\u{7f}']) {
        assert_eq!(sanitize_hello_text(&format!("x{c}y"), 253), "xy", "{:?}", c);
    }
    for code in 0x80u32..=0x9f {
        let c = char::from_u32(code).unwrap();
        assert_eq!(sanitize_hello_text(&format!("x{c}y"), 253), "xy", "{:?}", c);
    }
    // line and paragraph separators and the byte order mark
    assert_eq!(
        sanitize_hello_text("a\u{2028}b\u{2029}c\u{feff}d", 253),
        "abcd"
    );
}

#[test]
fn bidirectional_overrides_embeddings_isolates_and_marks_are_dropped() {
    for code in [
        0x061Cu32, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068,
        0x2069,
    ] {
        let c = char::from_u32(code).unwrap();
        assert_eq!(
            sanitize_hello_text(&format!("a{c}b"), 253),
            "ab",
            "U+{code:04X}"
        );
    }
    // the classic: a right-to-left override that reverses what follows
    assert_eq!(
        sanitize_hello_text("host\u{202e}gpj.exe", 253),
        "hostgpj.exe"
    );
}

#[test]
fn markup_is_kept_as_inert_text() {
    for text in [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "a<b>c</b>&amp;\"'",
        "{{7*7}}",
        "javascript:alert(1)",
    ] {
        assert_eq!(sanitize_hello_text(text, 253), text);
    }
    // only the characters of the rule go: the markup around a newline survives it
    assert_eq!(sanitize_hello_text("a\n<b>", 253), "a<b>");
}

#[test]
fn leading_and_trailing_white_space_is_trimmed_and_inner_white_space_kept() {
    assert_eq!(sanitize_hello_text("  host  ", 253), "host");
    assert_eq!(sanitize_hello_text("\u{a0}host\u{3000}", 253), "host");
    assert_eq!(sanitize_hello_text("a  b", 253), "a  b");
    // white space exposed by a drop or by the cut is trimmed too
    assert_eq!(sanitize_hello_text("\n  host \t ", 253), "host");
    assert_eq!(sanitize_hello_text("ab  cd", 3), "ab");
    assert_eq!(sanitize_hello_text("ab \u{0} cd", 4), "ab");
}

#[test]
fn a_value_with_nothing_left_is_empty() {
    for text in [
        "\u{0}",
        "\n\r\t",
        "   ",
        "\u{202e}\u{200f}",
        "\u{0} \u{202e}\n ",
        "\u{feff}",
    ] {
        assert_eq!(sanitize_hello_text(text, 253), "", "{text:?}");
        assert_eq!(stored_hello_text(text, 253), None, "{text:?}");
    }
}

#[test]
fn stored_hello_text_is_none_only_for_nothing_and_some_otherwise() {
    assert_eq!(stored_hello_text("", 64), None);
    assert_eq!(stored_hello_text("1.2.3", 64).as_deref(), Some("1.2.3"));
    assert_eq!(
        stored_hello_text(&"v".repeat(100_000), 64).as_deref(),
        Some("v".repeat(64).as_str())
    );
    assert_eq!(stored_hello_text("1\n2", 64).as_deref(), Some("12"));
}

#[test]
fn sanitising_twice_changes_nothing() {
    for text in [
        "a\u{0}b  ",
        "  \u{202e}x€€€€€€€",
        "plain",
        "😀😀😀 \u{0} 😀",
    ] {
        for max in [1usize, 3, 5, 64] {
            let once = sanitize_hello_text(text, max);
            assert_eq!(sanitize_hello_text(&once, max), once, "{text:?} at {max}");
        }
    }
}

#[test]
fn a_huge_value_of_dropped_characters_is_read_once_and_leaves_nothing() {
    let nul = "\u{0}".repeat(1_000_000);
    assert_eq!(sanitize_hello_text(&nul, 253), "");
    let mixed = format!(
        "{}ok{}",
        "\u{0}".repeat(500_000),
        "\u{202e}".repeat(500_000)
    );
    assert_eq!(sanitize_hello_text(&mixed, 253), "ok");
}
