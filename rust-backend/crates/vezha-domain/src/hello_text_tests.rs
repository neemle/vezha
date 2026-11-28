//! Unit tests of the hello text sanitiser (VEZHA-169). The database tier is
//! `grpc_ingress_tests::hello_text_db_tests`.

use super::hello_text::{
    AGENT_VERSION_MAX_BYTES, HOSTNAME_MAX_BYTES, OTHER_TEXT_MAX_BYTES, SERVER_LABEL_MAX_BYTES,
    sanitize_hello_text, sanitize_label_text, stored_hello_text,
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

/// Every code point the rule drops as an invisible format character (VEZHA-169 QA finding),
/// one by one: the single code points and every code point of the three ranges.
fn invisible_format_code_points() -> Vec<u32> {
    let mut all = vec![
        0x00ADu32, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFFA0,
    ];
    all.extend(0x200B..=0x200D);
    all.extend(0x2060..=0x206F);
    all.extend(0xE0000..=0xE007F);
    all
}

#[test]
fn invisible_format_characters_are_dropped_from_hello_text_and_labels() {
    for code in invisible_format_code_points() {
        let c = char::from_u32(code).unwrap();
        for sanitize in [sanitize_hello_text, sanitize_label_text] {
            // inside, at the start and at the end of a word, and alone
            assert_eq!(sanitize(&format!("a{c}b"), 253), "ab", "U+{code:04X}");
            assert_eq!(sanitize(&format!("{c}ab"), 253), "ab", "U+{code:04X}");
            assert_eq!(sanitize(&format!("ab{c}"), 253), "ab", "U+{code:04X}");
            assert_eq!(sanitize(&c.to_string(), 253), "", "U+{code:04X}");
        }
        assert_eq!(
            stored_hello_text(&format!(" {c} "), 253),
            None,
            "U+{code:04X}"
        );
    }
}

#[test]
fn a_name_spoofed_with_an_invisible_character_equals_the_plain_name() {
    // the point of the rule: these are different byte strings that read the same
    assert_eq!(sanitize_hello_text("ad\u{200b}min", 253), "admin");
    assert_eq!(sanitize_hello_text("ad\u{2060}min", 253), "admin");
    assert_eq!(
        sanitize_label_text("a\u{00ad}d\u{3164}min\u{200c}", 253),
        "admin"
    );
    // a name made only of invisible characters is empty, not a blank-looking name
    assert_eq!(
        sanitize_label_text("\u{3164}\u{ffa0}\u{115f}\u{1160}", 253),
        ""
    );
}

#[test]
fn the_variation_selectors_and_neighbouring_code_points_are_kept() {
    // every variation selector is legitimate (an emoji presentation) and is NOT dropped
    for code in 0xFE00u32..=0xFE0F {
        let c = char::from_u32(code).unwrap();
        assert_eq!(
            sanitize_hello_text(&format!("a{c}b"), 253),
            format!("a{c}b"),
            "U+{code:04X}"
        );
    }
    // the Mongolian free variation selectors next to U+180E stay too, and so do the code
    // points just outside the dropped ranges (U+200A and U+205F are inner white space)
    for code in [
        0x180Bu32, 0x180C, 0x180D, 0x180F, 0x200A, 0x2010, 0x205F, 0x2070, 0x00AC, 0x00AE, 0x034E,
        0x0350, 0xE0080,
    ] {
        let c = char::from_u32(code).unwrap();
        assert_eq!(
            sanitize_hello_text(&format!("a{c}b"), 253),
            format!("a{c}b"),
            "U+{code:04X}"
        );
    }
    // a heart with its emoji presentation selector, and a keycap
    assert_eq!(
        sanitize_hello_text("ok \u{2764}\u{fe0f}", 253),
        "ok \u{2764}\u{fe0f}"
    );
    assert_eq!(
        sanitize_hello_text("1\u{fe0f}\u{20e3}", 253),
        "1\u{fe0f}\u{20e3}"
    );
    assert_eq!(
        sanitize_label_text("web \u{1f600}\u{fe0f}", 253),
        "web \u{1f600}\u{fe0f}"
    );
}

#[test]
fn a_zero_width_joiner_is_dropped_from_hello_text_even_between_emoji() {
    // an agent's text is a DNS name, a version, an OS and an architecture: no sequence emoji
    let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
    assert_eq!(
        sanitize_hello_text(family, 253),
        "\u{1f468}\u{1f469}\u{1f467}"
    );
}

#[test]
fn a_zero_width_joiner_between_emoji_is_kept_in_a_label() {
    let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
    let technologist = "\u{1f469}\u{200d}\u{1f4bb}";
    // with a skin tone modifier before the joiner, with an emoji presentation selector before it
    // and after the next symbol
    let dark_technologist = "\u{1f469}\u{1f3ff}\u{200d}\u{1f4bb}";
    let heart_on_fire = "\u{2764}\u{fe0f}\u{200d}\u{1f525}";
    let runner = "\u{1f3c3}\u{200d}\u{2640}\u{fe0f}";
    for seq in [
        family,
        technologist,
        dark_technologist,
        heart_on_fire,
        runner,
    ] {
        assert_eq!(sanitize_label_text(seq, 253), seq, "{seq:?}");
        assert_eq!(
            sanitize_label_text(&format!("srv {seq} 1"), 253),
            format!("srv {seq} 1"),
            "{seq:?} inside text"
        );
    }
}

#[test]
fn a_zero_width_joiner_outside_an_emoji_sequence_is_dropped_from_a_label() {
    // between letters, after a letter before an emoji, after an emoji before a letter
    assert_eq!(sanitize_label_text("a\u{200d}b", 253), "ab");
    assert_eq!(sanitize_label_text("a\u{200d}\u{1f600}", 253), "a\u{1f600}");
    assert_eq!(sanitize_label_text("\u{1f600}\u{200d}a", 253), "\u{1f600}a");
    // leading and trailing
    assert_eq!(sanitize_label_text("\u{200d}\u{1f600}", 253), "\u{1f600}");
    assert_eq!(sanitize_label_text("\u{1f600}\u{200d}", 253), "\u{1f600}");
    // two in a row between emoji collapse to the one that joins (never two in a row)
    assert_eq!(
        sanitize_label_text("\u{1f600}\u{200d}\u{200d}\u{1f600}", 253),
        "\u{1f600}\u{200d}\u{1f600}"
    );
    assert_eq!(sanitize_label_text("a\u{200d}\u{200d}b", 253), "ab");
    // a joiner whose previous character was a dropped one is judged on what was kept
    assert_eq!(
        sanitize_label_text("a\u{200b}\u{200d}\u{1f600}", 253),
        "a\u{1f600}"
    );
}

#[test]
fn a_cut_never_leaves_a_dangling_joiner_in_a_label() {
    // 4 + 3 + 4 bytes: a limit that ends on the joiner takes the joiner off with it
    let seq = "\u{1f468}\u{200d}\u{1f469}";
    assert_eq!(seq.len(), 11);
    assert_eq!(sanitize_label_text(seq, 11), seq);
    assert_eq!(sanitize_label_text(seq, 10), "\u{1f468}");
    assert_eq!(sanitize_label_text(seq, 7), "\u{1f468}");
    assert_eq!(sanitize_label_text(seq, 4), "\u{1f468}");
    assert_eq!(sanitize_label_text(seq, 3), "");
}

#[test]
fn the_label_rule_is_idempotent_and_never_longer_than_the_limit() {
    let text = "  \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}\u{200b} x\u{200d}y \u{2764}\u{fe0f}\u{200d}\u{1f525}";
    for max in [1usize, 4, 8, 11, 15, 64, 253] {
        let once = sanitize_label_text(text, max);
        assert!(once.len() <= max);
        assert_eq!(sanitize_label_text(&once, max), once, "at {max}");
    }
}
