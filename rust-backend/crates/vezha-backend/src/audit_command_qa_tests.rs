//! VEZHA-206 QA (independent): the command cap (`audit_command`) at its edges, in a file of
//! its own so the developer's `audit_command_tests.rs` is untouched. Plain tier.
//!
//! The developer's tests are ASCII-only except one; these cover a multibyte or emoji character
//! at the cut, a combining sequence at the cut, a text that contains the literal marker, control
//! characters, the counter at its limits and the idempotence over a sweep of lengths.

use super::audit_command::{
    AUDIT_COMMAND_MAX_CHARS as CAP, cap_audit_command, cap_audit_command_counted, truncation_marker,
};

fn capped(text: &str) -> String {
    cap_audit_command(text).into_owned()
}

#[test]
fn qa_a_four_byte_character_straddling_the_cut_is_kept_whole_or_dropped_whole() {
    // the 4096th character is an emoji (4 bytes): kept whole, the rest counted in characters
    let text = format!("{}😀tail", "a".repeat(CAP - 1));
    let out = capped(&text);
    assert_eq!(
        out,
        format!("{}😀{}", "a".repeat(CAP - 1), truncation_marker(4))
    );
    // the 4097th is the emoji: dropped whole, counted as ONE character (not four bytes)
    let text = format!("{}😀", "a".repeat(CAP));
    assert_eq!(
        capped(&text),
        format!("{}{}", "a".repeat(CAP), truncation_marker(1))
    );
    // exactly the cap of emoji: unchanged (16384 bytes, 4096 characters)
    let text = "😀".repeat(CAP);
    assert_eq!(text.len(), CAP * 4);
    assert_eq!(capped(&text), text);
    // one more emoji: the cap counts characters, so the result is CAP emoji and a marker
    let text = "😀".repeat(CAP + 1);
    assert_eq!(
        capped(&text),
        format!("{}{}", "😀".repeat(CAP), truncation_marker(1))
    );
}

#[test]
fn qa_a_two_and_three_byte_text_is_counted_in_characters_not_bytes() {
    for ch in ['é', '€', '日', '\u{0301}'] {
        let at_cap: String = std::iter::repeat_n(ch, CAP).collect();
        assert_eq!(capped(&at_cap), at_cap, "{ch:?} x cap is stored whole");
        let over: String = std::iter::repeat_n(ch, CAP + 10).collect();
        let out = capped(&over);
        assert_eq!(
            out.chars().count(),
            CAP + truncation_marker(10).chars().count()
        );
        assert!(out.ends_with(&truncation_marker(10)), "{ch:?}");
    }
}

/// A combining sequence is cut between its scalar values: the base letter is kept and its
/// accent is not. The result is valid UTF-8 and the count is right; the displayed row may show a
/// bare letter before the marker. Cosmetic, recorded as a note in TESTING.md.
#[test]
fn qa_a_combining_sequence_at_the_cut_is_split_between_scalar_values() {
    let text = "e\u{0301}".repeat(3_000); // 6000 scalar values
    let out = capped(&text);
    let kept: String = out.chars().take(CAP).collect();
    assert_eq!(kept.chars().count(), CAP);
    assert_eq!(
        kept.chars().last(),
        Some('\u{0301}'),
        "4096 is even: ends on the accent"
    );
    // an odd cap would split a pair: the 4097-character prefix of a shifted text
    let shifted = format!("x{text}");
    let out = capped(&shifted);
    let kept: String = out.chars().take(CAP).collect();
    assert_eq!(
        kept.chars().last(),
        Some('e'),
        "the accent of the last pair is dropped"
    );
    assert!(out.ends_with(&truncation_marker(shifted.chars().count() - CAP)));
}

#[test]
fn qa_a_text_that_contains_the_marker_is_capped_by_its_length_not_by_what_it_says() {
    let fake = truncation_marker(5);
    // a long text whose FIRST part is a marker: capped like any other, and once
    let text = format!("{fake}{}", "y".repeat(5_000));
    let out = capped(&text);
    assert!(out.starts_with(&fake));
    assert!(out.ends_with(&truncation_marker(text.chars().count() - CAP)));
    assert_eq!(capped(&out), out, "idempotent");
    // 4096 characters then a marker-shaped tail IS a capped text and is left as it is ...
    let already = format!("{}{fake}", "x".repeat(CAP));
    assert_eq!(capped(&already), already);
    // ... but not when anything follows the marker (the tail is not exactly a marker)
    let more = format!("{already}z");
    assert_eq!(
        capped(&more),
        format!(
            "{}{}",
            "x".repeat(CAP),
            truncation_marker(fake.chars().count() + 1)
        )
    );
    // nor with a marker-shaped tail that has a bad number: 21 digits, none, a sign, a space
    for bad in [
        "…[truncated 123456789012345678901 chars]",
        "…[truncated  chars]",
        "…[truncated -5 chars]",
        "…[truncated 5 chars] ",
        "…[truncated 5 chars]…[truncated 5 chars]",
        "...[truncated 5 chars]",
    ] {
        let text = format!("{}{bad}", "x".repeat(CAP));
        let out = capped(&text);
        assert_eq!(
            out,
            format!(
                "{}{}",
                "x".repeat(CAP),
                truncation_marker(bad.chars().count())
            ),
            "{bad:?}"
        );
    }
    // a huge tail behind a marker-shaped prefix is not a bypass of the cap
    let bypass = format!(
        "{}…[truncated 5 chars]{}",
        "x".repeat(CAP),
        "z".repeat(1_000_000)
    );
    assert!(capped(&bypass).chars().count() < CAP + 40);
}

#[test]
fn qa_capping_is_idempotent_over_a_sweep_of_lengths_and_alphabets() {
    for len in [
        0, 1, 2, 10, 4_000, 4_095, 4_096, 4_097, 4_098, 4_100, 4_122, 4_123, 4_124, 8_192, 8_193,
        65_536, 399_000,
    ] {
        for ch in ['a', 'é', '日', '😀'] {
            let text: String = std::iter::repeat_n(ch, len).collect();
            let once = capped(&text);
            let twice = capped(&once);
            assert_eq!(once, twice, "{ch:?} x {len}");
            assert!(once.chars().count() <= CAP + 40, "{ch:?} x {len}");
            if len <= CAP {
                assert_eq!(once, text, "{ch:?} x {len}: at most the cap is untouched");
            } else {
                assert!(
                    once.ends_with(&truncation_marker(len - CAP)),
                    "{ch:?} x {len}"
                );
            }
        }
    }
}

#[test]
fn qa_the_counted_form_names_the_sum_and_survives_the_largest_counter() {
    let kept = "a".repeat(CAP);
    assert_eq!(
        cap_audit_command_counted(&kept, 7),
        format!("{kept}{}", truncation_marker(7))
    );
    // a short kept part with a counter (a caller that stopped early)
    assert_eq!(
        cap_audit_command_counted("ls", 3),
        format!("ls{}", truncation_marker(3))
    );
    // kept longer than the cap AND a counter: the marker names both
    let kept = "a".repeat(CAP + 5);
    assert_eq!(
        cap_audit_command_counted(&kept, 10),
        format!("{}{}", "a".repeat(CAP), truncation_marker(15))
    );
    // the counter at its maximum does not overflow (saturating), and the marker still parses
    let out = cap_audit_command_counted(&kept, usize::MAX).into_owned();
    assert!(
        out.ends_with(&truncation_marker(usize::MAX)),
        "{}",
        &out[out.len() - 40..]
    );
    assert_eq!(capped(&out), out);
    // a zero counter is the plain cap
    assert_eq!(cap_audit_command_counted("ls", 0), "ls");
}

/// Control characters, NUL, bidi overrides and newlines are not the cap's business: the terminal
/// parser keeps only printable ASCII (a test of its own in `terminal_audit_tests`), so none of
/// them reaches the helper from a terminal. The helper itself passes them through unchanged
/// and counts them as characters, which is what a writer for another source would need to know
/// (a NUL cannot be stored in a jsonb string; no caller has one).
#[test]
fn qa_control_characters_are_counted_as_characters_and_never_changed() {
    let text = "a\0b\u{1b}[31m\n\r\t\u{202e}\u{200b}c";
    assert_eq!(capped(text), text);
    let long = format!("{text}{}", "\0".repeat(CAP));
    let out = capped(&long);
    assert_eq!(
        out.chars().count(),
        CAP + truncation_marker(long.chars().count() - CAP)
            .chars()
            .count()
    );
    assert!(out.starts_with(text));
}

#[test]
fn qa_an_empty_and_a_one_character_text_are_returned_without_allocation() {
    assert!(matches!(
        cap_audit_command(""),
        std::borrow::Cow::Borrowed("")
    ));
    assert!(matches!(
        cap_audit_command("a"),
        std::borrow::Cow::Borrowed("a")
    ));
    let exact = "a".repeat(CAP);
    assert!(matches!(
        cap_audit_command(&exact),
        std::borrow::Cow::Borrowed(_)
    ));
}
