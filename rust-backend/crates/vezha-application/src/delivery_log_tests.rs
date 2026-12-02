//! The pure helpers of the delivery log (VEZHA-208 S7b-1): what text a row may keep, the class of a status, the bounds.

use crate::delivery_log::{
    DeliveryOrigin, MAX_DEDUPE_KEY_CHARACTERS, MAX_ERROR_TEXT_BYTES, REDACTED_TEXT,
    clip_dedupe_key, clip_text, safe_error_text, status_class_of,
};

#[test]
fn the_class_of_a_status_is_its_first_digit_and_only_for_a_real_status() {
    for (detail, class) in [
        ("http 200", Some(2)),
        ("http 301", Some(3)),
        ("http 404", Some(4)),
        ("http 429", Some(4)),
        ("http 503", Some(5)),
        ("http 599", Some(5)),
        ("http 100", Some(1)),
        ("http 400: invalid_payload", Some(4)),
        ("http 503 retry", Some(5)),
    ] {
        assert_eq!(status_class_of(detail), class, "{detail}");
    }
    for detail in [
        "",
        "http",
        "http ",
        "http x",
        "http 99",
        "http 600",
        "http 0",
        "https 200",
        "HTTP 200",
        " http 200",
        "503",
        "status 503",
        "connect failed",
        "http -503",
        "http 99999999999999999999",
    ] {
        assert_eq!(status_class_of(detail), None, "{detail}");
    }
}

#[test]
fn text_is_cut_on_a_character_boundary_and_control_characters_become_spaces() {
    assert_eq!(clip_text("abc", 10), "abc");
    assert_eq!(clip_text("abcdef", 3), "abc");
    assert_eq!(clip_text("", 3), "");
    // two-byte characters: a cut inside one drops the whole character
    assert_eq!(clip_text("éé", 3), "é");
    assert_eq!(clip_text("éé", 4), "éé");
    assert_eq!(clip_text("日本語", 7), "日本");
    assert_eq!(clip_text("a\nb\tc\u{0}d\r", 100), "a b c d ");
    assert_eq!(clip_text("x", 0), "");
}

#[test]
fn a_dedupe_key_is_cut_by_characters_not_bytes() {
    let long = "é".repeat(MAX_DEDUPE_KEY_CHARACTERS + 50);
    let cut = clip_dedupe_key(&long);
    assert_eq!(cut.chars().count(), MAX_DEDUPE_KEY_CHARACTERS);
    assert_eq!(clip_dedupe_key("incident-17"), "incident-17");
    assert_eq!(clip_dedupe_key("a\nb"), "a b");
    let exact = "k".repeat(MAX_DEDUPE_KEY_CHARACTERS);
    assert_eq!(clip_dedupe_key(&exact), exact);
}

#[test]
fn an_error_text_is_kept_only_when_it_is_safe() {
    assert_eq!(
        safe_error_text("http 503", &[]).as_deref(),
        Some("http 503")
    );
    assert_eq!(
        safe_error_text("  padded  ", &[]).as_deref(),
        Some("padded")
    );
    assert_eq!(safe_error_text("", &[]), None);
    assert_eq!(safe_error_text("   \n\t ", &[]), None);
    // an address: the whole text goes
    for text in [
        "cannot reach https://hooks.example.test/T000",
        "x://y",
        "redirected to http://169.254.169.254/latest",
    ] {
        assert_eq!(
            safe_error_text(text, &[]).as_deref(),
            Some(REDACTED_TEXT),
            "{text}"
        );
    }
    // a secret of the channel: the whole text goes
    assert_eq!(
        safe_error_text("token abcd-secret rejected", &["abcd-secret"]).as_deref(),
        Some(REDACTED_TEXT)
    );
    // ... but a secret shorter than four bytes would blank every text, so it is not searched for
    assert_eq!(
        safe_error_text("room abc busy", &["abc"]).as_deref(),
        Some("room abc busy")
    );
    assert_eq!(
        safe_error_text("room abcd busy", &["abcd"]).as_deref(),
        Some(REDACTED_TEXT)
    );
    // control characters become spaces
    assert_eq!(
        safe_error_text("line one\nline two", &[]).as_deref(),
        Some("line one line two")
    );
    // the bound, on a character boundary
    let long = safe_error_text(&"é".repeat(400), &[]).expect("a text");
    assert!(long.len() <= MAX_ERROR_TEXT_BYTES && long.chars().all(|c| c == 'é'));
    assert_eq!(
        long.len(),
        MAX_ERROR_TEXT_BYTES,
        "two-byte characters fill 200 bytes exactly"
    );
    let odd = safe_error_text(&format!("a{}", "é".repeat(400)), &[]).expect("a text");
    assert_eq!(
        odd.len(),
        199,
        "a character that would cross the bound is left out"
    );
    // text that is only an address-like separator in a harmless place is still refused (the rule is the separator)
    assert_eq!(
        safe_error_text("a :// b", &[]).as_deref(),
        Some(REDACTED_TEXT)
    );
    // a lone colon-slash is not a scheme separator
    assert_eq!(safe_error_text("a :/ b", &[]).as_deref(), Some("a :/ b"));
}

#[test]
fn an_origin_has_one_stored_word_each_way() {
    for origin in [DeliveryOrigin::Alert, DeliveryOrigin::Test] {
        assert_eq!(DeliveryOrigin::parse(origin.as_str()), Some(origin));
    }
    assert_eq!(DeliveryOrigin::parse("Alert"), None);
    assert_eq!(DeliveryOrigin::parse(""), None);
    assert_eq!(DeliveryOrigin::Alert.as_str(), "alert");
    assert_eq!(DeliveryOrigin::Test.as_str(), "test");
}
