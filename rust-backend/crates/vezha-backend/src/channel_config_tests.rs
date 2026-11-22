//! Unit tests of the channel validation (VEZHA-127). The route tests (the answers as the real
//! router gives them, the stored rows, a mixed-case channel through the send-otp stub) are in
//! `http_characterization_alerts_tests`, next to the VEZHA-47 snapshots they changed.

use super::channel_config::{
    CODE_CONFIG_TOO_LARGE, CODE_EMAIL_ADDRESS, CODE_EMAIL_CONFIG, CODE_EMAIL_REQUIRED,
    CODE_TELEGRAM_CONFIG, CODE_TYPE, ChannelType, MAX_CONFIG_JSON_BYTES, Refusal, ValidChannel,
    is_mailable_address, validate_new_channel,
};
use super::verification_mail_guard::recipient_domain_key;

fn ok(channel_type: &str, email: Option<&str>, config: &str) -> ValidChannel {
    validate_new_channel(channel_type, email, config)
        .unwrap_or_else(|refusal| panic!("{channel_type} {email:?} {config:?}: {refusal:?}"))
}

fn refused(channel_type: &str, email: Option<&str>, config: &str) -> Refusal {
    validate_new_channel(channel_type, email, config).expect_err(&format!(
        "{channel_type} {email:?} {config:?} must be refused"
    ))
}

// ---- the type -----------------------------------------------------------------------------

/// Any ASCII letter case is accepted and the stored spelling is the one every consumer compares
/// with (`Email`, `Telegram`): the INSERT's cap, `send_channel_otp`, `notify::prepare`.
#[test]
fn the_type_is_matched_in_any_ascii_case_and_stored_in_the_spelling_the_consumers_compare_with() {
    for spelling in ["Email", "email", "EMAIL", "eMaIl", "eMAIL"] {
        assert_eq!(ChannelType::parse(spelling), Some(ChannelType::Email));
        let valid = ok(spelling, Some("ops@vezha.test"), "");
        assert_eq!(valid.channel_type, "Email", "{spelling}");
    }
    for spelling in ["Telegram", "telegram", "TELEGRAM", "tElEgRaM"] {
        assert_eq!(ChannelType::parse(spelling), Some(ChannelType::Telegram));
        let valid = ok(spelling, None, r#"{"chat_id":1}"#);
        assert_eq!(valid.channel_type, "Telegram", "{spelling}");
    }
    assert_eq!(ChannelType::Email.canonical(), "Email");
    assert_eq!(ChannelType::Telegram.canonical(), "Telegram");
}

/// What is not one of the two types stays refused with the existing code, whatever else is wrong
/// with the body (the type is checked first), and nothing is trimmed or folded beyond ASCII case.
#[test]
fn an_unknown_type_keeps_its_refusal_and_comes_first() {
    for bad in [
        "",
        " ",
        "Webhook",
        "Emails",
        "Emai",
        " Email",
        "Email ",
        "Email\n",
        "E-mail",
        "Telegram\0",
        // the Kelvin sign and a dotless i fold to ASCII letters under Unicode lower-casing only
        "T\u{212A}egram",
        "EMA\u{0130}L",
        "Ｅmail",
    ] {
        let refusal = refused(bad, Some("ops@vezha.test"), r#"{"chat_id":1}"#);
        assert_eq!(refusal, Refusal::Type, "{bad:?}");
        assert_eq!(refusal.code(), 0x0006_0001);
        assert_eq!(refusal.message(), "invalid notification channel type");
    }
    // a type that is wrong beats an oversize and a malformed config
    let huge = "x".repeat(MAX_CONFIG_JSON_BYTES + 1);
    assert_eq!(refused("Webhook", None, &huge), Refusal::Type);
    assert_eq!(refused("webhook", Some("nope"), "{"), Refusal::Type);
}

// ---- Email ----------------------------------------------------------------------------------

#[test]
fn an_email_channel_from_the_address_field_gets_the_config_the_route_always_built() {
    let valid = ok("Email", Some("new-address@vezha.test"), "");
    assert_eq!(valid.config_json, r#"{"email":"new-address@vezha.test"}"#);
    // the raw configJson next to an address is ignored, as it always was (it is size-capped)
    let valid = ok("Email", Some("a@vezha.test"), "not json at all");
    assert_eq!(valid.config_json, r#"{"email":"a@vezha.test"}"#);
    // an address that needs escaping is escaped by serde_json (TASK-039-K)
    let valid = ok("Email", Some(r#""a\b"@vezha.test"#), "");
    let parsed: serde_json::Value = serde_json::from_str(&valid.config_json).unwrap();
    assert_eq!(parsed["email"], r#""a\b"@vezha.test"#);
}

/// The addresses the route accepted and the sender can mail stay accepted, in the forms a member
/// types (a display name is a mailbox to `send_email` and so is accepted, as it was).
#[test]
fn the_addresses_that_were_valid_stay_valid() {
    for address in [
        "ops@vezha.test",
        "first.last@sub.vezha.test",
        "a+tag@vezha.test",
        "UPPER@VEZHA.TEST",
        "Night Shift <ops@vezha.test>",
        "\"Night Shift\" <ops@vezha.test>",
        "a@b.co",
        "o'brien@vezha.test",
    ] {
        assert!(is_mailable_address(address), "{address}");
        let valid = ok("Email", Some(address), "");
        assert_eq!(valid.channel_type, "Email");
        let raw = serde_json::json!({ "email": address }).to_string();
        assert_eq!(ok("Email", None, &raw).config_json, raw, "{address}");
    }
}

#[test]
fn an_address_that_is_not_one_is_refused_from_the_field_and_from_a_raw_config() {
    for address in [
        "",
        "not-an-address",
        "ops@localhost",
        "ops@",
        "@vezha.test",
        "ops.vezha.test",
        "ops@vezha test.com",
        "a@b@vezha.test",
        "<>",
        "ops@vezha.test>",
    ] {
        assert!(!is_mailable_address(address), "{address:?}");
        let from_field = refused("Email", Some(address), "");
        assert_eq!(from_field, Refusal::EmailAddress, "{address:?}");
        let raw = serde_json::json!({ "email": address }).to_string();
        assert_eq!(
            refused("Email", None, &raw),
            Refusal::EmailConfig,
            "{address:?}"
        );
    }
}

/// A mail header is built from the address: no control character anywhere in it, spelled
/// directly in the field or as an escape inside a raw JSON config.
#[test]
fn an_address_with_a_control_character_is_refused_everywhere_in_it() {
    for control in [
        '\r', '\n', '\t', '\0', '\u{1}', '\u{1b}', '\u{7f}', '\u{85}', '\u{9f}',
    ] {
        for address in [
            format!("{control}ops@vezha.test"),
            format!("ops{control}@vezha.test"),
            format!("ops@vezha.test{control}"),
            format!("ops@vezha.test{control}Bcc: victim@vezha.test"),
            format!("ops@vezha{control}.test"),
        ] {
            assert_eq!(
                refused("Email", Some(&address), ""),
                Refusal::EmailAddress,
                "{address:?}"
            );
            let raw = serde_json::json!({ "email": address }).to_string();
            // JSON escapes the C0 controls; U+007F and the C1 controls travel as they are
            assert!(
                control >= ' ' || raw.contains('\\'),
                "the JSON text escapes the control character: {raw}"
            );
            assert_eq!(
                refused("Email", None, &raw),
                Refusal::EmailConfig,
                "{address:?}"
            );
        }
    }
}

/// The address is judged by the parser `send_email` and the VEZHA-235 domain budget share: every
/// accepted address has a domain key, so none can be accepted here and then not be mailable.
#[test]
fn an_accepted_address_has_the_domain_key_the_sender_would_use() {
    for address in [
        "ops@vezha.test",
        "Night Shift <ops@vezha.test>",
        "x@GoogleMail.com",
    ] {
        assert!(recipient_domain_key(address).is_some(), "{address}");
        assert!(is_mailable_address(address));
    }
    for address in ["a@b", "plain", "a@x.test\r\nBcc: v@y.test", "ops@x .test"] {
        assert!(!is_mailable_address(address), "{address:?}");
    }
}

#[test]
fn an_email_config_must_be_an_object_with_a_string_email() {
    for config in [
        "{",
        r#"{"email":"#,
        "null",
        "[]",
        r#"["ops@vezha.test"]"#,
        r#""ops@vezha.test""#,
        "12",
        "{}",
        r#"{"mail":"ops@vezha.test"}"#,
        r#"{"Email":"ops@vezha.test"}"#,
        r#"{"email":null}"#,
        r#"{"email":12}"#,
        r#"{"email":["ops@vezha.test"]}"#,
        r#"{"email":{"address":"ops@vezha.test"}}"#,
        r#"{"email":""}"#,
        r#"{"email":"not-an-address"}"#,
        "not json",
        " ",
    ] {
        assert_eq!(
            refused("Email", None, config),
            Refusal::EmailConfig,
            "{config}"
        );
    }
    assert_eq!(refused("Email", None, ""), Refusal::EmailRequired);
    assert_eq!(Refusal::EmailRequired.code(), 0x0006_0003);
}

/// Fields nobody reads are kept (as they always were) and the text is stored as submitted.
#[test]
fn a_valid_raw_email_config_is_stored_byte_for_byte_with_its_extra_fields() {
    for config in [
        r#"{"email":"ops@vezha.test"}"#,
        r#"{ "email" : "ops@vezha.test" , "label" : "night" }"#,
        "{\n  \"email\": \"ops@vezha.test\"\n}",
        r#"{"x":1,"email":"ops@vezha.test","y":[1,2]}"#,
    ] {
        let valid = ok("email", None, config);
        assert_eq!(valid.config_json, config);
        assert_eq!(valid.channel_type, "Email");
    }
}

// ---- Telegram -------------------------------------------------------------------------------

#[test]
fn a_telegram_config_needs_a_non_zero_integer_chat_id() {
    for config in [
        r#"{"chat_id":1}"#,
        r#"{"chat_id":-1001234567890}"#,
        r#"{"chat_id":9223372036854775807}"#,
        r#"{"chat_id":-9223372036854775808}"#,
        r#"{ "chat_id" : 42 , "note" : "kept" }"#,
        r#"{"note":[1,2],"chat_id":7}"#,
    ] {
        let valid = ok("Telegram", None, config);
        assert_eq!(valid.config_json, config, "stored as submitted");
        assert_eq!(valid.channel_type, "Telegram");
    }
    for config in [
        "",
        " ",
        "{",
        "null",
        "[]",
        "[1]",
        "7",
        r#""chat_id""#,
        "{}",
        r#"{"chat_id":0}"#,
        r#"{"chat_id":-0}"#,
        r#"{"chatId":1}"#,
        r#"{"Chat_Id":1}"#,
        r#"{"chat_id":"12345"}"#,
        r#"{"chat_id":1.5}"#,
        r#"{"chat_id":1.0}"#,
        r#"{"chat_id":1e3}"#,
        r#"{"chat_id":true}"#,
        r#"{"chat_id":null}"#,
        r#"{"chat_id":[1]}"#,
        r#"{"chat_id":{"id":1}}"#,
        r#"{"chat_id":9223372036854775808}"#,
        r#"{"chat_id":-9223372036854775809}"#,
        r#"{"chat_id":18446744073709551615}"#,
        r#"{"bot_token":"123:abc","chat":1}"#,
        "not json",
    ] {
        let refusal = refused("Telegram", None, config);
        assert_eq!(refusal, Refusal::TelegramConfig, "{config:?}");
        assert_eq!(refusal.code(), 0x0006_0023);
    }
    // the address field means nothing to a Telegram channel
    assert_eq!(
        refused("Telegram", Some("ops@vezha.test"), ""),
        Refusal::TelegramConfig
    );
    ok("Telegram", Some("not an address"), r#"{"chat_id":3}"#);
}

/// The two consumers read the config with the same two lookups the validation mirrors (a config
/// that is accepted here is one `notify` can use).
#[test]
fn what_is_accepted_is_what_the_consumers_read() {
    let telegram = ok("Telegram", None, r#"{"chat_id":-1001,"extra":true}"#);
    let value: serde_json::Value = serde_json::from_str(&telegram.config_json).unwrap();
    assert_eq!(value.get("chat_id").and_then(|v| v.as_i64()), Some(-1001));
    let email = ok("Email", Some("ops@vezha.test"), "");
    let value: serde_json::Value = serde_json::from_str(&email.config_json).unwrap();
    assert_eq!(
        value.get("email").and_then(|v| v.as_str()),
        Some("ops@vezha.test")
    );
}

// ---- the size cap -----------------------------------------------------------------------------

#[test]
fn the_cap_is_eight_kib_and_exact() {
    assert_eq!(MAX_CONFIG_JSON_BYTES, 8192);
    let padded = |total: usize| {
        let head = r#"{"chat_id":1,"pad":""#;
        let tail = r#""}"#;
        format!(
            "{head}{}{tail}",
            "a".repeat(total - head.len() - tail.len())
        )
    };
    for size in [MAX_CONFIG_JSON_BYTES - 1, MAX_CONFIG_JSON_BYTES] {
        let config = padded(size);
        assert_eq!(config.len(), size);
        assert_eq!(ok("Telegram", None, &config).config_json, config);
    }
    let over = padded(MAX_CONFIG_JSON_BYTES + 1);
    assert_eq!(over.len(), MAX_CONFIG_JSON_BYTES + 1);
    let refusal = refused("Telegram", None, &over);
    assert_eq!(refusal, Refusal::ConfigTooLarge);
    assert_eq!(refusal.code(), 0x0006_0021);

    // an Email raw config
    let email = |total: usize| {
        let head = r#"{"email":"ops@vezha.test","pad":""#;
        let tail = r#""}"#;
        format!(
            "{head}{}{tail}",
            "a".repeat(total - head.len() - tail.len())
        )
    };
    assert!(validate_new_channel("Email", None, &email(MAX_CONFIG_JSON_BYTES)).is_ok());
    assert_eq!(
        refused("Email", None, &email(MAX_CONFIG_JSON_BYTES + 1)),
        Refusal::ConfigTooLarge
    );
    // the size is the UTF-8 length, not the number of characters
    let wide = format!(
        r#"{{"chat_id":1,"pad":"{}"}}"#,
        "é".repeat(MAX_CONFIG_JSON_BYTES / 2)
    );
    assert!(wide.len() > MAX_CONFIG_JSON_BYTES && wide.chars().count() < MAX_CONFIG_JSON_BYTES);
    assert_eq!(refused("Telegram", None, &wide), Refusal::ConfigTooLarge);
}

/// The cap also binds an oversize `configJson` next to an address (not stored, not waved through)
/// and an address field whose own length would make the stored config too large.
#[test]
fn the_cap_binds_the_address_field_and_a_config_that_is_ignored() {
    let huge = "x".repeat(MAX_CONFIG_JSON_BYTES + 1);
    assert_eq!(
        refused("Email", Some("ops@vezha.test"), &huge),
        Refusal::ConfigTooLarge
    );
    let long_local = format!("{}@vezha.test", "a".repeat(MAX_CONFIG_JSON_BYTES));
    assert_eq!(
        refused("Email", Some(&long_local), ""),
        Refusal::ConfigTooLarge
    );
    // an address whose JSON escapes push the built config over the cap
    let quoted = format!("\"{}\"@vezha.test", "\\".repeat(MAX_CONFIG_JSON_BYTES / 2));
    assert!(quoted.len() <= MAX_CONFIG_JSON_BYTES);
    assert!(matches!(
        refused("Email", Some(&quoted), ""),
        Refusal::ConfigTooLarge | Refusal::EmailAddress
    ));
}

// ---- the refusals -------------------------------------------------------------------------------

/// Nothing a refusal says repeats what was submitted, and the codes are the stable ones.
#[test]
fn a_refusal_never_repeats_what_was_submitted_and_its_code_is_stable() {
    let secret = "S3CR3T-9f8e7d6c5b4a-ops@leak.test";
    let bodies: Vec<(&str, Option<String>, String)> = vec![
        ("Email", Some(format!("{secret}\r\nBcc: x")), String::new()),
        (
            "Email",
            Some("S3CR3T no address".to_string()),
            String::new(),
        ),
        ("Email", None, format!(r#"{{"email":"{secret} \n"}}"#)),
        ("Email", None, format!(r#"{{"mail":"{secret}"}}"#)),
        ("Email", None, format!("{{{secret}")),
        ("Email", Some("ops@vezha.test".into()), "y".repeat(9000)),
        ("Telegram", None, format!(r#"{{"chat_id":"{secret}"}}"#)),
        ("Telegram", None, format!(r#"{{"bot_token":"{secret}"}}"#)),
        ("Telegram", None, secret.to_string()),
        (
            "Telegram",
            None,
            format!(r#"{{"chat_id":0,"t":"{secret}"}}"#),
        ),
        (secret, None, format!(r#"{{"chat_id":1,"t":"{secret}"}}"#)),
    ];
    for (channel_type, email, config) in bodies {
        let refusal = validate_new_channel(channel_type, email.as_deref(), &config)
            .expect_err("every one of these is refused");
        let text = format!("{} {:?} {:#x}", refusal.message(), refusal, refusal.code());
        assert!(
            !text.contains("S3CR3T") && !text.contains("leak.test") && !text.contains("Bcc"),
            "{text}"
        );
    }
    let all = [
        (Refusal::Type, CODE_TYPE, 0x0006_0001),
        (Refusal::EmailAddress, CODE_EMAIL_ADDRESS, 0x0006_0002),
        (Refusal::EmailRequired, CODE_EMAIL_REQUIRED, 0x0006_0003),
        (Refusal::ConfigTooLarge, CODE_CONFIG_TOO_LARGE, 0x0006_0021),
        (Refusal::EmailConfig, CODE_EMAIL_CONFIG, 0x0006_0022),
        (Refusal::TelegramConfig, CODE_TELEGRAM_CONFIG, 0x0006_0023),
    ];
    for (refusal, constant, literal) in all {
        assert_eq!(refusal.code(), constant);
        assert_eq!(constant, literal);
    }
    let mut messages: Vec<&str> = all.iter().map(|(r, _, _)| r.message()).collect();
    messages.sort_unstable();
    messages.dedup();
    assert_eq!(messages.len(), all.len(), "every refusal has its own text");
    // the three that existed keep their texts byte for byte
    assert_eq!(Refusal::EmailAddress.message(), "invalid email address");
    assert_eq!(
        Refusal::EmailRequired.message(),
        "email address is required for Email channels"
    );
}

/// Text after the mailbox, a second mailbox and Unicode whitespace around it are what the sender
/// would refuse or mail differently (the parser reads the whole text): none is accepted. ASCII
/// spaces around an address are read by both and stay accepted, as they were.
#[test]
fn a_list_trailing_text_and_unicode_padding_are_not_an_address() {
    for address in [
        "ops@vezha.test garbage",
        "ops@vezha.test, b@vezha.test",
        "ops@vezha.test;b@vezha.test",
        "Name <ops@vezha.test> trailing",
        "Name <ops@vezha.test>, Other <b@vezha.test>",
        "ops@vezha.test\u{a0}",
        "ops@vezha.test\u{2003}",
        "ops@[1.2.3.4]",
    ] {
        assert!(!is_mailable_address(address), "{address:?}");
        assert_eq!(refused("Email", Some(address), ""), Refusal::EmailAddress);
    }
    for address in [" ops@vezha.test", "ops@vezha.test ", "  ops@vezha.test  "] {
        assert!(is_mailable_address(address), "{address:?}");
    }
}
