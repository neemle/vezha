use vezha_application::{ChannelConfig, ChannelErrorKind};

use crate::config::{
    MAX_CONFIG_JSON_BYTES, is_alnum, one_of, opt_text, opt_token, parse_config_json, text, token,
    url,
};
use crate::ssrf::HttpPolicy;

#[test]
fn a_stored_config_becomes_a_flat_config() {
    let config = parse_config_json(
        r#"{"url":"https://a.example.test/x","port":8443,"verify":true,"note":null,"room":"!r:s"}"#,
    )
    .expect("parses");
    assert_eq!(config.get("url"), Some("https://a.example.test/x"));
    assert_eq!(config.get("port"), Some("8443"));
    assert_eq!(config.get("verify"), Some("true"));
    assert_eq!(config.get("note"), None, "null is the same as absent");
    assert_eq!(config.len(), 4);
}

#[test]
fn a_config_that_is_not_a_flat_object_is_refused_without_echoing_it() {
    for bad in [
        "",
        "[]",
        "\"x\"",
        "null",
        "{",
        r#"{"a":[1]}"#,
        r#"{"a":{"b":1}}"#,
        r#"{"bad name":"x"}"#,
        r#"{"":"x"}"#,
        r#"{"a.b":"x"}"#,
    ] {
        let error = parse_config_json(bad).expect_err(bad);
        assert_eq!(error.kind, ChannelErrorKind::InvalidConfig, "{bad}");
    }
    let secret = r#"{"token":["SECRETSECRET"]}"#;
    let error = parse_config_json(secret).expect_err("array");
    assert!(!error.detail.contains("SECRETSECRET") && !error.to_string().contains("SECRETSECRET"));
    let huge = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_CONFIG_JSON_BYTES));
    assert!(parse_config_json(&huge).is_err());
}

#[test]
fn text_fields_are_trimmed_bounded_and_free_of_control_characters() {
    let config = ChannelConfig::new()
        .with("a", "  value  ")
        .with("blank", "   ")
        .with("long", &"x".repeat(11))
        .with("ctl", "a\u{7}b")
        .with("nl", "a\nb");
    assert_eq!(text(&config, "a", 20).expect("ok"), "value");
    assert_eq!(
        opt_text(&config, "blank", 20).expect("ok"),
        None,
        "blank is absent"
    );
    assert_eq!(opt_text(&config, "missing", 20).expect("ok"), None);
    assert!(text(&config, "missing", 20).is_err());
    assert!(text(&config, "blank", 20).is_err());
    assert!(text(&config, "long", 10).is_err());
    assert!(text(&config, "long", 11).is_ok());
    assert!(text(&config, "ctl", 20).is_err());
    assert!(text(&config, "nl", 20).is_err());
}

#[test]
fn a_refusal_names_the_field_and_never_the_value() {
    let config = ChannelConfig::new()
        .with("token", "SECRET VALUE WITH SPACE")
        .with("url", "not a url SECRET");
    for error in [
        token(&config, "token", 1, 100).expect_err("space"),
        text(&config, "missing_field", 10).expect_err("missing"),
        url(&config, "url", &HttpPolicy::strict()).expect_err("not a url"),
    ] {
        assert!(!error.detail.contains("SECRET"), "{}", error.detail);
    }
    assert!(
        token(&config, "token", 1, 100)
            .expect_err("x")
            .detail
            .contains("token")
    );
}

#[test]
fn tokens_are_visible_ascii_of_a_bounded_length() {
    let config = ChannelConfig::new()
        .with("ok", "abc-DEF_123.xyz")
        .with("short", "abc")
        .with("space", "ab cd")
        .with("accent", "ab\u{e9}cd")
        .with("header", "ab\r\ncd");
    assert_eq!(token(&config, "ok", 8, 32).expect("ok"), "abc-DEF_123.xyz");
    assert!(token(&config, "short", 8, 32).is_err());
    assert!(token(&config, "ok", 1, 5).is_err());
    assert!(token(&config, "space", 1, 32).is_err());
    assert!(token(&config, "accent", 1, 32).is_err());
    assert!(token(&config, "header", 1, 32).is_err());
    assert_eq!(opt_token(&config, "absent", 8, 32).expect("ok"), None);
}

#[test]
fn urls_are_parsed_and_judged_by_the_policy() {
    let config = ChannelConfig::new()
        .with("good", "https://hooks.example.test/x?y=1")
        .with("http", "http://hooks.example.test/x")
        .with("loopback", "https://127.0.0.1/x")
        .with("garbage", "::::");
    let strict = HttpPolicy::strict();
    assert!(url(&config, "good", &strict).is_ok());
    assert_eq!(
        url(&config, "http", &strict).expect_err("http").kind,
        ChannelErrorKind::Blocked
    );
    assert_eq!(
        url(&config, "loopback", &strict)
            .expect_err("loopback")
            .kind,
        ChannelErrorKind::Blocked
    );
    assert_eq!(
        url(&config, "garbage", &strict).expect_err("garbage").kind,
        ChannelErrorKind::InvalidConfig
    );
    assert!(url(&config, "http", &HttpPolicy::local_test()).is_ok());
    let too_long =
        ChannelConfig::new().with("u", &format!("https://a.example.test/{}", "p".repeat(2100)));
    assert!(url(&too_long, "u", &strict).is_err());
}

#[test]
fn one_of_takes_the_default_when_absent_and_refuses_anything_else() {
    let config = ChannelConfig::new()
        .with("region", "eu")
        .with("bad", "mars");
    assert_eq!(
        one_of(&config, "region", &["us", "eu"], "us").expect("ok"),
        "eu"
    );
    assert_eq!(
        one_of(&config, "absent", &["us", "eu"], "us").expect("ok"),
        "us"
    );
    assert!(one_of(&config, "bad", &["us", "eu"], "us").is_err());
}

#[test]
fn alnum_is_exact() {
    assert!(is_alnum("abcDEF0123", 10));
    assert!(!is_alnum("abcDEF012", 10));
    assert!(!is_alnum("abcDEF012-", 10));
}
