use std::collections::BTreeMap;

use serde_json::{Value, json};
use uuid::Uuid;
use vezha_application::{ChannelErrorKind, MessageLink, NotificationMessage, Severity};

use crate::template::{default_body, render, sample, status_word, validate_template};

fn message(severity: Severity) -> NotificationMessage {
    let mut labels = BTreeMap::new();
    labels.insert("host".to_string(), "db-01".to_string());
    labels.insert("cluster".to_string(), "prod".to_string());
    NotificationMessage {
        id: Uuid::from_u128(0xabc),
        severity,
        title: "CPU high".to_string(),
        body: "97 percent".to_string(),
        labels,
        dedupe_key: "alert-1".to_string(),
        links: vec![MessageLink {
            text: "Open".to_string(),
            url: "https://vezha.example.test/i/1".to_string(),
        }],
    }
}

fn rendered(template: &str, m: &NotificationMessage) -> Value {
    serde_json::from_slice(&render(template, m).expect("renders")).expect("valid JSON")
}

#[test]
fn the_default_envelope_has_the_documented_fields() {
    let body = default_body(&message(Severity::Critical));
    assert_eq!(
        body,
        json!({
            "version": 1,
            "id": "00000000-0000-0000-0000-000000000abc",
            "status": "firing",
            "severity": "critical",
            "title": "CPU high",
            "body": "97 percent",
            "dedupe_key": "alert-1",
            "labels": {"cluster": "prod", "host": "db-01"},
            "links": [{"text": "Open", "url": "https://vezha.example.test/i/1"}],
        })
    );
    assert_eq!(
        default_body(&message(Severity::Clear))["status"],
        "resolved"
    );
    assert_eq!(status_word(Severity::Warning), "firing");
}

#[test]
fn every_placeholder_is_replaced_and_whitespace_inside_the_braces_is_ignored() {
    let m = message(Severity::Warning);
    let value = rendered(
        r#"{"a":"{{id}}","b":"{{severity}}","c":"{{status}}","d":"{{ title }}","e":"{{body}}","f":"{{dedupe_key}}","g":"{{link}}","h":"{{labels.host}}","i":"{{labels.missing}}","j":{{labels_json}},"k":{{links_json}}}"#,
        &m,
    );
    assert_eq!(
        value,
        json!({
            "a": "00000000-0000-0000-0000-000000000abc",
            "b": "warning", "c": "firing", "d": "CPU high", "e": "97 percent", "f": "alert-1",
            "g": "https://vezha.example.test/i/1", "h": "db-01", "i": "",
            "j": {"cluster": "prod", "host": "db-01"},
            "k": [{"text": "Open", "url": "https://vezha.example.test/i/1"}],
        })
    );
}

#[test]
fn a_value_can_never_break_out_of_the_string_it_is_in() {
    let mut m = message(Severity::Critical);
    m.title = "\"},\"injected\":{\"x\":1,\"y\":\"".to_string();
    m.body = "line\nbreak \\ back\\slash \u{0}nul \u{1f600}".to_string();
    m.labels.insert("host".to_string(), "\"\\".to_string());
    let value = rendered(
        r#"{"t":"{{title}}","b":"{{body}}","h":"{{labels.host}}"}"#,
        &m,
    );
    let object = value.as_object().expect("an object");
    assert_eq!(object.len(), 3, "no key was injected: {value}");
    assert_eq!(value["t"], "\"},\"injected\":{\"x\":1,\"y\":\"");
    assert_eq!(
        value["b"], "line\nbreak \\ back\\slash nul \u{1f600}",
        "the NUL is dropped, the rest survives intact"
    );
    assert_eq!(value["h"], "\"\\");
}

#[test]
fn text_that_looks_like_a_placeholder_is_not_expanded_twice() {
    let mut m = message(Severity::Critical);
    m.title = "{{body}} {{labels.host}}".to_string();
    let value = rendered(r#"{"t":"{{title}}"}"#, &m);
    assert_eq!(value["t"], "{{body}} {{labels.host}}");
}

#[test]
fn a_template_that_is_not_valid_is_refused_with_a_name_not_with_the_text() {
    for (template, needle) in [
        (r#"{"a":"{{nope}}"}"#, "unknown placeholder"),
        (r#"{"a":"{{labels.}}"}"#, "unknown placeholder"),
        (r#"{"a":"{{labels.a b}}"}"#, "unknown placeholder"),
        (r#"{"a":"{{title"}"#, "not closed"),
        (r#"{"a":"{{}}"}"#, "unknown placeholder"),
    ] {
        let error = validate_template(template).expect_err(template);
        assert_eq!(error.kind, ChannelErrorKind::InvalidConfig);
        assert!(
            error.detail.contains(needle),
            "{template}: {}",
            error.detail
        );
    }
    let too_long = "x".repeat(4097);
    assert!(validate_template(&too_long).is_err());
    assert!(validate_template(&"x".repeat(4096)).is_ok());
}

#[test]
fn a_template_that_renders_something_that_is_not_json_is_an_invalid_config() {
    // the placeholder sits outside a string: the escaped text is not a JSON value
    let error = render(r#"{"a": {{title}}}"#, &message(Severity::Critical)).expect_err("not JSON");
    assert_eq!(error.kind, ChannelErrorKind::InvalidConfig);
    assert!(
        !error.detail.contains("CPU high"),
        "the detail does not echo the alert"
    );
    // a template with no placeholder that is not JSON
    assert!(render("not json", &message(Severity::Critical)).is_err());
    // the sample used when a config is validated reaches the same verdict
    assert!(render(r#"{"a": {{title}}}"#, &sample()).is_err());
    assert!(
        render(
            r#"{"a":"{{title}}","b":"{{body}}","c":"{{labels.host}}"}"#,
            &sample()
        )
        .is_ok()
    );
}

#[test]
fn long_text_is_cut_before_it_is_sent() {
    let mut m = message(Severity::Critical);
    m.title = "t".repeat(2_000);
    m.body = "b".repeat(50_000);
    let value = rendered(r#"{"t":"{{title}}","b":"{{body}}"}"#, &m);
    assert_eq!(value["t"].as_str().expect("text").chars().count(), 500);
    assert_eq!(value["b"].as_str().expect("text").chars().count(), 10_000);
}

#[test]
fn a_template_is_rendered_the_same_each_time() {
    let m = message(Severity::Critical);
    let template = r#"{"x":"{{title}}","l":{{labels_json}}}"#;
    assert_eq!(
        render(template, &m).expect("renders"),
        render(template, &m).expect("renders")
    );
}
