//! AUDIT-2 QA: the three `serde_json` advisories that the lock update to 1.0.157 closes, judged on the BACKEND's feature set (`raw_value` is
//! on here: axum's `json` feature turns it on, `cargo tree -e features -i serde_json`).
//!
//! * RUSTSEC-2026-0650: a crafted `$serde_json::private::RawValue` input made `Value` parsing overflow the stack past the nesting limit of 128
//!   (a process abort of the whole backend, not an error). A regression of the lock to 1.0.154 or older ABORTS this test binary.
//! * RUSTSEC-2026-0649: a `RawValue` made from a `Map` / `Value` skipped the JSON validation (text that is no single JSON value was kept and
//!   written back as if it were one).
//! * the answers a client of the API sees for ordinary JSON are unchanged: the nesting limit of 128 and its message, a number's text, a
//!   `Value`'s `Display` (1.0.157 buffers it).
//!
//! The payloads are the ones of the advisories (the first is the PoC of RUSTSEC-2026-0650). No database, no network.

use axum::body::Body;
use axum::extract::{FromRequest, Json};
use axum::http::Request;
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

/// RUSTSEC-2026-0650's payload: every layer is an object with the magic key whose string holds the previous layer inside a 120-deep array.
fn payload(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

#[test]
fn the_raw_value_magic_key_cannot_get_past_the_nesting_limit_into_the_stack() {
    // 400 layers overflowed the stack of 1.0.154 (the advisory's own number); every count here must come back as an ERROR, in this thread
    for layers in [3, 10, 100, 400] {
        let text = payload(layers);
        let parsed = serde_json::from_str::<Value>(&text);
        let err = parsed.expect_err("a nested RawValue is no value");
        assert!(
            err.to_string().contains("RawValue") || err.to_string().contains("recursion limit"),
            "{layers} layers: {err}"
        );
        // the same through the other readers an API handler can sit on
        assert!(serde_json::from_slice::<Value>(text.as_bytes()).is_err());
        assert!(serde_json::from_reader::<_, Value>(text.as_bytes()).is_err());
    }
}

#[tokio::test]
async fn the_json_extractor_of_the_api_refuses_the_payload_with_an_error_not_an_abort() {
    // the size that matters: a request body is limited to 2 MiB (axum's default, no override in the router): is the 400-layer payload under it
    let text = payload(400);
    let size = text.len();
    println!("QA-AUDIT2 the 400-layer RUSTSEC-2026-0650 payload is {size} octets");
    let request = Request::builder()
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(text))
        .unwrap();
    let outcome = Json::<Value>::from_request(request, &()).await;
    assert!(outcome.is_err(), "the extractor must refuse the payload");
}

#[test]
fn an_ordinary_nesting_limit_and_its_message_are_unchanged() {
    // measured on 1.0.154 and on 1.0.157 alike (a standalone crate pinned to each): 127 levels parse, the 128th is refused at its column
    for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
        let ok = format!("{}1{}", open.repeat(127), close.repeat(127));
        assert!(
            serde_json::from_str::<Value>(&ok).is_ok(),
            "127 levels of {open:?} are allowed"
        );
        let deep = format!("{}1{}", open.repeat(128), close.repeat(128));
        let err = serde_json::from_str::<Value>(&deep).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("recursion limit exceeded at line 1 column "),
            "128 levels of {open:?}: {err}"
        );
    }
    let deep = format!("{}1{}", "[".repeat(129), "]".repeat(129));
    assert_eq!(
        serde_json::from_str::<Value>(&deep)
            .unwrap_err()
            .to_string(),
        "recursion limit exceeded at line 1 column 128"
    );
}

#[test]
fn a_raw_value_made_from_a_map_is_validated() {
    // RUSTSEC-2026-0649 (the upstream regression test of the fix): the text smuggled in through the magic key is not one JSON value
    let input = r#"{"$serde_json::private::RawValue":"1,\"role\":\"admin\""}"#;
    let map: serde_json::Map<String, Value> = serde_json::from_str(input).unwrap();
    match <&RawValue>::deserialize(&map) {
        Err(err) => assert_eq!(err.to_string(), "trailing characters at line 1 column 2"),
        Ok(raw) => panic!("a RawValue of {:?} was accepted", raw.get()),
    }
    // and a RawValue with leading or trailing white space is refused the same way
    for text in [" 1", "1 ", "\n[]", "{}\t"] {
        let forged = serde_json::json!({ "$serde_json::private::RawValue": text });
        assert!(<&RawValue>::deserialize(&forged).is_err(), "{text:?}");
    }
    // the honest uses are unchanged
    let raw: Box<RawValue> = serde_json::from_str(r#"{"a": [1, 2,3]}"#).unwrap();
    assert_eq!(raw.get(), r#"{"a": [1, 2,3]}"#);
    assert_eq!(serde_json::to_string(&raw).unwrap(), r#"{"a": [1, 2,3]}"#);
}

#[test]
fn the_text_of_a_value_is_unchanged_by_the_buffered_display() {
    // 1.0.157 collects the small writes of `Display for Value` in a 128-octet buffer: the bytes must be the serializer's own, at every
    // size around the buffer
    for n in [0usize, 1, 63, 64, 127, 128, 129, 255, 256, 1000] {
        let value = serde_json::json!({ "a": "x".repeat(n), "b": [1, "é".repeat(n), null, 1.5, -7, true], "c": { "d": "\n\"\\" } });
        assert_eq!(
            value.to_string(),
            serde_json::to_string(&value).unwrap(),
            "n={n}"
        );
        assert_eq!(
            format!("{value:#}"),
            serde_json::to_string_pretty(&value).unwrap(),
            "n={n}"
        );
    }
    // numbers keep their text through a round trip (no `arbitrary_precision` here: f64 and i64 / u64 as before)
    for text in [
        "0",
        "-0",
        "1.0",
        "1e3",
        "123456789012345678",
        "18446744073709551615",
        "0.1",
        "1.7976931348623157e308",
    ] {
        let value: Value = serde_json::from_str(text).unwrap();
        let again: Value = serde_json::from_str(&value.to_string()).unwrap();
        assert_eq!(value, again, "{text}");
    }
}
