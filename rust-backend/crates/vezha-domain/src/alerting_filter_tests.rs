//! The dimension hash, the dimension filter and its validation (VEZHA-34 D3a2): tests of `alerting_filter` that need no
//! database, no HTTP and no log. The first block is the characterization written against the evaluator BEFORE the move
//! (`vezha-backend/src/alert_eval/tests/d3a2.rs`, commit `7e3ce9f6`; every expected value a literal of the old behaviour);
//! the golden values of the stored hash are the ones of `qa_d3a_the_dimension_hash_golden_values`, computed outside the code
//! with `printf ... | sha256sum | cut -c1-16` (the backend keeps that test unchanged; this is its copy for the crate alone).

use crate::alerting_filter::*;
use std::cell::RefCell;
use std::collections::HashMap;
use uuid::Uuid;

fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn d3a2_the_reasons_of_validate_dimension_filter_and_their_order() {
    let unparsable = "must be a JSON object of string keys to string values";
    let long_key = format!(r#"{{"{}":"v"}}"#, "k".repeat(129));
    let long_value = format!(r#"{{"k":"{}"}}"#, "v".repeat(1025));
    let long_text = format!(r#"{{"k":"{}"}}"#, "v".repeat(4096));
    let seventeen = format!(
        "{{{}}}",
        (0..17)
            .map(|i| format!(r#""k{i}":"v{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let control_in_long_key = format!(r#"{{"{}\u0001":"v"}}"#, "k".repeat(129));
    // (input, the exact answer); the table is ordered like the checks of the function
    let table: Vec<(&str, Result<(), &str>)> = vec![
        // accepted
        ("{}", Ok(())),
        (r#"{"mount":"/"}"#, Ok(())),
        (r#"{"mount":" padded value "}"#, Ok(())),
        (r#"{"a":"1","b":"2"}"#, Ok(())),
        // 1. size of the text, before anything is parsed: not JSON at all and too long answers "too long"
        (long_text.as_str(), Err("is too long")),
        // 2. the evaluator's own parse
        ("", Err(unparsable)),
        ("not json", Err(unparsable)),
        (r#"{"a":1}"#, Err(unparsable)),
        (r#"{"a":"1",}"#, Err(unparsable)),
        // 3. the number of keys (17 distinct keys), before the key checks
        (seventeen.as_str(), Err("has too many keys")),
        // 4. an empty key, before whitespace, before an empty value
        (r#"{"":""}"#, Err("has an empty key")),
        (r#"{" ":""}"#, Err("has an empty key")),
        // 5. a key with padding, before an empty value
        (
            r#"{" a ":""}"#,
            Err("has a key with leading or trailing whitespace"),
        ),
        // 6. an empty (or blank) value, before control characters
        (r#"{"a":"\n"}"#, Err("has an empty value")),
        (r#"{"a":"  "}"#, Err("has an empty value")),
        // 7. a control character in a key or a value (NUL included), before the size of a key
        (
            r#"{"a":"x\u0000y"}"#,
            Err("has a control character in a key or value"),
        ),
        (
            r#"{"a\tb":"v"}"#,
            Err("has a control character in a key or value"),
        ),
        (
            control_in_long_key.as_str(),
            Err("has a control character in a key or value"),
        ),
        // 8. a key over 128 bytes or a value over 1024 bytes
        (
            long_key.as_str(),
            Err("has a key or value that is too long"),
        ),
        (
            long_value.as_str(),
            Err("has a key or value that is too long"),
        ),
        // 9. a repeated key, last
        (r#"{"a":"1","a":"2"}"#, Err("repeats a key")),
    ];
    for (input, want) in table {
        assert_eq!(
            validate_dimension_filter(input),
            want,
            "{:?}",
            &input[..input.len().min(60)]
        );
    }
    // the limits themselves are accepted: a 128 byte key, a 1024 byte value, 16 keys, 4096 bytes in all
    let edge_key = format!(r#"{{"{}":"v"}}"#, "k".repeat(128));
    let edge_value = format!(r#"{{"k":"{}"}}"#, "v".repeat(1024));
    let sixteen = format!(
        "{{{}}}",
        (0..16)
            .map(|i| format!(r#""k{i}":"v{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(validate_dimension_filter(&edge_key), Ok(()));
    assert_eq!(validate_dimension_filter(&edge_value), Ok(()));
    assert_eq!(validate_dimension_filter(&sixteen), Ok(()));
    let exactly_4096 = format!(r#"{{"k":"{}"}}"#, "v".repeat(4096 - 8));
    assert_eq!(exactly_4096.len(), 4096);
    assert_eq!(
        validate_dimension_filter(&exactly_4096),
        Err("has a key or value that is too long"),
        "4096 bytes pass the size of the text, the value is over its own limit"
    );
    assert_eq!(MAX_FILTER_JSON_BYTES, 4096);
    assert_eq!(MAX_FILTER_KEYS, 16);
    assert_eq!(MAX_FILTER_KEY_BYTES, 128);
    assert_eq!(MAX_FILTER_VALUE_BYTES, 1024);
}

#[test]
fn d3a2_the_pairs_of_a_filter_keep_document_order_and_a_repeated_key() {
    let FilterPairs(pairs) =
        serde_json::from_str(r#"{"b":"2","a":"1","b":"3"}"#).expect("an object of strings");
    assert_eq!(
        pairs,
        vec![
            ("b".to_string(), "2".to_string()),
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "3".to_string()),
        ]
    );
    for bad in [
        "[]",
        "null",
        "1",
        r#""x""#,
        r#"{"a":1}"#,
        r#"{"a":null}"#,
        "",
    ] {
        assert!(serde_json::from_str::<FilterPairs>(bad).is_err(), "{bad:?}");
    }
}

/// Runs the rule with a logger that records the rule ids it was called with.
fn run(filter: Option<&str>, set: &HashMap<String, String>, id: Uuid) -> (bool, Vec<Uuid>) {
    let called = RefCell::new(Vec::new());
    let matched = matches_dimension_filter(id, filter, set, |rule| called.borrow_mut().push(rule));
    (matched, called.into_inner())
}

#[test]
fn d3a2_a_filter_selects_exactly_what_it_names_and_the_logger_is_called_only_for_one_that_does_not_parse()
 {
    let id = Uuid::from_u128(0xD3A2);
    // (filter, labels, matches); none of these parses badly, so the logger is never called
    type Row<'a> = (Option<&'a str>, &'a [(&'a str, &'a str)], bool);
    let valid: &[Row] = &[
        (None, &[], true),
        (None, &[("mount", "/")], true),
        (Some("{}"), &[], true),
        (Some(" { } "), &[("a", "b")], true),
        (Some(r#"{"mount":"/"}"#), &[("mount", "/")], true),
        (Some(r#"{"mount":"/"}"#), &[("mount", "/data")], false),
        (Some(r#"{"mount":"/"}"#), &[("Mount", "/")], false),
        (Some(r#"{"mount":"/"}"#), &[], false),
        (Some(r#"{"mount":"/"}"#), &[("mount", "/ ")], false),
        (
            Some(r#"{"mount":"/","fstype":"ext4"}"#),
            &[("mount", "/"), ("fstype", "ext4"), ("device", "sda1")],
            true,
        ),
        (
            Some(r#"{"mount":"/","fstype":"ext4"}"#),
            &[("mount", "/")],
            false,
        ),
        (Some(r#"{"mount":"/da*"}"#), &[("mount", "/data")], false),
        (Some(r#"{"точка":"/дані"}"#), &[("точка", "/дані")], true),
        (Some(r#"{"a":"xA"}"#), &[("a", "xA")], true),
        (Some(r#"{"":"x"}"#), &[("", "x")], true),
        (Some(r#"{"mount":""}"#), &[("mount", "")], true),
        // a repeated key parses, the LAST one wins
        (Some(r#"{"a":"1","a":"2"}"#), &[("a", "2")], true),
        (Some(r#"{"a":"1","a":"2"}"#), &[("a", "1")], false),
    ];
    for (filter, pairs, expected) in valid {
        assert_eq!(
            run(*filter, &labels(pairs), id),
            (*expected, vec![]),
            "{filter:?} against {pairs:?}"
        );
    }
    // a filter that does not parse selects nothing, whatever the labels, and calls the logger with the rule id, once per call
    for broken in [
        "not json",
        "",
        " ",
        "[]",
        "null",
        r#"{"core": 1}"#,
        r#"{"core": null}"#,
        r#"{"mount":"/"#,
        "{\"mount\":\"/\"} trailing",
        "{'mount':'/'}",
        "{\"mount\":\"/\",}",
        "\0",
    ] {
        for set in [
            labels(&[]),
            labels(&[("mount", "/")]),
            labels(&[("mount", "/data")]),
        ] {
            assert_eq!(run(Some(broken), &set, id), (false, vec![id]), "{broken:?}");
        }
    }
}

#[test]
fn d3a2_the_stored_dimension_hash_golden_values() {
    // computed OUTSIDE the code: printf 'k=v,..' | sha256sum | cut -c1-16 (pairs sorted by key, byte order, joined by ',')
    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[], "default"),
        (&[("mount", "/")], "ad5c8b8f9b354048"),
        (&[("mount", "/data")], "b5818d62dc9caa16"),
        (&[("mount", "/var")], "427bd33145234ed9"),
        (&[("b", "2"), ("a", "1")], "06beefe2b477ff1d"),
        (&[("a", "1"), ("b", "2")], "06beefe2b477ff1d"),
    ];
    for (pairs, expected) in cases {
        assert_eq!(compute_dim_hash(&labels(pairs)), *expected, "{pairs:?}");
    }
    // the separator collision is a property of the stored format, pinned as it is: a value that spells the next pair
    assert_eq!(
        compute_dim_hash(&labels(&[("a", "1,b=2")])),
        compute_dim_hash(&labels(&[("a", "1"), ("b", "2")]))
    );
    // numeric-looking keys sort as text: 10 before 9
    assert_eq!(
        compute_dim_hash(&labels(&[("9", "x"), ("10", "y")])),
        compute_dim_hash(&labels(&[("10", "y"), ("9", "x")]))
    );
    // the shape: 16 lower case hex digits, a first byte below 0x10 keeps its zero
    for pairs in [
        &[("mount", "/")][..],
        &[("k", "v")],
        &[("a", "1"), ("b", "2")],
    ] {
        let hash = compute_dim_hash(&labels(pairs));
        assert_eq!(hash.len(), 16, "{hash}");
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{hash}"
        );
    }
}
