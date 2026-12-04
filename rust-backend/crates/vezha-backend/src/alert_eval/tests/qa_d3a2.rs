//! VEZHA-34 D3a2 independent QA, the backend side of the move: what the evaluator still owns after `judge_message`, the
//! dimension filter and the hash left for `vezha_domain`.
//!
//! * the logger the evaluator hands to the domain (`note_malformed_filter`: a process-global memory behind a `Mutex`) under
//!   CONCURRENT calls: one line per rule id however many threads reach it at once (the developer's tests call it from one
//!   thread), and the production call site (`evaluate`) passes the real logger, not a no-op (every test calls the domain
//!   through the two wrappers of `alert_eval/tests.rs`, which pass it themselves, so the plain tier cannot see the call
//!   site: this is a source scan, like the ones of `qa_d3a.rs`; the database test
//!   `a_group_rule_and_an_ssl_rule_with_a_malformed_filter_fire_nothing_until_fixed` is what sees it end to end);
//! * the exact JSON text of `IncidentMetadata` and `GroupIncidentMetadata`, which D3a2 left in the evaluator and whose key
//!   order the older tests pin (`the_incident_metadata_json_has_five_fields_in_a_fixed_order`) but whose NUMBER text, escape
//!   text and NaN rule nothing pinned. It is stored in `incidents.metadata_json` and read back by the readers that moved
//!   (`GroupIncidentRef::parse`, `incident_holds_cooldown`, `Verdicts::may_resolve`) and by OLDER replicas during a rolling
//!   deploy. The expected strings were derived from the old code (the two structs and the call sites are not touched by
//!   D3a2: `git diff 9889d0f7..` shows no line of them) and checked against the tree before the move.
//!
//! A child module of the evaluator tests.

use super::*;

#[test]
fn qa_d3a2_concurrent_judgements_log_each_malformed_rule_id_exactly_once() {
    let log = capture_warnings();
    let rules: Vec<EvaluatorRule> = (0..40)
        .map(|_| {
            let mut rule = rule_with("Above", Some(80), Some(95));
            rule.id = Uuid::new_v4();
            rule.dimension_filter_json = Some("{not json secret".to_string());
            rule
        })
        .collect();
    let message = TelemetryAccepted {
        server_id: Uuid::from_u128(0x61),
        cluster_id: Some(Uuid::from_u128(0x62)),
        session_id: "d3a2-qa".to_string(),
        seq: 1,
        metrics: (0..3)
            .map(|i| MetricPoint {
                metric_key: "cpu.total".to_string(),
                labels: labels(&[("mount", &format!("/m{i}"))]),
                value: 99.0,
            })
            .collect(),
    };
    let start = std::sync::Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (rules, message, start) = (rules.clone(), message.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                let mut calls = 0usize;
                for _ in 0..50 {
                    let (triggers, _) = judge_message(&rules, &message, |m, _| {
                        calls += 1;
                        Some(m.value)
                    });
                    assert!(
                        triggers.is_empty(),
                        "a rule whose filter does not parse fires nothing"
                    );
                }
                // the window closure was asked once per label set per judgement, whatever the logger did
                assert_eq!(calls, 3 * 50);
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a judging thread panicked");
    }
    for rule in &rules {
        let lines = log.lines_about(rule.id);
        assert_eq!(
            lines.len(),
            1,
            "8 threads x 50 messages x 3 label sets reach rule {}; ONE line: {lines:?}",
            rule.id
        );
        let line = lines[0].trim_start();
        assert!(
            line.starts_with(
                "WARN vezha_backend::alert_eval: alert rule has a malformed dimension filter"
            ),
            "{line}"
        );
        assert!(!line.contains("secret"), "{line}");
    }
}

#[test]
fn qa_d3a2_the_evaluator_hands_its_own_logger_to_judge_message_and_not_a_closure_that_does_nothing()
{
    let source = include_str!("../../alert_eval.rs");
    let marker = ["#[cfg(", "test)]"].concat();
    let production = &source[..source.find(&marker).expect("the tests module is declared")];
    let from = production
        .find("let (triggers, verdicts) = judge_message(")
        .expect("`evaluate` calls judge_message");
    let call = &production[from..];
    let call = &call[..call
        .find("\n    );")
        .expect("the call ends at the evaluator's indentation")];
    assert!(
        call.trim_end().ends_with("note_malformed_filter,"),
        "the last argument of the evaluator's judge_message call is not `note_malformed_filter`:\n{call}"
    );
    assert_eq!(
        production.matches("judge_message(").count(),
        1,
        "one production call of judge_message; a second would need its own logger and its own look"
    );
    // and the logger is the one-line-per-rule-id memory, not a rewrite of it
    // (the logger moved to `alert_eval/malformed_filter.rs` with E-INC: the evaluator is at the arch gate's size limit)
    let logger = include_str!("../malformed_filter.rs");
    assert!(logger.contains("fn note_malformed_filter(rule_id: Uuid) {"));
    assert!(logger.contains("track_malformed_filter(reported, overflowed, rule_id)"));
}

fn standalone(
    rule_id: &str,
    metric_key: &str,
    avg_value: f64,
    threshold: i32,
    dim_hash: &str,
) -> String {
    serde_json::to_string(&IncidentMetadata {
        rule_id: rule_id.to_string(),
        metric_key: metric_key.to_string(),
        avg_value,
        threshold,
        dim_hash: dim_hash.to_string(),
    })
    .unwrap()
}

/// The persisted text of a rule incident's metadata, number by number. `serde_json` writes an `f64` with the shortest text
/// that reads back to the same bits, `-0.0` keeps its sign, `.0` marks a whole number, the exponent form starts at 1e16
/// (written `1e+16`: the float formatter of the locked serde_json 1.0.154 is `zmij`, which writes the sign of the exponent;
/// the Ryu of older releases wrote `1e16`, so a lock bump can change this text, and this test says so) and a NaN or an
/// infinity is `null` (the incident's own `avg_value` is then unreadable as a number: older replicas and the readers that
/// moved read the other keys, never this one).
#[test]
fn qa_d3a2_the_incident_metadata_text_for_every_kind_of_average() {
    let rows: &[(f64, &str)] = &[
        (87.0, "87.0"),
        (97.25, "97.25"),
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (-12.5, "-12.5"),
        (0.1 + 0.2, "0.30000000000000004"),
        (100.0 / 3.0, "33.333333333333336"),
        (123_456_789.125, "123456789.125"),
        (1e15, "1000000000000000.0"),
        (1e16, "1e+16"),
        (1.5e16, "1.5e+16"),
        (1e21, "1e+21"),
        (0.0001, "0.0001"),
        (0.00001, "0.00001"),
        (1.5e-7, "1.5e-7"),
        (5e-324, "5e-324"),
        (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
        (f64::MAX, "1.7976931348623157e+308"),
        (f64::MIN, "-1.7976931348623157e+308"),
        (f64::NAN, "null"),
        (f64::INFINITY, "null"),
        (f64::NEG_INFINITY, "null"),
    ];
    let mut wrong = Vec::new();
    for (value, text) in rows {
        let want = format!(
            r#"{{"rule_id":"r","metric_key":"cpu.total","avg_value":{text},"threshold":90,"dim_hash":"default"}}"#
        );
        let got = standalone("r", "cpu.total", *value, 90, "default");
        if got != want {
            wrong.push(format!("{value:?}: wanted {text}, got {got}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // the integer column
    for (threshold, text) in [
        (0, "0"),
        (-5, "-5"),
        (95, "95"),
        (i32::MAX, "2147483647"),
        (i32::MIN, "-2147483648"),
    ] {
        assert_eq!(
            standalone("r", "m", 1.0, threshold, "d"),
            format!(
                r#"{{"rule_id":"r","metric_key":"m","avg_value":1.0,"threshold":{text},"dim_hash":"d"}}"#
            )
        );
    }
}

#[test]
fn qa_d3a2_the_incident_metadata_text_for_strings_that_need_escaping() {
    // a metric key is whatever the agent reported and a rule referenced: quotes, backslashes, control characters, non-ASCII
    assert_eq!(
        standalone(
            "00000000-0000-0000-0000-000000000001",
            "a\"b\\c\nd\te\r\u{8}\u{c}\u{1}\u{1f} \u{7f}\u{e9}\u{65e5}\u{1f600}\u{2028}</script>&'",
            1.0,
            1,
            "ad5c8b8f9b354048",
        ),
        concat!(
            r#"{"rule_id":"00000000-0000-0000-0000-000000000001","metric_key":"a\"b\\c\nd\te\r\b\f\u0001\u001f "#,
            "\u{7f}\u{e9}\u{65e5}\u{1f600}\u{2028}</script>&'",
            r#"","avg_value":1.0,"threshold":1,"dim_hash":"ad5c8b8f9b354048"}"#
        )
    );
    // what the readers that moved make of it: it parses, and the key they look at is intact
    let text = standalone("r1", "k\"\\", 2.5, 3, "d1");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["metric_key"], "k\"\\");
    assert_eq!(value["dim_hash"], "d1");
}

#[test]
fn qa_d3a2_the_group_incident_metadata_text() {
    let group = |group_id: &str, rule_ids: &[&str], metric_keys: &[&str]| {
        serde_json::to_string(&GroupIncidentMetadata {
            group_id: group_id.to_string(),
            rule_ids: rule_ids.iter().map(|s| s.to_string()).collect(),
            metric_keys: metric_keys.iter().map(|s| s.to_string()).collect(),
        })
        .unwrap()
    };
    assert_eq!(
        group("g", &[], &[]),
        r#"{"group_id":"g","rule_ids":[],"metric_keys":[]}"#
    );
    assert_eq!(
        group("g", &["r1", "r2", "r3"], &["cpu.total", "disk.used_pct"]),
        r#"{"group_id":"g","rule_ids":["r1","r2","r3"],"metric_keys":["cpu.total","disk.used_pct"]}"#
    );
    assert_eq!(
        group("g\"", &["\u{e9}"], &["a\\b\n", "\u{1}"]),
        "{\"group_id\":\"g\\\"\",\"rule_ids\":[\"\u{e9}\"],\"metric_keys\":[\"a\\\\b\\n\",\"\\u0001\"]}"
    );
    // a group incident as the evaluator writes it is read back by the moved reader, order and all
    let (g, r1, r2) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let stored = group(
        &g.to_string(),
        &[&r1.to_string(), &r2.to_string()],
        &["cpu.total", "disk.used_pct"],
    );
    let read = GroupIncidentRef::parse(Some(&stored)).expect("a group incident of VEZHA-111");
    assert_eq!(
        (read.group_id, read.rule_ids, read.metric_keys),
        (
            g,
            vec![r1, r2],
            vec!["cpu.total".to_string(), "disk.used_pct".to_string()]
        )
    );
}
