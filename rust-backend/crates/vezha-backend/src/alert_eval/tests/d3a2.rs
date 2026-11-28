//! VEZHA-34 D3a2 characterization, written against the evaluator as it stood BEFORE `judge_message`, the dimension filter and
//! `compute_dim_hash` moved to `vezha_domain` (and green there first): what one telemetry message decides, the log line of a
//! rule whose dimension filter does not parse (the logging seam of the move), and the exact reasons `validate_dimension_filter`
//! gives, in the order it gives them. Every expected value is a literal taken from the old behaviour (the hashes by
//! `printf 'mount=/data' | sha256sum | cut -c1-16`), none is computed by the function under test.
//!
//! A child module of the evaluator tests.

use super::*;

const ROOT: &str = "ad5c8b8f9b354048"; // mount=/
const DATA: &str = "b5818d62dc9caa16"; // mount=/data

const MALFORMED_TEXT: &str = "alert rule has a malformed dimension filter: it matches no label set and cannot fire until the filter is fixed";

fn id_of(n: u128) -> Uuid {
    Uuid::from_u128(0xD3A2_0000_0000_0000_0000_0000_0000_0000 + n)
}

fn rule_on(n: u128, metric: &str, filter: Option<&str>) -> AlertRule {
    let mut rule = rule_with("Above", Some(80), Some(95));
    rule.id = id_of(n);
    rule.metric_key = metric.to_string();
    rule.dimension_filter_json = filter.map(str::to_string);
    rule
}

fn point(metric: &str, pairs: &[(&str, &str)], value: f64) -> MetricPoint {
    MetricPoint {
        metric_key: metric.to_string(),
        labels: labels(pairs),
        value,
    }
}

fn telemetry(metrics: Vec<MetricPoint>) -> TelemetryAccepted {
    TelemetryAccepted {
        server_id: Uuid::from_u128(0x51),
        cluster_id: Some(Uuid::from_u128(0x52)),
        session_id: "d3a2".to_string(),
        seq: 1,
        metrics,
    }
}

#[test]
fn d3a2_one_message_decides_breaches_and_verdicts_by_rule_metric_filter_and_window() {
    let a = rule_on(1, "cpu.total", None);
    let b = rule_on(2, "cpu.total", Some(r#"{"mount":"/data"}"#));
    let c = rule_on(3, "mem.used_pct", None);
    let rules = [a.clone(), b.clone(), c.clone()];
    let message = telemetry(vec![
        point("cpu.total", &[], 99.0),
        point("cpu.total", &[("mount", "/")], 85.0),
        point("cpu.total", &[("mount", "/data")], 10.0),
        point("disk.free", &[], 1.0),
    ]);
    let mut asked: Vec<(String, String, f64)> = Vec::new();
    let (triggers, verdicts) = judge_message(&rules, &message, |metric, dim_hash| {
        asked.push((
            metric.metric_key.clone(),
            dim_hash.to_string(),
            metric.value,
        ));
        Some(metric.value)
    });
    // the window is asked once per point of a REFERENCED metric, in message order, with the hash of ALL its labels; a metric
    // no rule names (disk.free) is never asked, and a rule whose metric has no point (c) asks for nothing
    assert_eq!(
        asked,
        vec![
            ("cpu.total".to_string(), "default".to_string(), 99.0),
            ("cpu.total".to_string(), ROOT.to_string(), 85.0),
            ("cpu.total".to_string(), DATA.to_string(), 10.0),
        ]
    );
    // a: no filter, three label sets: the WORST breach decides (critical 99 over warning 85), the clear one is no breach
    assert_eq!(triggers.len(), 1);
    let worst = &triggers[&a.id];
    assert_eq!(worst.severity, Severity::Crit);
    assert_eq!(worst.avg_value, 99.0);
    assert_eq!(worst.dim_hash, "default");
    assert_eq!(worst.rule.id, a.id);
    // verdicts of a: default and root breach, data is clear; the rule as a whole is not clear
    assert!(!verdicts.dimension_is_clear(a.id, "default"));
    assert!(!verdicts.dimension_is_clear(a.id, ROOT));
    assert!(verdicts.dimension_is_clear(a.id, DATA));
    assert!(!verdicts.rule_is_clear(a.id));
    // b: the filter selects only /data (10: clear); the other two label sets were not evaluated for b at all
    assert!(verdicts.dimension_is_clear(b.id, DATA));
    assert!(!verdicts.dimension_is_clear(b.id, ROOT));
    assert!(!verdicts.dimension_is_clear(b.id, "default"));
    assert!(verdicts.rule_is_clear(b.id));
    // c: nothing evaluated: indeterminate, never clear
    assert!(!verdicts.rule_is_clear(c.id));
    assert!(!verdicts.dimension_is_clear(c.id, "default"));
    // what auto-resolve reads of the stored metadata
    let stored = |hash: &str| format!(r#"{{"dim_hash":"{hash}"}}"#);
    assert!(verdicts.may_resolve(Some(a.id), Some(&stored(DATA))));
    assert!(!verdicts.may_resolve(Some(a.id), Some(&stored(ROOT))));
    assert!(!verdicts.may_resolve(Some(a.id), Some(&stored("0000000000000000"))));
    assert!(
        !verdicts.may_resolve(Some(a.id), None),
        "no dimension: the whole rule"
    );
    assert!(!verdicts.may_resolve(Some(a.id), Some("not json")));
    assert!(verdicts.may_resolve(Some(b.id), None));
    assert!(
        verdicts.may_resolve(Some(b.id), Some("{}")),
        "a legacy incident has no dimension"
    );
    assert!(!verdicts.may_resolve(Some(c.id), Some(&stored("default"))));
    assert!(
        verdicts.may_resolve(None, Some("not json")),
        "no rule to ask: it is resolved"
    );
    assert!(verdicts.may_resolve(None, None));
}

#[test]
fn d3a2_a_series_the_window_does_not_report_is_indeterminate_and_a_matching_metric_key_is_exact() {
    let a = rule_on(11, "cpu.total", None);
    let other_case = rule_on(12, "CPU.total", None);
    let message = telemetry(vec![
        point("cpu.total", &[("mount", "/")], 99.0),
        point("cpu.total", &[("mount", "/data")], 99.0),
    ]);
    // the window of "/" is still warming up (None): no verdict and no trigger for it; "/data" reports
    let (triggers, verdicts) =
        judge_message(&[a.clone(), other_case.clone()], &message, |_, dim_hash| {
            if dim_hash == ROOT { None } else { Some(99.0) }
        });
    assert_eq!(triggers[&a.id].dim_hash, DATA);
    assert!(!verdicts.dimension_is_clear(a.id, ROOT));
    assert!(!verdicts.may_resolve(Some(a.id), Some(&format!(r#"{{"dim_hash":"{ROOT}"}}"#))));
    // a metric key is compared byte for byte: a rule on "CPU.total" sees nothing of this message
    assert!(!triggers.contains_key(&other_case.id));
    assert!(!verdicts.rule_is_clear(other_case.id));
    // nothing reports: nothing is decided
    let (triggers, verdicts) = judge_message(&[a.clone()], &message, |_, _| None);
    assert!(triggers.is_empty());
    assert!(!verdicts.rule_is_clear(a.id));
    // an empty message and an empty rule list
    let (triggers, verdicts) = judge_message(&[a.clone()], &telemetry(vec![]), |_, _| Some(0.0));
    assert!(triggers.is_empty() && !verdicts.rule_is_clear(a.id));
    let (triggers, _) = judge_message(&[], &message, |_, _| panic!("no rule names any metric"));
    assert!(triggers.is_empty());
}

#[test]
fn d3a2_a_malformed_filter_through_judge_message_logs_one_warning_per_rule_id_and_matches_nothing()
{
    let log = capture_warnings();
    let bad = rule_on(21, "cpu.total", Some("{broken filter-text-secret"));
    let also_bad = rule_on(22, "cpu.total", Some("[]"));
    let good = rule_on(23, "cpu.total", Some(r#"{"mount":"/"}"#));
    let plain = rule_on(24, "cpu.total", None);
    let third_bad = rule_on(25, "cpu.total", Some("not json"));
    let other_metric = rule_on(26, "mem.used_pct", Some("not json"));
    // fresh ids per run of the process-wide log: a rule id no other test uses
    let fresh = |rule: &AlertRule| {
        let mut r = rule.clone();
        r.id = Uuid::new_v4();
        r
    };
    let (bad, also_bad, good, plain, third_bad, other_metric) = (
        fresh(&bad),
        fresh(&also_bad),
        fresh(&good),
        fresh(&plain),
        fresh(&third_bad),
        fresh(&other_metric),
    );
    let rules = [
        bad.clone(),
        also_bad.clone(),
        good.clone(),
        plain.clone(),
        third_bad.clone(),
        other_metric.clone(),
    ];
    let message = telemetry(vec![
        point("cpu.total", &[("mount", "label-value-secret")], 99.0),
        point("cpu.total", &[("mount", "/")], 99.0),
    ]);

    // 1. a message the window does not report on: the filter is never looked at, so nothing is logged
    let (triggers, verdicts) = judge_message(&rules, &message, |_, _| None);
    assert!(triggers.is_empty());
    assert!(!verdicts.rule_is_clear(bad.id));
    for rule in &rules {
        assert!(log.lines_about(rule.id).is_empty(), "{}", log.text());
    }

    // 2. a reported message, twice: ONE warning per malformed rule id (not per label set, not per message), none for the
    //    others; the malformed rules fire nothing and decide nothing; the valid ones are judged as always
    for _ in 0..2 {
        let (triggers, verdicts) = judge_message(&rules, &message, |metric, _| Some(metric.value));
        assert_eq!(
            triggers.len(),
            2,
            "only the rule with the matching filter and the rule with none fire"
        );
        assert!(triggers.contains_key(&good.id) && triggers.contains_key(&plain.id));
        assert_eq!(triggers[&good.id].dim_hash, ROOT);
        assert!(!triggers.contains_key(&bad.id) && !triggers.contains_key(&also_bad.id));
        assert!(!verdicts.rule_is_clear(bad.id) && !verdicts.rule_is_clear(also_bad.id));
        assert!(!verdicts.dimension_is_clear(bad.id, ROOT));
    }
    for rule in [&bad, &also_bad, &third_bad] {
        let lines = log.lines_about(rule.id);
        assert_eq!(lines.len(), 1, "{}", log.text());
        let line = lines[0].trim_start();
        assert!(
            line.starts_with("WARN vezha_backend::alert_eval: ") && line.contains(MALFORMED_TEXT),
            "{line}"
        );
        assert!(line.contains(&format!("rule_id={}", rule.id)), "{line}");
    }
    for rule in [&good, &plain, &other_metric] {
        assert!(log.lines_about(rule.id).is_empty(), "{}", log.text());
    }
    // nothing user-supplied reaches the log: not the filter text, not a label value
    let all = [bad.id, also_bad.id, third_bad.id]
        .iter()
        .flat_map(|id| log.lines_about(*id))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !all.contains("filter-text-secret") && !all.contains("label-value-secret"),
        "{all}"
    );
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
