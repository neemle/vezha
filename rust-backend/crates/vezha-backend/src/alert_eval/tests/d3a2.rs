//! VEZHA-34 D3a2: the log line of a rule whose dimension filter does not parse, reached through `judge_message` (the logging
//! seam of the move). Written against the evaluator as it stood BEFORE `judge_message`, the dimension filter and
//! `compute_dim_hash` moved to `vezha_domain` (commit `7e3ce9f6`, green there first); the other tests of that commit (the
//! decisions of one message, the reasons of `validate_dimension_filter`) moved into the crate with the code:
//! `vezha-domain/src/alerting_judge_tests.rs`, `alerting_filter_tests.rs`. This one stays here because the line is the
//! evaluator's: the domain does not log, it calls the function the evaluator passes (`note_malformed_filter`), and what is
//! pinned here is that the evaluator's `warn!` still comes out, once per rule id, with the same text, at the same level,
//! from the same module, and with nothing user-supplied in it.
//!
//! A child module of the evaluator tests.

use super::*;

const ROOT: &str = "ad5c8b8f9b354048"; // mount=/

const MALFORMED_TEXT: &str = "alert rule has a malformed dimension filter: it matches no label set and cannot fire until the filter is fixed";

fn rule_on(n: u128, metric: &str, filter: Option<&str>) -> EvaluatorRule {
    let mut rule = rule_with("Above", Some(80), Some(95));
    rule.id = Uuid::from_u128(0xD3A2_0000_0000_0000_0000_0000_0000_0000 + n);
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
    let fresh = |rule: &EvaluatorRule| {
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
