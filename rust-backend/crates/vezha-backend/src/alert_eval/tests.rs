//! Characterization of the alert evaluator (VEZHA-47): what `alert_eval` does
//! TODAY, so that moving it (VEZHA-30/37) cannot change it unnoticed.
//!
//! Three layers:
//!
//! * pure logic, in every `cargo test`: `evaluate_threshold`,
//!   `matches_dimension_filter`, `compute_dim_hash`, the severity text, the
//!   incident metadata JSON;
//! * the sliding window (`alert_window`, in memory since VEZHA-21) against the Redis window
//!   it replaced (`alert_window::legacy`, on the Redis stub), also in every `cargo test`;
//! * the database layer (`fire_incident`, `fire_group_incident`,
//!   `evaluate_groups`, `resolve_stale_incidents`, `inject_license_metric`,
//!   `write_metrics`, `load_rules_cached`, the whole `evaluate`), against a
//!   disposable business database, a plain-Postgres stand-in for the metrics
//!   database and the NATS stub (`nats_stub`), under
//!   `--ignored`. The NATS stub records what the evaluator publishes
//!   (`vezha.incident.started`, `vezha.incident.resolved`,
//!   `vezha.notification.request`). The loop of `run` is covered end to end by
//!   `alert_pipeline` (see the lifecycle test of suite 4).
//!
//! What looks wrong is pinned, not fixed; each such test says so in its name
//! or comment and the entry is listed in suite 4's `PINNED_QUESTIONABLE`.

use std::collections::HashMap;

use crate::datetime::test_support::{minus_millis, ymd};
use crate::datetime::{self, Day};
use uuid::Uuid;

use super::*;
// the domain names only the tests of the evaluator use (VEZHA-34 D3a); the children of this module take them with
// their `use super::*`
use crate::alert_pipeline::create_metric_tables;
use crate::characterization::Fixture;
use crate::cluster_fixture;
use crate::connect_postgres;
use crate::nats_stub::{NatsStub, Published};
use crate::pg_test_harness::TestDb;
use std::collections::HashSet;
use vezha_domain::alerting::{
    ABOVE_SPELLINGS, BELOW_SPELLINGS, Comparator, MIN_COOLDOWN_SECS, evaluate_threshold,
    is_past_resolve_window, is_worse_breach, keep_worst_breach, resolve_window_secs,
};
// the rules of D3a2 (judgement of a message, hash and filter): the evaluator passes `note_malformed_filter` to them, so
// the tests keep the old call shapes through the two functions below (the domain's `judge_message` and
// `matches_dimension_filter` take the logger as a parameter)
use vezha_domain::alerting_filter::{
    FilterPairs, MAX_FILTER_JSON_BYTES, MAX_FILTER_KEY_BYTES, MAX_FILTER_KEYS,
    MAX_FILTER_VALUE_BYTES, compute_dim_hash, validate_dimension_filter,
};
use vezha_domain::alerting_judge::incident_holds_cooldown;

/// The evaluator's `matches_dimension_filter`: the domain rule with the evaluator's logger of a filter that does not parse.
fn matches_dimension_filter(
    rule_id: Uuid,
    filter_json: Option<&str>,
    labels: &HashMap<String, String>,
) -> bool {
    vezha_domain::alerting_filter::matches_dimension_filter(
        rule_id,
        filter_json,
        labels,
        note_malformed_filter,
    )
}

/// The evaluator's `judge_message` as the tests call it: the domain rule over the payload's metrics, with the evaluator's
/// logger of a filter that does not parse (`evaluate` passes the same one).
fn judge_message(
    rules: &[EvaluatorRule],
    telemetry: &TelemetryAccepted,
    average: impl FnMut(&MetricPoint, &str) -> Option<f64>,
) -> (HashMap<Uuid, RuleTrigger>, Verdicts) {
    vezha_domain::alerting_judge::judge_message(
        rules,
        &telemetry.metrics,
        average,
        note_malformed_filter,
    )
}

// ---------------------------------------------------------------------------
// Pure logic
// ---------------------------------------------------------------------------

fn rule_with(comparator: &str, warn: Option<i32>, crit: Option<i32>) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        cluster_id: Uuid::new_v4(),
        metric_key: "cpu.total".to_string(),
        dimension_filter_json: None,
        comparator: comparator.to_string(),
        warn_enabled: warn.is_some(),
        warn_threshold: warn.unwrap_or(0),
        crit_enabled: crit.is_some(),
        crit_threshold: crit.unwrap_or(0),
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

#[test]
fn above_is_critical_at_and_over_the_critical_threshold_and_not_below_it() {
    let rule = rule_with("Above", Some(80), Some(95));
    assert_eq!(evaluate_threshold(&rule, 94.999), Some(Severity::Warn));
    assert_eq!(
        evaluate_threshold(&rule, 95.0),
        Some(Severity::Crit),
        ">= is inclusive"
    );
    assert_eq!(evaluate_threshold(&rule, 95.001), Some(Severity::Crit));
    assert_eq!(evaluate_threshold(&rule, 1.0e12), Some(Severity::Crit));
}

#[test]
fn above_is_a_warning_between_the_two_thresholds_and_quiet_under_the_warning_one() {
    let rule = rule_with("Above", Some(80), Some(95));
    assert_eq!(evaluate_threshold(&rule, 79.999), None);
    assert_eq!(
        evaluate_threshold(&rule, 80.0),
        Some(Severity::Warn),
        ">= is inclusive"
    );
    assert_eq!(evaluate_threshold(&rule, 90.0), Some(Severity::Warn));
    assert_eq!(evaluate_threshold(&rule, -5.0), None);
}

#[test]
fn below_is_critical_at_and_under_the_critical_threshold_and_not_above_it() {
    let rule = rule_with("Below", Some(20), Some(10));
    assert_eq!(evaluate_threshold(&rule, 10.001), Some(Severity::Warn));
    assert_eq!(
        evaluate_threshold(&rule, 10.0),
        Some(Severity::Crit),
        "<= is inclusive"
    );
    assert_eq!(evaluate_threshold(&rule, -3.0), Some(Severity::Crit));
    assert_eq!(
        evaluate_threshold(&rule, 20.0),
        Some(Severity::Warn),
        "<= is inclusive"
    );
    assert_eq!(evaluate_threshold(&rule, 20.001), None);
}

#[test]
fn a_disabled_level_is_skipped_whatever_its_threshold() {
    // critical off: the warning level reports even when the value is far past
    // the (ignored) critical threshold
    let warn_only = rule_with("Above", Some(80), None);
    assert_eq!(evaluate_threshold(&warn_only, 99.0), Some(Severity::Warn));
    // warning off: only critical can fire
    let crit_only = rule_with("Above", None, Some(95));
    assert_eq!(evaluate_threshold(&crit_only, 90.0), None);
    assert_eq!(evaluate_threshold(&crit_only, 96.0), Some(Severity::Crit));
    // both off: never
    let none = rule_with("Above", None, None);
    assert_eq!(evaluate_threshold(&none, 1.0e9), None);
    // a disabled level keeps its stored threshold; it is not consulted
    let mut stale = rule_with("Above", Some(80), Some(95));
    stale.crit_enabled = false;
    assert_eq!(evaluate_threshold(&stale, 99.0), Some(Severity::Warn));
}

#[test]
fn the_critical_branch_is_checked_first_even_when_the_thresholds_are_misordered() {
    // PINNED, for a rule STORED misordered (POST and PUT refuse the pair since VEZHA-115, with
    // `0x00050025`; a stored row is not rewritten and the evaluator is unchanged): with the pair
    // reversed, the critical level (checked first) fires for values that the warning level alone
    // would not report.
    let reversed = rule_with("Above", Some(80), Some(50));
    assert_eq!(evaluate_threshold(&reversed, 60.0), Some(Severity::Crit));
    assert_eq!(evaluate_threshold(&reversed, 40.0), None);
    let reversed_below = rule_with("Below", Some(10), Some(20));
    assert_eq!(
        evaluate_threshold(&reversed_below, 15.0),
        Some(Severity::Crit)
    );
}

#[test]
fn the_warning_level_is_unreachable_when_it_is_not_strictly_inside_the_critical_one() {
    // VEZHA-115 (C): why POST and PUT refuse EQUAL thresholds as well as reversed ones. Every
    // average from -200 to 200 in steps of 0.25: (comparator, warn, crit, can the warning level
    // be reported).
    let table = [
        ("Above", 70, 90, true),
        ("Above", 89, 90, true),
        ("Above", 90, 90, false),
        ("Above", 91, 90, false),
        ("Above", 100, 90, false),
        ("above", 90, 90, false),
        ("Below", 30, 10, true),
        ("Below", 11, 10, true),
        ("Below", 10, 10, false),
        ("Below", 9, 10, false),
        ("Below", 0, 10, false),
        ("below", 10, 10, false),
    ];
    for (comparator, warn, crit, reachable) in table {
        let rule = rule_with(comparator, Some(warn), Some(crit));
        let warns = (-800..=800)
            .map(|step| f64::from(step) * 0.25)
            .filter(|avg| evaluate_threshold(&rule, *avg) == Some(Severity::Warn))
            .count();
        assert_eq!(warns > 0, reachable, "{comparator} warn {warn} crit {crit}");
    }
}

#[test]
fn only_four_spellings_of_the_comparator_mean_anything() {
    for spelling in ["Above", "above"] {
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(1), None), 5.0),
            Some(Severity::Warn),
            "{spelling}"
        );
    }
    for spelling in ["Below", "below"] {
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(10), None), 5.0),
            Some(Severity::Warn),
            "{spelling}"
        );
    }
    // PINNED: every other spelling (the fixture's own '>' included) silently never
    // fires. Since VEZHA-107 the API refuses them on create and update, but rows stored
    // before that (and rows written by hand) can still hold one.
    for spelling in [
        "ABOVE", "BELOW", ">", ">=", "<", "gt", "", " Above", "Above ",
    ] {
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(1), Some(1)), 1000.0),
            None,
            "{spelling:?}"
        );
        assert_eq!(
            evaluate_threshold(
                &rule_with(spelling, Some(1_000_000), Some(1_000_000)),
                -1000.0
            ),
            None,
            "{spelling:?}"
        );
    }
}

/// VEZHA-107: the API validators and the evaluator read ONE list. Every spelling in it fires in
/// the direction it names and `Comparator::parse` agrees; nothing outside it does either.
#[test]
fn the_comparator_constants_are_what_the_evaluator_fires_on() {
    for spelling in ABOVE_SPELLINGS {
        assert_eq!(
            Comparator::parse(spelling),
            Some(Comparator::Above),
            "{spelling}"
        );
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(10), None), 10.0),
            Some(Severity::Warn),
            "{spelling}: at the threshold"
        );
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(10), None), 9.0),
            None,
            "{spelling}: below the threshold"
        );
    }
    for spelling in BELOW_SPELLINGS {
        assert_eq!(
            Comparator::parse(spelling),
            Some(Comparator::Below),
            "{spelling}"
        );
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(10), None), 10.0),
            Some(Severity::Warn),
            "{spelling}: at the threshold"
        );
        assert_eq!(
            evaluate_threshold(&rule_with(spelling, Some(10), None), 11.0),
            None,
            "{spelling}: above the threshold"
        );
    }
    assert_eq!(Comparator::spellings(), "Above, above, Below, below");
    for other in ["ABOVE", "Below ", ">", "", "gt"] {
        assert_eq!(Comparator::parse(other), None, "{other:?}");
    }
}

#[test]
fn nan_never_breaches_and_infinities_follow_the_comparison() {
    let above = rule_with("Above", Some(80), Some(95));
    assert_eq!(evaluate_threshold(&above, f64::NAN), None);
    assert_eq!(
        evaluate_threshold(&above, f64::INFINITY),
        Some(Severity::Crit)
    );
    assert_eq!(evaluate_threshold(&above, f64::NEG_INFINITY), None);
    let below = rule_with("Below", Some(20), Some(10));
    assert_eq!(evaluate_threshold(&below, f64::NAN), None);
    assert_eq!(
        evaluate_threshold(&below, f64::NEG_INFINITY),
        Some(Severity::Crit)
    );
    assert_eq!(evaluate_threshold(&below, f64::INFINITY), None);
}

#[test]
fn thresholds_are_integers_compared_with_the_fractional_average() {
    let rule = rule_with("Above", Some(80), None);
    assert_eq!(evaluate_threshold(&rule, 79.999_999_9), None);
    assert_eq!(
        evaluate_threshold(&rule, 80.000_000_1),
        Some(Severity::Warn)
    );
    let negative = rule_with("Below", Some(-5), None);
    assert_eq!(evaluate_threshold(&negative, -5.0), Some(Severity::Warn));
    assert_eq!(evaluate_threshold(&negative, -4.9), None);
}

#[test]
fn the_severity_is_shown_as_warning_or_critical() {
    assert_eq!(Severity::Warn.to_string(), "Warning");
    assert_eq!(Severity::Crit.to_string(), "Critical");
}

#[test]
fn the_incident_metadata_json_has_five_fields_in_a_fixed_order() {
    // VEZHA-110 added `dim_hash` (the dimension is part of the cooldown key) as the fifth
    let json = serde_json::to_string(&IncidentMetadata {
        rule_id: "r".to_string(),
        metric_key: "cpu.total".to_string(),
        avg_value: 97.25,
        threshold: 95,
        dim_hash: "default".to_string(),
    })
    .unwrap();
    assert_eq!(
        json,
        r#"{"rule_id":"r","metric_key":"cpu.total","avg_value":97.25,"threshold":95,"dim_hash":"default"}"#
    );
}

#[test]
fn a_group_incident_stores_its_group_its_rules_and_their_metrics() {
    // RE-RECORDED by VEZHA-111 (was `a_group_incident_stores_only_its_group_id`, the pin
    // `{"group_id":"g"}`): the group id (the cooldown key and the join to the group's cooldown),
    // the rules whose breach opened it (its condition, and the mark of an incident that auto-resolve
    // follows to the group) and their metrics (the samples copied for it). Still no `rule_id`:
    // a group incident is not a rule's.
    let json = serde_json::to_string(&GroupIncidentMetadata {
        group_id: "g".to_string(),
        rule_ids: vec!["r1".to_string(), "r2".to_string()],
        metric_keys: vec!["cpu.total".to_string()],
    })
    .unwrap();
    assert_eq!(
        json,
        r#"{"group_id":"g","rule_ids":["r1","r2"],"metric_keys":["cpu.total"]}"#
    );
}

/// The cooldown key table of VEZHA-110: which stored incident holds which key. Before the
/// change every row of the table with a MetricAlert incident of the server was `true`.
#[test]
fn an_incident_holds_the_cooldown_of_its_own_rule_and_dimension_and_of_nothing_else() {
    let rule = Uuid::new_v4();
    let other_rule = Uuid::new_v4();
    let group = Uuid::new_v4();
    let other_group = Uuid::new_v4();
    let stored = |rule: Uuid, dim: Option<&str>| {
        let dim = dim
            .map(|d| format!(r#","dim_hash":"{d}""#))
            .unwrap_or_default();
        format!(r#"{{"rule_id":"{rule}","metric_key":"m","avg_value":1.0,"threshold":1{dim}}}"#)
    };
    let group_meta = |g: Uuid| format!(r#"{{"group_id":"{g}"}}"#);
    let rule_key = |rule_id: Uuid, dim_hash| CooldownKey::Rule { rule_id, dim_hash };
    let group_key = |group_id: Uuid| CooldownKey::Group { group_id };

    #[allow(clippy::type_complexity)]
    let table: Vec<(&str, Option<String>, CooldownKey<'_>, bool)> = vec![
        (
            "same rule, same dimension",
            Some(stored(rule, Some("d1"))),
            rule_key(rule, "d1"),
            true,
        ),
        (
            "same rule, other dimension",
            Some(stored(rule, Some("d1"))),
            rule_key(rule, "d2"),
            false,
        ),
        (
            "other rule, same dimension",
            Some(stored(other_rule, Some("d1"))),
            rule_key(rule, "d1"),
            false,
        ),
        (
            "same rule, no dimension recorded (stored before VEZHA-110)",
            Some(stored(rule, None)),
            rule_key(rule, "d1"),
            true,
        ),
        (
            "other rule, no dimension recorded",
            Some(stored(other_rule, None)),
            rule_key(rule, "d1"),
            false,
        ),
        (
            "default dimension, same rule",
            Some(stored(rule, Some("default"))),
            rule_key(rule, "default"),
            true,
        ),
        ("no metadata", None, rule_key(rule, "d1"), false),
        (
            "metadata that is not JSON",
            Some("not json".to_string()),
            rule_key(rule, "d1"),
            false,
        ),
        (
            "a group incident does not hold a rule",
            Some(group_meta(group)),
            rule_key(rule, "d1"),
            false,
        ),
        (
            "same group",
            Some(group_meta(group)),
            group_key(group),
            true,
        ),
        (
            "other group",
            Some(group_meta(other_group)),
            group_key(group),
            false,
        ),
        (
            "a rule incident does not hold a group",
            Some(stored(rule, Some("d1"))),
            group_key(group),
            false,
        ),
        (
            "a group incident stored before VEZHA-110 (no metadata) holds no group",
            None,
            group_key(group),
            false,
        ),
    ];
    for (case, metadata, key, holds) in table {
        assert_eq!(
            incident_holds_cooldown(metadata.as_deref(), &key),
            holds,
            "{case}"
        );
    }
}

fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn without_a_filter_every_label_set_matches() {
    assert!(matches(None, &labels(&[])));
    assert!(matches(None, &labels(&[("mount", "/")])));
}

#[test]
fn a_filter_needs_every_one_of_its_keys_to_match_exactly() {
    let both = Some(r#"{"mount":"/","fstype":"ext4"}"#);
    assert!(matches(
        both,
        &labels(&[("mount", "/"), ("fstype", "ext4")])
    ));
    // extra labels on the metric are ignored
    assert!(matches(
        both,
        &labels(&[("mount", "/"), ("fstype", "ext4"), ("device", "sda1")])
    ));
    // a missing key, a different value, or no labels at all do not match
    assert!(!matches(both, &labels(&[("mount", "/")])));
    assert!(!matches(
        both,
        &labels(&[("mount", "/data"), ("fstype", "ext4")])
    ));
    assert!(!matches(both, &labels(&[])));
    // exact, case-sensitive, no wildcard
    assert!(!matches(
        Some(r#"{"mount":"/"}"#),
        &labels(&[("Mount", "/")])
    ));
    assert!(!matches(
        Some(r#"{"mount":"/da*"}"#),
        &labels(&[("mount", "/data")])
    ));
}

#[test]
fn an_empty_filter_object_matches_everything() {
    assert!(matches(Some("{}"), &labels(&[])));
    assert!(matches(Some("{}"), &labels(&[("a", "b")])));
}

/// The filter call of the tests: one fixed rule id, so that the pure tables do
/// not care about the once-per-rule log.
fn matches(filter: Option<&str>, labels: &HashMap<String, String>) -> bool {
    matches_dimension_filter(Uuid::new_v4(), filter, labels)
}

/// VEZHA-109 regression table: every VALID spelling of a filter, with the answer it
/// had before the fail-closed change. It ran against the unfixed tip first and must
/// stay green unchanged: the fix touches only what does not parse.
#[test]
fn valid_filters_are_parsed_exactly_as_before() {
    // (filter, labels, expected)
    type Row<'a> = (&'a str, &'a [(&'a str, &'a str)], bool);
    let table: &[Row] = &[
        // exact match, one key
        (r#"{"mount":"/"}"#, &[("mount", "/")], true),
        (r#"{"mount":"/"}"#, &[("mount", "/data")], false),
        (r#"{"mount":"/"}"#, &[("device", "/")], false),
        (r#"{"mount":"/"}"#, &[], false),
        (r#"{"mount":"/"}"#, &[("Mount", "/")], false),
        (r#"{"mount":"/"}"#, &[("mount", "/ ")], false),
        // several keys: all must match, extra labels are ignored
        (
            r#"{"mount":"/","fstype":"ext4"}"#,
            &[("mount", "/"), ("fstype", "ext4")],
            true,
        ),
        (
            r#"{"mount":"/","fstype":"ext4"}"#,
            &[("mount", "/"), ("fstype", "ext4"), ("device", "sda1")],
            true,
        ),
        (r#"{"mount":"/","fstype":"ext4"}"#, &[("mount", "/")], false),
        (
            r#"{"mount":"/","fstype":"ext4"}"#,
            &[("mount", "/"), ("fstype", "xfs")],
            false,
        ),
        // the empty object is the contract for "no restriction"
        ("{}", &[], true),
        ("{}", &[("a", "b")], true),
        (" { } ", &[("a", "b")], true),
        // whitespace around and inside the JSON text is JSON whitespace
        (" {\"mount\" : \"/\"}\n", &[("mount", "/")], true),
        (
            "{\n  \"mount\": \"/\",\n  \"fstype\": \"ext4\"\n}",
            &[("mount", "/"), ("fstype", "ext4")],
            true,
        ),
        // no wildcard, no prefix, no case folding
        (r#"{"mount":"/da*"}"#, &[("mount", "/data")], false),
        (r#"{"mount":"/da"}"#, &[("mount", "/data")], false),
        (r#"{"mount":"/DATA"}"#, &[("mount", "/data")], false),
        // spaces inside a value are part of it
        (
            r#"{"mount":"/mnt/my disk"}"#,
            &[("mount", "/mnt/my disk")],
            true,
        ),
        (
            r#"{"mount":"/mnt/my disk"}"#,
            &[("mount", "/mnt/my_disk")],
            false,
        ),
        // unicode, escapes
        (r#"{"точка":"/дані"}"#, &[("точка", "/дані")], true),
        (r#"{"точка":"/дані"}"#, &[("точка", "/data")], false),
        (r#"{"mount":"C:\\data"}"#, &[("mount", "C:\\data")], true),
        (r#"{"a":"x\u0041"}"#, &[("a", "xA")], true),
        // an empty value and an empty key parse; they match only a label that has them
        (r#"{"mount":""}"#, &[("mount", "")], true),
        (r#"{"mount":""}"#, &[("mount", "/")], false),
        (r#"{"":"x"}"#, &[("", "x")], true),
        (r#"{"":"x"}"#, &[("mount", "x")], false),
        // a repeated key parses: the LAST one wins
        (r#"{"a":"1","a":"2"}"#, &[("a", "2")], true),
        (r#"{"a":"1","a":"2"}"#, &[("a", "1")], false),
        // the SSL form the UI builds
        (
            r#"{"subject":"example.com"}"#,
            &[("subject", "example.com"), ("port", "443")],
            true,
        ),
    ];
    for (filter, pairs, expected) in table {
        assert_eq!(
            matches(Some(filter), &labels(pairs)),
            *expected,
            "{filter:?} against {pairs:?}"
        );
    }
}

/// VEZHA-109: an unparsable filter matches NOTHING (it used to match everything).
#[test]
fn a_filter_that_does_not_parse_matches_no_label_set() {
    for broken in [
        "not json",
        "",
        " ",
        "[]",
        r#"["mount","/"]"#,
        "null",
        "true",
        "1",
        r#""mount=/""#,
        "mount=/",
        r#"{"core": 1}"#,
        r#"{"core": null}"#,
        r#"{"core": ["a"]}"#,
        r#"{"core": {"a":"b"}}"#,
        r#"{"core": true}"#,
        r#"{"mount":"/"#,
        "{broken",
        "{\"mount\":\"/\"}}",
        "{\"mount\":\"/\"} trailing",
        "{'mount':'/'}",
        "{\"mount\":\"/\",}",
        "\0",
        "{\"mount\":\"/\0",
    ] {
        for set in [
            labels(&[]),
            labels(&[("mount", "/data")]),
            labels(&[("mount", "/")]),
        ] {
            assert!(
                !matches(Some(broken), &set),
                "{broken:?} must fail closed, matched {set:?}"
            );
        }
    }
}

/// The warnings of the whole test process, read through the PROCESS-WIDE capture of
/// `enrolment_otp_tests` (installed once). A capture scoped to the thread
/// (`tracing::subscriber::set_default`) loses events when another test, on another thread, reaches
/// the same `warn!` call site at the same time (VEZHA-165 found that flake; the first version of
/// the tests here failed 5 runs in 12 of the plain tier for it). A test reads only the lines that
/// name ITS rule id, a UUID no other test uses.
struct Log;

fn capture_warnings() -> Log {
    crate::enrolment_otp_tests::capture_warnings();
    Log
}

impl Log {
    fn text(&self) -> String {
        crate::enrolment_otp_tests::capture_warnings().text()
    }
    /// The warning lines that name `rule_id`.
    fn lines_about(&self, rule_id: Uuid) -> Vec<String> {
        let id = rule_id.to_string();
        self.text()
            .lines()
            .filter(|line| line.contains(&id))
            .map(str::to_string)
            .collect()
    }
}

/// VEZHA-109: a rule whose filter does not parse is logged ONCE per rule id however many
/// samples it sees, a second rule gets its own line, and nothing user-supplied (the filter
/// text, a label value) is in the line.
#[test]
fn a_malformed_filter_is_logged_once_per_rule_id_and_without_values() {
    let log = capture_warnings();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let secret_labels = labels(&[("mount", "label-value-secret")]);
    for _ in 0..500 {
        assert!(!matches_dimension_filter(
            first,
            Some("{broken filter-text-secret"),
            &secret_labels
        ));
    }
    assert_eq!(log.lines_about(first).len(), 1, "{}", log.text());
    assert!(log.lines_about(first)[0].contains("malformed dimension filter"));
    assert_eq!(log.lines_about(second).len(), 0);

    assert!(!matches_dimension_filter(
        second,
        Some("[]"),
        &secret_labels
    ));
    assert!(!matches_dimension_filter(
        second,
        Some("[]"),
        &secret_labels
    ));
    assert_eq!(log.lines_about(second).len(), 1, "{}", log.text());
    assert_eq!(log.lines_about(first).len(), 1);

    let text = [log.lines_about(first), log.lines_about(second)]
        .concat()
        .join("\n");
    assert!(!text.contains("label-value-secret"), "{text}");
    assert!(!text.contains("filter-text-secret"), "{text}");
}

/// A valid filter, a missing one and the empty object never log.
#[test]
fn valid_filters_are_never_logged() {
    let log = capture_warnings();
    let id = Uuid::new_v4();
    for filter in [
        None,
        Some("{}"),
        Some(r#"{"mount":"/"}"#),
        Some(r#"{"mount":""}"#),
    ] {
        matches_dimension_filter(id, filter, &labels(&[("mount", "/")]));
    }
    assert_eq!(log.lines_about(id), Vec::<String>::new());
}

/// The once-per-rule memory is bounded: past the cap a new rule id is not remembered, one
/// overflow line is allowed, and an id remembered before still counts as seen.
#[test]
fn the_memory_of_logged_filters_is_bounded() {
    let mut reported = std::collections::HashSet::new();
    let mut overflowed = false;
    let ids: Vec<Uuid> = (0..MAX_REPORTED_MALFORMED_FILTERS + 5)
        .map(|_| Uuid::new_v4())
        .collect();
    for id in &ids[..MAX_REPORTED_MALFORMED_FILTERS] {
        assert_eq!(
            track_malformed_filter(&mut reported, &mut overflowed, *id),
            MalformedFilterReport::First
        );
        assert_eq!(
            track_malformed_filter(&mut reported, &mut overflowed, *id),
            MalformedFilterReport::Seen
        );
    }
    assert_eq!(
        track_malformed_filter(
            &mut reported,
            &mut overflowed,
            ids[MAX_REPORTED_MALFORMED_FILTERS]
        ),
        MalformedFilterReport::Overflow
    );
    for id in &ids[MAX_REPORTED_MALFORMED_FILTERS..] {
        assert_eq!(
            track_malformed_filter(&mut reported, &mut overflowed, *id),
            MalformedFilterReport::OverflowSeen
        );
    }
    assert_eq!(
        track_malformed_filter(&mut reported, &mut overflowed, ids[0]),
        MalformedFilterReport::Seen
    );
    assert_eq!(reported.len(), MAX_REPORTED_MALFORMED_FILTERS);
}

/// The filters the routes accept. Each also parses in the evaluator, and an accepted filter
/// that selects something does so exactly as the regression table above says.
#[test]
fn validate_dimension_filter_accepts_the_valid_forms() {
    let long_value = format!(r#"{{"cmdline":"{}"}}"#, "x".repeat(MAX_FILTER_VALUE_BYTES));
    let long_key = format!(r#"{{"{}":"v"}}"#, "k".repeat(MAX_FILTER_KEY_BYTES));
    let sixteen = format!(
        "{{{}}}",
        (0..MAX_FILTER_KEYS)
            .map(|i| format!(r#""k{i}":"v{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    for ok in [
        "{}",
        " {} ",
        r#"{"mount":"/"}"#,
        r#"{"mount":"/","fstype":"ext4"}"#,
        " {\"mount\" : \"/\"}\n",
        "{\n  \"mount\": \"/\",\n  \"fstype\": \"ext4\"\n}",
        r#"{"mount":"/mnt/my disk"}"#,
        r#"{"mount":" padded value "}"#,
        r#"{"точка":"/дані"}"#,
        r#"{"subject":"例え.jp"}"#,
        r#"{"mount":"C:\\data"}"#,
        r#"{"a":"x\u0041"}"#,
        r#"{"cmdline":"/usr/sbin/mysqld"}"#,
        r#"{"subject":"example.com"}"#,
        long_value.as_str(),
        long_key.as_str(),
        sixteen.as_str(),
    ] {
        assert_eq!(validate_dimension_filter(ok), Ok(()), "{ok:?}");
        assert!(
            serde_json::from_str::<HashMap<String, String>>(ok).is_ok(),
            "{ok:?} must parse in the evaluator"
        );
    }
}

#[test]
fn validate_dimension_filter_rejects_the_malformed_forms() {
    let too_long_value = format!(
        r#"{{"cmdline":"{}"}}"#,
        "x".repeat(MAX_FILTER_VALUE_BYTES + 1)
    );
    let too_long_key = format!(r#"{{"{}":"v"}}"#, "k".repeat(MAX_FILTER_KEY_BYTES + 1));
    let too_many = format!(
        "{{{}}}",
        (0..=MAX_FILTER_KEYS)
            .map(|i| format!(r#""k{i}":"v{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let very_long = format!(r#"{{"mount":"{}"}}"#, "a".repeat(MAX_FILTER_JSON_BYTES));
    let table: Vec<(&str, &str)> = vec![
        // not a string map
        ("", "must be a JSON object"),
        (" ", "must be a JSON object"),
        ("not json", "must be a JSON object"),
        ("mount=/", "must be a JSON object"),
        ("mount=/,fstype=ext4", "must be a JSON object"),
        ("[]", "must be a JSON object"),
        (r#"["mount","/"]"#, "must be a JSON object"),
        ("null", "must be a JSON object"),
        ("true", "must be a JSON object"),
        ("1", "must be a JSON object"),
        (r#""mount=/""#, "must be a JSON object"),
        (r#"{"core": 1}"#, "must be a JSON object"),
        (r#"{"core": null}"#, "must be a JSON object"),
        (r#"{"core": ["a"]}"#, "must be a JSON object"),
        (r#"{"core": {"a":"b"}}"#, "must be a JSON object"),
        (r#"{"mount":"/"#, "must be a JSON object"),
        ("{broken", "must be a JSON object"),
        (r#"{"mount":"/"} trailing"#, "must be a JSON object"),
        (r#"{"mount":"/",}"#, "must be a JSON object"),
        ("{'mount':'/'}", "must be a JSON object"),
        ("\0", "must be a JSON object"),
        // empty key, empty value, whitespace
        (r#"{"":"x"}"#, "empty key"),
        (r#"{" ":"x"}"#, "empty key"),
        (r#"{"\t":"x"}"#, "empty key"),
        (r#"{"mount":""}"#, "empty value"),
        (r#"{"mount":"   "}"#, "empty value"),
        (r#"{"mount":"\n"}"#, "empty value"),
        (r#"{" mount":"/"}"#, "leading or trailing whitespace"),
        (r#"{"mount ":"/"}"#, "leading or trailing whitespace"),
        // repeated key, even with the same value
        (r#"{"a":"1","a":"2"}"#, "repeats a key"),
        (r#"{"a":"1","a":"1"}"#, "repeats a key"),
        // NUL and other control characters, in a key or a value
        (r#"{"mount":"/\u0000"}"#, "control character"),
        (r#"{"mo\u0000unt":"/"}"#, "control character"),
        (r#"{"mount":"/\u001b[31m"}"#, "control character"),
        (r#"{"mount":"a\nb"}"#, "control character"),
        // size
        (too_long_value.as_str(), "too long"),
        (too_long_key.as_str(), "too long"),
        (too_many.as_str(), "too many keys"),
        (very_long.as_str(), "too long"),
    ];
    for (bad, reason) in table {
        let err = validate_dimension_filter(bad)
            .expect_err(&format!("{:?} must be rejected", &bad[..bad.len().min(60)]));
        assert!(
            err.contains(reason),
            "{:?}: expected {reason:?}, got {err:?}",
            &bad[..bad.len().min(60)]
        );
    }
}

/// What the routes reject the evaluator never selects with: a rejected filter is either
/// unparsable (matches nothing) or, when it parses (empty key and so on), can match only a
/// label set that spells the same odd key and value, never "everything".
#[test]
fn a_filter_the_routes_reject_never_selects_an_unrelated_label_set() {
    let unrelated = labels(&[("mount", "/data"), ("device", "sda1")]);
    for bad in [
        r#"{"":"x"}"#,
        r#"{" ":"x"}"#,
        r#"{"mount":""}"#,
        r#"{"mount":"   "}"#,
        r#"{" mount":"/data"}"#,
        r#"{"a":"1","a":"2"}"#,
        r#"{"mount":"/\u0000"}"#,
        "",
        "mount=/",
        "[]",
    ] {
        assert!(validate_dimension_filter(bad).is_err(), "{bad:?}");
        assert!(
            !matches(Some(bad), &unrelated),
            "{bad:?} selected an unrelated label set"
        );
    }
}

#[test]
fn the_dimension_hash_is_default_for_no_labels_and_a_stable_sha256_prefix_otherwise() {
    assert_eq!(compute_dim_hash(&labels(&[])), "default");
    // first 8 bytes of sha256("mount=/") and sha256("a=1,b=2"): Redis window
    // keys depend on them, so a change would orphan every running window
    assert_eq!(
        compute_dim_hash(&labels(&[("mount", "/")])),
        "ad5c8b8f9b354048"
    );
    assert_eq!(
        compute_dim_hash(&labels(&[("b", "2"), ("a", "1")])),
        "06beefe2b477ff1d",
        "keys are sorted before hashing"
    );
    assert_ne!(
        compute_dim_hash(&labels(&[("mount", "/")])),
        compute_dim_hash(&labels(&[("mount", "/data")]))
    );
}

#[test]
fn the_dimension_hash_is_sixty_four_bits_of_sha256_or_default_and_a_wider_one_is_an_owner_decision()
{
    // VEZHA-115 (B): the stored value is 16 lower-case hex characters = 64 bits (the first 8 bytes
    // of the digest). It is the key of the Redis windows AND the `dim_hash` of every stored
    // incident, so a change of its width or text orphans both: this pins the format until the
    // owner decides (rust-backend/TESTING.md, "VEZHA-115"). `default` can not be a digest.
    let all: Vec<String> = (0..100_000)
        .map(|n| compute_dim_hash(&labels(&[("mount", format!("/data/volume-{n}").as_str())])))
        .collect();
    for hash in &all {
        assert_eq!(hash.len(), 16, "{hash}");
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{hash}"
        );
    }
    let distinct: HashSet<&String> = all.iter().collect();
    assert_eq!(
        distinct.len(),
        all.len(),
        "100 000 distinct label sets: no collision (the chance of one is about 3e-10)"
    );
    assert_ne!(compute_dim_hash(&labels(&[])), all[0]);
    // the same label set, built in another insertion order
    assert_eq!(
        compute_dim_hash(&labels(&[("a", "1"), ("b", "2"), ("c", "3")])),
        compute_dim_hash(&labels(&[("c", "3"), ("a", "1"), ("b", "2")]))
    );
}

#[test]
fn crafted_label_values_can_collide_in_the_dimension_hash() {
    // PINNED: the hash input is `k=v,k=v` with no escaping, so {a: "1,b=2"}
    // and {a: "1", b: "2"} are the same series as far as the window goes.
    assert_eq!(
        compute_dim_hash(&labels(&[("a", "1,b=2")])),
        compute_dim_hash(&labels(&[("a", "1"), ("b", "2")]))
    );
}

// ---------------------------------------------------------------------------
// The sliding window (in memory since VEZHA-21)
//
// Every test below drives the in-memory window AND the Redis window it replaced (`legacy`, on
// the Redis stub) with the same samples through `Both`, which asserts every answer is the same
// (bit for bit) before the test asserts the value it is about. So these characterization tests
// also prove, sample by sample, that the replacement answers as the original did. The
// assertions that read the Redis hash itself (its fields, its `EXPIRE`) pinned the STORAGE and
// were flipped: see the VEZHA-21 section of TESTING.md.
// ---------------------------------------------------------------------------

use crate::alert_window::harness::Both;
use vezha_domain::alerting_window::window_continues;

#[tokio::test]
async fn the_window_needs_three_samples_before_it_reports_an_average() {
    let mut both = Both::new().await;
    let first = both.push(0, 10.0, 10, "s1", 1).await;
    let second = both.push(0, 20.0, 10, "s1", 2).await;
    let third = both.push(0, 60.0, 10, "s1", 3).await;
    assert_eq!(
        (first, second),
        (None, None),
        "warm-up: fewer than 3 samples"
    );
    assert_eq!(third, Some(30.0), "(10 + 20 + 60) / 3");
}

#[tokio::test]
async fn the_window_averages_the_last_ten_samples_only() {
    let mut both = Both::new().await;
    let mut last = None;
    // 1, 2, ... 12: after 12 samples the window holds 3..=12, mean 7.5
    for n in 1..=12u64 {
        last = both.push(0, n as f64, 10, "s1", n).await;
    }
    assert_eq!(last, Some(7.5));
    assert_eq!(both.count(0), 10);
    // exactly ten samples: 1..=10, mean 5.5
    let mut both2 = Both::new().await;
    let mut ten = None;
    for n in 1..=10u64 {
        ten = both2.push(0, n as f64, 10, "s1", n).await;
    }
    assert_eq!(ten, Some(5.5));
}

#[tokio::test]
async fn a_new_session_starts_the_window_over() {
    let mut both = Both::new().await;
    for n in 1..=5u64 {
        both.push(0, 100.0, 10, "s1", n).await;
    }
    // the agent reconnected: new session, sequence starts again
    let a = both.push(0, 1.0, 10, "s2", 1).await;
    let b = both.push(0, 1.0, 10, "s2", 2).await;
    let c = both.push(0, 4.0, 10, "s2", 3).await;
    assert_eq!((a, b), (None, None), "the old session's samples are gone");
    assert_eq!(c, Some(2.0));
}

#[tokio::test]
async fn a_gap_a_repeat_or_a_step_back_in_the_sequence_starts_the_window_over() {
    for (name, next_seq) in [("gap", 5u64), ("repeat", 3), ("step back", 1)] {
        let mut both = Both::new().await;
        for n in 1..=3u64 {
            both.push(0, 100.0, 10, "s1", n).await;
        }
        let after = both.push(0, 1.0, 10, "s1", next_seq).await;
        assert_eq!(
            after, None,
            "{name}: the window restarted, so it is warming up again"
        );
        assert_eq!(both.count(0), 1, "{name}");
        let hash = both.legacy_hash(0).unwrap();
        assert_eq!(hash["count"], "1", "{name}");
        assert_eq!(hash["last_seq"], next_seq.to_string(), "{name}");
    }
}

// VEZHA-115 (A): sequence 0 is a restart marker, never "no gap". Before, `stored_seq > 0 &&
// seq != stored_seq + 1` skipped the comparison while the stored sequence was 0, so a stream that
// kept sending seq 0 filled the window with duplicates (the pin `sequence_zero_never_counts_as_a_gap`,
// removed: it pinned the defect) and a window whose last sample was 0 never saw a gap after it.

/// Sends `(value, seq)` samples of session `s1` to series 0 of `both` and returns every answer.
async fn feed_window(both: &mut Both, samples: &[(f64, u64)]) -> Vec<Option<f64>> {
    let mut answers = Vec::new();
    for (value, seq) in samples {
        answers.push(both.push(0, *value, 10, "s1", *seq).await);
    }
    answers
}

/// (what, stored session, stored seq, session, seq, continues): a named type, so the table below
/// does not add a `clippy::type_complexity` finding to the baseline (VEZHA-115 QA).
type WindowCase = (
    &'static str,
    &'static str,
    Option<u64>,
    &'static str,
    u64,
    bool,
);

#[test]
fn window_continues_only_for_the_direct_successor_of_the_stored_sample_in_the_same_session() {
    let table: [WindowCase; 14] = [
        ("the successor", "s1", Some(7), "s1", 8, true),
        ("the successor of 0", "s1", Some(0), "s1", 1, true),
        ("a gap", "s1", Some(7), "s1", 9, false),
        (
            "a gap after a stored 0 (was not seen)",
            "s1",
            Some(0),
            "s1",
            5,
            false,
        ),
        ("a repeat", "s1", Some(7), "s1", 7, false),
        ("a step back", "s1", Some(7), "s1", 3, false),
        ("0 after a run", "s1", Some(7), "s1", 0, false),
        ("0 after 0 (was not seen)", "s1", Some(0), "s1", 0, false),
        ("another session", "s1", Some(7), "s2", 8, false),
        ("no stored sequence", "s1", None, "s1", 1, false),
        ("no stored sequence, seq 0", "s1", None, "s1", 0, false),
        (
            "the end of the counter, 0",
            "s1",
            Some(u64::MAX),
            "s1",
            0,
            false,
        ),
        (
            "the end of the counter, 1",
            "s1",
            Some(u64::MAX),
            "s1",
            1,
            false,
        ),
        (
            "the last value after its predecessor",
            "s1",
            Some(u64::MAX - 1),
            "s1",
            u64::MAX,
            true,
        ),
    ];
    for (what, stored_session, stored_seq, session, seq, expected) in table {
        assert_eq!(
            window_continues(stored_session, stored_seq, session, seq),
            expected,
            "{what}"
        );
    }
}

#[tokio::test]
async fn sequence_zero_first_begins_a_window_that_the_next_sample_continues() {
    // the mock agent numbers its samples 0, 1, 2, ...: the window of such a stream is kept
    let mut both = Both::new().await;
    let answers = feed_window(&mut both, &[(10.0, 0), (20.0, 1), (60.0, 2)]).await;
    assert_eq!(answers, [None, None, Some(30.0)]);
    assert_eq!(both.count(0), 3);
    assert_eq!(both.legacy_hash(0).unwrap()["count"], "3");
    assert_eq!(both.legacy_hash(0).unwrap()["last_seq"], "2");
}

#[tokio::test]
async fn sequence_zero_after_a_run_starts_the_window_over() {
    let mut both = Both::new().await;
    let run = feed_window(&mut both, &[(100.0, 5), (100.0, 6), (100.0, 7)]).await;
    assert_eq!(run, [None, None, Some(100.0)]);
    // the counter restarted: the old run's samples are gone, the average waits for three new ones
    let after = feed_window(&mut both, &[(1.0, 0), (1.0, 1), (4.0, 2)]).await;
    assert_eq!(
        after,
        [None, None, Some(2.0)],
        "100.0 never enters the average"
    );
    assert_eq!(both.count(0), 3);
    assert_eq!(both.legacy_hash(0).unwrap()["count"], "3");
}

#[tokio::test]
async fn sequence_zero_repeated_restarts_the_window_every_time_so_it_never_reports() {
    // Before: the third 0 reported Some(20.0). A stream that does not number its samples is
    // indeterminate (VEZHA-133: nothing fires, nothing resolves), not evaluated on duplicates.
    let mut both = Both::new().await;
    let answers = feed_window(
        &mut both,
        &[(10.0, 0), (20.0, 0), (30.0, 0), (40.0, 0), (50.0, 0)],
    )
    .await;
    assert_eq!(answers, [None; 5]);
    let hash = both.legacy_hash(0).unwrap();
    assert_eq!(
        hash["count"], "1",
        "only the newest sample is in the window"
    );
    assert_eq!(both.count(0), 1);
    assert_eq!(hash["last_seq"], "0");
}

#[tokio::test]
async fn a_gap_after_a_stored_sequence_zero_starts_the_window_over() {
    // Before: the guard `stored_seq > 0` hid it, the window went on with 100.0 in it
    let mut both = Both::new().await;
    let answers = feed_window(&mut both, &[(100.0, 0), (100.0, 5), (1.0, 6), (1.0, 7)]).await;
    assert_eq!(
        answers,
        [None, None, None, Some(34.0)],
        "(100 + 1 + 1) / 3 after the restart at 5"
    );
    assert_eq!(both.count(0), 3);
    assert_eq!(both.legacy_hash(0).unwrap()["count"], "3");
}

#[tokio::test]
async fn a_normal_gap_still_starts_the_window_over_and_the_end_of_the_counter_does_not_panic() {
    let mut both = Both::new().await;
    let answers = feed_window(&mut both, &[(9.0, 1), (9.0, 2), (9.0, 3), (1.0, 5)]).await;
    assert_eq!(answers, [None, None, Some(9.0), None]);
    // the end of the u64 counter: `stored_seq + 1` used to overflow (a panic in a debug build)
    let mut both = Both::new().await;
    let answers = feed_window(&mut both, &[(1.0, u64::MAX), (1.0, 0), (1.0, 1), (1.0, 2)]).await;
    assert_eq!(answers, [None, None, None, Some(1.0)]);
    let mut both = Both::new().await;
    let answers = feed_window(&mut both, &[(1.0, u64::MAX), (1.0, u64::MAX)]).await;
    assert_eq!(answers, [None, None]);
    assert_eq!(both.count(0), 1);
    assert_eq!(both.legacy_hash(0).unwrap()["count"], "1");
}

// FLIPPED (VEZHA-21): `the_window_state_is_a_redis_hash_that_expires_after_ten_minutes` pinned
// the Redis fields (`count`, `idx`, `ring` as JSON, `sum` as 17 decimals) and `EXPIRE 600`. The
// storage is gone; what it stood for is that the state is the last samples, their sum and the
// last (session, seq), and that it expires after ten minutes. Both are pinned here on the memory
// window, and the ten minutes at the boundary in `alert_window::tests`.
#[tokio::test]
async fn the_window_state_is_the_last_samples_of_the_series_and_it_expires_after_ten_minutes() {
    let mut both = Both::new().await;
    for (n, value) in [(1u64, 1.5), (2, 2.5), (3, 3.5)] {
        both.push(0, value, 4, "sess", n).await;
    }
    assert_eq!(both.count(0), 3);
    let samples: Vec<f64> = both
        .windows
        .samples_of(
            both.cluster,
            &SeriesRef {
                server_id: Both::server(0),
                metric_key: &Both::metric(0),
                dim_hash: &Both::dim(0),
            },
        )
        .to_vec();
    assert_eq!(samples, [1.5, 2.5, 3.5]);
    // the Redis hash it replaces held the same state, and expired after 600 s
    let hash = both.legacy_hash(0).expect("the hash exists");
    assert_eq!(hash["count"], "3");
    assert_eq!(hash["last_seq"], "3");
    assert_eq!(hash["last_session_id"], "sess");
    assert_eq!(hash["ring"], "[1.5,2.5,3.5,0.0]");
    assert_eq!(hash["sum"], format!("{:.17}", 7.5), "17 decimals");
    // ten minutes without a sample: the successor of the last one still continues the window
    // (Redis: a key is expired only when `now > expire_at`, so exactly 600 000 ms is alive) ...
    both.advance(600_000);
    assert_eq!(both.push(0, 9.0, 4, "sess", 4).await, Some(4.125));
    assert_eq!(both.count(0), 4);
    // ... and one millisecond past ten minutes the next successor starts a new window
    both.advance(600_001);
    assert_eq!(both.push(0, 9.0, 4, "sess", 5).await, None);
    assert_eq!(both.count(0), 1);
}

#[tokio::test]
async fn a_stored_ring_of_another_size_is_discarded() {
    let mut both = Both::new().await;
    for n in 1..=4u64 {
        both.push(0, 50.0, 10, "s1", n).await;
    }
    // the same series read with a window of 5 (a changed setting): start over
    let again = both.push(0, 2.0, 5, "s1", 5).await;
    assert_eq!(again, None);
    assert_eq!(both.count(0), 1);
    assert_eq!(both.legacy_hash(0).unwrap()["count"], "1");
}

// ---------------------------------------------------------------------------
// The database layer
// ---------------------------------------------------------------------------

struct World {
    // held for their Drop (the databases) and the server tasks
    _db: TestDb,
    _metrics: TestDb,
    fixture: Fixture,
    biz: tokio_postgres::Client,
    met: tokio_postgres::Client,
    /// The pools the evaluator functions take (the clients above are for the tests' own statements).
    biz_pool: PgPool,
    met_pool: PgPool,
    nats: NatsStub,
    /// The raw client of the world (the marker of `published`, the stalled-server tests).
    client: async_nats::Client,
    /// The bus over the SAME connection (VEZHA-36 O1b): what the evaluator functions take.
    bus: crate::SharedBus,
    /// The memory of the offline condition between the passes of the world's evaluator (VEZHA-208 E-INC-2): an
    /// evaluator that started at the epoch, so that its warm-up is over as soon as any presence exists.
    offline: std::sync::Mutex<OfflineWatch>,
}

/// The cluster fixture of suite 2 with its incidents and alert rules removed
/// (the tests make their own), a metrics stand-in with its tables, and the
/// NATS stub with a connected client.
async fn world() -> World {
    let db = TestDb::create()
        .await
        .expect("create the business database");
    let fixture = cluster_fixture::seed(&db).await;
    let metrics = TestDb::create_empty()
        .await
        .expect("create the metrics database");
    create_metric_tables(&metrics).await;
    let biz = connect_postgres(db.url(), "evaluator-tests-business")
        .await
        .unwrap();
    let met = connect_postgres(metrics.url(), "evaluator-tests-metrics")
        .await
        .unwrap();
    let biz_pool = PgPool::new(db.url(), "evaluator-tests-business-pool")
        .await
        .unwrap();
    let met_pool = PgPool::new(metrics.url(), "evaluator-tests-metrics-pool")
        .await
        .unwrap();
    biz.batch_execute(
        "DELETE FROM incident_metric_snapshots; DELETE FROM incident_events;
         DELETE FROM incidents; DELETE FROM alert_rules;",
    )
    .await
    .unwrap();
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url())
        .await
        .expect("connect to the NATS stub");
    let bus = crate::nats_stub::bus_of(&client);
    World {
        _db: db,
        _metrics: metrics,
        fixture,
        biz,
        met,
        biz_pool,
        met_pool,
        nats,
        client,
        bus,
        offline: std::sync::Mutex::new(OfflineWatch::new(0)),
    }
}

impl World {
    fn id(&self, name: &str) -> Uuid {
        self.fixture.id(name)
    }

    /// The lookup of the open incident of `key` on the fixture's server, as `existing` runs it: the keyed statement on the world's
    /// client and, for a legacy incident, the adapter's typed lookup on the incident reads of the world's pool (E-INC-8).
    async fn find(
        &self,
        key: &str,
        adoption: LegacyAdoption,
        cap: i64,
    ) -> Result<Option<OpenIncident>, ()> {
        let reads = self.biz_pool.incident_reads();
        let condition = (self.id("cluster_id"), self.id("server_id"), key);
        find_open(&self.biz, reads.as_deref(), condition, (adoption, cap)).await
    }

    /// ONE offline pass of the world's evaluator at `now` (the watch is the world's, so the sightings carry over).
    async fn offline_once(&self, now: Timestamp) {
        let mut watch = std::mem::replace(&mut *self.offline.lock().unwrap(), OfflineWatch::new(0));
        offline_pass(&self.biz_pool, &self.bus, now, &mut watch).await;
        *self.offline.lock().unwrap() = watch;
    }

    /// An offline pass whose judgement has been CONFIRMED (F-3): the pass at `now` is the first sighting, the data are
    /// moved 30 s forward (the agent is exactly as silent as it was), the pass 30 s later is the second sighting, and
    /// the data are moved back. For the tests of everything that is not the hysteresis: the silence the test sets up
    /// is the silence both sightings judge.
    async fn offline_confirmed(&self, now: Timestamp) {
        self.offline_once(now).await;
        self.shift_last_seen(30).await;
        self.offline_once(datetime::plus_seconds(now, 30)).await;
        self.shift_last_seen(-30).await;
    }

    /// Every last beat moved by `secs` (a test's way of keeping the silence the same between two passes).
    async fn shift_last_seen(&self, secs: i32) {
        self.biz
            .execute(
                "UPDATE servers SET last_seen_at = last_seen_at + make_interval(secs => $1) \
                 WHERE last_seen_at IS NOT NULL",
                &[&f64::from(secs)],
            )
            .await
            .unwrap();
    }

    /// What the evaluator published to NATS on subjects starting with `prefix`.
    /// `flush` only empties the client's buffer, so a marker message is
    /// published and waited for: TCP keeps the order, so everything published
    /// before the marker has been recorded when the marker has.
    async fn published(&self, prefix: &str) -> Vec<Published> {
        let marker = format!("sync.{}", Uuid::new_v4());
        self.client
            .publish(marker.clone(), "x".into())
            .await
            .expect("publish the marker");
        self.client.flush().await.expect("flush the NATS client");
        crate::alert_pipeline::wait_until("the marker to arrive", || {
            !self.nats.published_on(&marker).is_empty()
        })
        .await;
        self.nats.published_on(prefix)
    }

    async fn count(&self, sql: &str) -> i64 {
        self.biz.query_one(sql, &[]).await.unwrap().get(0)
    }

    /// A check at the INSIDE edge of a cooldown (an incident placed `margin` short of the window
    /// and expected to still silence the evaluation, so that the count stays `expected`).
    /// `place` sets the start of the incident relative to the database's `NOW()`, `evaluate` runs
    /// the evaluation, `count_sql` counts the incidents afterwards and `undo` removes what an
    /// evaluation that was not silenced added.
    ///
    /// The clock keeps running between `place` and the evaluation, so the incident is only still
    /// inside if the evaluation ran within `margin` of the placement, which a starved host does
    /// not guarantee (VEZHA-228: a 0.5 s margin crossed under load, and the test failed with a
    /// second incident). The time from before `place` to after the count bounds that gap from
    /// above, so a count that is not the expected one is a failure only when it came within the
    /// margin; one that took longer says nothing about the boundary and the check is made again
    /// (at most 50 times, then the last count stands). A real defect (a clamp of 59 s) shows on
    /// every attempt that is quick enough, and a slow attempt cannot hide it: a wrong count is
    /// only ever repeated, never accepted.
    async fn inside_the_edge<F, Fut>(
        &self,
        margin: std::time::Duration,
        place: &str,
        mut evaluate: F,
        count_sql: &str,
        expected: i64,
        undo: &str,
    ) -> i64
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let mut attempt = 0;
        loop {
            let started = std::time::Instant::now();
            self.biz.execute(place, &[]).await.unwrap();
            evaluate().await;
            let count = self.count(count_sql).await;
            attempt += 1;
            if count == expected || started.elapsed() < margin || attempt >= 50 {
                return count;
            }
            self.biz.execute(undo, &[]).await.unwrap();
        }
    }

    /// A stored rule of the fixture's owner in cluster A.
    async fn rule(
        &self,
        metric_key: &str,
        comparator: &str,
        warn: Option<i32>,
        crit: Option<i32>,
        cooldown: i32,
        group_id: Option<Uuid>,
    ) -> EvaluatorRule {
        let rule = EvaluatorRule {
            id: Uuid::new_v4(),
            user_id: self.id("owner_user_id"),
            cluster_id: self.id("cluster_id"),
            metric_key: metric_key.to_string(),
            dimension_filter_json: None,
            comparator: comparator.to_string(),
            warn_enabled: warn.is_some(),
            warn_threshold: warn.unwrap_or(0),
            crit_enabled: crit.is_some(),
            crit_threshold: crit.unwrap_or(0),
            cooldown_seconds: cooldown,
            channels_json: None,
            target_user_id: None,
            group_id,
        };
        self.biz
            .execute(
                "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled,
                     warn_threshold, crit_enabled, crit_threshold, cooldown_seconds, group_id)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                &[
                    &rule.id, &rule.user_id, &rule.cluster_id, &rule.metric_key, &rule.comparator,
                    &rule.warn_enabled, &rule.warn_threshold, &rule.crit_enabled,
                    &rule.crit_threshold, &rule.cooldown_seconds, &rule.group_id,
                ],
            )
            .await
            .unwrap();
        rule
    }

    /// The owner's notification channels: a verified email, an unverified
    /// email and a verified Telegram chat.
    async fn channels(&self) {
        let owner = self.id("owner_user_id");
        self.biz
            .execute(
                "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES
                   (gen_random_uuid(), $1, 'Email', '{\"email\":\"owner@vezha.test\"}', true),
                   (gen_random_uuid(), $1, 'Email', '{\"email\":\"unverified@vezha.test\"}', false),
                   (gen_random_uuid(), $1, 'Telegram', '{\"chat_id\":424242}', true)",
                &[&owner],
            )
            .await
            .unwrap();
    }

    /// Samples in the metrics stand-in: `(server, key, value, seconds ago)`.
    async fn samples(&self, rows: &[(Uuid, &str, f64, f64)]) {
        for (server, key, value, ago) in rows {
            self.met
                .execute(
                    "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at)
                     VALUES ($1, $2, $3, NOW() - make_interval(secs => $4))",
                    &[&server.to_string(), key, value, ago],
                )
                .await
                .unwrap();
        }
    }

    fn telemetry(
        &self,
        server: &str,
        seq: u64,
        metrics: &[(&str, &[(&str, &str)], f64)],
    ) -> TelemetryAccepted {
        TelemetryAccepted {
            server_id: self.id(server),
            cluster_id: Some(self.id("cluster_id")),
            session_id: "session-1".to_string(),
            seq,
            metrics: metrics
                .iter()
                .map(|(key, pairs, value)| MetricPoint {
                    metric_key: (*key).to_string(),
                    labels: labels(pairs),
                    value: *value,
                })
                .collect(),
        }
    }
}

/// The verdicts of a message on which EVERY stored rule was evaluated on its `default` dimension
/// (an unlabelled metric) and is clear (VEZHA-133): what the tests that exercise only the
/// notifications of an auto-resolve need. An incident whose rule is gone or whose metadata is
/// not a rule's is resolved whatever the verdicts say.
async fn all_rules_clear(w: &World) -> Verdicts {
    let mut verdicts = Verdicts::default();
    for row in w
        .biz
        .query("SELECT id FROM alert_rules", &[])
        .await
        .unwrap()
    {
        verdicts.record(row.get("id"), "default", false);
    }
    verdicts
}

fn trigger(rule: &EvaluatorRule, severity: Severity, avg_value: f64) -> RuleTrigger {
    RuleTrigger {
        rule: rule.clone(),
        severity,
        avg_value,
        dim_hash: "default".to_string(),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn firing_an_incident_writes_the_row_the_event_the_snapshots_and_the_messages() {
    let w = world().await;
    w.channels().await;
    let web = w.id("server_id");
    // in the 300 s window: two cpu samples of web; outside it or elsewhere: an
    // old cpu sample, another metric, another server
    w.samples(&[
        (web, "cpu.total", 91.0, 100.0),
        (web, "cpu.total", 99.0, 10.0),
        (web, "cpu.total", 12.0, 3600.0),
        (web, "mem.used_pct", 50.0, 10.0),
        (w.id("db_server_id"), "cpu.total", 77.0, 10.0),
    ])
    .await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;

    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        web,
        w.id("cluster_id"),
        Severity::Crit,
        97.25,
        "default",
    )
    .await;

    let row = w
        .biz
        .query_one(
            "SELECT id, title, type, severity, is_global, server_id, metadata_json,
                    started_at IS NOT NULL AS started, ended_at IS NULL AS open,
                    acknowledged_at IS NULL AS unacked
             FROM incidents",
            &[],
        )
        .await
        .unwrap();
    let incident_id: Uuid = row.get("id");
    assert_eq!(
        row.get::<_, String>("title"),
        "cpu.total Critical threshold breached"
    );
    assert_eq!(row.get::<_, String>("type"), "MetricAlert");
    assert_eq!(row.get::<_, String>("severity"), "Critical");
    assert!(!row.get::<_, bool>("is_global"));
    assert_eq!(row.get::<_, Uuid>("server_id"), web);
    assert!(
        row.get::<_, bool>("started")
            && row.get::<_, bool>("open")
            && row.get::<_, bool>("unacked")
    );
    let metadata: serde_json::Value =
        serde_json::from_str(&row.get::<_, String>("metadata_json")).unwrap();
    assert_eq!(
        metadata,
        serde_json::json!({
            "rule_id": rule.id.to_string(), "metric_key": "cpu.total",
            "avg_value": 97.25, "threshold": 95, "dim_hash": "default"
        })
    );

    let events = w
        .biz
        .query("SELECT event_type, message FROM incident_events", &[])
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get::<_, String>("event_type"), "AlertTriggered");
    assert_eq!(
        events[0].get::<_, String>("message"),
        "Metric cpu.total Critical threshold breached: avg=97.25, threshold=95"
    );

    // only web's cpu samples inside the window were copied (cooldown 300 s)
    let copied = w
        .biz
        .query(
            "SELECT metric_key, metric_value FROM incident_metric_snapshots
             WHERE incident_id = $1 ORDER BY metric_value",
            &[&incident_id],
        )
        .await
        .unwrap();
    let copied: Vec<(String, f64)> = copied
        .iter()
        .map(|r| (r.get("metric_key"), r.get("metric_value")))
        .collect();
    assert_eq!(
        copied,
        [
            ("cpu.total".to_string(), 91.0),
            ("cpu.total".to_string(), 99.0)
        ]
    );

    let started = w.published("vezha.incident.started").await;
    assert_eq!(started.len(), 1);
    assert_eq!(
        started[0].json(),
        serde_json::json!({
            "incident_id": incident_id, "cluster_id": w.id("cluster_id"), "server_id": web,
            "user_id": rule.user_id, "metric_key": "cpu.total", "severity": "Critical",
            "avg_value": 97.25, "threshold": 95
        })
    );

    // one notification request per VERIFIED channel of the rule's owner
    let requests = w.published("vezha.notification.request").await;
    assert_eq!(requests.len(), 2, "the unverified email gets nothing");
    let mut kinds: Vec<(String, String)> = requests
        .iter()
        .map(|p| {
            let json = p.json();
            (
                json["channel_type"].as_str().unwrap().to_string(),
                json["config_json"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    kinds.sort();
    assert_eq!(
        kinds,
        [
            (
                "Email".to_string(),
                r#"{"email":"owner@vezha.test"}"#.to_string()
            ),
            ("Telegram".to_string(), r#"{"chat_id":424242}"#.to_string()),
        ]
    );
    let body = requests[0].json();
    assert_eq!(body["user_id"], serde_json::json!(rule.user_id));
    assert_eq!(body["subject"], "Alert: cpu.total Critical threshold");
    assert_eq!(
        body["body"],
        format!(
            "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: {incident_id}\n\n\
             View incident: https://app.vezha.io/clusters/{}/incidents/{incident_id}",
            w.id("cluster_id")
        ),
        "the server is named by its name (alias first), the link host is fixed in code"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_warning_stores_the_warning_threshold_and_the_alias_names_the_server() {
    let w = world().await;
    w.channels().await;
    let db_server = w.id("db_server_id"); // alias "primary db"
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        db_server,
        w.id("cluster_id"),
        Severity::Warn,
        82.0,
        "default",
    )
    .await;
    let row = w
        .biz
        .query_one("SELECT title, severity, metadata_json FROM incidents", &[])
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, String>("title"),
        "cpu.total Warning threshold breached"
    );
    assert_eq!(row.get::<_, String>("severity"), "Warning");
    let metadata: serde_json::Value =
        serde_json::from_str(&row.get::<_, String>("metadata_json")).unwrap();
    assert_eq!(metadata["threshold"], 80);
    let requests = w.published("vezha.notification.request").await;
    assert!(
        requests[0].json()["body"]
            .as_str()
            .unwrap()
            .starts_with("Server primary db: cpu.total avg=82.00, threshold=80\n"),
    );
}

/// One firing of `rule` on `server` for the dimension `dim` (a warning at 90).
async fn fire(w: &World, rule: &EvaluatorRule, server: Uuid, dim: &str) {
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        rule,
        server,
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        dim,
    )
    .await;
}

async fn fire_both(w: &World, a: &EvaluatorRule, b: &EvaluatorRule, server: Uuid) {
    fire(w, a, server, "default").await;
    fire(w, b, server, "default").await;
}

/// How many incidents of the (rule, dimension) are stored.
async fn incidents_of(w: &World, rule: &EvaluatorRule, dim: &str) -> i64 {
    w.biz
        .query_one(
            "SELECT count(*) FROM incidents
             WHERE metadata_json::JSONB ->> 'rule_id' = $1 AND metadata_json::JSONB ->> 'dim_hash' = $2",
            &[&rule.id.to_string(), &dim],
        )
        .await
        .unwrap()
        .get(0)
}

/// How many times the incidents of a rule and dimension have notified again (`repeat_count`, VEZHA-208 E-INC).
async fn repeats_of(w: &World, rule: &EvaluatorRule, dim: &str) -> i64 {
    w.biz
        .query_one(
            "SELECT COALESCE(sum(repeat_count), 0)::BIGINT FROM incidents
             WHERE metadata_json::JSONB ->> 'rule_id' = $1 AND metadata_json::JSONB ->> 'dim_hash' = $2",
            &[&rule.id.to_string(), &dim],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_rules_of_one_server_both_open_an_incident_and_each_keeps_its_own_cooldown() {
    // VEZHA-110 (this was PINNED as a defect: the guard looked for ANY MetricAlert incident of
    // the (cluster, server), so the memory rule below was silenced by the CPU incident). Now the
    // guard is per (server, rule, dimension); the window is still the cooldown of the rule that
    // is about to fire (at least 60 s).
    let w = world().await;
    let web = w.id("server_id");
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mem = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;

    fire(&w, &cpu, web, "default").await;
    fire(&w, &mem, web, "default").await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        2,
        "the memory rule is not hidden by the CPU incident"
    );
    assert_eq!(w.published("vezha.incident.started").await.len(), 2);
    assert_eq!(incidents_of(&w, &cpu, "default").await, 1);
    assert_eq!(incidents_of(&w, &mem, "default").await, 1);

    // both rules again, 299 s later: each is inside its own 300 s window, nothing new
    let count = w
        .inside_the_edge(
            std::time::Duration::from_millis(900),
            "UPDATE incidents SET started_at = NOW() - interval '299 seconds', last_notified_at = NOW() - interval '299 seconds'",
            || fire_both(&w, &cpu, &mem, web),
            "SELECT count(*) FROM incidents",
            2,
            "DELETE FROM incidents WHERE id NOT IN (SELECT id FROM incidents ORDER BY started_at, id LIMIT 2)",
        )
        .await;
    assert_eq!(
        count, 2,
        "the same rule inside its cooldown does not re-fire"
    );

    // 301 s later: outside both windows, each rule notifies its own incident again (VEZHA-208 E-INC: the breach that
    // goes on is no new incident; before it, this was 4 incidents)
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '301 seconds', last_notified_at = NOW() - interval '301 seconds'",
            &[],
        )
        .await
        .unwrap();
    fire_both(&w, &cpu, &mem, web).await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        2,
        "after its cooldown a rule notifies its one incident again, it opens no other"
    );
    assert_eq!(incidents_of(&w, &cpu, "default").await, 1);
    assert_eq!(incidents_of(&w, &mem, "default").await, 1);
    assert_eq!(repeats_of(&w, &cpu, "default").await, 1);
    assert_eq!(repeats_of(&w, &mem, "default").await, 1);

    // another server is not affected: its own incident
    fire(&w, &cpu, w.id("db_server_id"), "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 3);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn each_rule_is_held_back_for_the_window_of_its_own_cooldown() {
    // VEZHA-110: 200 s after both incidents the 300 s rule is still silent and the 120 s rule
    // fires again (the other rule's incident neither extends nor shortens a window).
    let w = world().await;
    let web = w.id("server_id");
    let slow = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let quick = w
        .rule("mem.used_pct", "Above", Some(80), None, 120, None)
        .await;
    fire_both(&w, &slow, &quick, web).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '200 seconds', last_notified_at = NOW() - interval '200 seconds'",
            &[],
        )
        .await
        .unwrap();
    fire_both(&w, &slow, &quick, web).await;
    // (VEZHA-208 E-INC: the rule past its window notifies its own incident again, it opens no second one)
    assert_eq!(incidents_of(&w, &slow, "default").await, 1);
    assert_eq!(incidents_of(&w, &quick, "default").await, 1);
    assert_eq!(repeats_of(&w, &slow, "default").await, 0, "300 s window");
    assert_eq!(repeats_of(&w, &quick, "default").await, 1, "120 s window");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_dimensions_of_one_rule_each_have_their_own_cooldown() {
    // VEZHA-110: the dimension (the hash of the label set) is part of the key.
    let w = world().await;
    let web = w.id("server_id");
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let root = compute_dim_hash(&labels(&[("mount", "/")]));
    let data = compute_dim_hash(&labels(&[("mount", "/data")]));

    fire(&w, &rule, web, &root).await;
    fire(&w, &rule, web, &data).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
    assert_eq!(incidents_of(&w, &rule, &root).await, 1);
    assert_eq!(incidents_of(&w, &rule, &data).await, 1);

    // each again inside the cooldown: silent
    fire(&w, &rule, web, &root).await;
    fire(&w, &rule, web, &data).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);

    // only the dimension past its cooldown notifies again, on its own incident (VEZHA-208 E-INC: no second incident)
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '301 seconds', last_notified_at = NOW() - interval '301 seconds'
             WHERE metadata_json::JSONB ->> 'dim_hash' = $1",
            &[&root],
        )
        .await
        .unwrap();
    fire(&w, &rule, web, &root).await;
    fire(&w, &rule, web, &data).await;
    assert_eq!(incidents_of(&w, &rule, &root).await, 1);
    assert_eq!(incidents_of(&w, &rule, &data).await, 1);
    assert_eq!(repeats_of(&w, &rule, &root).await, 1);
    assert_eq!(repeats_of(&w, &rule, &data).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_evaluate_one_label_set_per_message_fires_and_each_label_set_has_its_own_cooldown()
{
    // PINNED (unchanged by VEZHA-110): `triggers` is keyed by rule id, so of the label sets of a
    // rule that breach in ONE message only the worst one fires (VEZHA-112; it was the last one
    // before, see the "worst breaching one" test). Here both are critical at 99, an exact tie, so
    // the smaller dimension hash fires. Over several messages each label set is its own key: that
    // one fires from the first messages, the other the first time it is the only breaching one,
    // and neither repeats inside the cooldown.
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let windows = ClusterWindows::new();
    let rules = std::slice::from_ref(&rule);
    let both = [
        ("disk.used_pct", &[("mount", "/")][..], 99.0),
        ("disk.used_pct", &[("mount", "/data")][..], 99.0),
    ];
    for seq in 1..=3u64 {
        let telemetry = w.telemetry("server_id", seq, &both);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            rules,
        )
        .await
        .unwrap();
    }
    let root = compute_dim_hash(&labels(&[("mount", "/")]));
    let data = compute_dim_hash(&labels(&[("mount", "/data")]));
    // the tie goes to the smaller hash; `rest` is the index in `both` of the other label set
    let (rest, first_hash, rest_hash) = if root < data {
        (1, &root, &data)
    } else {
        (0, &data, &root)
    };
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(
        incidents_of(&w, &rule, first_hash).await,
        1,
        "the smaller hash of the tie"
    );

    // the other label set alone: its own key, so it fires; and then it is silent
    for seq in 4..=6u64 {
        let telemetry = w.telemetry("server_id", seq, &both[rest..=rest]);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
    assert_eq!(incidents_of(&w, &rule, rest_hash).await, 1);
    assert_eq!(incidents_of(&w, &rule, first_hash).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_evaluate_two_breaching_rules_of_one_server_both_open_an_incident() {
    // the whole evaluation (windows, thresholds, firing) with the two rules of the ticket
    let w = world().await;
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let disk = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let windows = ClusterWindows::new();
    let rules = [cpu.clone(), disk.clone()];
    for seq in 1..=4u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[
                ("cpu.total", &[], 95.0),
                ("disk.used_pct", &[("mount", "/")], 91.0),
            ],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            &rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        2,
        "one incident per rule, none repeated while the cooldown runs"
    );
    assert_eq!(incidents_of(&w, &cpu, "default").await, 1);
    assert_eq!(
        incidents_of(&w, &disk, &compute_dim_hash(&labels(&[("mount", "/")]))).await,
        1
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_has_its_own_cooldown_and_silences_neither_a_rule_nor_another_group() {
    // VEZHA-110: the key of a group incident is (server, group id); the group id is stored in
    // the incident's metadata (VEZHA-111 adds the rules and their metrics to it).
    let w = world().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let mut groups = Vec::new();
    for name in ["first", "second"] {
        let id = Uuid::new_v4();
        w.biz
            .execute(
                "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
                 VALUES ($1, $2, $3, $4, 300)",
                &[&id, &w.id("owner_user_id"), &cluster, &name],
            )
            .await
            .unwrap();
        groups.push(id);
    }
    let in_first = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(groups[0]))
        .await;
    let in_second = w
        .rule(
            "mem.used_pct",
            "Above",
            Some(80),
            None,
            300,
            Some(groups[1]),
        )
        .await;
    let alone = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let all = [in_first.clone(), in_second.clone(), alone.clone()];
    let telemetry = w.telemetry("server_id", 1, &[]);
    let mut triggers = HashMap::new();
    triggers.insert(in_first.id, trigger(&in_first, Severity::Warn, 90.0));
    triggers.insert(in_second.id, trigger(&in_second, Severity::Warn, 90.0));

    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        2,
        "the second group is not hidden by the first"
    );
    let mut stored: Vec<String> = w
        .biz
        .query("SELECT metadata_json FROM incidents", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    stored.sort();
    // RE-RECORDED by VEZHA-111 (was the group id alone): the group, its rule and the rule's metric
    let mut expected: Vec<String> = [(groups[0], &in_first), (groups[1], &in_second)]
        .iter()
        .map(|(g, rule)| {
            format!(
                r#"{{"group_id":"{g}","rule_ids":["{}"],"metric_keys":["{}"]}}"#,
                rule.id, rule.metric_key
            )
        })
        .collect();
    expected.sort();
    assert_eq!(stored, expected);

    // the same groups again inside their cooldown: silent
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);

    // a standalone rule on the same server is not held back by the group incidents
    fire(&w, &alone, web, "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 3);

    // and a group is not held back by a standalone incident
    w.biz
        .execute(
            "DELETE FROM incidents WHERE metadata_json LIKE '%group_id%'",
            &[],
        )
        .await
        .unwrap();
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 3);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_stored_before_the_dimension_was_recorded_is_the_default_dimension_of_its_rule()
{
    // VEZHA-110 upgrade path, as VEZHA-208 E-INC reads it: an open incident from before the dimension was recorded
    // has no `dim_hash`; the migration keys it as the `default` dimension of its rule (`legacy_alert_key`), so it
    // holds that key and only that key: the other dimensions of its rule open their own incidents (before E-INC it
    // held every dimension of its rule through the cooldown guard, which is gone), and other rules are as free as ever.
    let w = world().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let other = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let metadata = format!(
        r#"{{"rule_id":"{}","metric_key":"disk.used_pct","avg_value":90.0,"threshold":80}}"#,
        rule.id
    );
    let key = vezha_domain::alerting_incident::legacy_alert_key("MetricAlert", Some(&metadata));
    assert_eq!(key, Some(format!("rule:{}:default", rule.id)));
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json, alert_key)
             VALUES (gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false, NOW(), $3, $4)",
            &[&cluster, &web, &metadata, &key],
        )
        .await
        .unwrap();
    // a dimension of its rule that the old incident does not name opens its own incident
    for mount in ["/", "/data"] {
        fire(
            &w,
            &rule,
            web,
            &compute_dim_hash(&labels(&[("mount", mount)])),
        )
        .await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 3);
    // the `default` dimension is the old incident's: held, nothing new
    fire(&w, &rule, web, "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 3);
    fire(&w, &other, web, "default").await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cooldown_under_sixty_seconds_is_raised_to_sixty_and_other_incident_types_do_not_count() {
    let w = world().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    // a maintenance incident started a second ago does not silence anything
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at)
             VALUES (gen_random_uuid(), $1, $2, 'maintenance', 'Maintenance', 'Info', false, NOW())",
            &[&cluster, &web],
        )
        .await
        .unwrap();
    let rule = w.rule("cpu.total", "Above", Some(80), None, 5, None).await;
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        web,
        cluster,
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE type = 'MetricAlert'")
            .await,
        1
    );

    let count = w
        .inside_the_edge(
            std::time::Duration::from_millis(400),
            "UPDATE incidents SET started_at = NOW() - interval '59.5 seconds', last_notified_at = NOW() - interval '59.5 seconds' WHERE type = 'MetricAlert'",
            || {
                fire_incident(
                    &w.biz_pool,
                    &w.met_pool,
                    &w.bus,
                    &rule,
                    web,
                    cluster,
                    Severity::Warn,
                    90.0,
                    "default",
                )
            },
            "SELECT count(*) FROM incidents WHERE type = 'MetricAlert'",
            1,
            "DELETE FROM incidents WHERE type = 'MetricAlert' AND id <> (SELECT id FROM incidents WHERE type = 'MetricAlert' ORDER BY started_at, id LIMIT 1)",
        )
        .await;
    assert_eq!(count, 1, "59.5 s < 60 s");

    w.biz
        .execute("UPDATE incidents SET started_at = NOW() - interval '60.5 seconds', last_notified_at = NOW() - interval '60.5 seconds' WHERE type = 'MetricAlert'", &[])
        .await
        .unwrap();
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        web,
        cluster,
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE type = 'MetricAlert'")
            .await,
        1,
        "60.5 s > 60 s: the same incident (VEZHA-208 E-INC)"
    );
    assert_eq!(
        w.count("SELECT repeat_count::BIGINT FROM incidents WHERE type = 'MetricAlert'")
            .await,
        1,
        "60.5 s > 60 s: notified again"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_fires_only_when_every_rule_of_it_triggered_and_reports_the_worst_severity() {
    let w = world().await;
    w.channels().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'cpu and memory', 300)",
            &[&group, &w.id("owner_user_id"), &cluster],
        )
        .await
        .unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, Some(group))
        .await;
    let mem = w
        .rule(
            "mem.used_pct",
            "Above",
            Some(80),
            Some(95),
            300,
            Some(group),
        )
        .await;
    let all = [cpu.clone(), mem.clone()];
    let telemetry = w.telemetry("server_id", 1, &[]);

    // only one of the two triggered: nothing
    let mut triggers = HashMap::new();
    triggers.insert(cpu.id, trigger(&cpu, Severity::Crit, 99.0));
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);

    // both triggered: one incident, the worst severity
    triggers.insert(mem.id, trigger(&mem, Severity::Warn, 85.0));
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    let row = w
        .biz
        .query_one(
            "SELECT id, title, type, severity, server_id, metadata_json FROM incidents",
            &[],
        )
        .await
        .unwrap();
    let incident_id: Uuid = row.get("id");
    assert_eq!(
        row.get::<_, String>("title"),
        "Alert group 'cpu and memory' triggered"
    );
    assert_eq!(row.get::<_, String>("type"), "MetricAlert");
    assert_eq!(row.get::<_, String>("severity"), "Critical");
    assert_eq!(row.get::<_, Uuid>("server_id"), web);
    let mut rule_ids = [cpu.id.to_string(), mem.id.to_string()];
    rule_ids.sort();
    let metadata: serde_json::Value =
        serde_json::from_str(&row.get::<_, String>("metadata_json")).unwrap();
    assert_eq!(
        metadata,
        serde_json::json!({
            "group_id": group.to_string(),
            "rule_ids": rule_ids,
            "metric_keys": ["cpu.total", "mem.used_pct"],
        }),
        "RE-RECORDED by VEZHA-111 (was PINNED: a group incident carries only its group id)"
    );
    let event = w
        .biz
        .query_one("SELECT event_type, message FROM incident_events", &[])
        .await
        .unwrap();
    assert_eq!(event.get::<_, String>("event_type"), "GroupAlertTriggered");
    assert_eq!(
        event.get::<_, String>("message"),
        "Alert group 'cpu and memory' triggered"
    );

    // its notifications name the server by its NAME, as a single incident does (RE-RECORDED by
    // VEZHA-111: they named it by id)
    let name: String = w
        .biz
        .query_one(
            "SELECT COALESCE(NULLIF(alias, ''), name) FROM servers WHERE id = $1",
            &[&web],
        )
        .await
        .unwrap()
        .get(0);
    assert_ne!(name, web.to_string());
    let requests = w.published("vezha.notification.request").await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].json()["subject"], "Alert Group: cpu and memory");
    assert_eq!(
        requests[0].json()["body"],
        format!(
            "Server {name}: all conditions in 'cpu and memory' met (Critical)\nIncident ID: {incident_id}\n\n\
             View incident: https://app.vezha.io/clusters/{cluster}/incidents/{incident_id}"
        )
    );
    // and `vezha.incident.started` is published once for a group incident (RE-RECORDED by
    // VEZHA-111: none was)
    let started = w.published("vezha.incident.started").await;
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].json()["incident_id"], incident_id.to_string());

    // the group cooldown applies: a second evaluation adds nothing
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_stored_before_vezha_111_is_still_auto_resolved_after_300_seconds_even_while_it_still_triggers()
 {
    // RE-RECORDED by VEZHA-111 (was `a_group_incident_is_auto_resolved_after_the_default_cooldown_
    // even_while_it_still_triggers`, which pinned this for EVERY group incident). PINNED, for an
    // incident ALREADY STORED before VEZHA-111 (its metadata is the group id alone: no backfill,
    // no direct database change outside a migration): it has no rule id and no rule ids of a
    // group, so the auto-resolve query joins no rule, it keeps the orphan grace (300 s) and is
    // closed 300 s after it started although every rule of the group keeps breaching. An
    // incident written now follows its group instead (`dev111`).
    let w = world().await;
    let cluster = w.id("cluster_id");
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'g', 300)",
            &[&group, &w.id("owner_user_id"), &cluster],
        )
        .await
        .unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(group))
        .await;
    let all = [cpu.clone()];
    let telemetry = w.telemetry("server_id", 1, &[]);
    let mut triggers = HashMap::new();
    triggers.insert(cpu.id, trigger(&cpu, Severity::Warn, 90.0));
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
            .await,
        1
    );

    // the row as it was stored before VEZHA-111 (a TEST database: the fixture stands in for the
    // old row, which production keeps as it is)
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '301 seconds', last_notified_at = NOW() - interval '301 seconds',
                    metadata_json = $1",
            &[&format!(r#"{{"group_id":"{group}"}}"#)],
        )
        .await
        .unwrap();
    // the group is still triggering (its rule breaches on this message) ...
    let mut verdicts = Verdicts::default();
    verdicts.record(cpu.id, "default", true);
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
    // ... and the incident is closed anyway
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
            .await,
        1
    );
    // the next evaluation fires a NEW incident (the old one left the cooldown window)
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_whose_row_is_missing_never_fires_and_neither_do_its_rules() {
    // PINNED: a rule with a `group_id` is skipped by the standalone path
    // whether or not the group exists; the group path needs the group row.
    // The API stores any group id, so such a rule is silently dead.
    let w = world().await;
    let ghost_group = Uuid::new_v4(); // no row in alert_rule_groups
    let ghost = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(ghost_group))
        .await;
    let control = w.rule("load.1m", "Above", Some(1), None, 300, None).await;
    let windows = ClusterWindows::new();
    let rules = [ghost, control];
    for seq in 1..=3u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[("cpu.total", &[], 99.0), ("load.1m", &[], 5.0)],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            &rules,
        )
        .await
        .unwrap();
    }
    let titles = w
        .biz
        .query("SELECT title FROM incidents", &[])
        .await
        .unwrap();
    let titles: Vec<String> = titles.iter().map(|r| r.get("title")).collect();
    assert_eq!(
        titles,
        ["load.1m Warning threshold breached"],
        "only the standalone control fired"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_matching_several_label_sets_reports_the_worst_breaching_one_not_the_last() {
    // VEZHA-112 (was PINNED as last-wins by VEZHA-47): `triggers` is keyed by rule id and the
    // worst breach is kept whatever the order, so with `/` at 99 (critical) and `/data` at
    // 85 (warning) the incident is a CRITICAL at 99.
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let windows = ClusterWindows::new();
    for seq in 1..=3u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[
                ("disk.used_pct", &[("mount", "/")], 99.0),
                ("disk.used_pct", &[("mount", "/data")], 85.0),
            ],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            std::slice::from_ref(&rule),
        )
        .await
        .unwrap();
    }
    let row = w
        .biz
        .query_one("SELECT severity, metadata_json FROM incidents", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>("severity"), "Critical");
    let metadata: serde_json::Value =
        serde_json::from_str(&row.get::<_, String>("metadata_json")).unwrap();
    assert_eq!(metadata["avg_value"], 99.0);
    // each label set has its own window
    assert_eq!(
        windows.stats().series,
        2,
        "one window per (cluster, server, metric, dimension hash)"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_filtered_rule_ignores_other_label_sets_and_a_broken_filter_matches_none() {
    let log = capture_warnings();
    let w = world().await;
    // a rule with no channel to notify is a warning of its own since VEZHA-132; the owner has
    // channels here so that the only line about the rule is the filter's
    w.channels().await;
    let mut filtered = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    filtered.dimension_filter_json = Some(r#"{"mount":"/data"}"#.to_string());
    let windows = ClusterWindows::new();
    for seq in 1..=3u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[("disk.used_pct", &[("mount", "/")], 99.0)],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            std::slice::from_ref(&filtered),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        0,
        "`/` is not `/data`"
    );

    assert_eq!(log.lines_about(filtered.id).len(), 0);

    // the same data against a STORED filter that does not parse (VEZHA-109: fail closed): no
    // label set fires, and the rule is reported once however many samples it sees
    filtered.dimension_filter_json = Some("{broken".to_string());
    for seq in 4..=9u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[
                ("disk.used_pct", &[("mount", "/")], 99.0),
                ("disk.used_pct", &[("mount", "/data")], 99.0),
            ],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            std::slice::from_ref(&filtered),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        0,
        "a malformed filter matches no label set"
    );
    let lines = log.lines_about(filtered.id);
    assert_eq!(
        lines.len(),
        1,
        "once per rule id, not per sample: {lines:?}"
    );
    assert!(lines[0].contains(&filtered.id.to_string()), "{lines:?}");

    // the same rule with a valid filter fires on the label set it names
    filtered.dimension_filter_json = Some(r#"{"mount":"/data"}"#.to_string());
    for seq in 10..=12u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[
                ("disk.used_pct", &[("mount", "/")], 99.0),
                ("disk.used_pct", &[("mount", "/data")], 99.0),
            ],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            std::slice::from_ref(&filtered),
        )
        .await
        .unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(log.lines_about(filtered.id).len(), 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn stale_incidents_are_closed_only_when_old_enough_and_no_longer_triggering() {
    let w = world().await;
    w.channels().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let busy = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let quick = w.rule("load.1m", "Above", Some(1), None, 30, None).await;
    let gone = Uuid::new_v4(); // a rule that was deleted
    w.samples(&[(web, "cpu.total", 91.0, 30.0)]).await;

    let metadata = |rule: Uuid, key: &str| {
        format!(r#"{{"rule_id":"{rule}","metric_key":"{key}","avg_value":90.0,"threshold":80}}"#)
    };
    let insert = |server: Uuid, kind: &'static str, age: i32, metadata: Option<String>| {
        let id = Uuid::new_v4();
        let biz = &w.biz;
        async move {
            biz.execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                        started_at, metadata_json)
                 VALUES ($1, $2, $3, 't', $4, 'Warning', false, NOW() - make_interval(secs => $5), $6)",
                &[&id, &cluster, &server, &kind, &f64::from(age), &metadata],
            )
            .await
            .unwrap();
            id
        }
    };
    let old_clear = insert(
        web,
        "MetricAlert",
        400,
        Some(metadata(rule.id, "cpu.total")),
    )
    .await;
    let young = insert(
        web,
        "MetricAlert",
        100,
        Some(metadata(rule.id, "cpu.total")),
    )
    .await;
    let still_triggering = insert(
        web,
        "MetricAlert",
        400,
        Some(metadata(busy.id, "mem.used_pct")),
    )
    .await;
    let rule_deleted = insert(web, "MetricAlert", 3600, Some(metadata(gone, "cpu.total"))).await;
    let no_metadata = insert(web, "MetricAlert", 3600, None).await;
    let other_server = insert(w.id("db_server_id"), "MetricAlert", 3600, None).await;
    let other_type = insert(web, "Maintenance", 3600, None).await;
    // VEZHA-113: a raw cooldown of 30 s is a 60 s window for resolving as it is for firing
    // (E-INC-2, F-7: the incidents of `quick` carry ITS threshold, 1, as a real one does; with the 80 of the helper the
    // rule would look edited since they opened and the closing words would differ, which is not what this test is
    // about)
    let quick_metadata =
        metadata(quick.id, "load.1m").replace(r#""threshold":80"#, r#""threshold":1"#);
    let short_cooldown = insert(web, "MetricAlert", 40, Some(quick_metadata.clone())).await;
    let short_cooldown_past = insert(web, "MetricAlert", 70, Some(quick_metadata)).await;

    let telemetry = w.telemetry("server_id", 1, &[]);
    // `busy` breaches on this message, the other two rules are evaluated and clear
    let mut verdicts = Verdicts::default();
    verdicts.record(busy.id, "default", true);
    verdicts.record(rule.id, "default", false);
    verdicts.record(quick.id, "default", false);
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;

    let ended: Vec<Uuid> = w
        .biz
        .query("SELECT id FROM incidents WHERE ended_at IS NOT NULL", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("id"))
        .collect();
    let mut expected = vec![old_clear, rule_deleted, no_metadata, short_cooldown_past];
    expected.sort();
    let mut ended_sorted = ended.clone();
    ended_sorted.sort();
    assert_eq!(
        ended_sorted, expected,
        "closed: old and clear, rule deleted (300 s default), no metadata (300 s default), and a \
         70 s old incident of a rule whose raw cooldown is 30 s (the window is 60 s for firing and \
         for resolving, VEZHA-113)"
    );
    for untouched in [
        young,
        still_triggering,
        other_server,
        other_type,
        short_cooldown,
    ] {
        assert!(!ended.contains(&untouched), "{untouched} must stay open");
    }

    // every closed incident got an AutoResolved event and a resolved message
    let events = w
        .biz
        .query_one(
            "SELECT count(*) FILTER (WHERE event_type = 'AutoResolved'),
                    count(DISTINCT message) FILTER (WHERE event_type = 'AutoResolved')
             FROM incident_events",
            &[],
        )
        .await
        .unwrap();
    // (E-INC-3, QF-5, 701.1: this was `(4, 1)`, one message for all four. The two orphans, the deleted rule and the
    // incident with no metadata, no longer say "Metric returned to normal range" (the metric was never judged): they
    // close with the words of a rule that is gone, so there are two messages, and the two judged ones still share one)
    assert_eq!((events.get::<_, i64>(0), events.get::<_, i64>(1)), (4, 2));
    let resolved = w.published("vezha.incident.resolved").await;
    assert_eq!(resolved.len(), 4);
    let first = resolved
        .iter()
        .find(|p| p.json()["incident_id"] == serde_json::json!(old_clear))
        .unwrap();
    assert_eq!(
        first.json(),
        serde_json::json!({"incident_id": old_clear, "cluster_id": cluster, "server_id": web})
    );
    // "Resolved" notifications exist only for the two incidents whose rule still exists
    let requests = w.published("vezha.notification.request").await;
    assert_eq!(
        requests.len(),
        2 * 2,
        "2 incidents with a rule x 2 verified channels"
    );
    let subjects: Vec<String> = requests
        .iter()
        .map(|p| p.json()["subject"].as_str().unwrap().to_string())
        .collect();
    assert!(subjects.contains(&"Resolved: cpu.total".to_string()));
    assert!(subjects.contains(&"Resolved: load.1m".to_string()));
    assert!(requests.iter().any(|p| {
        p.json()["body"]
            .as_str()
            .unwrap()
            .starts_with("Server web-01: cpu.total returned to normal range\nIncident ID: ")
    }),);
    // the post-incident samples of the rule's metric were copied for the closed incident
    assert_eq!(
        w.count(&format!(
            "SELECT count(*) FROM incident_metric_snapshots WHERE incident_id = '{old_clear}'"
        ))
        .await,
        1
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_license_metric_is_days_to_the_nearest_active_end_date_or_minus_one() {
    let w = world().await;
    // the days are counted on the database's calendar (VEZHA-180): the test server's zone is
    // whatever the server runs in, so `today` is asked of the database, not of the clock
    let today: Day = w
        .biz
        .query_one("SELECT CURRENT_DATE", &[])
        .await
        .unwrap()
        .get(0);
    let days_to = |end: Day| datetime::days_between(end, today) as f64;
    async fn probe(w: &World, server: &str) -> TelemetryAccepted {
        let mut telemetry = w.telemetry(server, 1, &[("cpu.total", &[], 1.0)]);
        inject_license_metric(w.biz_pool.agent_runtime().as_deref(), &mut telemetry).await;
        telemetry
    }
    // web has a Total licence ending 2099-12-31; the injected point is appended
    let telemetry = probe(&w, "server_id").await;
    let injected = telemetry.metrics.last().unwrap();
    assert_eq!(injected.metric_key, "license.days_until_expiry");
    assert!(injected.labels.is_empty());
    assert_eq!(injected.value, days_to(ymd(2099, 12, 31)));
    assert_eq!(telemetry.metrics.len(), 2, "the original metric is kept");

    // a server with no assignment: -1
    assert_eq!(
        probe(&w, "db_server_id")
            .await
            .metrics
            .last()
            .unwrap()
            .value,
        -1.0
    );

    // a second, nearer licence wins (MIN end date)
    let near = datetime::plus_days(today, 10);
    let licence = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
             VALUES ($1, $2, 'Level360', '2020-01-01', 12, $3, $2)",
            &[&licence, &w.id("owner_user_id"), &near],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
             VALUES (gen_random_uuid(), $1, $2, '2020-01-01')",
            &[&w.id("server_id"), &licence],
        )
        .await
        .unwrap();
    assert_eq!(
        probe(&w, "server_id").await.metrics.last().unwrap().value,
        10.0
    );

    // an inactive licence and one that ended yesterday do not count: back to the far one
    w.biz
        .execute(
            "UPDATE licenses SET is_active = false WHERE id = $1",
            &[&licence],
        )
        .await
        .unwrap();
    assert_eq!(
        probe(&w, "server_id").await.metrics.last().unwrap().value,
        days_to(ymd(2099, 12, 31))
    );
    w.biz
        .execute(
            "UPDATE licenses SET end_date = '2000-01-01' WHERE level = 'Total'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        probe(&w, "server_id").await.metrics.last().unwrap().value,
        -1.0,
        "ended licences are not 'days left'"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_license_metric_counts_whole_days_on_the_database_calendar_in_every_time_zone() {
    // VEZHA-180: the licence filter compares with the database's CURRENT_DATE, so the days must
    // be counted from it too (the evaluator counted from the UTC date: a day off for hours
    // every day when the database's zone is not UTC). Each zone is set on the evaluator's own
    // connection (`SET TIME ZONE`, a session setting); the licence ends `n` days from the
    // database's today, expressed in SQL, and the answer must be exactly `n`.
    let w = world().await;
    let licence = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
             VALUES ($1, $2, 'Level360', '2020-01-01', 12, CURRENT_DATE, $2)",
            &[&licence, &w.id("owner_user_id")],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at)
             VALUES (gen_random_uuid(), $1, $2, '2020-01-01')",
            &[&w.id("server_id"), &licence],
        )
        .await
        .unwrap();
    let mut other_day = 0;
    for zone in ["UTC", "Europe/Paris", "Etc/GMT+12", "Pacific/Kiritimati"] {
        w.biz
            .batch_execute(&format!("SET TIME ZONE '{zone}'"))
            .await
            .unwrap();
        // VEZHA-29 S-RAW-7: the licence is read by the agent runtime's own pool (a session of its own: the zone of the DATABASE, which
        // is set here for the sessions that open from now on, and a runtime built after it)
        let database: String = w
            .biz
            .query_one("SELECT current_database()", &[])
            .await
            .unwrap()
            .get(0);
        w.biz
            .batch_execute(&format!(
                "ALTER DATABASE \"{database}\" SET timezone TO '{zone}'"
            ))
            .await
            .unwrap();
        let runtime = crate::bootstrap::config::open_agent_runtime(&w.biz_pool.conn_str, 4)
            .expect("the agent runtime");
        let (db_today, utc_today): (Day, Day) = {
            let row = w
                .biz
                .query_one("SELECT CURRENT_DATE, (now() AT TIME ZONE 'UTC')::date", &[])
                .await
                .unwrap();
            (row.get(0), row.get(1))
        };
        if db_today != utc_today {
            other_day += 1;
        }
        for n in [0i32, 1, 10, 30] {
            w.biz
                .execute(
                    "UPDATE licenses SET end_date = CURRENT_DATE + $2::int WHERE id = $1",
                    &[&licence, &n],
                )
                .await
                .unwrap();
            let mut telemetry = w.telemetry("server_id", 1, &[]);
            inject_license_metric(Some(&*runtime), &mut telemetry).await;
            // the server's own Total licence ends in 2099: the nearer licence wins
            assert_eq!(
                telemetry.metrics.last().unwrap().value,
                f64::from(n),
                "zone {zone}, a licence ending {n} days from the database's today"
            );
        }
        // ended yesterday on the database's calendar: not counted, back to the 2099 licence
        w.biz
            .execute(
                "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id = $1",
                &[&licence],
            )
            .await
            .unwrap();
        let mut telemetry = w.telemetry("server_id", 1, &[]);
        inject_license_metric(Some(&*runtime), &mut telemetry).await;
        assert_eq!(
            telemetry.metrics.last().unwrap().value,
            datetime::days_between(ymd(2099, 12, 31), db_today) as f64,
            "zone {zone}: a licence that ended yesterday is not counted"
        );
    }
    assert!(
        other_day >= 1,
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn metrics_are_written_in_one_batch_with_empty_text_for_no_labels() {
    let w = world().await;
    let telemetry = w.telemetry(
        "server_id",
        1,
        &[
            ("cpu.total", &[], 42.5),
            ("disk.used_pct", &[("mount", "/")], 71.0),
        ],
    );
    write_metrics(&w.met, &telemetry).await.unwrap();
    let rows = w
        .met
        .query(
            "SELECT server_id, metric_key, metric_value, labels_json
             FROM metric_samples ORDER BY metric_key",
            &[],
        )
        .await
        .unwrap();
    let rows: Vec<(String, String, f64, String)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect();
    let server = w.id("server_id").to_string();
    assert_eq!(
        rows,
        [
            (server.clone(), "cpu.total".to_string(), 42.5, String::new()),
            (
                server,
                "disk.used_pct".to_string(),
                71.0,
                r#"{"mount":"/"}"#.to_string()
            ),
        ]
    );
    // nothing to write is not an error and writes nothing
    let empty = w.telemetry("server_id", 2, &[]);
    write_metrics(&w.met, &empty).await.unwrap();
    let total: i64 = w
        .met
        .query_one("SELECT count(*) FROM metric_samples", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(total, 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rules_are_cached_per_cluster_and_a_write_that_was_not_announced_waits_for_the_ttl() {
    // VEZHA-114: the cache is a map per cluster (it was one slot: another cluster evicted the
    // entry); the TTL edges and the invalidation are in `tests/dev114.rs` and `rule_cache/tests.rs`
    let w = world().await;
    let cluster = w.id("cluster_id");
    let first = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let cache = rule_cache::RuleCache::new();
    let loaded = load_rules_cached_through(&cache, &w.biz_pool, cluster).await;
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, first.id);
    assert_eq!(loaded[0].cooldown_seconds, 300);

    // a rule added inside the window is not seen unless the write announced itself
    w.rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    assert_eq!(
        load_rules_cached_through(&cache, &w.biz_pool, cluster)
            .await
            .len(),
        1
    );

    // another cluster no longer evicts the entry: going back is still the cached one
    let other = w.id("other_cluster_id");
    assert!(
        load_rules_cached_through(&cache, &w.biz_pool, other)
            .await
            .is_empty()
    );
    assert_eq!(
        load_rules_cached_through(&cache, &w.biz_pool, cluster)
            .await
            .len(),
        1,
        "served from the cache, not reloaded"
    );

    // announced (what the write handlers do): seen at once
    cache.invalidate(cluster);
    assert_eq!(
        load_rules_cached_through(&cache, &w.biz_pool, cluster)
            .await
            .len(),
        2
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_of_a_server_is_looked_up_and_an_unknown_server_has_none() {
    let w = world().await;
    assert_eq!(
        resolve_server_cluster(&w.biz, w.id("server_id")).await,
        Some(w.id("cluster_id"))
    );
    assert_eq!(
        resolve_server_cluster(&w.biz, w.id("other_server_id")).await,
        Some(w.id("other_cluster_id"))
    );
    assert_eq!(resolve_server_cluster(&w.biz, Uuid::new_v4()).await, None);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_that_has_no_enabled_level_or_no_matching_metric_creates_nothing() {
    let w = world().await;
    let off = w.rule("cpu.total", "Above", None, None, 300, None).await;
    let other_metric = w
        .rule("mem.used_pct", "Above", Some(1), None, 300, None)
        .await;
    let unknown_comparator = w.rule("cpu.total", ">", Some(1), Some(1), 300, None).await;
    let windows = ClusterWindows::new();
    let rules = [off, other_metric, unknown_comparator];
    for seq in 1..=4u64 {
        let telemetry = w.telemetry("server_id", seq, &[("cpu.total", &[], 99.0)]);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            &rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert!(w.published("vezha.incident.started").await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn evaluate_keeps_a_window_of_ten_samples_per_series() {
    let w = world().await;
    let windows = ClusterWindows::new();
    // a rule names the metric (a metric no rule names gets no window since the VEZHA-21 review;
    // the threshold is far above the values, so nothing fires)
    let rule = w
        .rule("any.metric", "Above", Some(1_000_000), None, 300, None)
        .await;
    for seq in 1..=11u64 {
        let telemetry = w.telemetry("server_id", seq, &[("any.metric", &[], seq as f64)]);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            std::slice::from_ref(&rule),
        )
        .await
        .unwrap();
    }
    let ring: Vec<f64> = windows
        .samples_of(
            w.id("cluster_id"),
            &SeriesRef {
                server_id: w.id("server_id"),
                metric_key: "any.metric",
                dim_hash: "default",
            },
        )
        .to_vec();
    assert_eq!(ring.len(), 10, "the default window is ten samples");
    // 2..=11 are in the ring (the 11th replaced the 1st): mean 6.5
    assert_eq!(ring.iter().sum::<f64>(), 65.0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cooldown_clamp_to_sixty_seconds_is_exact_for_standalone_and_group_incidents() {
    // the boundary is placed 0.5 s either side of 60 s, so a clamp of 59 or 61
    // would show
    let w = world().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    let rule = w.rule("cpu.total", "Above", Some(80), None, 5, None).await;
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        web,
        cluster,
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    // (VEZHA-208 E-INC: what the boundary shows is a re-notification of the one incident, `repeat_count`, not a
    // second one)
    let repeats = "SELECT COALESCE(sum(repeat_count), 0)::BIGINT FROM incidents";
    for (age, expected) in [("59.5", 0), ("60.5", 1)] {
        let place = format!(
            "UPDATE incidents SET started_at = NOW() - interval '{age} seconds', last_notified_at = NOW() - interval '{age} seconds'"
        );
        let count = if expected == 0 {
            // the inside edge: only still inside if the evaluation runs within 0.5 s (see the helper)
            w.inside_the_edge(
                std::time::Duration::from_millis(400),
                &place,
                || {
                    fire_incident(
                        &w.biz_pool,
                        &w.met_pool,
                        &w.bus,
                        &rule,
                        web,
                        cluster,
                        Severity::Warn,
                        90.0,
                        "default",
                    )
                },
                repeats,
                0,
                "UPDATE incidents SET repeat_count = 0",
            )
            .await
        } else {
            // the outside edge only gets further outside while the clock runs
            w.biz.execute(&place, &[]).await.unwrap();
            fire_incident(
                &w.biz_pool,
                &w.met_pool,
                &w.bus,
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
            w.count(repeats).await
        };
        assert_eq!(count, expected, "standalone, started {age} s ago");
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "never a second incident"
        );
    }

    // a group whose own cooldown is 5 s is clamped to 60 s as well
    w.biz.execute("DELETE FROM incidents", &[]).await.unwrap();
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'quick', 5)",
            &[&group, &w.id("owner_user_id"), &cluster],
        )
        .await
        .unwrap();
    let in_group = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(group))
        .await;
    let all = [in_group.clone()];
    let telemetry = w.telemetry("server_id", 1, &[]);
    let mut triggers = HashMap::new();
    triggers.insert(in_group.id, trigger(&in_group, Severity::Warn, 90.0));
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '30 seconds', last_notified_at = NOW() - interval '30 seconds'",
            &[],
        )
        .await
        .unwrap();
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "30 s: a 5 s cooldown is raised to 60 s"
    );
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '60.5 seconds', last_notified_at = NOW() - interval '60.5 seconds'",
            &[],
        )
        .await
        .unwrap();
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &all,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "60.5 s: still the one group incident"
    );
    assert_eq!(
        w.count("SELECT repeat_count::BIGINT FROM incidents").await,
        1,
        "60.5 s: past the clamp, it notifies again"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_samples_copied_for_an_incident_cover_the_cooldown_but_at_least_sixty_seconds() {
    let w = world().await;
    let web = w.id("server_id");
    // a 5 s cooldown is raised to 60 s: 45 s ago is inside, 75 s ago is not
    w.samples(&[(web, "cpu.total", 1.0, 45.0), (web, "cpu.total", 2.0, 75.0)])
        .await;
    let rule = w.rule("cpu.total", "Above", Some(80), None, 5, None).await;
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        web,
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    let copied: Vec<f64> = w
        .biz
        .query("SELECT metric_value FROM incident_metric_snapshots", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(copied, [1.0]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_still_breaching_incident_stays_open_while_the_window_is_warming_up_after_a_reconnect() {
    // RE-RECORDED by VEZHA-133 (VEZHA-47 pinned the opposite: auto-resolve asked only "did THIS
    // message trigger the rule", so on the first message of a new session, when the window has
    // no average yet, an incident older than the rule's cooldown was closed and reopened later
    // when the window was warm). Now an evaluation that is indeterminate resolves nothing; the
    // whole scenario is in `dev133.rs`.
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let windows = ClusterWindows::new();
    let rules = [rule];
    for seq in 1..=3u64 {
        let telemetry = w.telemetry("server_id", seq, &[("cpu.total", &[], 99.0)]);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &telemetry,
            &rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
            .await,
        1
    );
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '400 seconds', last_notified_at = NOW() - interval '400 seconds'",
            &[],
        )
        .await
        .unwrap();

    // the agent reconnects: a new session, the metric is STILL 99
    let mut reconnected = w.telemetry("server_id", 1, &[("cpu.total", &[], 99.0)]);
    reconnected.session_id = "session-2".to_string();
    evaluate(
        &w.biz_pool,
        &w.met_pool,
        &windows,
        &w.bus,
        &reconnected,
        &rules,
    )
    .await
    .unwrap();
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
            .await,
        0,
        "open on the first message of the new session (it was closed before VEZHA-133)"
    );
    assert!(w.published("vezha.incident.resolved").await.is_empty());
}

// ---------------------------------------------------------------------------
// VEZHA-109 QA: validator against evaluator, what the alert-rule form can send,
// a rule that is fixed after it was logged, group and SSL rules
// ---------------------------------------------------------------------------

/// A deterministic xorshift generator, so the corpus below is the same on every run.
struct Corpus(u64);

impl Corpus {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, pool: &'a [String]) -> &'a str {
        &pool[self.below(pool.len())]
    }
}

/// A generated filter text: mostly objects built from awkward keys and values (so that many are
/// valid, many are rejected by one rule of the validator but still parse in the evaluator, and
/// many do not parse at all), the rest random token soup.
fn generated_filter(rng: &mut Corpus) -> String {
    let keys: Vec<String> = [
        "a",
        "b",
        "mount",
        "iface",
        "",
        " ",
        " a",
        "a ",
        "\\t",
        "\\u0000",
        "\\u007f",
        "\\u0085",
        "a\\u0000b",
        "é",
        "x y",
        "\\ud800",
        "a",
        "a",
    ]
    .iter()
    .map(|k| format!("\"{k}\""))
    .chain([
        format!("\"{}\"", "k".repeat(129)),
        format!("\"{}\"", "k".repeat(128)),
    ])
    .collect();
    let values: Vec<String> = [
        "\"1\"",
        "\"/data\"",
        "\"\"",
        "\"  \"",
        "\" p \"",
        "\"\\n\"",
        "\"\\u001b[0m\"",
        "\"é\"",
        "\"x y\"",
        "\"\\ud800\"",
        "1",
        "null",
        "true",
        "[\"a\"]",
        "{}",
        "\"1\"",
        "\"2\"",
    ]
    .iter()
    .map(|v| (*v).to_string())
    .chain([
        format!("\"{}\"", "v".repeat(1025)),
        format!("\"{}\"", "v".repeat(1024)),
    ])
    .collect();
    let spaces = ["", " ", "\n", "\t", "  "];
    if rng.below(5) == 0 {
        let tokens = [
            "{", "}", "[", "]", ",", ":", "\"", "a", "1", " ", "\\", "null", "\"a\"", "mount=/",
            "\u{0}", "'",
        ];
        return (0..rng.below(12))
            .map(|_| tokens[rng.below(tokens.len())])
            .collect();
    }
    let pairs = rng.below(19);
    let mut text = String::new();
    if rng.below(12) == 0 {
        text.push_str(["x", " ", "\n", "[", "\u{feff}"][rng.below(5)]);
    }
    text.push_str(spaces[rng.below(spaces.len())]);
    text.push('{');
    for i in 0..pairs {
        if i > 0 {
            text.push(',');
        }
        text.push_str(spaces[rng.below(spaces.len())]);
        text.push_str(rng.pick(&keys));
        text.push_str(spaces[rng.below(spaces.len())]);
        text.push(':');
        text.push_str(spaces[rng.below(spaces.len())]);
        text.push_str(rng.pick(&values));
    }
    if rng.below(15) == 0 {
        text.push(',');
    }
    if rng.below(40) != 0 {
        text.push('}');
    }
    text.push_str(spaces[rng.below(spaces.len())]);
    if rng.below(30) == 0 {
        text.push_str(" trailing");
    }
    text
}

/// The validator and the evaluator never disagree about what a filter means:
///
/// * accepted: the evaluator parses it to the same pairs, and selects exactly the label sets that
///   hold every pair;
/// * rejected and not parsable: the evaluator selects nothing;
/// * rejected but parsable (a repeated key, an empty value, a size limit): the evaluator keeps
///   treating it as it always did, so such a filter that is already stored does not go quiet.
#[test]
fn the_validator_and_the_evaluator_agree_on_a_generated_corpus() {
    let id = Uuid::new_v4(); // one id: a corpus of broken filters must not fill the log memory
    let mut rng = Corpus(0x9E37_79B9_7F4A_7C15);
    let (mut accepted, mut rejected_parsable, mut unparsable) = (0, 0, 0);
    let mut reasons = std::collections::BTreeSet::new();
    for _ in 0..40_000 {
        let text = generated_filter(&mut rng);
        let verdict = validate_dimension_filter(&text);
        let evaluator = serde_json::from_str::<HashMap<String, String>>(&text).ok();
        if let Err(reason) = &verdict {
            reasons.insert(*reason);
        }
        match (&verdict, &evaluator) {
            (Ok(()), Some(map)) => {
                accepted += 1;
                let FilterPairs(pairs) =
                    serde_json::from_str(&text).expect("an accepted filter parses");
                assert_eq!(
                    pairs.len(),
                    map.len(),
                    "accepted with a repeated key: {text:?}"
                );
                assert!(matches_dimension_filter(id, Some(&text), map), "{text:?}");
                let mut extra = map.clone();
                extra.insert("zz-other".to_string(), "x".to_string());
                assert!(
                    matches_dimension_filter(id, Some(&text), &extra),
                    "{text:?}"
                );
                if !map.is_empty() {
                    assert!(
                        !matches_dimension_filter(id, Some(&text), &HashMap::new()),
                        "{text:?}"
                    );
                    for key in map.keys() {
                        let mut changed = map.clone();
                        changed.insert(key.clone(), format!("{}!", map[key]));
                        assert!(
                            !matches_dimension_filter(id, Some(&text), &changed),
                            "{text:?}"
                        );
                        let mut missing = map.clone();
                        missing.remove(key);
                        assert!(
                            !matches_dimension_filter(id, Some(&text), &missing),
                            "{text:?}"
                        );
                    }
                }
            }
            (Ok(()), None) => {
                panic!("accepted by the routes, not parsed by the evaluator: {text:?}")
            }
            (Err(_), None) => {
                unparsable += 1;
                for set in [
                    HashMap::new(),
                    labels(&[("a", "1")]),
                    labels(&[("mount", "/data"), ("iface", "eth0")]),
                ] {
                    assert!(!matches_dimension_filter(id, Some(&text), &set), "{text:?}");
                }
            }
            (Err(_), Some(map)) => {
                rejected_parsable += 1;
                assert!(!map.is_empty(), "`{{}}` is valid: {text:?}");
                assert!(matches_dimension_filter(id, Some(&text), map), "{text:?}");
                assert!(
                    !matches_dimension_filter(id, Some(&text), &HashMap::new()),
                    "{text:?}"
                );
            }
        }
    }
    // the corpus is not vacuous: every branch and every reason of the validator was reached
    assert!(accepted > 500, "accepted {accepted}");
    assert!(
        rejected_parsable > 2_000,
        "rejected but parsable {rejected_parsable}"
    );
    assert!(unparsable > 2_000, "unparsable {unparsable}");
    for reason in [
        "is too long",
        "must be a JSON object of string keys to string values",
        "has too many keys",
        "has an empty key",
        "has a key with leading or trailing whitespace",
        "has an empty value",
        "has a control character in a key or value",
        "has a key or value that is too long",
        "repeats a key",
    ] {
        assert!(
            reasons.contains(reason),
            "never produced: {reason}; saw {reasons:?}"
        );
    }
}

/// Every filter the alert-rule form (frontend alert-rule-list.component.ts) can put in
/// `dimensionFilterJson`: the text typed into the process-metric field as it is, the
/// `JSON.stringify({ cmdline })` of a `proc.x::pattern` key, the `JSON.stringify({ subject })` of
/// an SSL rule, and nothing at all for an empty field (the form sends `undefined`, never `""`).
#[test]
fn every_filter_the_alert_rule_form_can_send_is_judged_as_documented() {
    let id = Uuid::new_v4();
    // the placeholders of the field, typed as is
    for (typed, pairs) in [
        (r#"{"mount":"/"}"#, ("mount", "/")),
        (r#"{"iface":"eth0"}"#, ("iface", "eth0")),
        (r#"{"device":"sda"}"#, ("device", "sda")),
        (r#"{"core":"0"}"#, ("core", "0")),
        (r#"{"vhost":"example.com"}"#, ("vhost", "example.com")),
        (r#"{"exe":"/usr/sbin/mysqld"}"#, ("exe", "/usr/sbin/mysqld")),
        (
            r#"{"cmdline":"/usr/sbin/mysqld"}"#,
            ("cmdline", "/usr/sbin/mysqld"),
        ),
        // a value typed with blanks around it is a value with blanks: it is accepted and the
        // evaluator compares it as typed (so it selects only a label that has the same blanks)
        (
            r#"{"exe":" /usr/sbin/mysqld "}"#,
            ("exe", " /usr/sbin/mysqld "),
        ),
    ] {
        assert_eq!(validate_dimension_filter(typed), Ok(()), "{typed}");
        assert!(
            matches_dimension_filter(id, Some(typed), &labels(&[pairs])),
            "{typed}"
        );
    }
    assert!(!matches_dimension_filter(
        id,
        Some(r#"{"exe":" /usr/sbin/mysqld "}"#),
        &labels(&[("exe", "/usr/sbin/mysqld")])
    ));
    // a pattern after `::` and an SSL subject are wrapped by JSON.stringify, so they are always
    // well-formed JSON; what remains is the value rules
    let long_ok = "x".repeat(MAX_FILTER_VALUE_BYTES);
    let long_bad = "x".repeat(MAX_FILTER_VALUE_BYTES + 1);
    for field in ["cmdline", "subject"] {
        for ok in [
            "/usr/sbin/mysqld",
            "nginx: master process /usr/sbin/nginx",
            "C:\\Program Files\\app.exe",
            "a \"quoted\" arg",
            "/дані/ünï",
            "日本語 😀",
            "*.example.com",
            " leading",
            "trailing ",
            "a  b",
            long_ok.as_str(),
        ] {
            let text = serde_json::json!({ field: ok }).to_string();
            assert_eq!(validate_dimension_filter(&text), Ok(()), "{text}");
            assert!(
                matches_dimension_filter(id, Some(&text), &labels(&[(field, ok)])),
                "{text}"
            );
        }
        // rejected on purpose; the typed text of a user who pasted a tab or a line break
        for bad in [
            " ",
            "   ",
            "\t",
            "a\tb",
            "line one\nline two",
            "\u{7f}",
            "\u{85}",
            long_bad.as_str(),
        ] {
            let text = serde_json::json!({ field: bad }).to_string();
            assert!(validate_dimension_filter(&text).is_err(), "{text}");
        }
    }
    // JSON.stringify writes a lone surrogate as an escape that does not parse: the evaluator could
    // not read it (it used to select everything), the route now says so
    let lone = r#"{"cmdline":"\ud800"}"#;
    assert!(validate_dimension_filter(lone).is_err());
    assert!(!matches_dimension_filter(
        id,
        Some(lone),
        &labels(&[("cmdline", "x")])
    ));
    // free text typed into the process field that is not JSON
    for typed in [
        "exe=nginx",
        "/usr/sbin/mysqld",
        "nginx",
        "{'exe':'x'}",
        r#"{"exe":}"#,
        "{exe:nginx}",
    ] {
        assert!(validate_dimension_filter(typed).is_err(), "{typed}");
    }
}

/// PINNED (decided acceptable in QA): the once-per-rule memory never forgets a rule id, so a rule
/// that is fixed and then broken AGAIN under the same id is silent the second time. That needs a
/// write to the database that bypasses the routes (they reject a malformed filter), and a restart
/// of the evaluator logs it again.
#[test]
fn a_rule_fixed_after_it_was_logged_selects_again_and_a_later_break_is_not_logged_twice() {
    let log = capture_warnings();
    let id = Uuid::new_v4();
    let set = labels(&[("mount", "/data")]);
    assert!(!matches_dimension_filter(id, Some("mount=/data"), &set));
    assert_eq!(log.lines_about(id).len(), 1);
    assert!(matches_dimension_filter(
        id,
        Some(r#"{"mount":"/data"}"#),
        &set
    ));
    assert!(!matches_dimension_filter(id, Some("mount=/data"), &set));
    assert!(!matches_dimension_filter(id, Some("mount=/data"), &set));
    assert_eq!(log.lines_about(id).len(), 1, "{}", log.text());
}

/// Group and SSL rules go through the same filter: a group never fires while one of its rules has a
/// malformed filter, an SSL rule with one selects no certificate, both are named once in the log
/// (rule id only, no filter text, no subject) and both fire as soon as the filter is valid.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_rule_and_an_ssl_rule_with_a_malformed_filter_fire_nothing_until_fixed() {
    let log = capture_warnings();
    let w = world().await;
    // see the first test of the filter logs: the owner has channels, so that the only lines
    // about a rule are the filter's (VEZHA-132 warns about an incident with no channel)
    w.channels().await;
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'cpu and disk', 300)",
            &[&group, &w.id("owner_user_id"), &w.id("cluster_id")],
        )
        .await
        .unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(group))
        .await;
    let mut disk = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, Some(group))
        .await;
    disk.dimension_filter_json = Some("mount=/data".to_string());
    let mut ssl = w
        .rule("ssl.days_left", "Below", Some(30), None, 300, None)
        .await;
    ssl.dimension_filter_json = Some("subject:secret.example.com".to_string());
    let windows = ClusterWindows::new();
    fn run(w: &World, seq: u64) -> TelemetryAccepted {
        w.telemetry(
            "server_id",
            seq,
            &[
                ("cpu.total", &[], 99.0),
                ("disk.used_pct", &[("mount", "/")], 99.0),
                ("disk.used_pct", &[("mount", "/data")], 99.0),
                ("disk.used_pct", &[("mount", "/var")], 99.0),
                ("ssl.days_left", &[("subject", "secret.example.com")], 5.0),
                ("ssl.days_left", &[("subject", "other.example.com")], 5.0),
            ],
        )
    }

    // the group has a rule that selects nothing, the SSL rule too: no incident however long
    let rules = [cpu.clone(), disk.clone(), ssl.clone()];
    for seq in 1..=6u64 {
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &run(&w, seq),
            &rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    let lines = [log.lines_about(disk.id), log.lines_about(ssl.id)];
    assert_eq!((lines[0].len(), lines[1].len()), (1, 1), "{lines:?}");
    let text = lines.concat().join("\n");
    assert!(
        !text.contains("secret.example.com") && !text.contains("/data"),
        "{text}"
    );

    // the group's rule is fixed: the group fires (its other rule was breaching all along)
    disk.dimension_filter_json = Some(r#"{"mount":"/data"}"#.to_string());
    let rules = [cpu.clone(), disk.clone(), ssl.clone()];
    for seq in 7..=9u64 {
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &run(&w, seq),
            &rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE title LIKE 'Alert group%'")
            .await,
        1
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "the SSL rule is still broken"
    );

    // the SSL rule is fixed (the group incident is moved out of the cooldown): it fires
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '1 day', last_notified_at = NOW() - interval '1 day'",
            &[],
        )
        .await
        .unwrap();
    ssl.dimension_filter_json = Some(r#"{"subject":"secret.example.com"}"#.to_string());
    let rules = [ssl.clone()];
    for seq in 10..=12u64 {
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.bus,
            &run(&w, seq),
            &rules,
        )
        .await
        .unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
    assert_eq!(
        log.lines_about(disk.id).len() + log.lines_about(ssl.id).len(),
        2,
        "no new line once fixed"
    );
}

// VEZHA-36 O1b: the golden of the incident publish before it moved onto the EventBus port
mod o1b_golden;
// VEZHA-132 developer tests
mod dev132;
// VEZHA-132 independent QA
mod qa132;
// VEZHA-81 batch 3: notifications of a deleted owner's cluster
mod qa_vezha81;
mod vezha81_notify;
// VEZHA-110 independent QA
mod qa110;
mod qa110_real_run;
// VEZHA-110 tech lead review
mod tl110;
// VEZHA-112: the worst breach of a rule's label sets decides the incident
mod worst112;
// VEZHA-112 QA: edges of the fold, several evaluations, group and auto-resolve
mod qa112;
// VEZHA-133: auto-resolve closes an incident only when the condition is positively clear
mod dev133;
// VEZHA-133 independent QA: filters, legacy incidents, comparators, servers, notices
mod qa133;
// VEZHA-133 QA: the standard lifecycle's traces (runs unchanged on the tip before the fix)
mod qa133_lifecycle;
// VEZHA-115: sequence 0 restarts the window; a restart is indeterminate
mod dev115;
// VEZHA-114: the rule cache (bounded per-cluster map, invalidation by the writers)
mod dev114;
// VEZHA-114 QA: the cross-process invalidation (NATS announcement, evaluator-side watcher)
mod qa114;
// VEZHA-116: the host of the incident link is configured
mod dev116;

// VEZHA-113: one effective cooldown for firing and auto-resolve, one orphan lifetime
mod dev113;

// VEZHA-113 QA: the edges of the window and the proof that valid traffic is untouched
mod qa113;

// VEZHA-111: a group incident is written, published, named and resolved like a rule incident
mod dev111;

// VEZHA-111: the parts of it and the guards against a second copy of the rule path
mod dev111_parts;

// VEZHA-111 QA: the rules that leave the group, the group cooldown edited mid-incident, hostile
// and unreadable metadata, flapping, hostile names
mod qa111;

// VEZHA-111 TL: one incident with metadata that is not JSON does not stop the auto-resolve of
// the others (the guarded JSONB cast of the resolve query)
mod tl111;

// VEZHA-21: the in-memory window: the decisions are the same from either window; the horizon
// follows the rules
mod vezha21;

// VEZHA-21 independent QA: the real run, telemetry -> incident -> restart of the evaluator
mod qa421_pipeline;

// VEZHA-33 wave B, T-ALERT: the evaluator on the pooled database (transactions, no connection
// across a publish, cancel safety)
mod t_alert;

// VEZHA-33 T-ALERT QA: cancel sweeps, replica races, the differential transcript
mod qa_diff_transcript;
mod qa_t_alert;

// VEZHA-33 T-ALERT TL review: the evaluator's transaction against the delete of its cluster
mod tl_t_alert;

// VEZHA-34 D3a independent QA: the moved alerting rules from the backend side (the breach distance, the lock name text,
// the golden values of the dimension hash)
mod qa_d3a;

// VEZHA-34 D3a2 characterization (written against the code BEFORE the move): the evaluator of one message through
// `judge_message` and the log line of a malformed dimension filter, the reasons of `validate_dimension_filter`
mod d3a2;

// VEZHA-34 D3a2 independent QA: the logger under concurrent calls and the call site of the seam, the exact JSON text of the
// incident metadata that stayed in the evaluator
mod qa_d3a2;

// VEZHA-208 E-INC: one open incident per alert condition, re-notification, the offline agent
mod einc;

// VEZHA-208 E-INC QA: the attacks on the one-open rule, the severity and the offline pass
mod einc2;
mod einc3;
mod einc4;
mod einc5;
mod einc6;
mod einc8;
mod qa_einc;
mod qa_einc2;
mod qa_einc3;
mod qa_einc4;
mod qa_einc5;
mod qa_einc6;
mod qa_einc8;
mod qa_einc_survivors;
mod qa_einc_wiring;

mod audit3;
mod qa_audit3;
mod qa_audit4;
