//! The judgement of one telemetry message and the readers of an incident's stored metadata (VEZHA-34 D3a2): tests of
//! `alerting_judge` that need no database and no log. The first two tests are the characterization written against the
//! evaluator BEFORE the move (`vezha-backend/src/alert_eval/tests/d3a2.rs`, commit `7e3ce9f6`; every expected value a literal
//! of the old behaviour); the third pins the logging seam the move added (`on_malformed_filter`); the fourth and fifth are the
//! legacy shapes of `metadata_json` that OLDER replicas wrote (`qa110`, `tl111`, `qa133` of the backend exercise them against
//! the database; these run without one).

use crate::alerting::{CooldownKey, EvaluatorRule, Severity};
use crate::alerting_filter::compute_dim_hash;
use crate::alerting_judge::*;
use std::cell::RefCell;
use std::collections::HashMap;
use uuid::Uuid;

const ROOT: &str = "ad5c8b8f9b354048"; // mount=/
const DATA: &str = "b5818d62dc9caa16"; // mount=/data

fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn rule_on(n: u128, metric: &str, filter: Option<&str>) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::from_u128(0xD3A2_0000_0000_0000_0000_0000_0000_0000 + n),
        user_id: Uuid::from_u128(1),
        cluster_id: Uuid::from_u128(2),
        metric_key: metric.to_string(),
        dimension_filter_json: filter.map(str::to_string),
        comparator: "Above".to_string(),
        warn_enabled: true,
        warn_threshold: 80,
        crit_enabled: true,
        crit_threshold: 95,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

fn point(metric: &str, pairs: &[(&str, &str)], value: f64) -> MetricPoint {
    MetricPoint {
        metric_key: metric.to_string(),
        labels: labels(pairs),
        value,
    }
}

#[test]
fn d3a2_one_message_decides_breaches_and_verdicts_by_rule_metric_filter_and_window() {
    let a = rule_on(1, "cpu.total", None);
    let b = rule_on(2, "cpu.total", Some(r#"{"mount":"/data"}"#));
    let c = rule_on(3, "mem.used_pct", None);
    let rules = [a.clone(), b.clone(), c.clone()];
    let metrics = vec![
        point("cpu.total", &[], 99.0),
        point("cpu.total", &[("mount", "/")], 85.0),
        point("cpu.total", &[("mount", "/data")], 10.0),
        point("disk.free", &[], 1.0),
    ];
    let mut asked: Vec<(String, String, f64)> = Vec::new();
    let (triggers, verdicts) = judge_message(
        &rules,
        &metrics,
        |metric, dim_hash| {
            asked.push((
                metric.metric_key.clone(),
                dim_hash.to_string(),
                metric.value,
            ));
            Some(metric.value)
        },
        |_| panic!("no filter of this message is malformed"),
    );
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
    // a group is clear when ONE of its rules is positively clear; none evaluated is no verdict
    assert!(verdicts.group_is_clear(&[a.id, b.id]));
    assert!(!verdicts.group_is_clear(&[a.id, c.id]));
    assert!(!verdicts.group_is_clear(&[]));
}

#[test]
fn d3a2_a_series_the_window_does_not_report_is_indeterminate_and_a_matching_metric_key_is_exact() {
    let a = rule_on(11, "cpu.total", None);
    let other_case = rule_on(12, "CPU.total", None);
    let metrics = vec![
        point("cpu.total", &[("mount", "/")], 99.0),
        point("cpu.total", &[("mount", "/data")], 99.0),
    ];
    let never = |_: Uuid| panic!("no filter here is malformed");
    // the window of "/" is still warming up (None): no verdict and no trigger for it; "/data" reports
    let (triggers, verdicts) = judge_message(
        &[a.clone(), other_case.clone()],
        &metrics,
        |_, dim_hash| if dim_hash == ROOT { None } else { Some(99.0) },
        never,
    );
    assert_eq!(triggers[&a.id].dim_hash, DATA);
    assert!(!verdicts.dimension_is_clear(a.id, ROOT));
    assert!(!verdicts.may_resolve(Some(a.id), Some(&format!(r#"{{"dim_hash":"{ROOT}"}}"#))));
    // a metric key is compared byte for byte: a rule on "CPU.total" sees nothing of this message
    assert!(!triggers.contains_key(&other_case.id));
    assert!(!verdicts.rule_is_clear(other_case.id));
    // nothing reports: nothing is decided
    let (triggers, verdicts) =
        judge_message(std::slice::from_ref(&a), &metrics, |_, _| None, never);
    assert!(triggers.is_empty());
    assert!(!verdicts.rule_is_clear(a.id));
    // an empty message and an empty rule list
    let (triggers, verdicts) =
        judge_message(std::slice::from_ref(&a), &[], |_, _| Some(0.0), never);
    assert!(triggers.is_empty() && !verdicts.rule_is_clear(a.id));
    let (triggers, _) = judge_message(
        &[],
        &metrics,
        |_, _| panic!("no rule names any metric"),
        never,
    );
    assert!(triggers.is_empty());
}

#[test]
fn d3a2_the_logging_seam_is_called_for_each_evaluation_of_a_filter_that_does_not_parse_and_for_nothing_else()
 {
    let bad = rule_on(21, "cpu.total", Some("{broken filter-text-secret"));
    let also_bad = rule_on(22, "cpu.total", Some("[]"));
    let good = rule_on(23, "cpu.total", Some(r#"{"mount":"/"}"#));
    let plain = rule_on(24, "cpu.total", None);
    let third_bad = rule_on(25, "cpu.total", Some("not json"));
    let other_metric = rule_on(26, "mem.used_pct", Some("not json"));
    let rules = [
        bad.clone(),
        also_bad.clone(),
        good.clone(),
        plain.clone(),
        third_bad.clone(),
        other_metric.clone(),
    ];
    let metrics = vec![
        point("cpu.total", &[("mount", "label-value-secret")], 99.0),
        point("cpu.total", &[("mount", "/")], 99.0),
    ];
    let called = RefCell::new(Vec::new());
    let on_malformed = |id: Uuid| called.borrow_mut().push(id);

    // 1. the window reports nothing: the filter is never looked at
    let (triggers, verdicts) = judge_message(&rules, &metrics, |_, _| None, on_malformed);
    assert!(triggers.is_empty() && !verdicts.rule_is_clear(bad.id));
    assert!(called.borrow().is_empty());

    // 2. a reported message: each malformed rule is reported once per label set it is evaluated against (the evaluator's logger
    //    remembers the id and logs it once per process; the domain reports every evaluation), in rule order within a label
    //    set and label sets in message order; the malformed rules fire nothing and decide nothing; the valid ones are judged
    let (triggers, verdicts) = judge_message(&rules, &metrics, |m, _| Some(m.value), on_malformed);
    assert_eq!(triggers.len(), 2);
    assert!(triggers.contains_key(&good.id) && triggers.contains_key(&plain.id));
    assert_eq!(triggers[&good.id].dim_hash, ROOT);
    assert!(!triggers.contains_key(&bad.id) && !triggers.contains_key(&also_bad.id));
    assert!(!verdicts.rule_is_clear(bad.id) && !verdicts.rule_is_clear(also_bad.id));
    let expected: Vec<Uuid> = [&bad, &also_bad, &third_bad]
        .iter()
        .map(|r| r.id)
        .chain([&bad, &also_bad, &third_bad].iter().map(|r| r.id))
        .collect();
    assert_eq!(*called.borrow(), expected);

    // 3. only the label sets a window reports on reach the filter
    called.borrow_mut().clear();
    judge_message(
        &rules,
        &metrics,
        |m, _| {
            if m.value > 98.0 && m.labels.contains_key("mount") && m.labels["mount"] == "/" {
                Some(1.0)
            } else {
                None
            }
        },
        on_malformed,
    );
    assert_eq!(
        *called.borrow(),
        vec![bad.id, also_bad.id, third_bad.id],
        "one label set was reported on"
    );
}

#[test]
fn d3a2_what_older_replicas_stored_is_still_read_the_same_way() {
    let rule = Uuid::from_u128(0xABCD);
    let other = Uuid::from_u128(8);
    let group = Uuid::from_u128(9);
    let key = |dim: &'static str| CooldownKey::Rule {
        rule_id: rule,
        dim_hash: dim,
    };
    let stored_rule = |dim: Option<&str>| match dim {
        Some(d) => format!(
            r#"{{"rule_id":"{rule}","metric_key":"m","avg_value":1.5,"threshold":80,"dim_hash":"{d}"}}"#
        ),
        None => {
            format!(r#"{{"rule_id":"{rule}","metric_key":"m","avg_value":1.5,"threshold":80}}"#)
        }
    };
    // a rule incident holds the cooldown for its rule and its dimension; one from before VEZHA-110 has no dimension and holds
    // it for every dimension of the rule; another rule's incident, no metadata and metadata that is not JSON hold nothing
    assert!(incident_holds_cooldown(
        Some(&stored_rule(Some("d1"))),
        &key("d1")
    ));
    assert!(!incident_holds_cooldown(
        Some(&stored_rule(Some("d1"))),
        &key("d2")
    ));
    assert!(incident_holds_cooldown(
        Some(&stored_rule(None)),
        &key("d1")
    ));
    assert!(incident_holds_cooldown(
        Some(&stored_rule(None)),
        &key("anything")
    ));
    assert!(!incident_holds_cooldown(
        Some(&format!(r#"{{"rule_id":"{other}","dim_hash":"d1"}}"#)),
        &key("d1")
    ));
    assert!(!incident_holds_cooldown(None, &key("d1")));
    assert!(!incident_holds_cooldown(Some("not json"), &key("d1")));
    assert!(!incident_holds_cooldown(
        Some(r#"{"rule_id":5}"#),
        &key("d1")
    ));
    // the text form of the id is the canonical lower-case hyphenated one: another spelling is another id
    assert!(!incident_holds_cooldown(
        Some(&format!(
            r#"{{"rule_id":"{}","dim_hash":"d1"}}"#,
            rule.to_string().to_uppercase()
        )),
        &key("d1")
    ));
    // a group incident holds it for its group only
    let group_key = CooldownKey::Group { group_id: group };
    assert!(incident_holds_cooldown(
        Some(&format!(r#"{{"group_id":"{group}"}}"#)),
        &group_key
    ));
    assert!(!incident_holds_cooldown(
        Some(&format!(r#"{{"group_id":"{other}"}}"#)),
        &group_key
    ));
    assert!(!incident_holds_cooldown(
        Some(&stored_rule(Some("d1"))),
        &group_key
    ));
}

#[test]
fn d3a2_a_group_incident_is_read_back_from_what_it_stores_and_nothing_else_is_one() {
    let (group, a, b) = (
        Uuid::from_u128(0x10),
        Uuid::from_u128(0x11),
        Uuid::from_u128(0x12),
    );
    let stored = format!(
        r#"{{"group_id":"{group}","rule_ids":["{a}","{b}"],"metric_keys":["cpu.total","mem.used_pct"]}}"#
    );
    assert_eq!(
        GroupIncidentRef::parse(Some(&stored)),
        Some(GroupIncidentRef {
            group_id: group,
            rule_ids: vec![a, b],
            metric_keys: vec!["cpu.total".to_string(), "mem.used_pct".to_string()],
        })
    );
    // the metric keys are optional, and only the strings of them count
    let no_keys = format!(r#"{{"group_id":"{group}","rule_ids":["{a}"]}}"#);
    assert_eq!(
        GroupIncidentRef::parse(Some(&no_keys)).map(|g| g.metric_keys),
        Some(vec![])
    );
    let mixed =
        format!(r#"{{"group_id":"{group}","rule_ids":["{a}"],"metric_keys":["m",5,null,"n"]}}"#);
    assert_eq!(
        GroupIncidentRef::parse(Some(&mixed)).map(|g| g.metric_keys),
        Some(vec!["m".to_string(), "n".to_string()])
    );
    // not a VEZHA-111 group incident: no metadata, not JSON, a rule incident (it has a rule_id, whatever else it carries), the
    // group id alone (stored before VEZHA-111: it keeps the orphan grace), no rule ids, an id that is not a UUID
    let none = [
        None,
        Some("not json".to_string()),
        Some("{}".to_string()),
        Some(format!(
            r#"{{"group_id":"{group}","rule_id":"{a}","rule_ids":["{a}"]}}"#
        )),
        Some(format!(r#"{{"group_id":"{group}"}}"#)),
        Some(format!(r#"{{"group_id":"{group}","rule_ids":[]}}"#)),
        Some(format!(r#"{{"group_id":"{group}","rule_ids":"{a}"}}"#)),
        Some(format!(
            r#"{{"group_id":"{group}","rule_ids":["{a}","x"]}}"#
        )),
        Some(format!(r#"{{"group_id":"x","rule_ids":["{a}"]}}"#)),
        Some(format!(r#"{{"group_id":5,"rule_ids":["{a}"]}}"#)),
    ];
    for text in &none {
        assert_eq!(GroupIncidentRef::parse(text.as_deref()), None, "{text:?}");
    }
}

#[test]
fn d3a2_the_hash_the_judge_hands_to_the_window_is_the_stored_one() {
    // the dimension hash of a message's label set is what `average` is asked with, and what the verdicts and the triggers carry
    let mut seen = Vec::new();
    let rule = rule_on(31, "cpu.total", None);
    let (triggers, _) = judge_message(
        std::slice::from_ref(&rule),
        &[point("cpu.total", &[("b", "2"), ("a", "1")], 99.0)],
        |_, hash| {
            seen.push(hash.to_string());
            Some(99.0)
        },
        |_| {},
    );
    assert_eq!(seen, vec!["06beefe2b477ff1d".to_string()]);
    assert_eq!(
        triggers[&rule.id].dim_hash,
        compute_dim_hash(&labels(&[("a", "1"), ("b", "2")]))
    );
}

/// VEZHA-34 D5 (the D3a2 QA note Q5): `Verdicts::record` is the one writer, so the maps are private to the crate and the
/// accessors are what other crates read. A visibility change is invisible to every behaviour test, so the declaration is pinned.
#[test]
fn the_verdict_maps_are_private_to_the_crate_and_read_through_accessors() {
    let text = include_str!("alerting_judge.rs");
    for pinned in [
        "    pub(crate) rules: HashMap<Uuid, RuleVerdict>,",
        "    pub(crate) breaching: HashSet<String>,",
        "    pub(crate) clear: HashSet<String>,",
        "    pub fn rules(&self) -> &HashMap<Uuid, RuleVerdict> {",
        "    pub fn breaching(&self) -> &HashSet<String> {",
        "    pub fn clear(&self) -> &HashSet<String> {",
    ] {
        assert!(text.contains(pinned), "the declaration changed: {pinned}");
    }
    for public in ["    pub rules:", "    pub breaching:", "    pub clear:"] {
        assert!(
            !text.contains(public),
            "a verdict map is public again: {public}"
        );
    }
    // and the accessors read what `record` wrote
    let mut v = Verdicts::default();
    let id = Uuid::from_u128(7);
    v.record(id, "a", true);
    v.record(id, "b", false);
    let rule = &v.rules()[&id];
    assert_eq!(rule.breaching().iter().collect::<Vec<_>>(), vec!["a"]);
    assert_eq!(rule.clear().iter().collect::<Vec<_>>(), vec!["b"]);
    assert_eq!(v.rules().len(), 1);
}
