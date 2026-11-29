//! VEZHA-34 D3a: table-driven characterization of the pure alerting rules, written against the functions
//! WHERE THEY LIVED before the move (`alert_eval.rs`) and run unchanged against `vezha_domain::alerting`
//! after it. Every expected value is a literal copied from the behaviour of the old code (and from the
//! existing tests of VEZHA-47, 107, 110, 112 and 113), never computed by the function under test.
//!
//! The only line that differs between the two homes is the `use` header (the old functions are private
//! items of `alert_eval`, the new ones are public items of the domain crate). No database, no clock, no
//! randomness: every id is a fixed number.

use crate::alerting::*;
use std::collections::HashMap;
use uuid::Uuid;

/// An evaluator rule with the given comparator and thresholds (`(enabled, threshold)` per level).
fn rule(comparator: &str, warn: (bool, i32), crit: (bool, i32)) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::from_u128(0xa1),
        user_id: Uuid::from_u128(0xa2),
        cluster_id: Uuid::from_u128(0xa3),
        metric_key: "cpu.total".to_string(),
        dimension_filter_json: None,
        comparator: comparator.to_string(),
        warn_enabled: warn.0,
        warn_threshold: warn.1,
        crit_enabled: crit.0,
        crit_threshold: crit.1,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

const W: Option<Severity> = Some(Severity::Warn);
const C: Option<Severity> = Some(Severity::Crit);

#[test]
fn d3a_the_threshold_decision_table() {
    // (comparator, warn, crit, average, answer)
    type Row = (
        &'static str,
        (bool, i32),
        (bool, i32),
        f64,
        Option<Severity>,
    );
    #[rustfmt::skip]
    let table: Vec<Row> = vec![
        // Above, 80 / 95, both on: at or above a threshold, the worse level first
        ("Above", (true, 80), (true, 95), 79.999, None),
        ("Above", (true, 80), (true, 95), 80.0, W),
        ("Above", (true, 80), (true, 95), 94.999, W),
        ("Above", (true, 80), (true, 95), 95.0, C),
        ("Above", (true, 80), (true, 95), 1.0e12, C),
        ("Above", (true, 80), (true, 95), -1.0e9, None),
        ("Above", (true, 80), (true, 95), f64::NAN, None),
        ("Above", (true, 80), (true, 95), f64::INFINITY, C),
        ("Above", (true, 80), (true, 95), f64::NEG_INFINITY, None),
        ("above", (true, 80), (true, 95), 80.0, W),
        ("above", (true, 80), (true, 95), 95.0, C),
        // Below, 20 / 10, both on: at or below a threshold
        ("Below", (true, 20), (true, 10), 20.001, None),
        ("Below", (true, 20), (true, 10), 20.0, W),
        ("Below", (true, 20), (true, 10), 10.001, W),
        ("Below", (true, 20), (true, 10), 10.0, C),
        ("Below", (true, 20), (true, 10), -1.0e9, C),
        ("Below", (true, 20), (true, 10), f64::NAN, None),
        ("Below", (true, 20), (true, 10), f64::INFINITY, None),
        ("Below", (true, 20), (true, 10), f64::NEG_INFINITY, C),
        ("below", (true, 20), (true, 10), 20.0, W),
        ("below", (true, 20), (true, 10), 10.0, C),
        // a level that is off never answers, whatever its stored threshold says
        ("Above", (true, 80), (false, 95), 99.0, W),
        ("Above", (true, 80), (false, 95), 79.0, None),
        ("Above", (false, 80), (true, 95), 90.0, None),
        ("Above", (false, 80), (true, 95), 96.0, C),
        ("Above", (false, 80), (false, 95), 1.0e9, None),
        ("Below", (true, 20), (false, 10), 5.0, W),
        ("Below", (false, 20), (true, 10), 15.0, None),
        ("Below", (false, 20), (true, 10), 5.0, C),
        ("Below", (false, 20), (false, 10), -1.0e9, None),
        // stored in the wrong order (warn past crit): the critical level is still asked first
        ("Above", (true, 95), (true, 80), 85.0, C),
        ("Above", (true, 95), (true, 80), 79.0, None),
        ("Below", (true, 10), (true, 20), 15.0, C),
        ("Below", (true, 10), (true, 20), 21.0, None),
        // negative thresholds and the ends of the integer range (the compare is in f64)
        ("Above", (true, -5), (false, 0), -5.0, W),
        ("Above", (true, -5), (false, 0), -5.000_1, None),
        ("Below", (true, -5), (false, 0), -5.0, W),
        ("Below", (true, -5), (false, 0), -4.999_9, None),
        ("Above", (true, i32::MAX), (false, 0), 2_147_483_647.0, W),
        ("Above", (true, i32::MAX), (false, 0), 2_147_483_646.9, None),
        ("Below", (true, i32::MIN), (false, 0), -2_147_483_648.0, W),
        ("Below", (true, i32::MIN), (false, 0), -2_147_483_647.9, None),
        // a comparator the evaluator does not know answers nothing (exact, case sensitive spellings)
        ("", (true, 1), (true, 1), 1.0e9, None),
        ("ABOVE", (true, 1), (true, 1), 1.0e9, None),
        ("BELOW", (true, 1), (true, 1), -1.0e9, None),
        (">", (true, 1), (true, 1), 1.0e9, None),
        (">=", (true, 1), (true, 1), 1.0e9, None),
        (" Above", (true, 1), (true, 1), 1.0e9, None),
        ("Above ", (true, 1), (true, 1), 1.0e9, None),
        ("above\n", (true, 1), (true, 1), 1.0e9, None),
        ("Equal", (true, 1), (true, 1), 1.0, None),
    ];
    for (comparator, warn, crit, avg, expected) in table {
        assert_eq!(
            evaluate_threshold(&rule(comparator, warn, crit), avg),
            expected,
            "{comparator:?} warn {warn:?} crit {crit:?} avg {avg}"
        );
    }
}

#[test]
fn d3a_the_comparator_spellings_are_exact() {
    let table: Vec<(&str, Option<Comparator>)> = vec![
        ("Above", Some(Comparator::Above)),
        ("above", Some(Comparator::Above)),
        ("Below", Some(Comparator::Below)),
        ("below", Some(Comparator::Below)),
        ("", None),
        ("ABOVE", None),
        ("aBove", None),
        ("BELOW", None),
        ("bElow", None),
        (" Above", None),
        ("Above ", None),
        ("above\n", None),
        ("Below\u{0}", None),
        (">", None),
        ("<", None),
        ("Equal", None),
    ];
    for (text, expected) in table {
        assert_eq!(Comparator::parse(text), expected, "{text:?}");
    }
    assert_eq!(ABOVE_SPELLINGS, ["Above", "above"]);
    assert_eq!(BELOW_SPELLINGS, ["Below", "below"]);
    assert_eq!(Comparator::spellings(), "Above, above, Below, below");
}

#[test]
fn d3a_the_severity_text_rank_and_breach_distance() {
    assert_eq!(Severity::Warn.to_string(), "Warning");
    assert_eq!(Severity::Crit.to_string(), "Critical");
    assert_eq!(Severity::Warn.rank(), 0);
    assert_eq!(Severity::Crit.rank(), 1);
    // the distance is measured from the threshold of the level that was reached, on either side
    let r = rule("Above", (true, 80), (true, 95));
    let trigger = |severity, avg_value| RuleTrigger {
        rule: r.clone(),
        severity,
        avg_value,
        dim_hash: "d".to_string(),
    };
    let table: Vec<(Severity, f64, f64)> = vec![
        (Severity::Warn, 80.0, 0.0),
        (Severity::Warn, 85.5, 5.5),
        (Severity::Warn, 75.0, 5.0),
        (Severity::Crit, 95.0, 0.0),
        (Severity::Crit, 99.0, 4.0),
        (Severity::Crit, 85.0, 10.0),
        (Severity::Crit, -5.0, 100.0),
    ];
    for (severity, avg, distance) in table {
        assert_eq!(
            trigger(severity, avg).breach_distance(),
            distance,
            "{severity:?} @ {avg}"
        );
    }
}

#[test]
fn d3a_the_worst_breach_order_table() {
    // rule: Above 80 / 95. (candidate, held, the candidate is strictly worse)
    let r = rule("Above", (true, 80), (true, 95));
    let t = |severity, avg_value, dim: &str| RuleTrigger {
        rule: r.clone(),
        severity,
        avg_value,
        dim_hash: dim.to_string(),
    };
    let w = Severity::Warn;
    let c = Severity::Crit;
    let table: Vec<(RuleTrigger, RuleTrigger, bool)> = vec![
        // 1. the higher severity, however small its distance and large the other's
        (t(c, 96.0, "b"), t(w, 1000.0, "a"), true),
        (t(w, 1000.0, "a"), t(c, 96.0, "b"), false),
        // 2. at equal severity the larger distance past the threshold of the level
        (t(w, 85.0, "b"), t(w, 82.0, "a"), true),
        (t(w, 82.0, "a"), t(w, 85.0, "b"), false),
        (t(c, 99.0, "b"), t(c, 96.0, "a"), true),
        (t(c, 96.0, "a"), t(c, 99.0, "b"), false),
        // 3. at equal severity and distance the smaller dimension hash
        (t(w, 85.0, "a"), t(w, 85.0, "b"), true),
        (t(w, 85.0, "b"), t(w, 85.0, "a"), false),
        (t(w, 75.0, "a"), t(w, 85.0, "b"), true),
        (t(w, 85.0, "b"), t(w, 75.0, "a"), false),
        // equal in all three: neither is worse
        (t(w, 85.0, "a"), t(w, 85.0, "a"), false),
        (t(c, 99.0, "z"), t(c, 99.0, "z"), false),
    ];
    for (candidate, held, worse) in &table {
        assert_eq!(
            is_worse_breach(candidate, held),
            *worse,
            "{:?} {} {} against {:?} {} {}",
            candidate.severity,
            candidate.avg_value,
            candidate.dim_hash,
            held.severity,
            held.avg_value,
            held.dim_hash
        );
    }

    // the fold keeps the worst per rule, whatever the order, and the first of two equals
    let kept = |triggers: &HashMap<Uuid, RuleTrigger>, id: Uuid| {
        triggers
            .get(&id)
            .map(|k| (k.severity, k.avg_value, k.dim_hash.clone()))
    };
    let mut triggers: HashMap<Uuid, RuleTrigger> = HashMap::new();
    let first = t(w, 85.0, "b");
    keep_worst_breach(&mut triggers, first);
    assert_eq!(kept(&triggers, r.id), Some((w, 85.0, "b".to_string())));
    keep_worst_breach(&mut triggers, t(w, 82.0, "a"));
    assert_eq!(kept(&triggers, r.id), Some((w, 85.0, "b".to_string())));
    keep_worst_breach(&mut triggers, t(w, 85.0, "a"));
    assert_eq!(kept(&triggers, r.id), Some((w, 85.0, "a".to_string())));
    keep_worst_breach(&mut triggers, t(c, 95.0, "z"));
    assert_eq!(kept(&triggers, r.id), Some((c, 95.0, "z".to_string())));
    keep_worst_breach(&mut triggers, t(w, 1000.0, "a"));
    assert_eq!(kept(&triggers, r.id), Some((c, 95.0, "z".to_string())));
    // another rule has its own slot
    let mut other = t(w, 81.0, "x");
    other.rule.id = Uuid::from_u128(0xb1);
    keep_worst_breach(&mut triggers, other);
    assert_eq!(triggers.len(), 2);
    assert_eq!(
        kept(&triggers, Uuid::from_u128(0xb1)),
        Some((w, 81.0, "x".to_string()))
    );
    assert_eq!(kept(&triggers, r.id), Some((c, 95.0, "z".to_string())));
}

#[test]
fn d3a_the_cooldown_and_resolve_window_tables() {
    assert_eq!(MIN_COOLDOWN_SECS, 60);
    assert_eq!(ORPHAN_GRACE_SECS, 300);
    // THE effective cooldown: what is configured, at least a minute
    let effective: Vec<(i32, i32)> = vec![
        (i32::MIN, 60),
        (-1, 60),
        (0, 60),
        (1, 60),
        (59, 60),
        (60, 60),
        (61, 61),
        (300, 300),
        (86_400, 86_400),
        (i32::MAX, i32::MAX),
    ];
    for (configured, expected) in effective {
        assert_eq!(
            effective_cooldown_secs(configured),
            expected,
            "{configured}"
        );
    }
    // the resolve window: the effective cooldown of the rule, the orphan grace without one
    let window: Vec<(Option<i32>, i32)> = vec![
        (None, 300),
        (Some(i32::MIN), 60),
        (Some(0), 60),
        (Some(10), 60),
        (Some(60), 60),
        (Some(61), 61),
        (Some(600), 600),
        (Some(i32::MAX), i32::MAX),
    ];
    for (cooldown, expected) in window {
        assert_eq!(resolve_window_secs(cooldown), expected, "{cooldown:?}");
    }
    // past the window: strictly, by the age the database clock reports
    let past: Vec<(Option<i32>, f64, bool)> = vec![
        (Some(300), 0.0, false),
        (Some(300), 299.999, false),
        (Some(300), 300.0, false),
        (Some(300), 300.001, true),
        (Some(10), 60.0, false),
        (Some(10), 60.001, true),
        (Some(i32::MIN), 60.0, false),
        (Some(i32::MIN), 60.001, true),
        (Some(600), 600.0, false),
        (Some(600), 600.5, true),
        (Some(i32::MAX), 2_147_483_647.0, false),
        (Some(i32::MAX), 2_147_483_647.5, true),
        (None, 299.999, false),
        (None, 300.0, false),
        (None, 300.001, true),
        // an age that cannot be trusted never closes anything
        (Some(300), f64::NAN, false),
        (None, f64::NAN, false),
        (Some(300), -1.0, false),
        (None, -1.0e9, false),
        (Some(300), f64::NEG_INFINITY, false),
        (Some(300), f64::INFINITY, true),
    ];
    for (cooldown, age, expected) in past {
        assert_eq!(
            is_past_resolve_window(age, cooldown),
            expected,
            "{cooldown:?} @ {age}"
        );
    }
}

#[test]
fn d3a_the_cooldown_lock_name_text_and_its_separation() {
    let cluster = Uuid::from_u128(0xc);
    let server = Uuid::from_u128(0xa5);
    let rule_id = Uuid::from_u128(0xa1);
    let group_id = Uuid::from_u128(0x6);
    let rule_key = |dim_hash| CooldownKey::Rule { rule_id, dim_hash };
    let group_key = CooldownKey::Group { group_id };
    // the exact text: a replica on another build must name the same lock (the key is hashed in SQL)
    assert_eq!(
        cooldown_lock_name(cluster, server, &rule_key("abc123")),
        "vezha:alert-cooldown:00000000-0000-0000-0000-00000000000c:00000000-0000-0000-0000-0000000000a5:rule:00000000-0000-0000-0000-0000000000a1:abc123"
    );
    assert_eq!(
        cooldown_lock_name(cluster, server, &rule_key("default")),
        "vezha:alert-cooldown:00000000-0000-0000-0000-00000000000c:00000000-0000-0000-0000-0000000000a5:rule:00000000-0000-0000-0000-0000000000a1:default"
    );
    assert_eq!(
        cooldown_lock_name(cluster, server, &group_key),
        "vezha:alert-cooldown:00000000-0000-0000-0000-00000000000c:00000000-0000-0000-0000-0000000000a5:group:00000000-0000-0000-0000-000000000006"
    );
    // the same key gives the same name; every part of the key and of the place changes it
    let base = cooldown_lock_name(cluster, server, &rule_key("abc123"));
    assert_eq!(
        base,
        cooldown_lock_name(cluster, server, &rule_key("abc123"))
    );
    let others = [
        cooldown_lock_name(Uuid::from_u128(0xd), server, &rule_key("abc123")),
        cooldown_lock_name(cluster, Uuid::from_u128(0xa6), &rule_key("abc123")),
        cooldown_lock_name(cluster, server, &rule_key("abc124")),
        cooldown_lock_name(cluster, server, &rule_key("ABC123")),
        cooldown_lock_name(
            cluster,
            server,
            &CooldownKey::Rule {
                rule_id: Uuid::from_u128(0xa2),
                dim_hash: "abc123",
            },
        ),
        cooldown_lock_name(cluster, server, &group_key),
    ];
    for other in &others {
        assert_ne!(&base, other);
    }
    // a rule and a group that carry the same id never share a lock
    let same = Uuid::from_u128(0x77);
    assert_ne!(
        cooldown_lock_name(
            cluster,
            server,
            &CooldownKey::Rule {
                rule_id: same,
                dim_hash: "default"
            }
        ),
        cooldown_lock_name(cluster, server, &CooldownKey::Group { group_id: same })
    );
}
