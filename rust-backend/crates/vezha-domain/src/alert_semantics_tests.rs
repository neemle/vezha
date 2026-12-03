//! VEZHA-208 S11a, criterion 12 of the plan (domain first): fractional thresholds, the clear threshold (hysteresis),
//! the window of a rule, no-data detection. The rule that matters most: a rule that carries none of the extras is
//! judged
//! exactly as before. That is shown here by a DIFFERENTIAL against the code that is in force (`evaluate_threshold`, and
//! `judge_message` for the verdicts the evaluator records) over seeded rules and averages, edge values included.

use crate::alert_rule::AlertThresholds;
use crate::alert_semantics::*;
use crate::alerting::{Comparator, EvaluatorRule, Severity, evaluate_threshold};
use crate::alerting_cadence::CadencePolicy;
use crate::alerting_judge::{MetricPoint, judge_message};
use crate::alerting_window::{
    DEFAULT_WINDOW_SAMPLES, MAX_WINDOW_SAMPLES, RETENTION_SECS, Sample, Series,
};
use std::collections::HashMap;
use uuid::Uuid;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Rng((z ^ (z >> 31)) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

fn rule(comparator: &str, warn: Option<i32>, crit: Option<i32>) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::from_u128(1),
        user_id: Uuid::from_u128(2),
        cluster_id: Uuid::from_u128(3),
        metric_key: "cpu.total_pct".to_owned(),
        dimension_filter_json: None,
        comparator: comparator.to_owned(),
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

fn semantics(
    comparator: &str,
    warn: Option<f64>,
    crit: Option<f64>,
    clear: Option<f64>,
) -> RuleSemantics {
    RuleSemantics {
        comparator: Comparator::parse(comparator),
        warn,
        crit,
        clear,
        window_samples: DEFAULT_WINDOW_SAMPLES,
        no_data_seconds: None,
    }
}

fn breach_of(j: Judgement) -> Option<Severity> {
    match j {
        Judgement::Breach(s) => Some(s),
        Judgement::Clear | Judgement::Hold => None,
    }
}

const EDGES: [i32; 12] = [
    i32::MIN,
    i32::MIN + 1,
    -1_000_000,
    -100,
    -1,
    0,
    1,
    7,
    80,
    100,
    i32::MAX - 1,
    i32::MAX,
];
const COMPARATORS: [&str; 6] = ["Above", "above", "Below", "below", "ABOVE", ">"];

fn next_up(x: f64) -> f64 {
    f64::from_bits(if x >= 0.0 {
        x.to_bits() + 1
    } else {
        x.to_bits() - 1
    })
}

fn next_down(x: f64) -> f64 {
    -next_up(-x)
}

fn averages_around(rng: &mut Rng, thresholds: &[f64]) -> Vec<f64> {
    let mut out = vec![
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        0.0,
        -0.0,
        f64::MAX,
        f64::MIN,
    ];
    for t in thresholds {
        out.extend([*t, next_up(*t), next_down(*t), *t + 0.5, *t - 0.5]);
    }
    for _ in 0..6 {
        out.push((rng.below(4_000_000) as f64) / 1000.0 - 2000.0);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// the differential: a rule with no extras is judged as before
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_rule_with_no_extras_is_judged_exactly_as_evaluate_threshold_judges_it() {
    let mut compared = 0u64;
    for seed in 0..4000u64 {
        let mut rng = Rng::new(seed);
        let comparator = rng.pick(&COMPARATORS);
        let warn = (rng.below(4) != 0).then(|| rng.pick(&EDGES));
        let crit = (rng.below(4) != 0).then(|| rng.pick(&EDGES));
        let r = rule(comparator, warn, crit);
        let sem = RuleSemantics::of_rule(&r, &RuleExtras::default());
        let thresholds: Vec<f64> = [warn, crit]
            .iter()
            .flatten()
            .map(|t| f64::from(*t))
            .collect();
        for avg in averages_around(&mut rng, &thresholds) {
            let old = evaluate_threshold(&r, avg);
            let new = sem.judge(avg);
            assert_eq!(
                breach_of(new),
                old,
                "seed {seed} {comparator} {warn:?} {crit:?} avg {avg}"
            );
            assert_ne!(
                new,
                Judgement::Hold,
                "no clear threshold: nothing is ever held"
            );
            assert_eq!(new == Judgement::Clear, old.is_none());
            compared += 1;
        }
    }
    assert!(compared > 60_000, "{compared}");
}

#[test]
fn the_integer_columns_are_read_as_the_same_numbers() {
    for t in EDGES {
        let r = rule("Above", Some(t), Some(t));
        let sem = RuleSemantics::of_rule(&r, &RuleExtras::default());
        assert_eq!(sem.warn, Some(f64::from(t)));
        assert_eq!(sem.crit, Some(f64::from(t)));
        assert_eq!(
            sem.warn.map(|w| w as i64),
            Some(i64::from(t)),
            "no rounding: the conversion is exact"
        );
    }
}

#[test]
fn a_clear_threshold_equal_to_the_threshold_is_the_rule_without_one() {
    let mut compared = 0u64;
    for seed in 0..3000u64 {
        let mut rng = Rng::new(0xC1EA + seed);
        let comparator = rng.pick(&["Above", "Below"]);
        let level = f64::from(rng.pick(&EDGES));
        let (warn, crit) = if rng.below(2) == 0 {
            (Some(level), None)
        } else {
            (None, Some(level))
        };
        let plain = semantics(comparator, warn, crit, None);
        let with_clear = semantics(comparator, warn, crit, Some(level));
        for avg in averages_around(&mut rng, &[level]) {
            assert_eq!(
                plain.judge(avg),
                with_clear.judge(avg),
                "{comparator} {level} avg {avg}"
            );
            compared += 1;
        }
    }
    assert!(compared > 50_000);
}

/// What `judge_message` records for a set of rules and a message, in a form two implementations can be compared on.
type Outcome = (
    Vec<(Uuid, bool, u64, String)>,
    Vec<(Uuid, Vec<String>, Vec<String>)>,
);

fn outcome_of_the_real_judge(rules: &[EvaluatorRule], metrics: &[MetricPoint]) -> Outcome {
    let (triggers, verdicts) = judge_message(rules, metrics, |m, _| Some(m.value), |_| {});
    let mut t: Vec<_> = triggers
        .values()
        .map(|t| {
            (
                t.rule.id,
                t.severity == Severity::Crit,
                t.avg_value.to_bits(),
                t.dim_hash.clone(),
            )
        })
        .collect();
    t.sort();
    (t, verdict_table(&verdicts))
}

fn verdict_table(
    verdicts: &crate::alerting_judge::Verdicts,
) -> Vec<(Uuid, Vec<String>, Vec<String>)> {
    let mut v: Vec<_> = verdicts
        .rules()
        .iter()
        .map(|(id, rv)| {
            let mut b: Vec<String> = rv.breaching().iter().cloned().collect();
            let mut c: Vec<String> = rv.clear().iter().cloned().collect();
            b.sort();
            c.sort();
            (*id, b, c)
        })
        .collect();
    v.sort();
    v
}

/// `judge_message` with `RuleSemantics::judge` in the place of `evaluate_threshold`: the ONE call S11b replaces.
fn outcome_with_semantics(rules: &[EvaluatorRule], metrics: &[MetricPoint]) -> Outcome {
    use crate::alerting::{RuleTrigger, keep_worst_breach};
    use crate::alerting_filter::compute_dim_hash;
    use crate::alerting_judge::Verdicts;
    let mut triggers = HashMap::new();
    let mut verdicts = Verdicts::default();
    for metric in metrics {
        let dim_hash = compute_dim_hash(&metric.labels);
        for r in rules.iter().filter(|r| r.metric_key == metric.metric_key) {
            let sem = RuleSemantics::of_rule(r, &RuleExtras::default());
            match sem.judge(metric.value) {
                Judgement::Breach(severity) => {
                    verdicts.record(r.id, &dim_hash, true);
                    keep_worst_breach(
                        &mut triggers,
                        RuleTrigger {
                            rule: r.clone(),
                            severity,
                            avg_value: metric.value,
                            dim_hash: dim_hash.clone(),
                        },
                    );
                }
                Judgement::Clear => verdicts.record(r.id, &dim_hash, false),
                Judgement::Hold => {}
            }
        }
    }
    let mut t: Vec<_> = triggers
        .values()
        .map(|t| {
            (
                t.rule.id,
                t.severity == Severity::Crit,
                t.avg_value.to_bits(),
                t.dim_hash.clone(),
            )
        })
        .collect();
    t.sort();
    (t, verdict_table(&verdicts))
}

#[test]
fn the_triggers_and_verdicts_of_a_message_are_the_same_with_the_semantics_in_the_judge() {
    let mut compared = 0u64;
    for seed in 0..1500u64 {
        let mut rng = Rng::new(0xD1FF + seed);
        let rules: Vec<EvaluatorRule> = (0..1 + rng.below(5))
            .map(|i| {
                let mut r = rule(
                    rng.pick(&COMPARATORS),
                    (rng.below(3) != 0).then(|| rng.below(120) as i32 - 10),
                    (rng.below(3) != 0).then(|| rng.below(120) as i32 - 10),
                );
                r.id = Uuid::from_u128(100 + u128::from(i));
                r.metric_key = ["cpu.total_pct", "mem.free_pct"][rng.below(2) as usize].to_owned();
                r
            })
            .collect();
        let metrics: Vec<MetricPoint> = (0..1 + rng.below(8))
            .map(|_| MetricPoint {
                metric_key: ["cpu.total_pct", "mem.free_pct", "other"][rng.below(3) as usize]
                    .to_owned(),
                labels: HashMap::from([("core".to_owned(), rng.below(3).to_string())]),
                value: rng.below(1300) as f64 / 10.0 - 15.0,
            })
            .collect();
        assert_eq!(
            outcome_of_the_real_judge(&rules, &metrics),
            outcome_with_semantics(&rules, &metrics),
            "seed {seed}"
        );
        compared += 1;
    }
    assert_eq!(compared, 1500);
}

// ---------------------------------------------------------------------------------------------------------------
// fractional thresholds
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_fractional_threshold_is_met_at_the_fraction_and_not_below_it() {
    let sem = semantics("Above", Some(0.5), None, None);
    assert_eq!(sem.judge(0.5), Judgement::Breach(Severity::Warn));
    assert_eq!(sem.judge(0.500_000_1), Judgement::Breach(Severity::Warn));
    assert_eq!(sem.judge(0.499_999_9), Judgement::Clear);
    assert_eq!(sem.judge(next_down(0.5)), Judgement::Clear);
    let below = semantics("Below", None, Some(99.9), None);
    assert_eq!(below.judge(99.9), Judgement::Breach(Severity::Crit));
    assert_eq!(below.judge(99.900_000_1), Judgement::Clear);
}

#[test]
fn the_extras_replace_the_integer_column_of_their_level_only() {
    let r = rule("Above", Some(80), Some(90));
    let extras = RuleExtras {
        warn_threshold: Some(79.5),
        ..RuleExtras::default()
    };
    let sem = RuleSemantics::of_rule(&r, &extras);
    assert_eq!((sem.warn, sem.crit), (Some(79.5), Some(90.0)));
    let extras = RuleExtras {
        crit_threshold: Some(95.25),
        ..RuleExtras::default()
    };
    let sem = RuleSemantics::of_rule(&r, &extras);
    assert_eq!((sem.warn, sem.crit), (Some(80.0), Some(95.25)));
}

#[test]
fn a_level_that_is_off_has_no_threshold_whatever_the_extras_say() {
    let r = rule("Above", None, Some(90));
    let extras = RuleExtras {
        warn_threshold: Some(10.5),
        ..RuleExtras::default()
    };
    let sem = RuleSemantics::of_rule(&r, &extras);
    assert_eq!(sem.warn, None);
    assert_eq!(sem.judge(50.0), Judgement::Clear);
}

#[test]
fn critical_is_tested_first_as_before_with_fractions() {
    let sem = semantics("Above", Some(1.5), Some(2.5), None);
    assert_eq!(sem.judge(2.5), Judgement::Breach(Severity::Crit));
    assert_eq!(sem.judge(2.4), Judgement::Breach(Severity::Warn));
    let below = semantics("Below", Some(1.5), Some(0.5), None);
    assert_eq!(below.judge(0.5), Judgement::Breach(Severity::Crit));
    assert_eq!(below.judge(0.6), Judgement::Breach(Severity::Warn));
}

// ---------------------------------------------------------------------------------------------------------------
// hysteresis
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn an_above_rule_with_a_clear_threshold_holds_between_the_two() {
    let sem = semantics("Above", Some(80.0), Some(90.0), Some(70.0));
    assert_eq!(sem.judge(69.9), Judgement::Clear);
    assert_eq!(
        sem.judge(70.0),
        Judgement::Hold,
        "the clear value itself is not yet clear"
    );
    assert_eq!(sem.judge(79.9), Judgement::Hold);
    assert_eq!(sem.judge(80.0), Judgement::Breach(Severity::Warn));
    assert_eq!(sem.judge(90.0), Judgement::Breach(Severity::Crit));
}

#[test]
fn a_below_rule_with_a_clear_threshold_holds_between_the_two() {
    let sem = semantics("Below", Some(20.0), Some(10.0), Some(30.0));
    assert_eq!(sem.judge(30.1), Judgement::Clear);
    assert_eq!(sem.judge(30.0), Judgement::Hold);
    assert_eq!(sem.judge(20.1), Judgement::Hold);
    assert_eq!(sem.judge(20.0), Judgement::Breach(Severity::Warn));
    assert_eq!(sem.judge(10.0), Judgement::Breach(Severity::Crit));
}

#[test]
fn hysteresis_does_not_flap_on_a_noisy_signal() {
    // a signal that wobbles around the threshold 80: without a clear value it is breaching and clear in turn,
    // with a clear value of 70 it is clear only after it really fell
    let wobble = [
        79.0, 81.0, 79.5, 80.5, 78.0, 82.0, 79.9, 75.0, 69.0, 72.0, 81.0,
    ];
    let plain = semantics("Above", Some(80.0), None, None);
    let hyst = semantics("Above", Some(80.0), None, Some(70.0));
    let clears = |s: &RuleSemantics| {
        wobble
            .iter()
            .filter(|a| s.judge(**a) == Judgement::Clear)
            .count()
    };
    assert_eq!(clears(&plain), 7);
    assert_eq!(clears(&hyst), 1, "only 69.0 is past the clear threshold");
}

#[test]
fn a_not_a_number_average_is_clear_with_or_without_a_clear_threshold() {
    assert_eq!(
        semantics("Above", Some(1.0), None, None).judge(f64::NAN),
        Judgement::Clear
    );
    assert_eq!(
        semantics("Above", Some(1.0), None, Some(0.5)).judge(f64::NAN),
        Judgement::Clear
    );
    assert_eq!(
        semantics("Below", Some(1.0), None, Some(2.0)).judge(f64::NAN),
        Judgement::Clear
    );
}

#[test]
fn a_comparator_the_evaluator_does_not_know_never_breaches_and_is_clear() {
    let sem = semantics("sideways", Some(1.0), Some(2.0), Some(0.0));
    assert_eq!(sem.comparator, None);
    for avg in [f64::MIN, -1.0, 0.0, 1.5, 5.0, f64::MAX, f64::INFINITY] {
        assert_eq!(sem.judge(avg), Judgement::Clear);
    }
}

#[test]
fn a_hold_is_recorded_as_neither_breaching_nor_clear() {
    // the evaluator's verdict store: a held dimension has no entry, so an open incident of it is not resolved
    use crate::alerting_judge::Verdicts;
    let mut verdicts = Verdicts::default();
    let sem = semantics("Above", Some(80.0), None, Some(70.0));
    let id = Uuid::from_u128(7);
    for (avg, dim) in [(75.0, "held"), (65.0, "clear"), (85.0, "breach")] {
        match sem.judge(avg) {
            Judgement::Breach(_) => verdicts.record(id, dim, true),
            Judgement::Clear => verdicts.record(id, dim, false),
            Judgement::Hold => {}
        }
    }
    assert!(!verdicts.dimension_is_clear(id, "held"));
    assert!(verdicts.dimension_is_clear(id, "clear"));
    assert!(!verdicts.dimension_is_clear(id, "breach"));
    assert!(!verdicts.may_resolve(Some(id), Some(r#"{"dim_hash":"held"}"#)));
    assert!(verdicts.may_resolve(Some(id), Some(r#"{"dim_hash":"clear"}"#)));
}

#[test]
fn the_constants_of_the_semantics_are_what_the_module_text_says() {
    // found by plant 54 (the size bound doubled): the other tests are written against the constants themselves
    assert_eq!(THRESHOLD_LIMIT, 1.0e15);
    assert_eq!(NO_DATA_MIN_SECONDS, 30);
    assert_eq!(NO_DATA_MAX_SECONDS, 600);
    assert_eq!(NO_DATA_MIN_CADENCES, 3);
    assert_eq!(EXTRAS_MAX_BYTES, 512);
    // the largest text that is read and the smallest that is not, in literal sizes
    let mut at = String::from("{\"windowSamples\":5");
    at.push_str(&" ".repeat(512 - at.len() - 1));
    at.push('}');
    assert_eq!(at.len(), 512);
    assert_eq!(
        RuleExtras::parse(Some(&at)).map(|e| e.window_samples),
        Ok(Some(5))
    );
    let over = at.replace('}', " }");
    assert_eq!(over.len(), 513);
    assert_eq!(
        RuleExtras::parse(Some(&over)),
        Err(SemanticsError::Malformed)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// validation
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_extras_of_a_plain_rule_validate() {
    let r = rule("Above", Some(80), Some(90));
    assert_eq!(
        validate_rule_extras(&r, &RuleExtras::default()).map(|s| s.window_samples),
        Ok(10)
    );
}

#[test]
fn a_threshold_must_be_a_finite_number_within_the_limit() {
    for bad in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        1.000_000_1e15,
        -1.000_000_1e15,
        f64::MAX,
    ] {
        for field in 0..3 {
            let mut extras = RuleExtras::default();
            match field {
                0 => extras.warn_threshold = Some(bad),
                1 => extras.crit_threshold = Some(bad),
                _ => extras.clear_threshold = Some(bad),
            }
            assert_eq!(
                extras.validate_fields(),
                Err(SemanticsError::ThresholdInvalid),
                "{bad} in field {field}"
            );
        }
    }
    for good in [0.0, -0.0, 1.0e15, -1.0e15, f64::MIN_POSITIVE, 0.1] {
        let extras = RuleExtras {
            warn_threshold: Some(good),
            ..RuleExtras::default()
        };
        assert_eq!(extras.validate_fields(), Ok(()), "{good}");
    }
}

#[test]
fn a_window_is_from_one_to_the_largest_ring() {
    for n in [0u32, 1025, 2048, u32::MAX] {
        let extras = RuleExtras {
            window_samples: Some(n),
            ..RuleExtras::default()
        };
        assert_eq!(
            extras.validate_fields(),
            Err(SemanticsError::WindowOutOfRange),
            "{n}"
        );
    }
    for n in [1u32, 2, 10, 1024] {
        let extras = RuleExtras {
            window_samples: Some(n),
            ..RuleExtras::default()
        };
        assert_eq!(extras.validate_fields(), Ok(()), "{n}");
    }
    assert_eq!(MAX_WINDOW_SAMPLES, 1024);
}

#[test]
fn a_no_data_period_is_from_thirty_seconds_to_the_retention_of_the_window() {
    assert_eq!(NO_DATA_MAX_SECONDS, 600);
    assert_eq!(i64::from(NO_DATA_MAX_SECONDS), RETENTION_SECS);
    for n in [0u32, 1, 29, 601, 86_400, u32::MAX] {
        let extras = RuleExtras {
            no_data_seconds: Some(n),
            ..RuleExtras::default()
        };
        assert_eq!(
            extras.validate_fields(),
            Err(SemanticsError::NoDataOutOfRange),
            "{n}"
        );
    }
    for n in [30u32, 31, 300, 600] {
        let extras = RuleExtras {
            no_data_seconds: Some(n),
            ..RuleExtras::default()
        };
        assert_eq!(extras.validate_fields(), Ok(()), "{n}");
    }
}

#[test]
fn the_clear_threshold_must_be_on_the_safe_side_of_the_innermost_level() {
    let ok = |c: &str, w: Option<f64>, k: Option<f64>, clear: f64| {
        semantics(c, w, k, Some(clear)).validate()
    };
    // Above: at or below the lowest enabled threshold
    assert_eq!(ok("Above", Some(80.0), Some(90.0), 70.0), Ok(()));
    assert_eq!(
        ok("Above", Some(80.0), Some(90.0), 80.0),
        Ok(()),
        "equal is the rule without hysteresis"
    );
    assert_eq!(
        ok("Above", Some(80.0), Some(90.0), 80.1),
        Err(SemanticsError::ClearOnWrongSide)
    );
    assert_eq!(
        ok("Above", None, Some(90.0), 91.0),
        Err(SemanticsError::ClearOnWrongSide)
    );
    assert_eq!(ok("Above", None, Some(90.0), 85.0), Ok(()));
    // Below: at or above the highest enabled threshold
    assert_eq!(ok("Below", Some(20.0), Some(10.0), 30.0), Ok(()));
    assert_eq!(ok("Below", Some(20.0), Some(10.0), 20.0), Ok(()));
    assert_eq!(
        ok("Below", Some(20.0), Some(10.0), 19.9),
        Err(SemanticsError::ClearOnWrongSide)
    );
    // a clear threshold of a rule with no level, or with a comparator nobody knows
    assert_eq!(
        ok("Above", None, None, 1.0),
        Err(SemanticsError::ClearWithoutLevel)
    );
    assert_eq!(
        ok("up", Some(1.0), None, 0.0),
        Err(SemanticsError::ClearWithoutLevel)
    );
}

#[test]
fn the_warning_level_must_be_reachable_as_for_integers() {
    assert_eq!(
        semantics("Above", Some(80.5), Some(80.5), None).validate(),
        Err(SemanticsError::WarningUnreachable)
    );
    assert_eq!(
        semantics("Above", Some(80.6), Some(80.5), None).validate(),
        Err(SemanticsError::WarningUnreachable)
    );
    assert_eq!(
        semantics("Above", Some(80.4), Some(80.5), None).validate(),
        Ok(())
    );
    assert_eq!(
        semantics("Below", Some(10.5), Some(10.5), None).validate(),
        Err(SemanticsError::WarningUnreachable)
    );
    assert_eq!(
        semantics("Below", Some(10.6), Some(10.5), None).validate(),
        Ok(())
    );
}

#[test]
fn the_order_check_agrees_with_the_integer_check_of_the_rule_form_on_integers() {
    let mut compared = 0u64;
    for seed in 0..5000u64 {
        let mut rng = Rng::new(0x0DE5 + seed);
        let comparator = rng.pick(&COMPARATORS);
        let (w, c) = (rng.pick(&EDGES), rng.pick(&EDGES));
        let sem = semantics(comparator, Some(f64::from(w)), Some(f64::from(c)), None);
        let integers = AlertThresholds {
            comparator: Comparator::parse(comparator),
            warn: Some(w),
            crit: Some(c),
        };
        // no clear threshold and every edge within the limit: the order is the only thing `validate` can refuse
        let unreachable = sem.validate() == Err(SemanticsError::WarningUnreachable);
        assert_eq!(
            unreachable,
            integers.warning_is_unreachable(),
            "{comparator} {w} {c}"
        );
        compared += 1;
    }
    assert_eq!(compared, 5000);
}

#[test]
fn the_checks_run_in_the_order_the_threshold_then_the_clear_then_the_order() {
    // a non-finite threshold wins over everything else
    assert_eq!(
        semantics("Above", Some(f64::NAN), Some(1.0), Some(5.0)).validate(),
        Err(SemanticsError::ThresholdInvalid)
    );
    // a clear on the wrong side wins over an unreachable warning
    assert_eq!(
        semantics("Above", Some(90.0), Some(80.0), Some(95.0)).validate(),
        Err(SemanticsError::ClearOnWrongSide)
    );
}

#[test]
fn validate_rule_extras_reports_the_field_error_before_the_combination_error() {
    let r = rule("Above", Some(90), Some(80));
    let extras = RuleExtras {
        window_samples: Some(0),
        ..RuleExtras::default()
    };
    assert_eq!(
        validate_rule_extras(&r, &extras),
        Err(SemanticsError::WindowOutOfRange)
    );
    assert_eq!(
        validate_rule_extras(&r, &RuleExtras::default()),
        Err(SemanticsError::WarningUnreachable)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// the stored text
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn no_text_and_a_blank_text_are_the_default() {
    for text in [None, Some(""), Some("   "), Some("\n\t ")] {
        let extras = RuleExtras::parse(text).expect("default");
        assert!(extras.is_default());
    }
}

#[test]
fn the_stored_form_is_camel_case_and_holds_only_what_is_set() {
    let extras = RuleExtras {
        warn_threshold: Some(0.5),
        crit_threshold: Some(99.5),
        clear_threshold: Some(0.25),
        window_samples: Some(30),
        no_data_seconds: Some(120),
    };
    let text = serde_json::to_string(&extras).expect("json");
    assert_eq!(
        text,
        r#"{"warnThreshold":0.5,"critThreshold":99.5,"clearThreshold":0.25,"windowSamples":30,"noDataSeconds":120}"#
    );
    assert_eq!(RuleExtras::parse(Some(&text)), Ok(extras));
    assert_eq!(
        serde_json::to_string(&RuleExtras::default()).expect("json"),
        "{}"
    );
    let one = RuleExtras {
        window_samples: Some(5),
        ..RuleExtras::default()
    };
    assert_eq!(
        serde_json::to_string(&one).expect("json"),
        r#"{"windowSamples":5}"#
    );
}

#[test]
fn a_text_that_is_not_the_extras_is_malformed() {
    for text in [
        "{",
        "[]",
        "null",
        "42",
        r#""a""#,
        r#"{"warnThreshold":"high"}"#,
        r#"{"warnThreshold":1e999}"#,
        r#"{"windowSamples":-1}"#,
        r#"{"windowSamples":1.5}"#,
        r#"{"windowSamples":4294967296}"#,
        r#"{"unknown":1}"#,
        r#"{"warnThreshold":1,"warnThreshold":2}"#,
        r#"{"WarnThreshold":1}"#,
    ] {
        assert_eq!(
            RuleExtras::parse(Some(text)),
            Err(SemanticsError::Malformed),
            "{text}"
        );
    }
}

#[test]
fn a_text_over_the_size_bound_is_malformed_without_being_parsed() {
    let long = format!(r#"{{"warnThreshold":1{}}}"#, " ".repeat(EXTRAS_MAX_BYTES));
    assert_eq!(
        RuleExtras::parse(Some(&long)),
        Err(SemanticsError::Malformed)
    );
    let at_the_bound = format!("{{{}}}", " ".repeat(EXTRAS_MAX_BYTES - 2));
    assert_eq!(
        RuleExtras::parse(Some(&at_the_bound)),
        Ok(RuleExtras::default())
    );
}

#[test]
fn parsing_never_panics_on_random_text() {
    let alphabet: Vec<char> =
        "{}[]\":,.-+eE0123456789 \n\tnulltrueWarnThresholdwindowSamples\u{0}\u{FFFD}\u{1F4A5}"
            .chars()
            .collect();
    for seed in 0..20_000u64 {
        let mut rng = Rng::new(0xBAD + seed);
        let len = rng.below(80) as usize;
        let text: String = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
            .collect();
        let _ = RuleExtras::parse(Some(&text));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// the window of a rule
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_window_of_a_rule_is_its_own_bounded_or_the_default_of_ten() {
    assert_eq!(DEFAULT_WINDOW_SAMPLES, 10);
    assert_eq!(effective_window(None), 10);
    assert_eq!(effective_window(Some(0)), 1);
    assert_eq!(effective_window(Some(1)), 1);
    assert_eq!(effective_window(Some(5)), 5);
    assert_eq!(effective_window(Some(1024)), 1024);
    assert_eq!(effective_window(Some(1025)), 1024);
    assert_eq!(effective_window(Some(u32::MAX)), 1024);
}

#[test]
fn the_tail_average_of_the_full_window_is_the_number_push_answers_bit_for_bit() {
    let mut compared = 0u64;
    for seed in 0..600u64 {
        let mut rng = Rng::new(0x7A11 + seed);
        let window = [1usize, 2, 3, 4, 10, 33][rng.below(6) as usize];
        let mut s = Series::fresh(window);
        let mut seq = 1u64;
        for _ in 0..120 {
            seq += if rng.below(30) == 0 { 2 } else { 1 };
            let v = rng.below(100_000) as f64 / 7.0 - 5000.0;
            let pushed = s.push(0, v, "s", seq);
            let tail = s.tail_average(window);
            assert_eq!(
                pushed.map(f64::to_bits),
                tail.map(f64::to_bits),
                "seed {seed} window {window}"
            );
            compared += 1;
        }
    }
    assert_eq!(compared, 72_000);
}

#[test]
fn a_smaller_window_averages_the_newest_samples_of_a_larger_ring() {
    let mut s = Series::fresh(10);
    for i in 1..=10u64 {
        s.push(0, i as f64, "s", i);
    }
    assert_eq!(s.tail_average(10), Some(5.5));
    assert_eq!(s.tail_average(5), Some(8.0), "6..10");
    assert_eq!(s.tail_average(3), Some(9.0), "8, 9, 10");
    assert_eq!(s.tail_average(1), Some(10.0));
    assert_eq!(s.tail_average(2), Some(9.5));
    assert_eq!(
        s.tail_average(1000),
        Some(5.5),
        "a window larger than the ring averages what there is"
    );
}

#[test]
fn a_rule_window_warms_up_by_its_own_size_up_to_three_samples() {
    let mut s = Series::fresh(10);
    s.push(0, 4.0, "s", 1);
    assert_eq!(s.tail_average(1), Some(4.0));
    assert_eq!(s.tail_average(2), None);
    assert_eq!(s.tail_average(10), None);
    s.push(0, 6.0, "s", 2);
    assert_eq!(s.tail_average(2), Some(5.0));
    assert_eq!(s.tail_average(3), None);
    s.push(0, 8.0, "s", 3);
    assert_eq!(s.tail_average(3), Some(6.0));
    assert_eq!(s.tail_average(10), Some(6.0));
}

#[test]
fn a_rule_window_of_a_slow_key_counts_samples_not_seconds() {
    let mut s = Series::fresh(10);
    // a key the catalog lists as slow: its series is told the interval of 10 ticks
    let policy = CadencePolicy::Learn { start: 10 };
    for i in 0..14u64 {
        let sample = Sample {
            value: i as f64,
            session_id: "s",
            seq: 10 + i * 10,
        };
        s.push_with(0, &sample, policy);
    }
    // the ring holds 4..13; a window of 3 is the last three SAMPLES (11, 12, 13), thirty seconds of the key
    assert_eq!(s.tail_average(3), Some(12.0));
    assert_eq!(s.tail_average(10), Some(8.5));
}

#[test]
fn a_zero_window_averages_what_the_ring_holds() {
    let mut s = Series::fresh(0);
    s.push(0, 3.0, "s", 1);
    assert_eq!(s.tail_average(0), Some(3.0));
    let fresh = Series::fresh(4);
    assert_eq!(fresh.tail_average(0), None, "no sample is no average");
}

// ---------------------------------------------------------------------------------------------------------------
// no data
// ---------------------------------------------------------------------------------------------------------------

fn nd(now: i64, last: Option<i64>, connected: Option<i64>, cadence: u64) -> NoDataInput {
    NoDataInput {
        now_secs: now,
        last_sample_secs: last,
        connected_since_secs: connected,
        cadence_ticks: cadence,
    }
}

#[test]
fn no_data_is_off_unless_the_rule_asks_for_it() {
    assert_eq!(
        judge_no_data(None, &nd(1_000_000, Some(0), Some(0), 1)),
        NoDataVerdict::Disabled
    );
    assert_eq!(
        judge_no_data(None, &nd(0, None, None, 1)),
        NoDataVerdict::Disabled
    );
}

#[test]
fn no_data_never_fires_for_an_agent_that_is_not_connected() {
    for silent in [0i64, 59, 60, 1_000, 1_000_000] {
        assert_eq!(
            judge_no_data(Some(60), &nd(silent, Some(0), None, 1)),
            NoDataVerdict::AgentDisconnected,
            "silent {silent}"
        );
    }
}

#[test]
fn no_data_never_fires_for_a_series_that_was_never_seen() {
    assert_eq!(
        judge_no_data(Some(60), &nd(10_000, None, Some(0), 1)),
        NoDataVerdict::NeverSeen
    );
}

#[test]
fn no_data_fires_at_the_period_exactly_and_not_a_second_before() {
    assert_eq!(
        judge_no_data(Some(60), &nd(159, Some(100), Some(0), 1)),
        NoDataVerdict::Waiting
    );
    assert_eq!(
        judge_no_data(Some(60), &nd(160, Some(100), Some(0), 1)),
        NoDataVerdict::Fire { silent_secs: 60 }
    );
    assert_eq!(
        judge_no_data(Some(60), &nd(500, Some(100), Some(0), 1)),
        NoDataVerdict::Fire { silent_secs: 400 }
    );
}

#[test]
fn the_silence_is_counted_from_the_connection_when_the_agent_connected_later_than_the_last_sample()
{
    // the agent was away from 100 to 5000 and connected at 5000: the 4900 s are not silence of a connected agent
    assert_eq!(
        judge_no_data(Some(60), &nd(5_010, Some(100), Some(5_000), 1)),
        NoDataVerdict::Waiting
    );
    assert_eq!(
        judge_no_data(Some(60), &nd(5_059, Some(100), Some(5_000), 1)),
        NoDataVerdict::Waiting
    );
    assert_eq!(
        judge_no_data(Some(60), &nd(5_060, Some(100), Some(5_000), 1)),
        NoDataVerdict::Fire { silent_secs: 60 }
    );
}

#[test]
fn the_period_is_at_least_three_cadences_of_the_key() {
    assert_eq!(no_data_period_secs(30, 1), 30);
    assert_eq!(no_data_period_secs(30, 10), 30);
    assert_eq!(no_data_period_secs(30, 15), 45);
    assert_eq!(no_data_period_secs(30, 60), 180);
    assert_eq!(no_data_period_secs(600, 60), 600);
    assert_eq!(
        no_data_period_secs(30, 0),
        30,
        "a cadence of 0 is read as 1"
    );
    assert_eq!(no_data_period_secs(30, u64::MAX), u64::MAX, "no overflow");
    // a one-minute key with a 30 s rule is not silent after 100 s, it is after 180
    assert_eq!(
        judge_no_data(Some(30), &nd(200, Some(100), Some(0), 60)),
        NoDataVerdict::Waiting
    );
    assert_eq!(
        judge_no_data(Some(30), &nd(280, Some(100), Some(0), 60)),
        NoDataVerdict::Fire { silent_secs: 180 }
    );
}

#[test]
fn a_clock_that_goes_backwards_is_no_silence() {
    assert_eq!(
        judge_no_data(Some(30), &nd(50, Some(100), Some(0), 1)),
        NoDataVerdict::Waiting
    );
    assert_eq!(
        judge_no_data(Some(30), &nd(i64::MIN, Some(100), Some(0), 1)),
        NoDataVerdict::Waiting
    );
    assert_eq!(
        judge_no_data(Some(30), &nd(i64::MAX, Some(i64::MIN), Some(i64::MIN), 1)),
        NoDataVerdict::Fire {
            silent_secs: i64::MAX as u64
        }
    );
}

/// The timeline of an agent that sends a key every second until 100, drops at 105, is away until 1105, comes back, and
/// either delivers the key again at 1110 or does not: the verdicts a timer asking every 10 s would get.
fn verdicts_of_an_outage(delivers_again: bool) -> (usize, usize) {
    let (mut fires_while_away, mut fires_after) = (0, 0);
    let mut now = 0i64;
    while now <= 2_000 {
        let away = (105..1_105).contains(&now);
        let last = match (now, delivers_again) {
            (n, _) if n < 105 => Some(n.min(100)),
            (n, true) if n >= 1_110 => Some(n),
            _ => Some(100),
        };
        let connected = if away {
            None
        } else if now < 105 {
            Some(0)
        } else {
            Some(1_105)
        };
        if let NoDataVerdict::Fire { .. } = judge_no_data(Some(60), &nd(now, last, connected, 1)) {
            if away {
                fires_while_away += 1
            } else {
                fires_after += 1
            }
        }
        now += 10;
    }
    (fires_while_away, fires_after)
}

#[test]
fn an_outage_of_the_agent_gives_no_burst_of_no_data_verdicts() {
    // while the agent is away: none; after it is back and delivers: none
    assert_eq!(verdicts_of_an_outage(true), (0, 0));
}

#[test]
fn an_agent_that_comes_back_without_the_key_fires_one_period_after_it_connected() {
    let (away, after) = verdicts_of_an_outage(false);
    assert_eq!(away, 0);
    // connected at 1105: silent from 1105, fires from 1165; the timer ticks at 1170, 1180, ... 2000 -> 84 ticks
    assert_eq!(after, 84);
}

#[test]
fn the_no_data_period_cannot_overflow_with_the_largest_inputs() {
    assert_eq!(no_data_period_secs(u32::MAX, u64::MAX), u64::MAX);
    assert_eq!(
        judge_no_data(Some(u32::MAX), &nd(i64::MAX, Some(0), Some(0), u64::MAX)),
        NoDataVerdict::Waiting
    );
}
