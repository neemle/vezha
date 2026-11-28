//! VEZHA-34 D3a independent QA: the edges the developer's characterization (`alerting_tests`) does not reach.
//!
//! The developer's tables pin the decision at the two thresholds of one rule. This file adds: the equality edge for every
//! comparator and every on / off combination as a literal grid, equal thresholds, signed zero, subnormals and the ends of
//! `f64`; the worst-breach order at the ends the VEZHA-112 tests never build (byte order of the dimension hash, infinite and
//! NaN distances, every permutation of a candidate set, "the first of two exact ties stays"); the resolve window one ULP
//! either side of its edge; and the bytes of the advisory lock name (the name is hashed in SQL by running replicas of
//! OTHER builds: it is a cross-version contract). Every expected value is a literal, none is computed by the code under
//! test. No clock, no randomness, no database.

use crate::alerting::*;
use std::collections::HashMap;
use uuid::Uuid;

fn rule(comparator: &str, warn: (bool, i32), crit: (bool, i32)) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::from_u128(0x51),
        user_id: Uuid::from_u128(0x52),
        cluster_id: Uuid::from_u128(0x53),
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

/// The next float above a positive finite `x` (one ULP).
fn next_up(x: f64) -> f64 {
    f64::from_bits(x.to_bits() + 1)
}

/// The next float below a positive finite `x` (one ULP).
fn next_down(x: f64) -> f64 {
    f64::from_bits(x.to_bits() - 1)
}

#[test]
fn qa_every_on_off_combination_at_every_position_is_a_literal_grid() {
    // Above, warn 10, crit 20: the positions 5, 10 (at warn), 15, 20 (at crit), 25
    let above_avgs = [5.0, 10.0, 15.0, 20.0, 25.0];
    // Below, warn 20, crit 10: the mirror image, 25, 20 (at warn), 15, 10 (at crit), 5
    let below_avgs = [25.0, 20.0, 15.0, 10.0, 5.0];
    // (warn on, crit on, the answer at each of the five positions)
    let grid: [(bool, bool, [Option<Severity>; 5]); 4] = [
        (true, true, [None, W, W, C, C]),
        (true, false, [None, W, W, W, W]),
        (false, true, [None, None, None, C, C]),
        (false, false, [None, None, None, None, None]),
    ];
    for (warn_on, crit_on, answers) in grid {
        for (i, expected) in answers.into_iter().enumerate() {
            for text in ["Above", "above"] {
                assert_eq!(
                    evaluate_threshold(&rule(text, (warn_on, 10), (crit_on, 20)), above_avgs[i]),
                    expected,
                    "{text} warn {warn_on} crit {crit_on} avg {}",
                    above_avgs[i]
                );
            }
            for text in ["Below", "below"] {
                assert_eq!(
                    evaluate_threshold(&rule(text, (warn_on, 20), (crit_on, 10)), below_avgs[i]),
                    expected,
                    "{text} warn {warn_on} crit {crit_on} avg {}",
                    below_avgs[i]
                );
            }
        }
    }
}

#[test]
fn qa_equal_thresholds_the_critical_level_answers_at_and_past_the_edge() {
    let above = rule("Above", (true, 50), (true, 50));
    assert_eq!(evaluate_threshold(&above, 49.999), None);
    assert_eq!(evaluate_threshold(&above, 50.0), C);
    assert_eq!(evaluate_threshold(&above, 50.001), C);
    let below = rule("Below", (true, 50), (true, 50));
    assert_eq!(evaluate_threshold(&below, 50.001), None);
    assert_eq!(evaluate_threshold(&below, 50.0), C);
    assert_eq!(evaluate_threshold(&below, 49.999), C);
    // crit off, equal thresholds stored: the warning level answers
    let above_warn = rule("Above", (true, 50), (false, 50));
    assert_eq!(evaluate_threshold(&above_warn, 50.0), W);
    assert_eq!(evaluate_threshold(&above_warn, 49.999), None);
}

#[test]
fn qa_signed_zero_subnormals_and_the_ends_of_f64() {
    let above_zero = rule("Above", (true, 0), (false, 0));
    // the comparison is `>=` in IEEE terms: -0.0 equals 0.0, so it fires
    assert_eq!(evaluate_threshold(&above_zero, 0.0), W);
    assert_eq!(evaluate_threshold(&above_zero, -0.0), W);
    assert_eq!(evaluate_threshold(&above_zero, f64::MIN_POSITIVE), W);
    assert_eq!(evaluate_threshold(&above_zero, 5e-324), W);
    assert_eq!(evaluate_threshold(&above_zero, -5e-324), None);
    assert_eq!(evaluate_threshold(&above_zero, -f64::MIN_POSITIVE), None);
    let below_zero = rule("Below", (true, 0), (false, 0));
    assert_eq!(evaluate_threshold(&below_zero, 0.0), W);
    assert_eq!(evaluate_threshold(&below_zero, -0.0), W);
    assert_eq!(evaluate_threshold(&below_zero, -5e-324), W);
    assert_eq!(evaluate_threshold(&below_zero, 5e-324), None);
    assert_eq!(evaluate_threshold(&below_zero, f64::MIN_POSITIVE), None);
    // the ends of f64 against the ends of i32
    let above_max = rule("Above", (true, i32::MAX), (false, 0));
    assert_eq!(evaluate_threshold(&above_max, f64::MAX), W);
    assert_eq!(evaluate_threshold(&above_max, 2_147_483_647.0), W);
    assert_eq!(
        evaluate_threshold(&above_max, 2_147_483_646.999_999_8),
        None
    );
    assert_eq!(evaluate_threshold(&above_max, f64::MIN), None);
    let below_min = rule("Below", (true, i32::MIN), (false, 0));
    assert_eq!(evaluate_threshold(&below_min, f64::MIN), W);
    assert_eq!(evaluate_threshold(&below_min, -2_147_483_648.0), W);
    assert_eq!(
        evaluate_threshold(&below_min, -2_147_483_647.999_999_8),
        None
    );
    assert_eq!(evaluate_threshold(&below_min, f64::MAX), None);
    // an Above rule at the bottom of the range: everything at or over -2^31 fires, the value below it does not
    let above_min = rule("Above", (true, i32::MIN), (false, 0));
    assert_eq!(evaluate_threshold(&above_min, -2_147_483_648.0), W);
    assert_eq!(evaluate_threshold(&above_min, -2_147_483_649.0), None);
}

#[test]
fn qa_nan_and_infinity_for_every_flag_combination_and_comparator() {
    for comparator in ["Above", "above", "Below", "below"] {
        for warn_on in [false, true] {
            for crit_on in [false, true] {
                let r = rule(comparator, (warn_on, 10), (crit_on, 20));
                assert_eq!(
                    evaluate_threshold(&r, f64::NAN),
                    None,
                    "{comparator} {warn_on} {crit_on}"
                );
                assert_eq!(
                    evaluate_threshold(&r, -f64::NAN),
                    None,
                    "{comparator} {warn_on} {crit_on}"
                );
            }
        }
    }
    // an infinite average is on one side of every threshold, and a level that is off still never answers
    let off = rule("Above", (false, 10), (false, 20));
    assert_eq!(evaluate_threshold(&off, f64::INFINITY), None);
    let off_below = rule("Below", (false, 20), (false, 10));
    assert_eq!(evaluate_threshold(&off_below, f64::NEG_INFINITY), None);
}

#[test]
fn qa_a_comparator_that_only_looks_like_a_spelling_means_nothing() {
    for text in [
        "\u{410}bove",   // Cyrillic A
        "Above\u{200b}", // zero width space
        "\u{ff21}bove",  // fullwidth A
        "Above\0",       // trailing NUL
        "\tabove",       // leading tab
        "Be\u{307}low",  // combining dot
        "abov\u{e9}",    // a different last letter
        "Above\u{2028}", // line separator
        "ABOVe",
        "belOw",
    ] {
        assert_eq!(Comparator::parse(text), None, "{text:?}");
        assert_eq!(
            evaluate_threshold(&rule(text, (true, 0), (true, 0)), 1.0e9),
            None,
            "{text:?}"
        );
    }
}

#[test]
fn qa_the_derive_sets_and_the_display_text_are_the_contract() {
    fn is_copy_debug_eq<T: Copy + std::fmt::Debug + PartialEq>() {}
    fn is_copy_debug_total_eq<T: Copy + std::fmt::Debug + Eq>() {}
    is_copy_debug_eq::<Severity>();
    is_copy_debug_total_eq::<Comparator>();
    is_copy_debug_total_eq::<CooldownKey<'static>>();
    fn is_clone<T: Clone>() {}
    is_clone::<EvaluatorRule>();
    // the only text of a severity that leaves the process is its Display (incident rows, event titles, mail subjects)
    assert_eq!(format!("{}", Severity::Warn), "Warning");
    assert_eq!(format!("{}", Severity::Crit), "Critical");
    // the rank is the only order a severity has (it derives no `Ord`)
    assert!(Severity::Warn.rank() < Severity::Crit.rank());
    assert_ne!(Severity::Warn, Severity::Crit);
    assert_ne!(Comparator::Above, Comparator::Below);
}

fn trigger(severity: Severity, avg_value: f64, dim: &str) -> RuleTrigger {
    // warn at 80, crit at 95, Above
    RuleTrigger {
        rule: rule("Above", (true, 80), (true, 95)),
        severity,
        avg_value,
        dim_hash: dim.to_string(),
    }
}

#[test]
fn qa_the_tie_break_on_the_dimension_hash_is_a_byte_order_compare() {
    let w = Severity::Warn;
    // (candidate hash, held hash, the candidate is strictly worse): equal severity, equal distance
    let table: Vec<(&str, &str, bool)> = vec![
        ("B", "a", true), // an upper case letter sorts before a lower case one
        ("a", "B", false),
        ("10", "9", true), // text, not numbers
        ("9", "10", false),
        ("", "a", true), // the empty text is the smallest
        ("a", "", false),
        ("", "", false),
        ("abc", "abcd", true), // a prefix is smaller
        ("abcd", "abc", false),
        ("z", "\u{e9}", true), // U+00E9 is 0xC3 0xA9 in UTF-8, above every ASCII byte
        ("\u{e9}", "z", false),
        ("default", "0123456789abcdef", false), // the empty label set's hash text sorts after a hex digit
        ("0123456789abcdef", "default", true),
    ];
    for (candidate, held, worse) in table {
        assert_eq!(
            is_worse_breach(&trigger(w, 85.0, candidate), &trigger(w, 85.0, held)),
            worse,
            "{candidate:?} against {held:?}"
        );
    }
}

#[test]
fn qa_infinite_and_nan_distances() {
    let w = Severity::Warn;
    let c = Severity::Crit;
    let inf = f64::INFINITY;
    // two infinite distances tie, the hash decides
    assert!(is_worse_breach(
        &trigger(c, inf, "a"),
        &trigger(c, inf, "b")
    ));
    assert!(!is_worse_breach(
        &trigger(c, inf, "b"),
        &trigger(c, inf, "a")
    ));
    // an infinite distance beats the largest finite one
    assert!(is_worse_breach(
        &trigger(c, inf, "z"),
        &trigger(c, 1.0e308, "a")
    ));
    assert!(!is_worse_breach(
        &trigger(c, 1.0e308, "a"),
        &trigger(c, inf, "z")
    ));
    // below -infinity is as far as +infinity (the distance is an absolute value)
    assert_eq!(trigger(w, f64::NEG_INFINITY, "a").breach_distance(), inf);
    assert!(is_worse_breach(
        &trigger(w, f64::NEG_INFINITY, "a"),
        &trigger(w, 1.0e300, "b")
    ));
    // a NaN average is not reachable through `evaluate_threshold` (it answers `None`), but the order is public: the
    // distance of a NaN is a positive NaN (the absolute value drops the sign), which `total_cmp` puts above +inf
    assert!(trigger(w, f64::NAN, "a").breach_distance().is_nan());
    assert!(is_worse_breach(
        &trigger(w, f64::NAN, "z"),
        &trigger(w, inf, "a")
    ));
    assert!(!is_worse_breach(
        &trigger(w, inf, "a"),
        &trigger(w, f64::NAN, "z")
    ));
    assert!(is_worse_breach(
        &trigger(w, -f64::NAN, "z"),
        &trigger(w, inf, "a")
    ));
    // two NaN distances tie, the hash decides
    assert!(is_worse_breach(
        &trigger(w, f64::NAN, "a"),
        &trigger(w, f64::NAN, "b")
    ));
    assert!(!is_worse_breach(
        &trigger(w, f64::NAN, "b"),
        &trigger(w, f64::NAN, "a")
    ));
    // severity still comes first
    assert!(is_worse_breach(
        &trigger(c, 95.0, "z"),
        &trigger(w, f64::NAN, "a")
    ));
}

#[test]
fn qa_the_distance_of_an_average_exactly_at_the_threshold_is_a_positive_zero() {
    // (the absolute value of a negative zero): `total_cmp` tells -0.0 from +0.0, so this is what keeps two exact edges equal
    let mut r = rule("Above", (true, 0), (true, 0));
    r.warn_threshold = 0;
    r.crit_threshold = 0;
    for avg in [0.0, -0.0] {
        for severity in [Severity::Warn, Severity::Crit] {
            let t = RuleTrigger {
                rule: r.clone(),
                severity,
                avg_value: avg,
                dim_hash: "x".to_string(),
            };
            let d = t.breach_distance();
            assert_eq!(d, 0.0);
            assert!(d.is_sign_positive(), "{severity:?} {avg}");
        }
    }
    assert!(!is_worse_breach(
        &trigger(Severity::Warn, 80.0, "x"),
        &trigger(Severity::Warn, 80.0, "x")
    ));
}

/// Every permutation of `items` (Heap's algorithm would do; this one is the plain recursive form).
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, first.clone());
            all.push(tail);
        }
    }
    all
}

#[test]
fn qa_the_fold_gives_one_answer_in_all_120_orders_of_five_candidates() {
    let w = Severity::Warn;
    let c = Severity::Crit;
    // distinct in (severity, distance, hash): the winner is the critical one with the largest distance
    let candidates: Vec<(Severity, f64, &str)> = vec![
        (w, 94.0, "a"),
        (w, 81.0, "b"),
        (c, 96.0, "c"),
        (c, 99.0, "d"),
        (c, 99.0, "e"),
    ];
    let orders = permutations(&candidates);
    assert_eq!(orders.len(), 120);
    for order in orders {
        let mut triggers: HashMap<Uuid, RuleTrigger> = HashMap::new();
        for (severity, avg, dim) in &order {
            keep_worst_breach(&mut triggers, trigger(*severity, *avg, dim));
        }
        let kept = triggers.get(&Uuid::from_u128(0x51)).unwrap();
        // crit 99.0 is the largest distance (4.0), "d" is the smaller hash of the two that tie
        assert_eq!(
            (kept.severity, kept.avg_value, kept.dim_hash.as_str()),
            (c, 99.0, "d"),
            "{order:?}"
        );
        assert_eq!(triggers.len(), 1);
    }
}

#[test]
fn qa_the_first_of_two_exact_ties_stays() {
    // equal severity, equal distance (5.0 either side of 80), equal hash: the held one is kept, the other is not "worse"
    let mut kept: HashMap<Uuid, RuleTrigger> = HashMap::new();
    keep_worst_breach(&mut kept, trigger(Severity::Warn, 85.0, "a"));
    keep_worst_breach(&mut kept, trigger(Severity::Warn, 75.0, "a"));
    assert_eq!(kept[&Uuid::from_u128(0x51)].avg_value, 85.0);
    let mut kept: HashMap<Uuid, RuleTrigger> = HashMap::new();
    keep_worst_breach(&mut kept, trigger(Severity::Warn, 75.0, "a"));
    keep_worst_breach(&mut kept, trigger(Severity::Warn, 85.0, "a"));
    assert_eq!(kept[&Uuid::from_u128(0x51)].avg_value, 75.0);
}

#[test]
fn qa_the_distance_is_taken_from_the_threshold_of_the_level_that_was_reached_even_when_the_other_is_stored()
 {
    // a rule stored with warn PAST crit (the API refuses it since VEZHA-115, rules stored before still exist), and a rule
    // with its critical level off but a threshold left in the column: the distance must come from the level of the trigger
    let mut r = rule("Above", (true, 95), (true, 80));
    let crit = RuleTrigger {
        rule: r.clone(),
        severity: Severity::Crit,
        avg_value: 100.0,
        dim_hash: "x".to_string(),
    };
    assert_eq!(crit.breach_distance(), 20.0); // from 80, not from 95
    let warn = RuleTrigger {
        rule: r.clone(),
        severity: Severity::Warn,
        avg_value: 100.0,
        dim_hash: "x".to_string(),
    };
    assert_eq!(warn.breach_distance(), 5.0); // from 95, not from 80
    r.crit_enabled = false;
    r.crit_threshold = 1000;
    let warn_only = RuleTrigger {
        rule: r,
        severity: Severity::Warn,
        avg_value: 100.0,
        dim_hash: "x".to_string(),
    };
    assert_eq!(warn_only.breach_distance(), 5.0); // a stored threshold of a level that is off is never looked at
}

#[test]
fn qa_cooldown_clamp_over_a_range_and_at_the_edges() {
    for configured in -1000..=1000 {
        let e = effective_cooldown_secs(configured);
        assert!(e >= 60, "{configured}");
        if configured >= 60 {
            assert_eq!(e, configured);
        } else {
            assert_eq!(e, 60);
        }
    }
    assert_eq!(effective_cooldown_secs(i32::MAX - 1), i32::MAX - 1);
    // the orphan grace is NOT the minimum, and is not the effective window of a rule with 300 s either way round
    assert_eq!(resolve_window_secs(None), 300);
    assert_eq!(resolve_window_secs(Some(0)), 60);
    assert_eq!(resolve_window_secs(Some(300)), 300);
    assert_ne!(resolve_window_secs(None), resolve_window_secs(Some(0)));
}

#[test]
fn qa_the_resolve_window_edge_one_ulp_either_side() {
    for (cooldown, window) in [
        (None, 300.0_f64),
        (Some(i32::MIN), 60.0),
        (Some(-1), 60.0),
        (Some(0), 60.0),
        (Some(59), 60.0),
        (Some(60), 60.0),
        (Some(61), 61.0),
        (Some(900), 900.0),
        (Some(i32::MAX), 2_147_483_647.0),
    ] {
        assert!(
            !is_past_resolve_window(window, cooldown),
            "{cooldown:?} at {window}"
        );
        assert!(
            !is_past_resolve_window(next_down(window), cooldown),
            "{cooldown:?} below {window}"
        );
        assert!(
            is_past_resolve_window(next_up(window), cooldown),
            "{cooldown:?} above {window}"
        );
        assert!(is_past_resolve_window(f64::MAX, cooldown));
        assert!(is_past_resolve_window(f64::INFINITY, cooldown));
        assert!(!is_past_resolve_window(f64::MIN, cooldown));
        assert!(!is_past_resolve_window(0.0, cooldown));
        assert!(!is_past_resolve_window(-0.0, cooldown));
        assert!(!is_past_resolve_window(f64::MIN_POSITIVE, cooldown));
        assert!(!is_past_resolve_window(f64::NAN, cooldown));
        assert!(!is_past_resolve_window(-f64::NAN, cooldown));
    }
}

#[test]
fn qa_the_advisory_lock_name_is_byte_for_byte_the_name_other_builds_use() {
    // The name is hashed by Postgres (`hashtextextended(name, 0)`) and shared by every replica of the evaluator, so a
    // rolling deploy runs two builds that must agree on it: a changed byte is two replicas that no longer exclude each other.
    let cluster = Uuid::from_u128(0xfedc_ba98_7654_3210_fedc_ba98_7654_3210);
    let server = Uuid::nil();
    let rule_id = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    let group_id = Uuid::from_u128(0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff);
    let rule_key = |dim_hash| CooldownKey::Rule { rule_id, dim_hash };
    // lower case, hyphenated, the Display of the id
    assert_eq!(
        cooldown_lock_name(cluster, server, &rule_key("0123456789abcdef")),
        "vezha:alert-cooldown:fedcba98-7654-3210-fedc-ba9876543210:00000000-0000-0000-0000-000000000000:rule:01234567-89ab-cdef-0123-456789abcdef:0123456789abcdef"
    );
    assert_eq!(
        cooldown_lock_name(cluster, server, &CooldownKey::Group { group_id }),
        "vezha:alert-cooldown:fedcba98-7654-3210-fedc-ba9876543210:00000000-0000-0000-0000-000000000000:group:ffffffff-ffff-ffff-ffff-ffffffffffff"
    );
    // the dimension text goes in as it is: empty, with colons, with multi-byte characters
    assert_eq!(
        cooldown_lock_name(cluster, server, &rule_key("")),
        "vezha:alert-cooldown:fedcba98-7654-3210-fedc-ba9876543210:00000000-0000-0000-0000-000000000000:rule:01234567-89ab-cdef-0123-456789abcdef:"
    );
    assert_eq!(
        cooldown_lock_name(cluster, server, &rule_key("a:b:rule:c")),
        "vezha:alert-cooldown:fedcba98-7654-3210-fedc-ba9876543210:00000000-0000-0000-0000-000000000000:rule:01234567-89ab-cdef-0123-456789abcdef:a:b:rule:c"
    );
    assert_eq!(
        cooldown_lock_name(cluster, server, &rule_key("\u{e9}\u{4e2d}")),
        "vezha:alert-cooldown:fedcba98-7654-3210-fedc-ba9876543210:00000000-0000-0000-0000-000000000000:rule:01234567-89ab-cdef-0123-456789abcdef:\u{e9}\u{4e2d}"
    );
    // the prefix, the two tags and the number of separators of the fixed part
    let name = cooldown_lock_name(cluster, server, &rule_key("d"));
    assert!(name.starts_with("vezha:alert-cooldown:"));
    assert_eq!(
        name.len(),
        "vezha:alert-cooldown:".len() + 36 + 1 + 36 + ":rule:".len() + 36 + 1 + 1
    );
}
