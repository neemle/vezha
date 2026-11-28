//! VEZHA-34 D3b QA (independent review): what the developer's tests leave to the sweeps, stated outright.
//!
//! * the default of `AlertThresholds::of_create` for a level that is on without a threshold (the D15 residual) is dead
//!   for every request that `validate_alert_rule_input` lets through, proved over a grid, and live only when the
//!   function is called alone;
//! * the order in which the four refusals of the input check come out, for every subset of violations;
//! * `validate_alert_rule_input` answers only its three variants and `validate_alert_rule_threshold_order` only
//!   `WarningUnreachable`;
//! * the comparisons of the order check do no arithmetic: against a model in `i64` over the extremes of `i32` and a
//!   seeded random sample;
//! * the stored flags of an update are read from the stored rule (the D16 residual is a mutation, not the code).
use crate::alert_rule::*;
use crate::alerting::Comparator;

const THRESHOLDS: [Option<i32>; 9] = [
    None,
    Some(i32::MIN),
    Some(-1),
    Some(0),
    Some(1),
    Some(79),
    Some(80),
    Some(i32::MAX - 1),
    Some(i32::MAX),
];

fn create_fields<'a>(
    comparator: &'a str,
    warn: (bool, Option<i32>),
    crit: (bool, Option<i32>),
    cooldown: Option<i32>,
) -> AlertRuleCreateFields<'a> {
    AlertRuleCreateFields {
        comparator,
        warn_enabled: warn.0,
        warn_threshold: warn.1,
        crit_enabled: crit.0,
        crit_threshold: crit.1,
        cooldown_seconds: cooldown,
    }
}

/// D15: on every request the input check lets through, a level that is on carries the threshold the request gave, so
/// the `unwrap_or(0)` of `of_create` never supplies a value; alone, it does supply 0.
#[test]
fn qa_the_default_threshold_of_a_create_is_dead_behind_the_input_check() {
    let (mut passed, mut with_default) = (0usize, 0usize);
    for comparator in ["Above", "Below", "weird"] {
        for cooldown in [None, Some(0), Some(300)] {
            for warn_enabled in [false, true] {
                for warn_threshold in THRESHOLDS {
                    for crit_enabled in [false, true] {
                        for crit_threshold in THRESHOLDS {
                            let fields = create_fields(
                                comparator,
                                (warn_enabled, warn_threshold),
                                (crit_enabled, crit_threshold),
                                cooldown,
                            );
                            let accepted =
                                validate_alert_rule_input(&AlertRuleInput::for_create(&fields))
                                    .is_ok();
                            let thresholds = AlertThresholds::of_create(&fields);
                            if accepted {
                                passed += 1;
                                // what the request said, with no default applied
                                assert_eq!(
                                    thresholds.warn,
                                    warn_enabled.then(|| warn_threshold.expect("given")),
                                    "{fields:?}"
                                );
                                assert_eq!(
                                    thresholds.crit,
                                    crit_enabled.then(|| crit_threshold.expect("given")),
                                    "{fields:?}"
                                );
                            } else if (warn_enabled && warn_threshold.is_none())
                                || (crit_enabled && crit_threshold.is_none())
                            {
                                // the requests the default WOULD change: refused first, or the comparator / cooldown did
                                with_default += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(passed > 0 && with_default > 0, "{passed} {with_default}");
    // called alone, the default is 0 (the old behaviour: not a regression, and not reachable through the input check)
    let alone =
        AlertThresholds::of_create(&create_fields("Above", (true, None), (true, None), None));
    assert_eq!((alone.warn, alone.crit), (Some(0), Some(0)));
}

/// The first refusal of the input check for every subset of its four violations (bit 0 the comparator, 1 the cooldown,
/// 2 the warning threshold missing, 3 the critical one): the lowest bit set.
#[test]
fn qa_the_input_check_names_the_first_violation_in_the_documented_order() {
    for mask in 0..16u8 {
        let fields = create_fields(
            if mask & 1 != 0 { "sideways" } else { "Above" },
            (true, if mask & 4 != 0 { None } else { Some(70) }),
            (true, if mask & 8 != 0 { None } else { Some(90) }),
            Some(if mask & 2 != 0 { 0 } else { 300 }),
        );
        let expected = match mask {
            m if m & 1 != 0 => Some(AlertRuleError::UnknownComparator),
            m if m & 2 != 0 => Some(AlertRuleError::CooldownOutOfRange),
            m if m & 4 != 0 => Some(AlertRuleError::ThresholdRequired(AlertLevel::Warning)),
            m if m & 8 != 0 => Some(AlertRuleError::ThresholdRequired(AlertLevel::Critical)),
            _ => None,
        };
        assert_eq!(
            validate_alert_rule_input(&AlertRuleInput::for_create(&fields)).err(),
            expected,
            "mask {mask:04b}"
        );
    }
}

/// The input check never answers `WarningUnreachable`, the order check answers nothing else.
#[test]
fn qa_each_check_answers_only_its_own_variants() {
    let comparators = [
        None,
        Some("Above"),
        Some("above"),
        Some("Below"),
        Some("below"),
        Some("x"),
        Some(""),
    ];
    let cooldowns = [
        None,
        Some(i32::MIN),
        Some(0),
        Some(1),
        Some(86_400),
        Some(86_401),
        Some(i32::MAX),
    ];
    for comparator in comparators {
        for cooldown in cooldowns {
            for bits in 0..16u8 {
                let level = |on: bool, given: bool| AlertLevelInput {
                    enabling: on,
                    threshold_given: given,
                };
                let input = AlertRuleInput {
                    comparator,
                    cooldown_seconds: cooldown,
                    warn: level(bits & 1 != 0, bits & 2 != 0),
                    crit: level(bits & 4 != 0, bits & 8 != 0),
                };
                assert_ne!(
                    validate_alert_rule_input(&input).err(),
                    Some(AlertRuleError::WarningUnreachable),
                    "{input:?}"
                );
            }
        }
    }
    for comparator in [None, Some(Comparator::Above), Some(Comparator::Below)] {
        for warn in THRESHOLDS {
            for crit in THRESHOLDS {
                for stored in [
                    None,
                    Some(AlertThresholds {
                        comparator,
                        warn,
                        crit,
                    }),
                    Some(AlertThresholds {
                        comparator: None,
                        warn: Some(0),
                        crit: Some(0),
                    }),
                ] {
                    let after = AlertThresholds {
                        comparator,
                        warn,
                        crit,
                    };
                    let result = validate_alert_rule_threshold_order(after, stored);
                    assert!(
                        matches!(result, Ok(()) | Err(AlertRuleError::WarningUnreachable)),
                        "{after:?} {stored:?}: {result:?}"
                    );
                }
            }
        }
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// The order check compares and never computes: the extremes of `i32` agree with a model in `i64` (Above: refused
/// when warn >= crit, Below: when warn <= crit, both levels on, a known comparator), over the grid of the extremes and
/// 300 000 seeded random pairs, for a create (`stored` None) and for a stored rule that differs.
#[test]
fn qa_the_order_check_is_a_comparison_of_the_whole_i32_range() {
    let model = |comparator: Option<Comparator>, warn: Option<i32>, crit: Option<i32>| -> bool {
        match (comparator, warn, crit) {
            (Some(Comparator::Above), Some(w), Some(c)) => i64::from(w) >= i64::from(c),
            (Some(Comparator::Below), Some(w), Some(c)) => i64::from(w) <= i64::from(c),
            _ => false,
        }
    };
    let check = |comparator: Option<Comparator>, warn: Option<i32>, crit: Option<i32>| {
        let after = AlertThresholds {
            comparator,
            warn,
            crit,
        };
        assert_eq!(
            after.warning_is_unreachable(),
            model(comparator, warn, crit),
            "{after:?}"
        );
        let refused = validate_alert_rule_threshold_order(after, None).is_err();
        assert_eq!(refused, model(comparator, warn, crit), "{after:?}");
        // a stored rule that differs in one value: judged like a create
        let other = AlertThresholds {
            comparator,
            warn: warn.map(|w| w.wrapping_add(1)),
            crit,
        };
        if other != after {
            assert_eq!(
                validate_alert_rule_threshold_order(after, Some(other)).is_err(),
                model(comparator, warn, crit),
                "{after:?} vs stored {other:?}"
            );
        }
        // the same rule: never refused
        assert!(
            validate_alert_rule_threshold_order(after, Some(after)).is_ok(),
            "{after:?}"
        );
    };
    for comparator in [None, Some(Comparator::Above), Some(Comparator::Below)] {
        for warn in THRESHOLDS {
            for crit in THRESHOLDS {
                check(comparator, warn, crit);
            }
        }
    }
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..300_000 {
        let comparator = match rng.next() % 3 {
            0 => None,
            1 => Some(Comparator::Above),
            _ => Some(Comparator::Below),
        };
        let pick = |rng: &mut Rng| match rng.next() % 6 {
            0 => None,
            _ => Some(rng.next() as i32),
        };
        let warn = pick(&mut rng);
        // the second value is the first, one off, or independent
        let crit = match rng.next() % 3 {
            0 => warn,
            1 => warn.map(|w| w.wrapping_add((rng.next() % 3) as i32).wrapping_sub(1)),
            _ => pick(&mut rng),
        };
        check(comparator, warn, crit);
    }
}

/// D16: `of_rule` and `after_update` read the stored FLAGS: a level that is off is `None` whatever its stored
/// threshold (a stale misordered value left behind by an edit never makes a rule "misordered"), a level that is on is
/// its stored threshold; an update that leaves a flag out keeps the stored flag.
#[test]
fn qa_a_stored_level_that_is_off_is_not_looked_at() {
    for warn_on in [false, true] {
        for crit_on in [false, true] {
            let stored = StoredAlertRuleFields {
                comparator: "Above",
                warn_enabled: warn_on,
                warn_threshold: 95,
                crit_enabled: crit_on,
                crit_threshold: 90,
            };
            let rule = AlertThresholds::of_rule(&stored);
            assert_eq!(rule.warn, warn_on.then_some(95));
            assert_eq!(rule.crit, crit_on.then_some(90));
            // a rule stored with both on at 95 / 90 is misordered; with either level off it is not
            assert_eq!(rule.warning_is_unreachable(), warn_on && crit_on);
            let nothing = AlertRuleUpdateFields {
                comparator: None,
                warn_enabled: None,
                warn_threshold: None,
                crit_enabled: None,
                crit_threshold: None,
                cooldown_seconds: None,
            };
            assert_eq!(
                AlertThresholds::after_update(&nothing, &stored),
                rule,
                "an empty update leaves the rule as it is"
            );
            // and an empty update never counts as enabling anything
            let input = AlertRuleInput::for_update(&nothing, warn_on, crit_on);
            assert_eq!(validate_alert_rule_input(&input), Ok(()));
        }
    }
}
