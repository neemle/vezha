//! VEZHA-34 D3b: the tests of `alert_rule`. The sweeps are the ones of the backend's `d3b_characterization.rs`, fed to the
//! moved validators and compared, through the code and text the handler gives each variant, with fingerprints that were
//! measured on the OLD validators before the move (`FNV_START`, `line`, the grids and the three constants are the same
//! on both sides, so a verdict that differs anywhere moves the fingerprint).
use crate::alert_rule::*;
use crate::alerting::Comparator;

/// The code and text the handler gives a refusal: the table of `## VEZHA-34 D3b` in `rust-backend/TESTING.md`.
fn legacy(error: AlertRuleError) -> (u64, String) {
    match error {
        AlertRuleError::UnknownComparator => (
            0x0005_0020,
            format!("comparator must be one of: {}", Comparator::spellings()),
        ),
        AlertRuleError::CooldownOutOfRange => (
            0x0005_0021,
            format!(
                "cooldownSeconds must be between {ALERT_COOLDOWN_MIN_SECONDS} and \
                 {ALERT_COOLDOWN_MAX_SECONDS}"
            ),
        ),
        AlertRuleError::ThresholdRequired(AlertLevel::Warning) => (
            0x0005_0022,
            "warnThreshold is required when warnEnabled is true".to_string(),
        ),
        AlertRuleError::ThresholdRequired(AlertLevel::Critical) => (
            0x0005_0022,
            "critThreshold is required when critEnabled is true".to_string(),
        ),
        AlertRuleError::WarningUnreachable => (
            0x0005_0025,
            "warnThreshold must be below critThreshold for an Above rule and above critThreshold \
             for a Below rule when both levels are enabled"
                .to_string(),
        ),
    }
}

type Verdict = Option<(u64, String)>;

fn verdict(result: Result<(), AlertRuleError>) -> Verdict {
    result.err().map(legacy)
}

const fn level(enabling: bool, threshold_given: bool) -> AlertLevelInput {
    AlertLevelInput {
        enabling,
        threshold_given,
    }
}

fn input_verdict(
    comparator: Option<&str>,
    cooldown_seconds: Option<i32>,
    warn: AlertLevelInput,
    crit: AlertLevelInput,
) -> Result<(), AlertRuleError> {
    validate_alert_rule_input(&AlertRuleInput {
        comparator,
        cooldown_seconds,
        warn,
        crit,
    })
}

fn fnv(hash: &mut u64, text: &str) {
    for byte in text.bytes().chain(std::iter::once(b'\n')) {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

fn line(hash: &mut u64, case: &str, verdict: &Verdict) {
    match verdict {
        None => fnv(hash, &format!("{case} => ok")),
        Some((code, text)) => fnv(hash, &format!("{case} => {code:#x} {text}")),
    }
}

fn thresholds(comparator: &str, warn: Option<i32>, crit: Option<i32>) -> AlertThresholds {
    AlertThresholds {
        comparator: Comparator::parse(comparator),
        warn,
        crit,
    }
}

fn stored<'a>(
    comparator: &'a str,
    warn: (bool, i32),
    crit: (bool, i32),
) -> StoredAlertRuleFields<'a> {
    StoredAlertRuleFields {
        comparator,
        warn_enabled: warn.0,
        warn_threshold: warn.1,
        crit_enabled: crit.0,
        crit_threshold: crit.1,
    }
}

const NONE_UPDATE: AlertRuleUpdateFields<'static> = AlertRuleUpdateFields {
    comparator: None,
    warn_enabled: None,
    warn_threshold: None,
    crit_enabled: None,
    crit_threshold: None,
    cooldown_seconds: None,
};

/// An update request checked as the handler checks it: the input, then the order of the thresholds of the merged rule.
fn update_result(
    request: &AlertRuleUpdateFields<'_>,
    rule: &StoredAlertRuleFields<'_>,
) -> Result<(), AlertRuleError> {
    validate_alert_rule_input(&AlertRuleInput::for_update(
        request,
        rule.warn_enabled,
        rule.crit_enabled,
    ))?;
    validate_alert_rule_threshold_order(
        AlertThresholds::after_update(request, rule),
        Some(AlertThresholds::of_rule(rule)),
    )
}

/// A create request checked as the handler checks it.
fn create_result(request: &AlertRuleCreateFields<'_>) -> Result<(), AlertRuleError> {
    validate_alert_rule_input(&AlertRuleInput::for_create(request))?;
    validate_alert_rule_threshold_order(AlertThresholds::of_create(request), None)
}

// ---------------------------------------------------------------------------------------------------------
// the constants and the enum
// ---------------------------------------------------------------------------------------------------------

#[test]
fn the_cooldown_bounds_are_one_second_to_one_day() {
    assert_eq!(ALERT_COOLDOWN_MIN_SECONDS, 1);
    assert_eq!(ALERT_COOLDOWN_MAX_SECONDS, 86_400);
}

#[test]
fn every_refusal_has_its_own_code_and_text() {
    let all = [
        AlertRuleError::UnknownComparator,
        AlertRuleError::CooldownOutOfRange,
        AlertRuleError::ThresholdRequired(AlertLevel::Warning),
        AlertRuleError::ThresholdRequired(AlertLevel::Critical),
        AlertRuleError::WarningUnreachable,
    ];
    let mut seen = std::collections::HashSet::new();
    for error in all {
        assert!(seen.insert(legacy(error)), "{error:?}");
    }
    assert_eq!(
        legacy(AlertRuleError::UnknownComparator).1,
        "comparator must be one of: Above, above, Below, below"
    );
    assert_eq!(
        legacy(AlertRuleError::CooldownOutOfRange).1,
        "cooldownSeconds must be between 1 and 86400"
    );
}

// ---------------------------------------------------------------------------------------------------------
// validate_alert_rule_input
// ---------------------------------------------------------------------------------------------------------

#[test]
fn the_comparator_is_judged_by_exact_spelling() {
    for text in ["Above", "above", "Below", "below"] {
        assert_eq!(
            input_verdict(Some(text), None, level(false, false), level(false, false)),
            Ok(()),
            "{text:?}"
        );
    }
    for text in [
        "",
        " ",
        "ABOVE",
        "aBove",
        " Above",
        "Above ",
        "above\n",
        "Above\0",
        "Above\u{200b}",
        "\u{feff}Above",
        "\u{410}bove",
        "\u{ff21}bove",
        "Above\u{301}",
        ">",
        "gt",
        "\u{1f4a5}",
    ] {
        assert_eq!(
            input_verdict(Some(text), None, level(false, false), level(false, false)),
            Err(AlertRuleError::UnknownComparator),
            "{text:?}"
        );
    }
    assert_eq!(
        input_verdict(None, None, level(false, false), level(false, false)),
        Ok(())
    );
}

#[test]
fn the_cooldown_is_one_second_to_one_day_inclusive() {
    for (seconds, accepted) in [
        (i32::MIN, false),
        (-1, false),
        (0, false),
        (1, true),
        (59, true),
        (60, true),
        (86_399, true),
        (86_400, true),
        (86_401, false),
        (i32::MAX, false),
    ] {
        let expected = if accepted {
            Ok(())
        } else {
            Err(AlertRuleError::CooldownOutOfRange)
        };
        assert_eq!(
            input_verdict(
                Some("Above"),
                Some(seconds),
                level(false, false),
                level(false, false)
            ),
            expected,
            "{seconds}"
        );
    }
}

#[test]
fn an_enabled_level_needs_a_threshold_and_the_warning_is_named_first() {
    let call = |warn: AlertLevelInput, crit: AlertLevelInput| {
        input_verdict(Some("Above"), Some(300), warn, crit)
    };
    let warning = Err(AlertRuleError::ThresholdRequired(AlertLevel::Warning));
    let critical = Err(AlertRuleError::ThresholdRequired(AlertLevel::Critical));
    assert_eq!(call(level(false, false), level(false, false)), Ok(()));
    assert_eq!(call(level(false, true), level(false, true)), Ok(()));
    assert_eq!(call(level(true, true), level(true, true)), Ok(()));
    assert_eq!(call(level(true, false), level(false, false)), warning);
    assert_eq!(call(level(true, false), level(true, true)), warning);
    assert_eq!(call(level(true, false), level(true, false)), warning);
    assert_eq!(call(level(false, false), level(true, false)), critical);
    assert_eq!(call(level(true, true), level(true, false)), critical);
    assert_eq!(call(level(false, true), level(true, false)), critical);
}

#[test]
fn the_checks_run_comparator_then_cooldown_then_thresholds() {
    let call = |comparator: Option<&'static str>, cooldown: Option<i32>| {
        input_verdict(comparator, cooldown, level(true, false), level(true, false))
    };
    assert_eq!(
        call(Some("x"), Some(0)),
        Err(AlertRuleError::UnknownComparator)
    );
    assert_eq!(
        call(Some("Above"), Some(0)),
        Err(AlertRuleError::CooldownOutOfRange)
    );
    assert_eq!(
        call(None, None),
        Err(AlertRuleError::ThresholdRequired(AlertLevel::Warning))
    );
    assert_eq!(
        call(None, Some(-1)),
        Err(AlertRuleError::CooldownOutOfRange)
    );
}

#[test]
fn the_input_sweep_keeps_every_verdict_of_the_old_validator() {
    let comparators: [Option<&str>; 14] = [
        None,
        Some("Above"),
        Some("above"),
        Some("Below"),
        Some("below"),
        Some("ABOVE"),
        Some(""),
        Some(" Above"),
        Some("Above "),
        Some("\u{410}bove"),
        Some(">"),
        Some("Above\u{200b}"),
        Some("be\u{0308}low"),
        Some("\u{1f4a5}"),
    ];
    let cooldowns: [Option<i32>; 13] = [
        None,
        Some(i32::MIN),
        Some(-1),
        Some(0),
        Some(1),
        Some(59),
        Some(60),
        Some(300),
        Some(86_399),
        Some(86_400),
        Some(86_401),
        Some(i32::MAX),
        Some(100_000),
    ];
    let levels = [
        level(false, false),
        level(false, true),
        level(true, false),
        level(true, true),
    ];
    let mut hash = FNV_START;
    let (mut accepted, mut by_code) = (0usize, [0usize; 3]);
    for comparator in comparators {
        for cooldown in cooldowns {
            for warn in levels {
                for crit in levels {
                    let case = format!(
                        "{comparator:?} {cooldown:?} w{}{} c{}{}",
                        u8::from(warn.enabling),
                        u8::from(warn.threshold_given),
                        u8::from(crit.enabling),
                        u8::from(crit.threshold_given)
                    );
                    let result = verdict(input_verdict(comparator, cooldown, warn, crit));
                    match &result {
                        None => accepted += 1,
                        Some((0x0005_0020, _)) => by_code[0] += 1,
                        Some((0x0005_0021, _)) => by_code[1] += 1,
                        Some((0x0005_0022, _)) => by_code[2] += 1,
                        Some(other) => panic!("a code the validator never answered: {other:?}"),
                    }
                    line(&mut hash, &case, &result);
                }
            }
        }
    }
    assert_eq!((accepted, by_code, hash), INPUT_SWEEP);
}

/// The backend's `INPUT_SWEEP` (the same grid, measured on the old validator).
const INPUT_SWEEP: (usize, [usize; 3], u64) = (315, [1872, 480, 245], 15_112_672_375_398_725_581);

// ---------------------------------------------------------------------------------------------------------
// the order of the thresholds
// ---------------------------------------------------------------------------------------------------------

#[test]
fn the_order_follows_the_evaluators_comparators() {
    let (min, max) = (i32::MIN, i32::MAX);
    // (comparator, warn, crit, refused)
    #[allow(clippy::type_complexity)]
    let table: [(&str, Option<i32>, Option<i32>, bool); 30] = [
        ("Above", Some(70), Some(90), false),
        ("Above", Some(89), Some(90), false),
        ("Above", Some(90), Some(90), true),
        ("Above", Some(91), Some(90), true),
        ("above", Some(91), Some(90), true),
        ("Above", Some(min), Some(max), false),
        ("Above", Some(max), Some(min), true),
        ("Above", Some(max), Some(max), true),
        ("Above", Some(max - 1), Some(max), false),
        ("Below", Some(30), Some(10), false),
        ("Below", Some(11), Some(10), false),
        ("Below", Some(10), Some(10), true),
        ("Below", Some(9), Some(10), true),
        ("below", Some(9), Some(10), true),
        ("Below", Some(max), Some(min), false),
        ("Below", Some(min), Some(max), true),
        ("Below", Some(min), Some(min), true),
        ("Above", Some(70), None, false),
        ("Above", None, Some(70), false),
        ("Above", None, None, false),
        ("Below", Some(70), None, false),
        ("Below", None, Some(70), false),
        // a comparator the evaluator does not know never fires: there is no order to keep
        ("ABOVE", Some(95), Some(90), false),
        ("", Some(1), Some(1), false),
        ("weird", Some(30), Some(10), false),
        ("weird", Some(10), Some(30), false),
        (">", Some(95), Some(90), false),
        ("Above ", Some(95), Some(90), false),
        ("\u{410}bove", Some(95), Some(90), false),
        ("below\n", Some(1), Some(2), false),
    ];
    for (comparator, warn, crit, expected) in table {
        let after = thresholds(comparator, warn, crit);
        assert_eq!(after.warning_is_unreachable(), expected, "{after:?}");
        let want = if expected {
            Err(AlertRuleError::WarningUnreachable)
        } else {
            Ok(())
        };
        assert_eq!(
            validate_alert_rule_threshold_order(after, None),
            want,
            "{comparator:?} {warn:?} {crit:?}"
        );
    }
}

#[test]
fn a_rule_left_as_stored_is_never_refused_and_any_change_is() {
    let refusal = Err(AlertRuleError::WarningUnreachable);
    let misordered = thresholds("Above", Some(95), Some(90));
    assert_eq!(
        validate_alert_rule_threshold_order(misordered, Some(misordered)),
        Ok(())
    );
    for (after, expected_refusal) in [
        (thresholds("Above", Some(96), Some(90)), true),
        (thresholds("Above", Some(95), Some(89)), true),
        (thresholds("Above", Some(95), Some(95)), true),
        (thresholds("Above", Some(95), Some(96)), false),
        (thresholds("Above", Some(70), Some(90)), false),
        (thresholds("Below", Some(90), Some(95)), true),
        (thresholds("Below", Some(95), Some(90)), false),
    ] {
        let expected = if expected_refusal { refusal } else { Ok(()) };
        assert_eq!(
            validate_alert_rule_threshold_order(after, Some(misordered)),
            expected,
            "{after:?}"
        );
    }
    // a stored rule with another comparator, or one that was fine, or an unknown comparator
    let stored_below = thresholds("Below", Some(95), Some(90));
    assert_eq!(
        validate_alert_rule_threshold_order(misordered, Some(stored_below)),
        refusal
    );
    let fine = thresholds("Above", Some(70), Some(90));
    assert_eq!(
        validate_alert_rule_threshold_order(misordered, Some(fine)),
        refusal
    );
    let legacy = thresholds("weird", Some(95), Some(90));
    assert_eq!(
        validate_alert_rule_threshold_order(legacy, Some(legacy)),
        Ok(())
    );
    assert_eq!(
        validate_alert_rule_threshold_order(misordered, Some(legacy)),
        refusal
    );
    // a level that is off is not part of the comparison
    assert_eq!(
        validate_alert_rule_threshold_order(thresholds("Above", None, Some(90)), Some(misordered)),
        Ok(())
    );
}

#[test]
fn the_order_sweep_keeps_every_verdict_of_the_old_validator() {
    let comparators = ["Above", "below", "ABOVE"];
    let values: [Option<i32>; 9] = [
        None,
        Some(i32::MIN),
        Some(-1),
        Some(0),
        Some(1),
        Some(89),
        Some(90),
        Some(91),
        Some(i32::MAX),
    ];
    let mut hash = FNV_START;
    let (mut refused_count, mut total) = (0usize, 0usize);
    for comparator in comparators {
        for warn in values {
            for crit in values {
                let after = thresholds(comparator, warn, crit);
                let stored_options: [Option<AlertThresholds>; 5] = [
                    None,
                    Some(after),
                    Some(thresholds(
                        comparator,
                        warn.map(|w| w.wrapping_add(1)),
                        crit,
                    )),
                    Some(thresholds("Below", warn, crit)),
                    Some(thresholds("weird", warn, crit)),
                ];
                for (index, stored) in stored_options.into_iter().enumerate() {
                    let result = verdict(validate_alert_rule_threshold_order(after, stored));
                    total += 1;
                    if result.is_some() {
                        refused_count += 1;
                    }
                    line(
                        &mut hash,
                        &format!("{comparator} {warn:?} {crit:?} stored#{index}"),
                        &result,
                    );
                }
            }
        }
    }
    assert_eq!((total, refused_count, hash), ORDER_SWEEP);
}

/// The backend's `ORDER_SWEEP` (the same grid, measured on the old validator).
const ORDER_SWEEP: (usize, usize, u64) = (1215, 252, 3_293_484_452_706_984_027);

// ---------------------------------------------------------------------------------------------------------
// the plain-data views: create, update, stored
// ---------------------------------------------------------------------------------------------------------

#[test]
fn a_create_request_maps_to_the_input_and_the_thresholds() {
    let create = AlertRuleCreateFields {
        comparator: "Above",
        warn_enabled: true,
        warn_threshold: None,
        crit_enabled: false,
        crit_threshold: Some(5),
        cooldown_seconds: Some(120),
    };
    assert_eq!(
        AlertRuleInput::for_create(&create),
        AlertRuleInput {
            comparator: Some("Above"),
            cooldown_seconds: Some(120),
            warn: level(true, false),
            crit: level(false, true),
        }
    );
    // the order check sees a threshold of 0 for the level that is on, and nothing for the one that is off
    assert_eq!(
        AlertThresholds::of_create(&create),
        thresholds("Above", Some(0), None)
    );
}

#[test]
fn an_update_request_enables_a_level_only_when_it_is_stored_as_off() {
    let request = AlertRuleUpdateFields {
        warn_enabled: Some(true),
        crit_enabled: Some(true),
        ..NONE_UPDATE
    };
    for (stored_warn, stored_crit) in [(false, false), (false, true), (true, false), (true, true)] {
        let input = AlertRuleInput::for_update(&request, stored_warn, stored_crit);
        assert_eq!(input.warn.enabling, !stored_warn);
        assert_eq!(input.crit.enabling, !stored_crit);
        assert_eq!(input.comparator, None);
    }
    // `Some(false)` and an absent flag never enable
    for flag in [None, Some(false)] {
        let request = AlertRuleUpdateFields {
            warn_enabled: flag,
            crit_enabled: flag,
            ..NONE_UPDATE
        };
        let input = AlertRuleInput::for_update(&request, false, false);
        assert!(!input.warn.enabling && !input.crit.enabling, "{flag:?}");
    }
    // a threshold is "given" whatever the stored flag says
    let request = AlertRuleUpdateFields {
        warn_threshold: Some(0),
        ..NONE_UPDATE
    };
    let input = AlertRuleInput::for_update(&request, true, true);
    assert_eq!(
        (input.warn.threshold_given, input.crit.threshold_given),
        (true, false)
    );
}

#[test]
fn the_rule_after_an_update_keeps_what_the_request_leaves_out() {
    let rule = stored("Above", (true, 70), (false, 90));
    assert_eq!(
        AlertThresholds::of_rule(&rule),
        thresholds("Above", Some(70), None)
    );
    assert_eq!(
        AlertThresholds::after_update(&NONE_UPDATE, &rule),
        thresholds("Above", Some(70), None)
    );
    let request = AlertRuleUpdateFields {
        comparator: Some("below"),
        warn_enabled: Some(false),
        crit_enabled: Some(true),
        warn_threshold: Some(1),
        crit_threshold: None,
        cooldown_seconds: Some(9),
    };
    // the warning is switched off (its new threshold is not looked at), critical is on with its stored threshold
    assert_eq!(
        AlertThresholds::after_update(&request, &rule),
        thresholds("below", None, Some(90))
    );
    // an unknown stored comparator stays unknown
    let legacy = stored("weird", (true, 1), (true, 2));
    assert_eq!(AlertThresholds::of_rule(&legacy).comparator, None);
    assert_eq!(
        AlertThresholds::after_update(&NONE_UPDATE, &legacy).comparator,
        None
    );
}

// ---------------------------------------------------------------------------------------------------------
// the update and create sweeps
// ---------------------------------------------------------------------------------------------------------

#[test]
fn the_update_sweep_keeps_every_verdict_of_the_old_validators() {
    let comparators = ["Above", "Below", "weird"];
    let levels = [(false, 0), (true, 70), (true, 95)];
    let comparator_opts: [Option<&str>; 4] = [None, Some("Above"), Some("Below"), Some("bad")];
    let enabled_opts: [Option<bool>; 3] = [None, Some(true), Some(false)];
    let threshold_opts: [Option<i32>; 4] = [None, Some(0), Some(80), Some(100)];
    let cooldown_opts: [Option<i32>; 3] = [None, Some(0), Some(300)];
    let mut hash = FNV_START;
    let (mut total, mut accepted) = (0usize, 0usize);
    for stored_comparator in comparators {
        for warn in levels {
            for crit in levels {
                let rule = stored(stored_comparator, warn, crit);
                for comparator in comparator_opts {
                    for warn_enabled in enabled_opts {
                        for warn_threshold in threshold_opts {
                            for crit_enabled in enabled_opts {
                                for crit_threshold in threshold_opts {
                                    for cooldown in cooldown_opts {
                                        let request = AlertRuleUpdateFields {
                                            comparator,
                                            warn_enabled,
                                            warn_threshold,
                                            crit_enabled,
                                            crit_threshold,
                                            cooldown_seconds: cooldown,
                                        };
                                        let result = verdict(update_result(&request, &rule));
                                        total += 1;
                                        if result.is_none() {
                                            accepted += 1;
                                        }
                                        line(
                                            &mut hash,
                                            &format!(
                                                "{stored_comparator} {warn:?} {crit:?} | {comparator:?} {warn_enabled:?} {warn_threshold:?} {crit_enabled:?} {crit_threshold:?} {cooldown:?}"
                                            ),
                                            &result,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!((total, accepted, hash), UPDATE_SWEEP);
}

/// The backend's `UPDATE_SWEEP` (the same grid, measured on the old validators).
const UPDATE_SWEEP: (usize, usize, u64) = (46_656, 18_594, 4_962_649_835_264_251_909);

#[test]
fn the_create_sweep_keeps_every_verdict_of_the_old_validators() {
    let comparators = ["Above", "above", "Below", "below", "ABOVE", ""];
    let thresholds: [Option<i32>; 5] = [None, Some(0), Some(50), Some(90), Some(i32::MAX)];
    let cooldowns: [Option<i32>; 4] = [None, Some(0), Some(300), Some(86_401)];
    let mut hash = FNV_START;
    let (mut total, mut accepted) = (0usize, 0usize);
    for comparator in comparators {
        for warn_enabled in [false, true] {
            for warn_threshold in thresholds {
                for crit_enabled in [false, true] {
                    for crit_threshold in thresholds {
                        for cooldown in cooldowns {
                            let request = AlertRuleCreateFields {
                                comparator,
                                warn_enabled,
                                warn_threshold,
                                crit_enabled,
                                crit_threshold,
                                cooldown_seconds: cooldown,
                            };
                            let result = verdict(create_result(&request));
                            total += 1;
                            if result.is_none() {
                                accepted += 1;
                            }
                            line(
                                &mut hash,
                                &format!(
                                    "{comparator:?} {warn_enabled} {warn_threshold:?} {crit_enabled} {crit_threshold:?} {cooldown:?}"
                                ),
                                &result,
                            );
                        }
                    }
                }
            }
        }
    }
    assert_eq!((total, accepted, hash), CREATE_SWEEP);
}

/// The backend's `CREATE_SWEEP` (the same grid, measured on the old validators).
const CREATE_SWEEP: (usize, usize, u64) = (2400, 568, 5_087_066_320_622_369_917);

// VEZHA-34 D3b QA (independent review): the tests of `alert_rule_tests/qa.rs`
mod qa;
