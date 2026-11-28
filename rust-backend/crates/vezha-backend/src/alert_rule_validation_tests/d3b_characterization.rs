//! VEZHA-34 D3b (step 1, written against the OLD validators in `http/alerts.rs`): the table-driven
//! characterization of every alert-rule body check that moves into `vezha_domain::alert_rule`. It names
//! only the entry points that survive the move (the `AlertRuleInput` / `AlertThresholds` struct literals, the
//! four `validate_alert_rule_*` functions and the DTOs), so it runs unchanged on the old and on the new code.
//!
//! Three layers: literal tables (the case, the code and the exact text), generated sweeps whose verdicts are
//! folded into a FNV-1a fingerprint pinned from the OLD code (a difference in ANY of thousands of verdicts
//! changes it), and the JSON accept / reject behaviour of the two request bodies (they stay in the backend,
//! serde derives untouched; this pins it).

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::datetime::test_support::utc;
use crate::{
    AlertLevelInput, AlertRule, AlertRuleInput, AlertThresholds, ApiError, CreateAlertRuleRequest,
    UpdateAlertRuleRequest, validate_alert_rule_create, validate_alert_rule_input,
    validate_alert_rule_threshold_order, validate_alert_rule_update,
};
use vezha_domain::alerting::Comparator;

const FILTER: u64 = 0x0005_001F;
const COMPARATOR: u64 = 0x0005_0020;
const COOLDOWN: u64 = 0x0005_0021;
const REQUIRED: u64 = 0x0005_0022;
const ORDER: u64 = 0x0005_0025;

const COMPARATOR_TEXT: &str = "comparator must be one of: Above, above, Below, below";
const COOLDOWN_TEXT: &str = "cooldownSeconds must be between 1 and 86400";
const WARN_REQUIRED_TEXT: &str = "warnThreshold is required when warnEnabled is true";
const CRIT_REQUIRED_TEXT: &str = "critThreshold is required when critEnabled is true";
const ORDER_TEXT: &str = "warnThreshold must be below critThreshold for an Above rule and above \
                          critThreshold for a Below rule when both levels are enabled";

/// `(code, text)` of a refusal, `None` for an accepted body. Every refusal is a 400 with no `Retry-After`.
type Verdict = Option<(u64, String)>;

fn verdict(result: Result<(), ApiError>) -> Verdict {
    result.err().map(|error| {
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.retry_after, None);
        (error.code, error.message)
    })
}

fn refused(code: u64, text: &str) -> Verdict {
    Some((code, text.to_string()))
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
) -> Verdict {
    verdict(validate_alert_rule_input(&AlertRuleInput {
        comparator,
        cooldown_seconds,
        warn,
        crit,
    }))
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

// ---------------------------------------------------------------------------------------------------------
// validate_alert_rule_input: literal tables
// ---------------------------------------------------------------------------------------------------------

#[test]
fn d3b_the_comparator_is_judged_by_exact_spelling() {
    let accepted = ["Above", "above", "Below", "below"];
    for text in accepted {
        assert_eq!(
            input_verdict(Some(text), None, level(false, false), level(false, false)),
            None,
            "{text:?}"
        );
    }
    let refused_texts = [
        "",
        " ",
        "ABOVE",
        "BELOW",
        "aBove",
        "bElow",
        " Above",
        "Above ",
        "above\n",
        "\tbelow",
        "Above\0",
        "Above\u{200b}",
        "\u{feff}Above",
        "\u{410}bove",
        "\u{0391}bove",
        "\u{ff21}bove",
        "Abov\u{e9}",
        "Ab\u{ad}ove",
        ">",
        ">=",
        "<",
        "<=",
        "gt",
        "Above,above",
        "Above\u{301}",
        "above below",
        "\u{1f4a5}",
        "null",
        "0",
        "true",
    ];
    for text in refused_texts {
        assert_eq!(
            input_verdict(Some(text), None, level(false, false), level(false, false)),
            refused(COMPARATOR, COMPARATOR_TEXT),
            "{text:?}"
        );
    }
    let long = "Above".repeat(40_000);
    assert_eq!(
        input_verdict(Some(&long), None, level(false, false), level(false, false)),
        refused(COMPARATOR, COMPARATOR_TEXT)
    );
    // an absent comparator is not looked at (an update that leaves it out)
    assert_eq!(
        input_verdict(None, None, level(false, false), level(false, false)),
        None
    );
}

#[test]
fn d3b_the_cooldown_is_one_second_to_one_day_inclusive() {
    let table: [(i32, bool); 18] = [
        (i32::MIN, false),
        (i32::MIN + 1, false),
        (-86_400, false),
        (-1, false),
        (0, false),
        (1, true),
        (2, true),
        (59, true),
        (60, true),
        (61, true),
        (300, true),
        (86_399, true),
        (86_400, true),
        (86_401, false),
        (86_460, false),
        (1_000_000, false),
        (i32::MAX - 1, false),
        (i32::MAX, false),
    ];
    for (seconds, accepted) in table {
        let expected = if accepted {
            None
        } else {
            refused(COOLDOWN, COOLDOWN_TEXT)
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
fn d3b_an_enabled_level_needs_a_threshold_and_the_warning_is_named_first() {
    // (warn.enabling, warn.threshold_given, crit.enabling, crit.threshold_given, verdict)
    #[allow(clippy::type_complexity)]
    let table: [(bool, bool, bool, bool, Verdict); 16] = [
        (false, false, false, false, None),
        (false, false, false, true, None),
        (false, true, false, false, None),
        (false, true, false, true, None),
        (true, true, false, false, None),
        (true, true, false, true, None),
        (false, false, true, true, None),
        (false, true, true, true, None),
        (true, true, true, true, None),
        (
            true,
            false,
            false,
            false,
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            true,
            false,
            false,
            true,
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            true,
            false,
            true,
            true,
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            true,
            false,
            true,
            false,
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            false,
            false,
            true,
            false,
            refused(REQUIRED, CRIT_REQUIRED_TEXT),
        ),
        (
            false,
            true,
            true,
            false,
            refused(REQUIRED, CRIT_REQUIRED_TEXT),
        ),
        (
            true,
            true,
            true,
            false,
            refused(REQUIRED, CRIT_REQUIRED_TEXT),
        ),
    ];
    for (warn_on, warn_given, crit_on, crit_given, expected) in table {
        assert_eq!(
            input_verdict(
                Some("Above"),
                Some(300),
                level(warn_on, warn_given),
                level(crit_on, crit_given)
            ),
            expected,
            "warn {warn_on}/{warn_given}, crit {crit_on}/{crit_given}"
        );
    }
}

#[test]
fn d3b_the_checks_run_comparator_then_cooldown_then_thresholds() {
    let bad_everything = |comparator: Option<&'static str>, cooldown: Option<i32>| {
        input_verdict(comparator, cooldown, level(true, false), level(true, false))
    };
    assert_eq!(
        bad_everything(Some("x"), Some(0)),
        refused(COMPARATOR, COMPARATOR_TEXT)
    );
    assert_eq!(
        bad_everything(Some("Above"), Some(0)),
        refused(COOLDOWN, COOLDOWN_TEXT)
    );
    assert_eq!(
        bad_everything(Some("Above"), Some(86_401)),
        refused(COOLDOWN, COOLDOWN_TEXT)
    );
    assert_eq!(
        bad_everything(None, None),
        refused(REQUIRED, WARN_REQUIRED_TEXT)
    );
    assert_eq!(
        bad_everything(None, Some(-1)),
        refused(COOLDOWN, COOLDOWN_TEXT)
    );
}

#[test]
fn d3b_the_input_sweep_keeps_every_verdict() {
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
                    let result = input_verdict(comparator, cooldown, warn, crit);
                    match &result {
                        None => accepted += 1,
                        Some((COMPARATOR, _)) => by_code[0] += 1,
                        Some((COOLDOWN, _)) => by_code[1] += 1,
                        Some((REQUIRED, _)) => by_code[2] += 1,
                        Some(other) => panic!("a code the validator never answered: {other:?}"),
                    }
                    line(&mut hash, &case, &result);
                }
            }
        }
    }
    assert_eq!(
        (accepted, by_code, hash),
        INPUT_SWEEP,
        "the verdicts of the input sweep changed: (accepted, [comparator, cooldown, required], fingerprint)"
    );
}

/// `(accepted, [comparator, cooldown, required], fingerprint)` measured on the OLD validator (14 x 13 x 16 = 2912).
const INPUT_SWEEP: (usize, [usize; 3], u64) = (315, [1872, 480, 245], 15_112_672_375_398_725_581);

// ---------------------------------------------------------------------------------------------------------
// validate_alert_rule_threshold_order
// ---------------------------------------------------------------------------------------------------------

fn thresholds(comparator: &str, warn: Option<i32>, crit: Option<i32>) -> AlertThresholds {
    AlertThresholds {
        comparator: Comparator::parse(comparator),
        warn,
        crit,
    }
}

fn order_verdict(after: AlertThresholds, stored: Option<AlertThresholds>) -> Verdict {
    verdict(validate_alert_rule_threshold_order(after, stored))
}

#[test]
fn d3b_the_order_table_for_both_directions_and_every_edge() {
    let (min, max) = (i32::MIN, i32::MAX);
    // (comparator, warn, crit, refused on create)
    #[allow(clippy::type_complexity)]
    let table: [(&str, Option<i32>, Option<i32>, bool); 44] = [
        ("Above", Some(70), Some(90), false),
        ("Above", Some(89), Some(90), false),
        ("Above", Some(90), Some(90), true),
        ("Above", Some(91), Some(90), true),
        ("above", Some(91), Some(90), true),
        ("Above", Some(-10), Some(-5), false),
        ("Above", Some(-5), Some(-10), true),
        ("Above", Some(0), Some(0), true),
        ("Above", Some(0), Some(1), false),
        ("Above", Some(min), Some(max), false),
        ("Above", Some(max), Some(min), true),
        ("Above", Some(max), Some(max), true),
        ("Above", Some(min), Some(min), true),
        ("Above", Some(max - 1), Some(max), false),
        ("Above", Some(min), Some(min + 1), false),
        ("Below", Some(30), Some(10), false),
        ("Below", Some(11), Some(10), false),
        ("Below", Some(10), Some(10), true),
        ("Below", Some(9), Some(10), true),
        ("below", Some(9), Some(10), true),
        ("Below", Some(-5), Some(-10), false),
        ("Below", Some(-10), Some(-5), true),
        ("Below", Some(0), Some(0), true),
        ("Below", Some(1), Some(0), false),
        ("Below", Some(max), Some(min), false),
        ("Below", Some(min), Some(max), true),
        ("Below", Some(min), Some(min), true),
        ("Below", Some(max), Some(max), true),
        ("Above", Some(70), None, false),
        ("Above", None, Some(70), false),
        ("Above", None, None, false),
        ("Below", Some(70), None, false),
        ("Below", None, Some(70), false),
        ("Below", None, None, false),
        // a comparator the evaluator does not know never fires: there is no order to keep
        ("ABOVE", Some(95), Some(90), false),
        ("", Some(1), Some(1), false),
        ("weird", Some(10), Some(30), false),
        ("weird", Some(30), Some(10), false),
        (">", Some(95), Some(90), false),
        ("Above ", Some(95), Some(90), false),
        ("\u{410}bove", Some(95), Some(90), false),
        ("Above\u{200b}", Some(95), Some(90), false),
        ("\u{ff22}elow", Some(1), Some(2), false),
        ("below\n", Some(1), Some(2), false),
    ];
    for (comparator, warn, crit, expected) in table {
        let after = thresholds(comparator, warn, crit);
        let result = order_verdict(after, None);
        let want = if expected {
            refused(ORDER, ORDER_TEXT)
        } else {
            None
        };
        assert_eq!(result, want, "{comparator:?} {warn:?} {crit:?}");
    }
}

#[test]
fn d3b_a_rule_left_as_stored_is_never_refused_and_any_change_is() {
    let misordered = thresholds("Above", Some(95), Some(90));
    // the same rule as stored: accepted
    assert_eq!(order_verdict(misordered, Some(misordered)), None);
    // one field changed: refused when the result is still (or newly) unreachable, accepted when repaired
    for (after, expected_refusal) in [
        (thresholds("Above", Some(96), Some(90)), true),
        (thresholds("Above", Some(95), Some(89)), true),
        (thresholds("Above", Some(95), Some(95)), true),
        (thresholds("Above", Some(90), Some(90)), true),
        (thresholds("Above", Some(95), Some(96)), false),
        (thresholds("Above", Some(70), Some(90)), false),
        (thresholds("Below", Some(90), Some(95)), true),
        (thresholds("Below", Some(95), Some(90)), false),
    ] {
        let expected = if expected_refusal {
            refused(ORDER, ORDER_TEXT)
        } else {
            None
        };
        assert_eq!(order_verdict(after, Some(misordered)), expected);
    }
    // stored with the OTHER comparator: a flip to the misordered rule is refused
    let stored_below = thresholds("Below", Some(95), Some(90));
    assert_eq!(
        order_verdict(misordered, Some(stored_below)),
        refused(ORDER, ORDER_TEXT)
    );
    // a stored rule that was fine and is made misordered: refused
    let fine = thresholds("Above", Some(70), Some(90));
    assert_eq!(
        order_verdict(misordered, Some(fine)),
        refused(ORDER, ORDER_TEXT)
    );
    // a level that is off is not part of the comparison, whatever the stored rule was
    assert_eq!(
        order_verdict(thresholds("Above", None, Some(90)), Some(misordered)),
        None
    );
    // a stored rule with an unknown comparator, the request names a known one: refused if unreachable
    let legacy = thresholds("weird", Some(95), Some(90));
    assert_eq!(order_verdict(legacy, Some(legacy)), None);
    assert_eq!(
        order_verdict(misordered, Some(legacy)),
        refused(ORDER, ORDER_TEXT)
    );
}

#[test]
fn d3b_the_order_sweep_keeps_every_verdict() {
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
                    let result = order_verdict(after, stored);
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
    assert_eq!(
        (total, refused_count, hash),
        ORDER_SWEEP,
        "the verdicts of the order sweep changed: (cases, refused, fingerprint)"
    );
}

/// `(cases, refused, fingerprint)` measured on the OLD validator (3 x 9 x 9 x 5 = 1215).
const ORDER_SWEEP: (usize, usize, u64) = (1215, 252, 3_293_484_452_706_984_027);

// ---------------------------------------------------------------------------------------------------------
// the update: the request merged with the stored rule
// ---------------------------------------------------------------------------------------------------------

fn stored(comparator: &str, warn: (bool, i32), crit: (bool, i32)) -> AlertRule {
    AlertRule {
        id: uuid::Uuid::from_u128(1),
        user_id: uuid::Uuid::from_u128(2),
        cluster_id: uuid::Uuid::from_u128(3),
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
        created_at: utc(2026, 1, 1, 0, 0, 0),
    }
}

fn update_of(body: Value) -> UpdateAlertRuleRequest {
    serde_json::from_value(body.clone()).unwrap_or_else(|error| panic!("{body}: {error}"))
}

fn update_verdict(rule: &AlertRule, body: Value) -> Verdict {
    verdict(validate_alert_rule_update(&update_of(body), rule))
}

#[test]
fn d3b_the_update_validates_the_request_merged_with_the_stored_rule() {
    let base = stored("Above", (true, 70), (true, 90));
    let misordered = stored("Above", (true, 95), (true, 90));
    let warn_off = stored("Above", (false, 70), (true, 90));
    let both_off = stored("Above", (false, 0), (false, 0));
    let crit_off = stored("Above", (true, 70), (false, 0));
    let legacy = stored("weird", (true, 95), (true, 90));
    let order = || refused(ORDER, ORDER_TEXT);
    // (label, stored rule, request body, verdict)
    #[allow(clippy::type_complexity)]
    let table: Vec<(&str, &AlertRule, Value, Verdict)> = vec![
        ("an empty body", &base, json!({}), None),
        (
            "a null for every field",
            &base,
            json!({"comparator": null, "warnEnabled": null, "warnThreshold": null, "critEnabled": null, "critThreshold": null, "cooldownSeconds": null}),
            None,
        ),
        (
            "the stored values sent back",
            &base,
            json!({"comparator": "Above", "warnEnabled": true, "warnThreshold": 70, "critEnabled": true, "critThreshold": 90, "cooldownSeconds": 300}),
            None,
        ),
        (
            "warning moved above critical",
            &base,
            json!({"warnThreshold": 95}),
            order(),
        ),
        (
            "warning moved onto critical",
            &base,
            json!({"warnThreshold": 90}),
            order(),
        ),
        (
            "warning moved just below critical",
            &base,
            json!({"warnThreshold": 89}),
            None,
        ),
        (
            "critical moved below warning",
            &base,
            json!({"critThreshold": 60}),
            order(),
        ),
        (
            "critical moved onto warning",
            &base,
            json!({"critThreshold": 70}),
            order(),
        ),
        (
            "critical moved just above warning",
            &base,
            json!({"critThreshold": 71}),
            None,
        ),
        (
            "both moved, still ordered",
            &base,
            json!({"warnThreshold": 10, "critThreshold": 20}),
            None,
        ),
        (
            "both moved, swapped",
            &base,
            json!({"warnThreshold": 20, "critThreshold": 10}),
            order(),
        ),
        (
            "the comparator flipped to Below",
            &base,
            json!({"comparator": "Below"}),
            order(),
        ),
        (
            "the comparator flipped with the thresholds",
            &base,
            json!({"comparator": "below", "warnThreshold": 90, "critThreshold": 70}),
            None,
        ),
        (
            "the comparator to the same one",
            &base,
            json!({"comparator": "above"}),
            None,
        ),
        (
            "a stored misordered rule, another field changed",
            &misordered,
            json!({"cooldownSeconds": 120}),
            None,
        ),
        (
            "a stored misordered rule, the same thresholds sent back",
            &misordered,
            json!({"warnThreshold": 95, "critThreshold": 90, "comparator": "Above", "warnEnabled": true, "critEnabled": true}),
            None,
        ),
        (
            "a stored misordered rule, warning changed",
            &misordered,
            json!({"warnThreshold": 96}),
            order(),
        ),
        (
            "a stored misordered rule, critical raised but still under the warning",
            &misordered,
            json!({"critThreshold": 91}),
            order(),
        ),
        (
            "a stored misordered rule, critical raised over the warning",
            &misordered,
            json!({"critThreshold": 96}),
            None,
        ),
        (
            "a stored misordered rule, critical lowered",
            &misordered,
            json!({"critThreshold": 89}),
            order(),
        ),
        (
            "a stored misordered rule, critical switched off",
            &misordered,
            json!({"critEnabled": false}),
            None,
        ),
        (
            "a stored misordered rule, repaired",
            &misordered,
            json!({"warnThreshold": 50}),
            None,
        ),
        (
            "a stored misordered rule, comparator changed",
            &misordered,
            json!({"comparator": "Below"}),
            None,
        ),
        (
            "the warning switched on without a threshold",
            &warn_off,
            json!({"warnEnabled": true}),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            "the warning switched on with a threshold of 0",
            &warn_off,
            json!({"warnEnabled": true, "warnThreshold": 0}),
            None,
        ),
        (
            "the warning switched on with a threshold above critical",
            &warn_off,
            json!({"warnEnabled": true, "warnThreshold": 90}),
            order(),
        ),
        (
            "the warning switched on, a threshold sent as null",
            &warn_off,
            json!({"warnEnabled": true, "warnThreshold": null}),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            "a threshold for a level that stays off",
            &warn_off,
            json!({"warnThreshold": 99}),
            None,
        ),
        (
            "the warning off and sent as off",
            &warn_off,
            json!({"warnEnabled": false}),
            None,
        ),
        (
            "a level already on, enabled again, no threshold",
            &base,
            json!({"warnEnabled": true}),
            None,
        ),
        (
            "a level already on, enabled again, critical too",
            &base,
            json!({"warnEnabled": true, "critEnabled": true}),
            None,
        ),
        (
            "both switched on, no thresholds",
            &both_off,
            json!({"warnEnabled": true, "critEnabled": true}),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            "both switched on, the warning has one",
            &both_off,
            json!({"warnEnabled": true, "critEnabled": true, "warnThreshold": 5}),
            refused(REQUIRED, CRIT_REQUIRED_TEXT),
        ),
        (
            "both switched on, both have one, ordered",
            &both_off,
            json!({"warnEnabled": true, "critEnabled": true, "warnThreshold": 5, "critThreshold": 6}),
            None,
        ),
        (
            "both switched on, equal",
            &both_off,
            json!({"warnEnabled": true, "critEnabled": true, "warnThreshold": 5, "critThreshold": 5}),
            order(),
        ),
        (
            "critical switched on without a threshold",
            &crit_off,
            json!({"critEnabled": true}),
            refused(REQUIRED, CRIT_REQUIRED_TEXT),
        ),
        (
            "critical switched on below the warning",
            &crit_off,
            json!({"critEnabled": true, "critThreshold": 50}),
            order(),
        ),
        (
            "critical switched on above the warning",
            &crit_off,
            json!({"critEnabled": true, "critThreshold": 80}),
            None,
        ),
        (
            "critical's stored threshold ignored while off",
            &crit_off,
            json!({"warnThreshold": 1000}),
            None,
        ),
        (
            "an unknown comparator",
            &base,
            json!({"comparator": "ABOVE"}),
            refused(COMPARATOR, COMPARATOR_TEXT),
        ),
        (
            "an empty comparator",
            &base,
            json!({"comparator": ""}),
            refused(COMPARATOR, COMPARATOR_TEXT),
        ),
        (
            "a cooldown of 0",
            &base,
            json!({"cooldownSeconds": 0}),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "a negative cooldown",
            &base,
            json!({"cooldownSeconds": -5}),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "a cooldown over a day",
            &base,
            json!({"cooldownSeconds": 86_401}),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "a cooldown of a day",
            &base,
            json!({"cooldownSeconds": 86_400}),
            None,
        ),
        (
            "a cooldown of a second",
            &base,
            json!({"cooldownSeconds": 1}),
            None,
        ),
        (
            "the comparator before the cooldown",
            &base,
            json!({"comparator": "x", "cooldownSeconds": 0}),
            refused(COMPARATOR, COMPARATOR_TEXT),
        ),
        (
            "the cooldown before the thresholds",
            &warn_off,
            json!({"cooldownSeconds": 0, "warnEnabled": true}),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "the required threshold before the order",
            &warn_off,
            json!({"warnEnabled": true, "critThreshold": 0}),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            "the largest warning against a stored critical",
            &base,
            json!({"warnThreshold": i32::MAX}),
            order(),
        ),
        (
            "the smallest critical against a stored warning",
            &base,
            json!({"critThreshold": i32::MIN}),
            order(),
        ),
        (
            "the smallest warning",
            &base,
            json!({"warnThreshold": i32::MIN}),
            None,
        ),
        (
            "the largest critical",
            &base,
            json!({"critThreshold": i32::MAX}),
            None,
        ),
        (
            "a legacy rule (unknown comparator), nothing changed",
            &legacy,
            json!({}),
            None,
        ),
        (
            "a legacy rule, the cooldown changed",
            &legacy,
            json!({"cooldownSeconds": 120}),
            None,
        ),
        (
            "a legacy rule, repaired to a known comparator that is unreachable",
            &legacy,
            json!({"comparator": "Above"}),
            order(),
        ),
        (
            "a legacy rule, repaired to a known comparator that is fine",
            &legacy,
            json!({"comparator": "Below"}),
            None,
        ),
        (
            "a legacy rule, the thresholds swapped",
            &legacy,
            json!({"warnThreshold": 10, "critThreshold": 20}),
            None,
        ),
    ];
    for (label, rule, body, expected) in table {
        assert_eq!(update_verdict(rule, body), expected, "{label}");
    }
}

#[test]
fn d3b_the_update_runs_the_filter_first_and_never_repeats_what_the_caller_sent() {
    let base = stored("Above", (true, 70), (true, 90));
    let marker = "marker-7f3a<script>";
    let result = update_verdict(
        &base,
        json!({"dimensionFilterJson": marker, "comparator": "x", "cooldownSeconds": 0}),
    );
    let (code, text) = result.expect("a filter that does not parse is refused");
    assert_eq!(code, FILTER);
    assert!(
        text.starts_with("invalid dimensionFilterJson: it "),
        "{text}"
    );
    assert!(!text.contains(marker));
    // a valid filter does not stop the next check
    assert_eq!(
        update_verdict(
            &base,
            json!({"dimensionFilterJson": "{\"mount\":\"/\"}", "comparator": marker})
        ),
        refused(COMPARATOR, COMPARATOR_TEXT)
    );
    for body in [
        json!({"comparator": marker}),
        json!({"cooldownSeconds": 7_777_777}),
        json!({"warnThreshold": 123_456_789}),
    ] {
        if let Some((_, text)) = update_verdict(&base, body) {
            assert!(
                !text.contains(marker) && !text.contains("7777777") && !text.contains("123456789")
            );
        }
    }
}

#[test]
fn d3b_the_update_sweep_keeps_every_verdict() {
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
                                        let request = UpdateAlertRuleRequest {
                                            metric_key: None,
                                            dimension_filter_json: None,
                                            comparator: comparator.map(str::to_string),
                                            warn_enabled,
                                            warn_threshold,
                                            crit_enabled,
                                            crit_threshold,
                                            cooldown_seconds: cooldown,
                                            channels_json: None,
                                            group_id: None,
                                            target_user_id: None,
                                        };
                                        let result =
                                            verdict(validate_alert_rule_update(&request, &rule));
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
    assert_eq!(
        (total, accepted, hash),
        UPDATE_SWEEP,
        "the verdicts of the update sweep changed: (cases, accepted, fingerprint)"
    );
}

/// `(cases, accepted, fingerprint)` measured on the OLD validators (3 x 3 x 3 x 4 x 3 x 4 x 3 x 4 x 3 = 46656).
const UPDATE_SWEEP: (usize, usize, u64) = (46_656, 18_594, 4_962_649_835_264_251_909);

// ---------------------------------------------------------------------------------------------------------
// the create
// ---------------------------------------------------------------------------------------------------------

fn create_body(
    comparator: &str,
    warn: (bool, Option<i32>),
    crit: (bool, Option<i32>),
    cooldown: Option<i32>,
) -> Value {
    json!({
        "clusterId": "ignored",
        "metricKey": "cpu.total",
        "comparator": comparator,
        "warnEnabled": warn.0,
        "warnThreshold": warn.1,
        "critEnabled": crit.0,
        "critThreshold": crit.1,
        "cooldownSeconds": cooldown,
    })
}

fn create_of(body: Value) -> CreateAlertRuleRequest {
    serde_json::from_value(body.clone()).unwrap_or_else(|error| panic!("{body}: {error}"))
}

fn create_verdict(body: Value) -> Verdict {
    verdict(validate_alert_rule_create(&create_of(body)))
}

#[test]
fn d3b_the_create_table() {
    let order = || refused(ORDER, ORDER_TEXT);
    #[allow(clippy::type_complexity)]
    let table: Vec<(&str, Value, Verdict)> = vec![
        (
            "the usual rule",
            create_body("Above", (true, Some(80)), (true, Some(95)), Some(600)),
            None,
        ),
        (
            "the default cooldown",
            create_body("Below", (true, Some(20)), (true, Some(10)), None),
            None,
        ),
        (
            "both levels off and no thresholds",
            create_body("Above", (false, None), (false, None), None),
            None,
        ),
        (
            "both levels off, thresholds ignored",
            create_body("Above", (false, Some(99)), (false, Some(1)), None),
            None,
        ),
        (
            "the warning only",
            create_body("Above", (true, Some(80)), (false, None), None),
            None,
        ),
        (
            "critical only",
            create_body("Above", (false, None), (true, Some(80)), None),
            None,
        ),
        (
            "an explicit 0 is a threshold",
            create_body("Above", (true, Some(0)), (false, None), None),
            None,
        ),
        (
            "the warning without a threshold",
            create_body("Above", (true, None), (false, None), None),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            "critical without a threshold",
            create_body("Above", (false, None), (true, None), None),
            refused(REQUIRED, CRIT_REQUIRED_TEXT),
        ),
        (
            "both without, the warning is named",
            create_body("Above", (true, None), (true, None), None),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
        (
            "warning equal to critical, Above",
            create_body("Above", (true, Some(90)), (true, Some(90)), None),
            order(),
        ),
        (
            "warning over critical, Above",
            create_body("Above", (true, Some(95)), (true, Some(90)), None),
            order(),
        ),
        (
            "warning under critical, Below",
            create_body("Below", (true, Some(10)), (true, Some(20)), None),
            order(),
        ),
        (
            "warning equal to critical, Below",
            create_body("below", (true, Some(10)), (true, Some(10)), None),
            order(),
        ),
        (
            "zeros, Above",
            create_body("Above", (true, Some(0)), (true, Some(0)), None),
            order(),
        ),
        (
            "extremes",
            create_body(
                "Above",
                (true, Some(i32::MIN)),
                (true, Some(i32::MAX)),
                None,
            ),
            None,
        ),
        (
            "extremes swapped",
            create_body(
                "Above",
                (true, Some(i32::MAX)),
                (true, Some(i32::MIN)),
                None,
            ),
            order(),
        ),
        (
            "an unknown comparator",
            create_body("ABOVE", (true, Some(1)), (true, Some(2)), None),
            refused(COMPARATOR, COMPARATOR_TEXT),
        ),
        (
            "an unknown comparator hides a misorder",
            create_body("weird", (true, Some(9)), (true, Some(2)), None),
            refused(COMPARATOR, COMPARATOR_TEXT),
        ),
        (
            "a cooldown of 0",
            create_body("Above", (false, None), (false, None), Some(0)),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "a cooldown over a day",
            create_body("Above", (false, None), (false, None), Some(86_401)),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "a cooldown of a day",
            create_body("Above", (false, None), (false, None), Some(86_400)),
            None,
        ),
        (
            "a cooldown of a second",
            create_body("Above", (false, None), (false, None), Some(1)),
            None,
        ),
        (
            "the cooldown before the thresholds",
            create_body("Above", (true, None), (false, None), Some(-1)),
            refused(COOLDOWN, COOLDOWN_TEXT),
        ),
        (
            "the comparator before the cooldown",
            create_body("x", (false, None), (false, None), Some(-1)),
            refused(COMPARATOR, COMPARATOR_TEXT),
        ),
        (
            "the required threshold before the order",
            create_body("Above", (true, None), (true, Some(1)), None),
            refused(REQUIRED, WARN_REQUIRED_TEXT),
        ),
    ];
    for (label, body, expected) in table {
        assert_eq!(create_verdict(body), expected, "{label}");
    }
    // the filter is the first check
    let mut body = create_body("x", (true, None), (true, None), Some(0));
    body["dimensionFilterJson"] = json!("not json");
    let (code, text) = create_verdict(body).expect("refused");
    assert_eq!(code, FILTER);
    assert!(
        text.starts_with("invalid dimensionFilterJson: it "),
        "{text}"
    );
}

#[test]
fn d3b_the_create_sweep_keeps_every_verdict() {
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
                            let request = CreateAlertRuleRequest {
                                cluster_id: String::new(),
                                metric_key: "cpu.total".to_string(),
                                dimension_filter_json: None,
                                comparator: comparator.to_string(),
                                warn_enabled,
                                warn_threshold,
                                crit_enabled,
                                crit_threshold,
                                cooldown_seconds: cooldown,
                                channels_json: None,
                                target_user_id: None,
                                group_id: None,
                            };
                            let result = verdict(validate_alert_rule_create(&request));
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
    assert_eq!(
        (total, accepted, hash),
        CREATE_SWEEP,
        "the verdicts of the create sweep changed: (cases, accepted, fingerprint)"
    );
}

/// `(cases, accepted, fingerprint)` measured on the OLD validators (6 x 2 x 5 x 2 x 5 x 4 = 2400).
const CREATE_SWEEP: (usize, usize, u64) = (2400, 568, 5_087_066_320_622_369_917);

// ---------------------------------------------------------------------------------------------------------
// the JSON bodies (they stay in the backend; their accept / reject behaviour is pinned here)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn d3b_the_create_body_accepts_and_rejects_what_it_did() {
    let full = || create_body("Above", (true, Some(80)), (true, Some(95)), Some(600));
    let with = |field: &str, value: Value| {
        let mut body = full();
        body[field] = value;
        body
    };
    let without = |field: &str| {
        let mut body = full();
        body.as_object_mut().expect("object").remove(field);
        body
    };
    let parses = |body: Value| serde_json::from_value::<CreateAlertRuleRequest>(body).is_ok();
    // (label, body, parses)
    let table: Vec<(&str, Value, bool)> = vec![
        ("the full body", full(), true),
        (
            "an extra field is ignored",
            with("unknownField", json!(1)),
            true,
        ),
        ("clusterId is required", without("clusterId"), false),
        ("metricKey is required", without("metricKey"), false),
        ("comparator is required", without("comparator"), false),
        ("warnEnabled is required", without("warnEnabled"), false),
        ("critEnabled is required", without("critEnabled"), false),
        (
            "warnThreshold may be absent",
            without("warnThreshold"),
            true,
        ),
        (
            "critThreshold may be absent",
            without("critThreshold"),
            true,
        ),
        (
            "cooldownSeconds may be absent",
            without("cooldownSeconds"),
            true,
        ),
        (
            "a null warnThreshold",
            with("warnThreshold", Value::Null),
            true,
        ),
        (
            "a null cooldown",
            with("cooldownSeconds", Value::Null),
            true,
        ),
        ("a null comparator", with("comparator", Value::Null), false),
        (
            "a null warnEnabled",
            with("warnEnabled", Value::Null),
            false,
        ),
        (
            "warnEnabled as a string",
            with("warnEnabled", json!("true")),
            false,
        ),
        (
            "warnEnabled as a number",
            with("warnEnabled", json!(1)),
            false,
        ),
        (
            "comparator as a number",
            with("comparator", json!(1)),
            false,
        ),
        (
            "a threshold as a string",
            with("warnThreshold", json!("80")),
            false,
        ),
        (
            "a threshold as NaN text",
            with("warnThreshold", json!("NaN")),
            false,
        ),
        (
            "a threshold as Infinity text",
            with("critThreshold", json!("Infinity")),
            false,
        ),
        (
            "a fractional threshold",
            with("warnThreshold", json!(80.5)),
            false,
        ),
        (
            "an integral float threshold",
            with("warnThreshold", json!(80.0)),
            false,
        ),
        (
            "a threshold of i32::MAX",
            with("warnThreshold", json!(i32::MAX)),
            true,
        ),
        (
            "a threshold of i32::MIN",
            with("warnThreshold", json!(i32::MIN)),
            true,
        ),
        (
            "a threshold one over i32",
            with("warnThreshold", json!(i64::from(i32::MAX) + 1)),
            false,
        ),
        (
            "a threshold one under i32",
            with("critThreshold", json!(i64::from(i32::MIN) - 1)),
            false,
        ),
        (
            "a huge threshold",
            with("warnThreshold", json!(u64::MAX)),
            false,
        ),
        (
            "a huge float threshold",
            with("warnThreshold", json!(1e308)),
            false,
        ),
        (
            "a cooldown over i32",
            with("cooldownSeconds", json!(3_000_000_000_u64)),
            false,
        ),
        (
            "a cooldown as a boolean",
            with("cooldownSeconds", json!(true)),
            false,
        ),
        (
            "a cooldown as an array",
            with("cooldownSeconds", json!([300])),
            false,
        ),
        (
            "a snake_case field is not the field",
            with("warn_threshold", json!(1)),
            true,
        ),
        ("a body that is an array", json!([]), false),
        ("a body that is null", Value::Null, false),
        ("a body that is a string", json!("x"), false),
    ];
    for (label, body, expected) in table {
        assert_eq!(parses(body), expected, "{label}");
    }
    // the snake_case spelling does not reach the validator: the threshold stays absent
    let body = with("warn_threshold", json!(1));
    let mut body = body;
    body.as_object_mut()
        .expect("object")
        .remove("warnThreshold");
    assert_eq!(
        create_verdict(body),
        refused(REQUIRED, WARN_REQUIRED_TEXT),
        "a snake_case threshold is not a threshold"
    );
}

#[test]
fn d3b_the_update_body_accepts_and_rejects_what_it_did() {
    let parses = |body: Value| serde_json::from_value::<UpdateAlertRuleRequest>(body).is_ok();
    let table: Vec<(&str, Value, bool)> = vec![
        ("an empty object", json!({}), true),
        (
            "every field null",
            json!({"comparator": null, "warnEnabled": null, "warnThreshold": null, "critEnabled": null, "critThreshold": null, "cooldownSeconds": null}),
            true,
        ),
        ("an extra field is ignored", json!({"x": 1}), true),
        (
            "a threshold as a string",
            json!({"warnThreshold": "5"}),
            false,
        ),
        (
            "a threshold as NaN text",
            json!({"warnThreshold": "NaN"}),
            false,
        ),
        (
            "a fractional threshold",
            json!({"critThreshold": 1.5}),
            false,
        ),
        (
            "a threshold over i32",
            json!({"critThreshold": 2_147_483_648_i64}),
            false,
        ),
        (
            "a threshold under i32",
            json!({"critThreshold": -2_147_483_649_i64}),
            false,
        ),
        (
            "a cooldown over i32",
            json!({"cooldownSeconds": 4_294_967_296_i64}),
            false,
        ),
        (
            "a cooldown as a string",
            json!({"cooldownSeconds": "300"}),
            false,
        ),
        (
            "warnEnabled as a string",
            json!({"warnEnabled": "true"}),
            false,
        ),
        ("critEnabled as a number", json!({"critEnabled": 1}), false),
        (
            "a comparator as an object",
            json!({"comparator": {}}),
            false,
        ),
        (
            "a comparator as an empty string",
            json!({"comparator": ""}),
            true,
        ),
        ("a body that is an array", json!([]), false),
        ("a body that is null", Value::Null, false),
    ];
    for (label, body, expected) in table {
        assert_eq!(parses(body), expected, "{label}");
    }
    // texts that are no JSON value at all (a number out of the parser's range, a bare NaN) are refused before the DTO
    for text in [
        r#"{"warnThreshold": 1e999}"#,
        r#"{"warnThreshold": NaN}"#,
        r#"{"warnThreshold": Infinity}"#,
        r#"{"warnThreshold": 0x10}"#,
        r#"{"warnThreshold": 05}"#,
        r#"{"warnThreshold": +5}"#,
        r#"{"warnThreshold": 5,}"#,
        "",
    ] {
        assert!(
            serde_json::from_str::<UpdateAlertRuleRequest>(text).is_err(),
            "{text}"
        );
    }
    // a duplicated field is refused by the derive
    assert!(
        serde_json::from_str::<UpdateAlertRuleRequest>(
            r#"{"warnThreshold": 1, "warnThreshold": 2}"#
        )
        .is_err()
    );
}
