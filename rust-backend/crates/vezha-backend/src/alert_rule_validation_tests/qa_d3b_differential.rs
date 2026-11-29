//! VEZHA-34 D3b QA: the differential of the moved alert-rule validators against the OLD ones.
//!
//! `qa_d3b_oracle.rs` is the code of `http/alerts.rs` at main `f4326ff5` (verbatim; the create route's three inline
//! checks as a function). Every test here runs the same request through the oracle and through the new entry points
//! (`crate::validate_alert_rule_create`, `..._update`, `..._input`, `..._threshold_order`: the domain rules behind the
//! `alert_rule_refusal` mapping) and compares the WHOLE answer: accepted or not, status, code, text and
//! `Retry-After`. The first differences are listed in the failure message (the fingerprint sweeps of the
//! characterization only say that something changed). The corpus is exhaustive over the structured grids and then a
//! seeded random sample over the full `i32` range.
//!
//! The multi-violation tests state the order of the checks literally (filter, comparator, cooldown, warning
//! threshold required, critical threshold required, order of the thresholds) for every subset of violations, so they
//! also catch a change made to the oracle's twin by mistake.

use axum::http::StatusCode;

use super::qa_d3b_oracle as old;
use crate::datetime::test_support::utc;
use crate::{AlertRule, ApiError, CreateAlertRuleRequest, UpdateAlertRuleRequest};
use vezha_domain::alerting::Comparator;

/// The whole answer of a validator.
type Answer = Option<(StatusCode, u64, String, Option<u64>)>;

fn answer(result: Result<(), ApiError>) -> Answer {
    result
        .err()
        .map(|e| (e.status, e.code, e.message, e.retry_after))
}

/// Collects the differences and the counts of what the corpus reached.
#[derive(Default)]
struct Tally {
    cases: usize,
    accepted: usize,
    by_code: std::collections::BTreeMap<u64, usize>,
    differences: Vec<String>,
}

impl Tally {
    fn compare(&mut self, case: impl FnOnce() -> String, old: Answer, new: Answer) {
        self.cases += 1;
        match &new {
            None => self.accepted += 1,
            Some((_, code, _, _)) => *self.by_code.entry(*code).or_default() += 1,
        }
        if old != new && self.differences.len() < 12 {
            self.differences
                .push(format!("{}: old {old:?} new {new:?}", case()));
        }
    }

    fn finish(self, what: &str, expect_codes: &[u64]) -> Self {
        assert!(
            self.differences.is_empty(),
            "{what}: the new validators differ from the old ones (first cases): {:#?}",
            self.differences
        );
        for code in expect_codes {
            assert!(
                self.by_code.get(code).copied().unwrap_or(0) > 0,
                "{what}: the corpus never reached {code:#010x}: {:?}",
                self.by_code
            );
        }
        assert!(self.accepted > 0, "{what}: nothing was accepted");
        self
    }
}

const FILTER: u64 = 0x0005_001F;
const COMPARATOR: u64 = 0x0005_0020;
const COOLDOWN: u64 = 0x0005_0021;
const REQUIRED: u64 = 0x0005_0022;
const ORDER: u64 = 0x0005_0025;

/// A small seeded generator (xorshift64*): the corpus is the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() % items.len() as u64) as usize]
    }
}

/// Every spelling worth trying: the four accepted ones, case, whitespace, comparison signs, look-alikes, control
/// characters, a long text, the empty text.
const COMPARATORS: [&str; 28] = [
    "Above",
    "above",
    "Below",
    "below",
    "ABOVE",
    "BELOW",
    "aBove",
    "bELOW",
    "",
    " ",
    " Above",
    "Above ",
    "\tbelow",
    "below\n",
    "Above\0",
    ">",
    ">=",
    "<",
    "gt",
    "\u{410}bove",   // Cyrillic A
    "Abov\u{435}",   // Cyrillic e
    "Above\u{200b}", // zero width space
    "\u{ff21}bove",  // full width A
    "be\u{0308}low", // combining diaeresis
    "\u{1f4a5}",     // an emoji
    "Above,Below",
    "Ab\u{6f}ve\u{fe0f}",
    "AboveAboveAboveAboveAboveAboveAboveAboveAboveAboveAboveAboveAboveAboveAbove",
];

const COOLDOWNS: [Option<i32>; 16] = [
    None,
    Some(i32::MIN),
    Some(i32::MIN + 1),
    Some(-86_400),
    Some(-1),
    Some(0),
    Some(1),
    Some(2),
    Some(59),
    Some(60),
    Some(300),
    Some(86_399),
    Some(86_400),
    Some(86_401),
    Some(i32::MAX - 1),
    Some(i32::MAX),
];

/// Thresholds for a request: absent, zero, the neighbours of zero, a usual pair around 80 / 90, the extremes.
const THRESHOLDS: [Option<i32>; 12] = [
    None,
    Some(i32::MIN),
    Some(i32::MIN + 1),
    Some(-1),
    Some(0),
    Some(1),
    Some(79),
    Some(80),
    Some(81),
    Some(90),
    Some(i32::MAX - 1),
    Some(i32::MAX),
];

const FILTERS: [Option<&str>; 6] = [
    None,
    Some(r#"{"mount":"/"}"#),
    Some("not json"),
    Some("[]"),
    Some(r#"{"":"x"}"#),
    Some(r#"{"a":"1","a":"2"}"#),
];

fn create_request(
    comparator: &str,
    warn: (bool, Option<i32>),
    crit: (bool, Option<i32>),
    cooldown: Option<i32>,
    filter: Option<&str>,
) -> CreateAlertRuleRequest {
    CreateAlertRuleRequest {
        cluster_id: String::new(),
        metric_key: "cpu.total".to_string(),
        dimension_filter_json: filter.map(str::to_string),
        comparator: comparator.to_string(),
        warn_enabled: warn.0,
        warn_threshold: warn.1,
        crit_enabled: crit.0,
        crit_threshold: crit.1,
        cooldown_seconds: cooldown,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

fn update_request(
    comparator: Option<&str>,
    warn: (Option<bool>, Option<i32>),
    crit: (Option<bool>, Option<i32>),
    cooldown: Option<i32>,
    filter: Option<&str>,
) -> UpdateAlertRuleRequest {
    UpdateAlertRuleRequest {
        metric_key: None,
        dimension_filter_json: filter.map(str::to_string),
        comparator: comparator.map(str::to_string),
        warn_enabled: warn.0,
        warn_threshold: warn.1,
        crit_enabled: crit.0,
        crit_threshold: crit.1,
        cooldown_seconds: cooldown,
        channels_json: None,
        group_id: None,
        target_user_id: None,
    }
}

fn stored_rule(comparator: &str, warn: (bool, i32), crit: (bool, i32)) -> AlertRule {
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

// ---------------------------------------------------------------------------------------------------------
// the create
// ---------------------------------------------------------------------------------------------------------

#[test]
fn qa_d3b_the_create_agrees_with_the_old_route_on_the_whole_grid() {
    let mut tally = Tally::default();
    for comparator in COMPARATORS {
        for cooldown in COOLDOWNS {
            for warn_enabled in [false, true] {
                for warn_threshold in THRESHOLDS {
                    for crit_enabled in [false, true] {
                        for crit_threshold in THRESHOLDS {
                            for filter in FILTERS {
                                let warn = (warn_enabled, warn_threshold);
                                let crit = (crit_enabled, crit_threshold);
                                let request =
                                    create_request(comparator, warn, crit, cooldown, filter);
                                tally.compare(
                                    || format!("{comparator:?} {warn:?} {crit:?} {cooldown:?} {filter:?}"),
                                    answer(old::validate_alert_rule_create(&request)),
                                    answer(crate::validate_alert_rule_create(&request)),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    // 28 x 16 x 2 x 12 x 2 x 12 x 6
    let tally = tally.finish(
        "create grid",
        &[FILTER, COMPARATOR, COOLDOWN, REQUIRED, ORDER],
    );
    assert_eq!(tally.cases, COMPARATORS.len() * 16 * 2 * 12 * 2 * 12 * 6);
}

#[test]
fn qa_d3b_the_create_agrees_with_the_old_route_on_a_random_sample() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut tally = Tally::default();
    for _ in 0..400_000 {
        let comparator = *rng.pick(&COMPARATORS[..6]);
        // near the interesting values most of the time, anywhere in i32 otherwise
        let threshold = |rng: &mut Rng| match rng.next() % 5 {
            0 => None,
            1 => Some(rng.next() as i32),
            _ => *rng.pick(&THRESHOLDS),
        };
        let warn = (!rng.next().is_multiple_of(4), threshold(&mut rng));
        let crit = (!rng.next().is_multiple_of(4), threshold(&mut rng));
        let cooldown = match rng.next() % 4 {
            0 => Some(rng.next() as i32),
            _ => *rng.pick(&COOLDOWNS),
        };
        let filter = *rng.pick(&FILTERS);
        let request = create_request(comparator, warn, crit, cooldown, filter);
        tally.compare(
            || format!("{comparator:?} {warn:?} {crit:?} {cooldown:?} {filter:?}"),
            answer(old::validate_alert_rule_create(&request)),
            answer(crate::validate_alert_rule_create(&request)),
        );
    }
    tally.finish("create sample", &[FILTER, COOLDOWN, REQUIRED, ORDER]);
}

// ---------------------------------------------------------------------------------------------------------
// the update
// ---------------------------------------------------------------------------------------------------------

/// A stored level: the flag and the stored threshold (a switched-off level keeps its threshold, which must never be
/// looked at).
const STORED_LEVELS: [(bool, i32); 8] = [
    (false, 0),
    (false, 50),
    (false, i32::MAX),
    (true, 0),
    (true, 70),
    (true, 95),
    (true, i32::MIN),
    (true, i32::MAX),
];

#[test]
fn qa_d3b_the_update_agrees_with_the_old_route_on_the_whole_grid() {
    let stored_comparators = ["Above", "Below", "ABOVE", ""];
    let comparators: [Option<&str>; 6] = [
        None,
        Some("Above"),
        Some("Below"),
        Some("below"),
        Some("bad"),
        Some(""),
    ];
    let flags: [Option<bool>; 3] = [None, Some(true), Some(false)];
    let thresholds: [Option<i32>; 6] =
        [None, Some(0), Some(70), Some(80), Some(95), Some(i32::MIN)];
    let cooldowns: [Option<i32>; 4] = [None, Some(0), Some(300), Some(86_401)];
    let filters: [Option<&str>; 2] = [None, Some("not json")];
    let mut tally = Tally::default();
    for stored_comparator in stored_comparators {
        for stored_warn in STORED_LEVELS {
            for stored_crit in STORED_LEVELS {
                let rule = stored_rule(stored_comparator, stored_warn, stored_crit);
                for comparator in comparators {
                    for warn_enabled in flags {
                        for warn_threshold in thresholds {
                            for crit_enabled in flags {
                                for crit_threshold in thresholds {
                                    for cooldown in cooldowns {
                                        for filter in filters {
                                            let request = update_request(
                                                comparator,
                                                (warn_enabled, warn_threshold),
                                                (crit_enabled, crit_threshold),
                                                cooldown,
                                                filter,
                                            );
                                            tally.compare(
                                                || {
                                                    format!(
                                                        "{stored_comparator:?} {stored_warn:?} {stored_crit:?} | {comparator:?} {warn_enabled:?} {warn_threshold:?} {crit_enabled:?} {crit_threshold:?} {cooldown:?} {filter:?}"
                                                    )
                                                },
                                                answer(old::validate_alert_rule_update(&request, &rule)),
                                                answer(crate::validate_alert_rule_update(&request, &rule)),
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
    }
    let tally = tally.finish(
        "update grid",
        &[FILTER, COMPARATOR, COOLDOWN, REQUIRED, ORDER],
    );
    assert_eq!(tally.cases, 4 * 8 * 8 * 6 * 3 * 6 * 3 * 6 * 4 * 2);
}

#[test]
fn qa_d3b_the_update_agrees_with_the_old_route_on_a_random_sample() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut tally = Tally::default();
    for _ in 0..400_000 {
        let stored_comparator = *rng.pick(&COMPARATORS);
        let level = |rng: &mut Rng| {
            let flag = rng.next().is_multiple_of(2);
            let threshold = match rng.next() % 3 {
                0 => rng.next() as i32,
                _ => rng.pick(&THRESHOLDS).unwrap_or(0),
            };
            (flag, threshold)
        };
        let stored_warn = level(&mut rng);
        let stored_crit = level(&mut rng);
        let rule = stored_rule(stored_comparator, stored_warn, stored_crit);
        let comparator: Option<&str> = match rng.next() % 3 {
            0 => None,
            _ => Some(*rng.pick(&COMPARATORS)),
        };
        let flag = |rng: &mut Rng| match rng.next() % 3 {
            0 => None,
            1 => Some(true),
            _ => Some(false),
        };
        let threshold = |rng: &mut Rng| match rng.next() % 6 {
            0 => None,
            1 => Some(rng.next() as i32),
            // the neighbourhood of the stored thresholds: equal and one off
            2 => Some(
                stored_warn
                    .1
                    .wrapping_add((rng.next() % 3) as i32)
                    .wrapping_sub(1),
            ),
            3 => Some(
                stored_crit
                    .1
                    .wrapping_add((rng.next() % 3) as i32)
                    .wrapping_sub(1),
            ),
            _ => *rng.pick(&THRESHOLDS),
        };
        let warn = (flag(&mut rng), threshold(&mut rng));
        let crit = (flag(&mut rng), threshold(&mut rng));
        let cooldown = match rng.next() % 3 {
            0 => Some(rng.next() as i32),
            _ => *rng.pick(&COOLDOWNS),
        };
        let filter = *rng.pick(&FILTERS);
        let request = update_request(comparator, warn, crit, cooldown, filter);
        tally.compare(
            || format!("{stored_comparator:?} {stored_warn:?} {stored_crit:?} | {comparator:?} {warn:?} {crit:?} {cooldown:?} {filter:?}"),
            answer(old::validate_alert_rule_update(&request, &rule)),
            answer(crate::validate_alert_rule_update(&request, &rule)),
        );
    }
    tally.finish("update sample", &[FILTER, COOLDOWN, REQUIRED, ORDER]);
}

// ---------------------------------------------------------------------------------------------------------
// the two public wrappers the old tests still call
// ---------------------------------------------------------------------------------------------------------

#[test]
fn qa_d3b_the_input_wrapper_agrees_with_the_old_function() {
    let mut tally = Tally::default();
    let comparators: Vec<Option<&str>> = std::iter::once(None)
        .chain(COMPARATORS.iter().map(|c| Some(*c)))
        .collect();
    for comparator in comparators {
        for cooldown in COOLDOWNS {
            for bits in 0..16u8 {
                let (we, wg, ce, cg) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
                let old_input = old::AlertRuleInput {
                    comparator,
                    cooldown_seconds: cooldown,
                    warn: old::AlertLevelInput {
                        enabling: we,
                        threshold_given: wg,
                    },
                    crit: old::AlertLevelInput {
                        enabling: ce,
                        threshold_given: cg,
                    },
                };
                let new_input = crate::AlertRuleInput {
                    comparator,
                    cooldown_seconds: cooldown,
                    warn: crate::AlertLevelInput {
                        enabling: we,
                        threshold_given: wg,
                    },
                    crit: crate::AlertLevelInput {
                        enabling: ce,
                        threshold_given: cg,
                    },
                };
                tally.compare(
                    || format!("{comparator:?} {cooldown:?} {bits:04b}"),
                    answer(old::validate_alert_rule_input(&old_input)),
                    answer(crate::validate_alert_rule_input(&new_input)),
                );
            }
        }
    }
    tally.finish("input wrapper", &[COMPARATOR, COOLDOWN, REQUIRED]);
}

#[test]
fn qa_d3b_the_order_wrapper_agrees_with_the_old_function() {
    let comparators: [&str; 7] = ["Above", "above", "Below", "below", "ABOVE", "", "x"];
    let levels: [Option<i32>; 11] = [
        None,
        Some(i32::MIN),
        Some(i32::MIN + 1),
        Some(-1),
        Some(0),
        Some(1),
        Some(79),
        Some(80),
        Some(81),
        Some(i32::MAX - 1),
        Some(i32::MAX),
    ];
    let mut tally = Tally::default();
    let mut shapes: Vec<(Option<Comparator>, Option<i32>, Option<i32>)> = Vec::new();
    for comparator in comparators {
        for warn in levels {
            for crit in levels {
                shapes.push((Comparator::parse(comparator), warn, crit));
            }
        }
    }
    for &(comparator, warn, crit) in &shapes {
        let old_after = old::AlertThresholds {
            comparator,
            warn,
            crit,
        };
        let new_after = crate::AlertThresholds {
            comparator,
            warn,
            crit,
        };
        // no stored rule, the same stored rule, and every other stored shape of the same comparator
        tally.compare(
            || format!("{comparator:?} {warn:?} {crit:?} stored None"),
            answer(old::validate_alert_rule_threshold_order(old_after, None)),
            answer(crate::validate_alert_rule_threshold_order(new_after, None)),
        );
        for &(stored_comparator, stored_warn, stored_crit) in shapes.iter().step_by(7) {
            let old_stored = old::AlertThresholds {
                comparator: stored_comparator,
                warn: stored_warn,
                crit: stored_crit,
            };
            let new_stored = crate::AlertThresholds {
                comparator: stored_comparator,
                warn: stored_warn,
                crit: stored_crit,
            };
            tally.compare(
                || format!("{comparator:?} {warn:?} {crit:?} stored {stored_comparator:?} {stored_warn:?} {stored_crit:?}"),
                answer(old::validate_alert_rule_threshold_order(old_after, Some(old_stored))),
                answer(crate::validate_alert_rule_threshold_order(new_after, Some(new_stored))),
            );
        }
        // the rule left exactly as stored
        tally.compare(
            || format!("{comparator:?} {warn:?} {crit:?} stored itself"),
            answer(old::validate_alert_rule_threshold_order(
                old_after,
                Some(old_after),
            )),
            answer(crate::validate_alert_rule_threshold_order(
                new_after,
                Some(new_after),
            )),
        );
        assert_eq!(
            old_after.warning_is_unreachable(),
            new_after.warning_is_unreachable()
        );
    }
    tally.finish("order wrapper", &[ORDER]);
}

/// The merge of an update with the stored rule, compared field by field (not only through the verdict): the
/// `AlertThresholds` the two `after_update` / `of_rule` / `of_create` build.
#[test]
fn qa_d3b_the_merged_thresholds_are_the_old_ones() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..200_000 {
        let stored_comparator = *rng.pick(&COMPARATORS);
        let stored_warn = (
            rng.next().is_multiple_of(2),
            rng.pick(&THRESHOLDS).unwrap_or(0),
        );
        let stored_crit = (
            rng.next().is_multiple_of(2),
            rng.pick(&THRESHOLDS).unwrap_or(0),
        );
        let rule = stored_rule(stored_comparator, stored_warn, stored_crit);
        let comparator: Option<&str> = if rng.next().is_multiple_of(2) {
            None
        } else {
            Some(*rng.pick(&COMPARATORS))
        };
        let flag = |rng: &mut Rng| match rng.next() % 3 {
            0 => None,
            1 => Some(true),
            _ => Some(false),
        };
        let request = update_request(
            comparator,
            (flag(&mut rng), *rng.pick(&THRESHOLDS)),
            (flag(&mut rng), *rng.pick(&THRESHOLDS)),
            None,
            None,
        );
        let fields = vezha_domain::alert_rule::AlertRuleUpdateFields {
            comparator: request.comparator.as_deref(),
            warn_enabled: request.warn_enabled,
            warn_threshold: request.warn_threshold,
            crit_enabled: request.crit_enabled,
            crit_threshold: request.crit_threshold,
            cooldown_seconds: request.cooldown_seconds,
        };
        let stored_fields = vezha_domain::alert_rule::StoredAlertRuleFields {
            comparator: rule.comparator.as_str(),
            warn_enabled: rule.warn_enabled,
            warn_threshold: rule.warn_threshold,
            crit_enabled: rule.crit_enabled,
            crit_threshold: rule.crit_threshold,
        };
        let old_after = old::AlertThresholds::after_update(&request, &rule);
        let new_after =
            vezha_domain::alert_rule::AlertThresholds::after_update(&fields, &stored_fields);
        assert_eq!(
            (old_after.comparator, old_after.warn, old_after.crit),
            (new_after.comparator, new_after.warn, new_after.crit),
            "after_update {request_comparator:?}",
            request_comparator = request.comparator
        );
        let old_rule = old::AlertThresholds::of_rule(&rule);
        let new_rule = vezha_domain::alert_rule::AlertThresholds::of_rule(&stored_fields);
        assert_eq!(
            (old_rule.comparator, old_rule.warn, old_rule.crit),
            (new_rule.comparator, new_rule.warn, new_rule.crit)
        );
        let old_input =
            old::AlertRuleInput::for_update(&request, rule.warn_enabled, rule.crit_enabled);
        let new_input = vezha_domain::alert_rule::AlertRuleInput::for_update(
            &fields,
            rule.warn_enabled,
            rule.crit_enabled,
        );
        assert_eq!(old_input.comparator, new_input.comparator);
        assert_eq!(old_input.cooldown_seconds, new_input.cooldown_seconds);
        assert_eq!(
            (
                old_input.warn.enabling,
                old_input.warn.threshold_given,
                old_input.crit.enabling,
                old_input.crit.threshold_given
            ),
            (
                new_input.warn.enabling,
                new_input.warn.threshold_given,
                new_input.crit.enabling,
                new_input.crit.threshold_given
            )
        );
    }
}

// ---------------------------------------------------------------------------------------------------------
// the order of the checks when a request breaks several rules at once
// ---------------------------------------------------------------------------------------------------------

/// What a request that breaks the rules in `mask` (bit 0: the filter, 1: the comparator, 2: the cooldown, 3: the
/// warning threshold missing, 4: the critical threshold missing, 5: the order of the thresholds) must answer: the
/// refusal of the LOWEST bit set, in this order.
fn expected_first(mask: u8) -> Option<(u64, &'static str)> {
    const TABLE: [(u64, &str); 6] = [
        (
            FILTER,
            "invalid dimensionFilterJson: it must be a JSON object of string keys to string values",
        ),
        (
            COMPARATOR,
            "comparator must be one of: Above, above, Below, below",
        ),
        (COOLDOWN, "cooldownSeconds must be between 1 and 86400"),
        (
            REQUIRED,
            "warnThreshold is required when warnEnabled is true",
        ),
        (
            REQUIRED,
            "critThreshold is required when critEnabled is true",
        ),
        (
            ORDER,
            "warnThreshold must be below critThreshold for an Above rule and above critThreshold for a Below rule when both levels are enabled",
        ),
    ];
    (0..6)
        .find(|bit| mask & (1 << bit) != 0)
        .map(|bit| TABLE[bit])
}

/// A CREATE request that breaks exactly the rules of `mask` (when the order rule and a missing threshold would need
/// the same threshold, the order rule is only reachable while both thresholds are given, so masks that ask for the
/// order together with a missing threshold are skipped: they cannot exist).
fn create_breaking(mask: u8, below: bool) -> Option<CreateAlertRuleRequest> {
    let missing_warn = mask & 0b001000 != 0;
    let missing_crit = mask & 0b010000 != 0;
    let misordered = mask & 0b100000 != 0;
    if misordered && (missing_warn || missing_crit) {
        return None;
    }
    let (ok_warn, ok_crit, bad_warn, bad_crit) = if below {
        (30, 10, 10, 30)
    } else {
        (70, 90, 90, 70)
    };
    let (warn, crit) = if misordered {
        (bad_warn, bad_crit)
    } else {
        (ok_warn, ok_crit)
    };
    let comparator = if mask & 0b10 != 0 {
        "sideways"
    } else if below {
        "Below"
    } else {
        "Above"
    };
    Some(create_request(
        comparator,
        (true, if missing_warn { None } else { Some(warn) }),
        (true, if missing_crit { None } else { Some(crit) }),
        Some(if mask & 0b100 != 0 { 0 } else { 600 }),
        if mask & 0b1 != 0 {
            Some("not json")
        } else {
            None
        },
    ))
}

#[test]
fn qa_d3b_a_create_that_breaks_several_rules_gets_the_first_one_in_the_old_order() {
    let mut reached = 0;
    for below in [false, true] {
        for mask in 0..64u8 {
            let Some(request) = create_breaking(mask, below) else {
                continue;
            };
            let new = answer(crate::validate_alert_rule_create(&request));
            let old = answer(old::validate_alert_rule_create(&request));
            assert_eq!(new, old, "mask {mask:06b} below={below}");
            match expected_first(mask) {
                None => assert_eq!(new, None, "mask {mask:06b} below={below}"),
                Some((code, text)) => {
                    let (status, got_code, got_text, retry) = new.expect("a refusal");
                    assert_eq!(
                        (status, got_code, got_text.as_str(), retry),
                        (StatusCode::BAD_REQUEST, code, text, None),
                        "mask {mask:06b} below={below}"
                    );
                    reached += 1;
                }
            }
        }
    }
    // 2 directions x (63 masks minus the 24 that ask for the order together with a missing threshold) refusals
    assert_eq!(reached, 2 * (63 - 24));
}

/// The same for an UPDATE of a stored rule: the stored rule is a clean one (both levels on, 70 / 90 Above or 30 / 10
/// Below) and the request breaks the rules of `mask`; an update only "needs" a threshold for a level it switches on,
/// so the stored rule has both levels OFF in the masks that ask for a missing threshold.
#[test]
fn qa_d3b_an_update_that_breaks_several_rules_gets_the_first_one_in_the_old_order() {
    let mut reached = 0;
    for below in [false, true] {
        for mask in 0..64u8 {
            let missing_warn = mask & 0b001000 != 0;
            let missing_crit = mask & 0b010000 != 0;
            let misordered = mask & 0b100000 != 0;
            if misordered && (missing_warn || missing_crit) {
                continue;
            }
            let (ok_warn, ok_crit, bad_warn, bad_crit) = if below {
                (30, 10, 10, 30)
            } else {
                (70, 90, 90, 70)
            };
            let comparator = if below { "Below" } else { "Above" };
            // levels stored off when the request must switch them on without a threshold
            let rule = stored_rule(
                comparator,
                (!missing_warn, ok_warn),
                (!missing_crit, ok_crit),
            );
            let (warn, crit) = if misordered {
                (bad_warn, bad_crit)
            } else {
                (ok_warn, ok_crit)
            };
            let request = update_request(
                if mask & 0b10 != 0 {
                    Some("sideways")
                } else {
                    None
                },
                (Some(true), if missing_warn { None } else { Some(warn) }),
                (Some(true), if missing_crit { None } else { Some(crit) }),
                Some(if mask & 0b100 != 0 { 0 } else { 600 }),
                if mask & 0b1 != 0 {
                    Some("not json")
                } else {
                    None
                },
            );
            let new = answer(crate::validate_alert_rule_update(&request, &rule));
            let old = answer(old::validate_alert_rule_update(&request, &rule));
            assert_eq!(new, old, "mask {mask:06b} below={below}");
            match expected_first(mask) {
                None => assert_eq!(new, None, "mask {mask:06b} below={below}"),
                Some((code, text)) => {
                    let (status, got_code, got_text, retry) = new.expect("a refusal");
                    assert_eq!(
                        (status, got_code, got_text.as_str(), retry),
                        (StatusCode::BAD_REQUEST, code, text, None),
                        "mask {mask:06b} below={below}"
                    );
                    reached += 1;
                }
            }
        }
    }
    assert_eq!(reached, 2 * (63 - 24));
}
