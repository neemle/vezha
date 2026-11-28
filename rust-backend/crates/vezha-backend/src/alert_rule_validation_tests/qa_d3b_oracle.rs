//! VEZHA-34 D3b QA: the OLD alert-rule validators, copied verbatim from `http/alerts.rs` of main `f4326ff5` (lines 5 to
//! 232: the constants, `AlertLevelInput`, `AlertRuleInput`, `validate_alert_rule_input`, `AlertThresholds`,
//! `validate_alert_rule_threshold_order`, `validate_alert_rule_update`), the only edits being the `use` line and the
//! `#![allow]`, plus `validate_alert_rule_create`, which at `f4326ff5` was three inline lines of `create_alert_rule`
//! (reproduced here as a function: the same three statements in the same order). It is the oracle of the QA
//! differential: the new wrappers over `vezha_domain::alert_rule` must answer exactly like these.
#![allow(dead_code, unused_imports, clippy::all)]

use crate::*;

/// Lower bound of an alert rule's `cooldownSeconds` (VEZHA-107). The evaluator raises anything
/// below 60 s to 60 s when it fires (`fire_incident`), so 1 .. 59 are accepted but behave as 60;
/// 0 and negative numbers used to be stored and are what this bound refuses.
pub(crate) const ALERT_COOLDOWN_MIN_SECONDS: i32 = 1;

/// Upper bound of an alert rule's `cooldownSeconds` (VEZHA-107): one day.
pub(crate) const ALERT_COOLDOWN_MAX_SECONDS: i32 = 86_400;

/// What one alert level (warning or critical) of a create or update request says.
#[derive(Clone, Copy)]
pub(crate) struct AlertLevelInput {
    /// The request switches the level on: on create, `enabled` is true; on update, the request
    /// says `enabled: true` for a level that is stored as off (a level that is already on keeps
    /// its stored threshold, so a request that only repeats `enabled: true` is not "enabling").
    pub(crate) enabling: bool,
    /// The request carries a threshold for the level (an explicit 0 counts; absent and `null`
    /// do not).
    pub(crate) threshold_given: bool,
}

/// The fields of a create or update request that [`validate_alert_rule_input`] looks at; `None`
/// means "not in the request" (always the case for `comparator` and `cooldown_seconds` on
/// create, where the cooldown defaults to 300 s).
pub(crate) struct AlertRuleInput<'a> {
    pub(crate) comparator: Option<&'a str>,
    pub(crate) cooldown_seconds: Option<i32>,
    pub(crate) warn: AlertLevelInput,
    pub(crate) crit: AlertLevelInput,
}

impl<'a> AlertRuleInput<'a> {
    pub(crate) fn for_create(payload: &'a CreateAlertRuleRequest) -> Self {
        Self {
            comparator: Some(payload.comparator.as_str()),
            cooldown_seconds: payload.cooldown_seconds,
            warn: AlertLevelInput {
                enabling: payload.warn_enabled,
                threshold_given: payload.warn_threshold.is_some(),
            },
            crit: AlertLevelInput {
                enabling: payload.crit_enabled,
                threshold_given: payload.crit_threshold.is_some(),
            },
        }
    }

    /// `stored_warn_enabled` / `stored_crit_enabled` are the flags of the rule being updated.
    pub(crate) fn for_update(
        payload: &'a UpdateAlertRuleRequest,
        stored_warn_enabled: bool,
        stored_crit_enabled: bool,
    ) -> Self {
        Self {
            comparator: payload.comparator.as_deref(),
            cooldown_seconds: payload.cooldown_seconds,
            warn: AlertLevelInput {
                enabling: payload.warn_enabled == Some(true) && !stored_warn_enabled,
                threshold_given: payload.warn_threshold.is_some(),
            },
            crit: AlertLevelInput {
                enabling: payload.crit_enabled == Some(true) && !stored_crit_enabled,
                threshold_given: payload.crit_threshold.is_some(),
            },
        }
    }
}

/// Reject an alert rule the evaluator could not run as written (VEZHA-107), for the create and
/// the update route alike and on both storage paths. Each refusal is a 400 whose text names the
/// field and never repeats what the caller sent:
///
/// * `0x00050020` the comparator is not one the evaluator knows ([`vezha_domain::alerting::Comparator`]: the
///   list is the evaluator's own constant, there is no second copy); such a rule never fired,
///   silently;
/// * `0x00050021` the cooldown is outside [`ALERT_COOLDOWN_MIN_SECONDS`] ..=
///   [`ALERT_COOLDOWN_MAX_SECONDS`];
/// * `0x00050022` a level is enabled without a threshold in the request. A threshold used to
///   default to 0, so "warning on, no threshold" meant "fire as soon as the average reaches 0".
///   An explicit 0 is still a threshold.
///
/// The order of the thresholds is the next check, [`validate_alert_rule_threshold_order`]
/// (VEZHA-115). Rules stored before these checks are not re-validated; the evaluator is unchanged.
pub(crate) fn validate_alert_rule_input(input: &AlertRuleInput<'_>) -> Result<(), ApiError> {
    if let Some(comparator) = input.comparator
        && vezha_domain::alerting::Comparator::parse(comparator).is_none()
    {
        return Err(ApiError::bad_request(
            0x00050020,
            format!(
                "comparator must be one of: {}",
                vezha_domain::alerting::Comparator::spellings()
            ),
        ));
    }
    if let Some(cooldown) = input.cooldown_seconds
        && !(ALERT_COOLDOWN_MIN_SECONDS..=ALERT_COOLDOWN_MAX_SECONDS).contains(&cooldown)
    {
        return Err(ApiError::bad_request(
            0x00050021,
            format!(
                "cooldownSeconds must be between {ALERT_COOLDOWN_MIN_SECONDS} and \
                 {ALERT_COOLDOWN_MAX_SECONDS}"
            ),
        ));
    }
    for (level, enabled_field, threshold_field) in [
        (input.warn, "warnEnabled", "warnThreshold"),
        (input.crit, "critEnabled", "critThreshold"),
    ] {
        if level.enabling && !level.threshold_given {
            return Err(ApiError::bad_request(
                0x00050022,
                format!("{threshold_field} is required when {enabled_field} is true"),
            ));
        }
    }
    Ok(())
}

/// The thresholds of a rule as the evaluator reads them (`vezha_domain::alerting::evaluate_threshold`): the
/// direction, and the threshold of each level that is switched on (`None`: the level is off, its
/// stored threshold is not looked at).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct AlertThresholds {
    /// `None` for a text the evaluator does not know (a rule stored before VEZHA-107: it never
    /// fires, so there is no order to keep).
    pub(crate) comparator: Option<vezha_domain::alerting::Comparator>,
    pub(crate) warn: Option<i32>,
    pub(crate) crit: Option<i32>,
}

impl AlertThresholds {
    pub(crate) fn of_create(payload: &CreateAlertRuleRequest) -> Self {
        Self {
            comparator: vezha_domain::alerting::Comparator::parse(&payload.comparator),
            // a level that is on has a threshold here (0x00050022 refused it before otherwise)
            warn: payload
                .warn_enabled
                .then(|| payload.warn_threshold.unwrap_or(0)),
            crit: payload
                .crit_enabled
                .then(|| payload.crit_threshold.unwrap_or(0)),
        }
    }

    pub(crate) fn of_rule(rule: &AlertRule) -> Self {
        Self {
            comparator: vezha_domain::alerting::Comparator::parse(&rule.comparator),
            warn: rule.warn_enabled.then_some(rule.warn_threshold),
            crit: rule.crit_enabled.then_some(rule.crit_threshold),
        }
    }

    /// What the rule will be once the update is applied: a field the request leaves out keeps
    /// its stored value.
    pub(crate) fn after_update(payload: &UpdateAlertRuleRequest, stored: &AlertRule) -> Self {
        let comparator = payload.comparator.as_deref().unwrap_or(&stored.comparator);
        let warn_enabled = payload.warn_enabled.unwrap_or(stored.warn_enabled);
        let crit_enabled = payload.crit_enabled.unwrap_or(stored.crit_enabled);
        Self {
            comparator: vezha_domain::alerting::Comparator::parse(comparator),
            warn: warn_enabled.then(|| payload.warn_threshold.unwrap_or(stored.warn_threshold)),
            crit: crit_enabled.then(|| payload.crit_threshold.unwrap_or(stored.crit_threshold)),
        }
    }

    /// Both levels are on and the warning level is not strictly on the inner side of the
    /// critical one, so the evaluator could never report it. It tests critical first and both
    /// comparisons include the threshold (`>=` for Above, `<=` for Below): with warning at or
    /// above critical (Above), or at or below it (Below), every average that reaches the warning
    /// threshold has already reached the critical one. EQUAL thresholds are therefore refused
    /// too: the warning level would be unreachable exactly as when it is misordered.
    pub(crate) fn warning_is_unreachable(self) -> bool {
        match (self.comparator, self.warn, self.crit) {
            (Some(vezha_domain::alerting::Comparator::Above), Some(warn), Some(crit)) => {
                warn >= crit
            }
            (Some(vezha_domain::alerting::Comparator::Below), Some(warn), Some(crit)) => {
                warn <= crit
            }
            _ => false,
        }
    }
}

/// `0x00050025` (VEZHA-115): both levels of the rule are on and the warning threshold is not
/// strictly below the critical one for an `Above` rule (strictly above it for a `Below` rule),
/// equal values included ([`AlertThresholds::warning_is_unreachable`]). The text is fixed: it
/// names the fields and repeats nothing the caller sent. A level that is off is not looked at.
///
/// `stored` is the rule being updated (`None` on create): a request that leaves the thresholds,
/// the comparator and the switches as the stored rule has them is not refused, so a rule that
/// was stored misordered before this check stays editable in its other fields (the edit form
/// sends every field back, as it does for the group of VEZHA-108), and it is never rewritten.
pub(crate) fn validate_alert_rule_threshold_order(
    after: AlertThresholds,
    stored: Option<AlertThresholds>,
) -> Result<(), ApiError> {
    if after.warning_is_unreachable() && stored != Some(after) {
        return Err(ApiError::bad_request(
            0x00050025,
            "warnThreshold must be below critThreshold for an Above rule and above critThreshold \
             for a Below rule when both levels are enabled",
        ));
    }
    Ok(())
}

/// Every body check of an alert-rule UPDATE, in one place so the two storage paths can not
/// drift: the dimension filter (VEZHA-109), then [`validate_alert_rule_input`] (VEZHA-107), then
/// the order of the thresholds of the rule as it will be stored (VEZHA-115).
/// Called only after the 404 and 403 gates, so a caller who may not touch the rule is never told
/// what is wrong with the body. `stored` is the rule as it is stored now.
pub(crate) fn validate_alert_rule_update(
    payload: &UpdateAlertRuleRequest,
    stored: &AlertRule,
) -> Result<(), ApiError> {
    reject_malformed_dimension_filter(payload.dimension_filter_json.as_deref())?;
    validate_alert_rule_input(&AlertRuleInput::for_update(
        payload,
        stored.warn_enabled,
        stored.crit_enabled,
    ))?;
    validate_alert_rule_threshold_order(
        AlertThresholds::after_update(payload, stored),
        Some(AlertThresholds::of_rule(stored)),
    )
}

/// `create_alert_rule` of `f4326ff5`, the three inline checks before the first lookup, as a function.
pub(crate) fn validate_alert_rule_create(payload: &CreateAlertRuleRequest) -> Result<(), ApiError> {
    reject_malformed_dimension_filter(payload.dimension_filter_json.as_deref())?;
    validate_alert_rule_input(&AlertRuleInput::for_create(payload))?;
    validate_alert_rule_threshold_order(AlertThresholds::of_create(payload), None)?;
    Ok(())
}
