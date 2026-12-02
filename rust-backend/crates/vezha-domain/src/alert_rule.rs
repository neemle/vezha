//! The input rules of an alert-rule create or update request (VEZHA-34 D3b), moved out of
//! `vezha-backend/src/http/alerts.rs`: the cooldown bounds, the check that a request gives the evaluator a rule it can run
//! (VEZHA-107), the order of the warning and critical thresholds (VEZHA-115) and the plain-data views of a create request,
//! an update request and the stored rule they are merged with. The request bodies themselves (the serde DTOs
//! `CreateAlertRuleRequest` and `UpdateAlertRuleRequest`) and the HTTP answer stay in the backend: a refusal here is a
//! plain [`AlertRuleError`], and the handler maps each variant to the ApiError code and text the validators
//! produced before the move (the table is in `rust-backend/TESTING.md`, `## VEZHA-34 D3b`).
use crate::alerting::Comparator;
use crate::alerting_catalog::{ALERT_CATALOG, KeyRefusal, UNKNOWN_KEYS, check_alertable_key};

/// Lower bound of an alert rule's `cooldownSeconds` (VEZHA-107). The evaluator raises anything
/// below 60 s to 60 s when it fires (`fire_incident`), so 1 .. 59 are accepted but behave as 60;
/// 0 and negative numbers used to be stored and are what this bound refuses.
pub const ALERT_COOLDOWN_MIN_SECONDS: i32 = 1;

/// Upper bound of an alert rule's `cooldownSeconds` (VEZHA-107): one day.
pub const ALERT_COOLDOWN_MAX_SECONDS: i32 = 86_400;

/// The two levels of an alert rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertLevel {
    Warning,
    Critical,
}

/// Why a create or update request is refused. Each variant is one refusal of the old validators; none carries what the
/// caller sent (the answer never repeats it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertRuleError {
    /// The comparator is not one the evaluator knows ([`Comparator`]); such a rule never fired, silently. Was `0x00050020`.
    UnknownComparator,
    /// The cooldown is outside [`ALERT_COOLDOWN_MIN_SECONDS`] ..= [`ALERT_COOLDOWN_MAX_SECONDS`]. Was `0x00050021`.
    CooldownOutOfRange,
    /// A level is enabled without a threshold in the request. A threshold used to default to 0, so "warning on, no
    /// threshold" meant "fire as soon as the average reaches 0". An explicit 0 is still a threshold. Was `0x00050022`.
    ThresholdRequired(AlertLevel),
    /// Both levels are on and the warning level is not strictly on the inner side of the critical one (VEZHA-115), equal
    /// values included: the evaluator could never report the warning. Was `0x00050025`.
    WarningUnreachable,
}

/// What one alert level (warning or critical) of a create or update request says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertLevelInput {
    /// The request switches the level on: on create, `enabled` is true; on update, the request
    /// says `enabled: true` for a level that is stored as off (a level that is already on keeps
    /// its stored threshold, so a request that only repeats `enabled: true` is not "enabling").
    pub enabling: bool,
    /// The request carries a threshold for the level (an explicit 0 counts; absent and `null`
    /// do not).
    pub threshold_given: bool,
}

/// The fields of a create or update request that [`validate_alert_rule_input`] looks at; `None`
/// means "not in the request" (always the case for `comparator` and `cooldown_seconds` on
/// create, where the cooldown defaults to 300 s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertRuleInput<'a> {
    pub comparator: Option<&'a str>,
    pub cooldown_seconds: Option<i32>,
    pub warn: AlertLevelInput,
    pub crit: AlertLevelInput,
}

/// The fields of a create request that the validators read (the backend builds it from its DTO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertRuleCreateFields<'a> {
    pub comparator: &'a str,
    pub warn_enabled: bool,
    pub warn_threshold: Option<i32>,
    pub crit_enabled: bool,
    pub crit_threshold: Option<i32>,
    pub cooldown_seconds: Option<i32>,
}

/// The fields of an update request that the validators read; `None` is "not in the request" (an explicit `null` is the
/// same as absent for every one of them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertRuleUpdateFields<'a> {
    pub comparator: Option<&'a str>,
    pub warn_enabled: Option<bool>,
    pub warn_threshold: Option<i32>,
    pub crit_enabled: Option<bool>,
    pub crit_threshold: Option<i32>,
    pub cooldown_seconds: Option<i32>,
}

/// The fields of the stored rule an update is merged with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredAlertRuleFields<'a> {
    pub comparator: &'a str,
    pub warn_enabled: bool,
    pub warn_threshold: i32,
    pub crit_enabled: bool,
    pub crit_threshold: i32,
}

impl<'a> AlertRuleInput<'a> {
    pub fn for_create(payload: &AlertRuleCreateFields<'a>) -> Self {
        Self {
            comparator: Some(payload.comparator),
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
    pub fn for_update(
        payload: &AlertRuleUpdateFields<'a>,
        stored_warn_enabled: bool,
        stored_crit_enabled: bool,
    ) -> Self {
        Self {
            comparator: payload.comparator,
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
/// the update route alike and on both storage paths. Each refusal names the field and never
/// repeats what the caller sent:
///
/// * [`AlertRuleError::UnknownComparator`] the comparator is not one the evaluator knows
///   ([`Comparator`]: the list is the evaluator's own constant, there is no second copy); such a
///   rule never fired, silently;
/// * [`AlertRuleError::CooldownOutOfRange`] the cooldown is outside [`ALERT_COOLDOWN_MIN_SECONDS`] ..=
///   [`ALERT_COOLDOWN_MAX_SECONDS`];
/// * [`AlertRuleError::ThresholdRequired`] a level is enabled without a threshold in the request. A
///   threshold used to default to 0, so "warning on, no threshold" meant "fire as soon as the
///   average reaches 0". An explicit 0 is still a threshold.
///
/// The checks run in this order, the warning level before the critical one. The order of the
/// thresholds is the next check, [`validate_alert_rule_threshold_order`] (VEZHA-115). Rules stored
/// before these checks are not re-validated; the evaluator is unchanged.
pub fn validate_alert_rule_input(input: &AlertRuleInput<'_>) -> Result<(), AlertRuleError> {
    if let Some(comparator) = input.comparator
        && Comparator::parse(comparator).is_none()
    {
        return Err(AlertRuleError::UnknownComparator);
    }
    if let Some(cooldown) = input.cooldown_seconds
        && !(ALERT_COOLDOWN_MIN_SECONDS..=ALERT_COOLDOWN_MAX_SECONDS).contains(&cooldown)
    {
        return Err(AlertRuleError::CooldownOutOfRange);
    }
    for (level, which) in [
        (input.warn, AlertLevel::Warning),
        (input.crit, AlertLevel::Critical),
    ] {
        if level.enabling && !level.threshold_given {
            return Err(AlertRuleError::ThresholdRequired(which));
        }
    }
    Ok(())
}

/// Refuses a metric key the catalog does not offer for alerting (VEZHA-208 S11a, decision (a) of the S1c QA): the answer
/// of [`check_alertable_key`] over the built-in [`ALERT_CATALOG`] under the policy [`UNKNOWN_KEYS`], for the key the
/// request names. On an UPDATE `stored` is the key the rule has now: a request that repeats it (the edit form sends every
/// field back) or leaves it out is not looked at, so a rule stored before the check stays editable; it is never
/// rewritten. The refusal is a [`KeyRefusal`] of its own, not a variant of [`AlertRuleError`]: the handler maps it to the
/// 400 `0x00050026` / `0x00050027`, and the table of [`AlertRuleError`] stays what it was.
pub fn validate_alert_rule_metric(
    requested: Option<&str>,
    stored: Option<&str>,
) -> Result<(), KeyRefusal> {
    match requested {
        Some(key) if stored != Some(key) => check_alertable_key(key, ALERT_CATALOG, UNKNOWN_KEYS),
        _ => Ok(()),
    }
}

/// The thresholds of a rule as the evaluator reads them ([`crate::alerting::evaluate_threshold`]): the
/// direction, and the threshold of each level that is switched on (`None`: the level is off, its
/// stored threshold is not looked at).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertThresholds {
    /// `None` for a text the evaluator does not know (a rule stored before VEZHA-107: it never
    /// fires, so there is no order to keep).
    pub comparator: Option<Comparator>,
    pub warn: Option<i32>,
    pub crit: Option<i32>,
}

impl AlertThresholds {
    pub fn of_create(payload: &AlertRuleCreateFields<'_>) -> Self {
        Self {
            comparator: Comparator::parse(payload.comparator),
            // a level that is on has a threshold here (`ThresholdRequired` refused it before otherwise)
            warn: payload
                .warn_enabled
                .then(|| payload.warn_threshold.unwrap_or(0)),
            crit: payload
                .crit_enabled
                .then(|| payload.crit_threshold.unwrap_or(0)),
        }
    }

    pub fn of_rule(rule: &StoredAlertRuleFields<'_>) -> Self {
        Self {
            comparator: Comparator::parse(rule.comparator),
            warn: rule.warn_enabled.then_some(rule.warn_threshold),
            crit: rule.crit_enabled.then_some(rule.crit_threshold),
        }
    }

    /// What the rule will be once the update is applied: a field the request leaves out keeps
    /// its stored value.
    pub fn after_update(
        payload: &AlertRuleUpdateFields<'_>,
        stored: &StoredAlertRuleFields<'_>,
    ) -> Self {
        let comparator = payload.comparator.unwrap_or(stored.comparator);
        let warn_enabled = payload.warn_enabled.unwrap_or(stored.warn_enabled);
        let crit_enabled = payload.crit_enabled.unwrap_or(stored.crit_enabled);
        Self {
            comparator: Comparator::parse(comparator),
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
    pub fn warning_is_unreachable(self) -> bool {
        match (self.comparator, self.warn, self.crit) {
            (Some(Comparator::Above), Some(warn), Some(crit)) => warn >= crit,
            (Some(Comparator::Below), Some(warn), Some(crit)) => warn <= crit,
            _ => false,
        }
    }
}

/// [`AlertRuleError::WarningUnreachable`] (VEZHA-115): both levels of the rule are on and the warning threshold is not
/// strictly below the critical one for an `Above` rule (strictly above it for a `Below` rule),
/// equal values included ([`AlertThresholds::warning_is_unreachable`]). A level that is off is not looked at.
///
/// `stored` is the rule being updated (`None` on create): a request that leaves the thresholds,
/// the comparator and the switches as the stored rule has them is not refused, so a rule that
/// was stored misordered before this check stays editable in its other fields (the edit form
/// sends every field back, as it does for the group of VEZHA-108), and it is never rewritten.
pub fn validate_alert_rule_threshold_order(
    after: AlertThresholds,
    stored: Option<AlertThresholds>,
) -> Result<(), AlertRuleError> {
    if after.warning_is_unreachable() && stored != Some(after) {
        return Err(AlertRuleError::WarningUnreachable);
    }
    Ok(())
}
