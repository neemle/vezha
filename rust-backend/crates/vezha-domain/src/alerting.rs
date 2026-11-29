//! The pure alerting rules of the evaluator (VEZHA-34 D3a): the threshold decision, the worst-breach order and
//! the cooldown windows. Moved verbatim out of `vezha-backend/src/alert_eval.rs`; the database, the NATS
//! publishing and everything that parses JSON or hashes labels stayed there (see `rust-backend/TESTING.md`,
//! `## VEZHA-34 D3a`).
use std::collections::HashMap;
use uuid::Uuid;

/// The evaluator's slice of a stored alert rule: the fourteen columns it selects (`alert_rules` without `created_at`).
///
/// Named `EvaluatorRule` since VEZHA-34 D5 (it was `AlertRule`): the STORED rule, every column, is
/// `entities::AlertRule`, and a name has one home. The two are different types on purpose: the evaluator reads the rules of a
/// cluster on every telemetry message and never needs the creation time.
#[derive(Clone)]
#[allow(dead_code)] // cluster_id reserved for group-join
pub struct EvaluatorRule {
    pub id: Uuid,
    pub user_id: Uuid,
    pub cluster_id: Uuid,
    pub metric_key: String,
    pub dimension_filter_json: Option<String>,
    pub comparator: String,
    pub warn_enabled: bool,
    pub warn_threshold: i32,
    pub crit_enabled: bool,
    pub crit_threshold: i32,
    pub cooldown_seconds: i32,
    /// The channel selection of the rule, read by [`parse_channel_selection`] (VEZHA-132).
    pub channels_json: Option<String>,
    /// The member the rule is for; the recipient of its notifications (VEZHA-132).
    pub target_user_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Severity {
    Warn,
    Crit,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Warn => write!(f, "Warning"),
            Severity::Crit => write!(f, "Critical"),
        }
    }
}

pub struct RuleTrigger {
    pub rule: EvaluatorRule,
    pub severity: Severity,
    pub avg_value: f64,
    /// `compute_dim_hash` of the label set that breached (the worst breaching one when
    /// several label sets of the same rule breach in one message, VEZHA-112).
    pub dim_hash: String,
}

impl Severity {
    /// Critical outranks warning.
    pub fn rank(self) -> u8 {
        match self {
            Severity::Warn => 0,
            Severity::Crit => 1,
        }
    }
}

impl RuleTrigger {
    /// How far the average is past the threshold of the level it reached.
    pub fn breach_distance(&self) -> f64 {
        let threshold = match self.severity {
            Severity::Crit => self.rule.crit_threshold,
            Severity::Warn => self.rule.warn_threshold,
        };
        (self.avg_value - f64::from(threshold)).abs()
    }
}

/// Whether `candidate` is a strictly worse breach of its rule than `held` (VEZHA-112). The
/// order does not depend on which label set was evaluated first:
///
/// 1. the higher severity (critical over warning);
/// 2. the larger breach distance (the average's distance past the threshold of its level);
/// 3. the smaller dimension hash, so two label sets that tie on both still give one answer.
pub fn is_worse_breach(candidate: &RuleTrigger, held: &RuleTrigger) -> bool {
    candidate
        .severity
        .rank()
        .cmp(&held.severity.rank())
        .then_with(|| {
            candidate
                .breach_distance()
                .total_cmp(&held.breach_distance())
        })
        .then_with(|| held.dim_hash.cmp(&candidate.dim_hash))
        .is_gt()
}

/// Record the breach of a rule, keeping the worst one when the rule already has one.
pub fn keep_worst_breach(triggers: &mut HashMap<Uuid, RuleTrigger>, candidate: RuleTrigger) {
    match triggers.entry(candidate.rule.id) {
        std::collections::hash_map::Entry::Occupied(mut held) => {
            if is_worse_breach(&candidate, held.get()) {
                held.insert(candidate);
            }
        }
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(candidate);
        }
    }
}

/// What an incident's cooldown is kept per (VEZHA-110). Always within one (cluster, server).
///
/// * a standalone rule: the rule and the dimension (label set) that breached;
/// * a group: the group (its incident has no single rule, and the group is evaluated per
///   rule trigger, not per dimension).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CooldownKey<'a> {
    Rule { rule_id: Uuid, dim_hash: &'a str },
    Group { group_id: Uuid },
}

/// The shortest cooldown window the evaluator uses, in seconds (VEZHA-113: the one constant).
pub const MIN_COOLDOWN_SECS: i32 = 60;

/// How long an incident that has NO RULE to ask stays open before auto-resolve may close it, in
/// seconds (VEZHA-113: the orphan grace, kept at the 300 s that was a literal in two places of the
/// resolve query). No rule means: the rule was deleted, the incident is a group incident (its
/// metadata carries only the group id, VEZHA-111, so the join finds no rule), or its metadata is
/// missing or unreadable. It is kept, and not replaced by "close at the next evaluation", because
/// a group incident takes the same road and closing those at once would shorten the life of every
/// group incident from 300 s to one message; telling a deleted rule from a group incident would
/// mean reading the group metadata, which VEZHA-111 owns. The grace is at least
/// `MIN_COOLDOWN_SECS`, so it is never shorter than any rule's window.
pub const ORPHAN_GRACE_SECS: i32 = 300;
const _: () = assert!(ORPHAN_GRACE_SECS >= MIN_COOLDOWN_SECS);

/// THE effective cooldown of a rule or group, in seconds: what it is configured with, at least
/// `MIN_COOLDOWN_SECS`. Firing (`fire_incident`, `fire_group_incident`), the window of the metric
/// snapshots (`copy_metric_snapshots`) and auto-resolve (`resolve_window_secs`) all go through
/// this function, so an incident closes no earlier than the rule could fire again (VEZHA-113: it
/// used to close after the RAW value, 10 s for a 10 s cooldown, while firing waited 60 s).
pub fn effective_cooldown_secs(configured: i32) -> i32 {
    configured.max(MIN_COOLDOWN_SECS)
}

/// How long an open incident must have been running before auto-resolve may close it:
/// `rule_cooldown` is the cooldown of the incident's rule as stored (`None`: there is no rule,
/// see `ORPHAN_GRACE_SECS`).
pub fn resolve_window_secs(rule_cooldown: Option<i32>) -> i32 {
    rule_cooldown.map_or(ORPHAN_GRACE_SECS, effective_cooldown_secs)
}

/// Is an incident that started `age_secs` ago (by the database clock) past its resolve window?
/// Strictly past, as the `started_at < NOW() - window` of the query it replaces was.
pub fn is_past_resolve_window(age_secs: f64, rule_cooldown: Option<i32>) -> bool {
    age_secs > f64::from(resolve_window_secs(rule_cooldown))
}

/// The name of the advisory lock that serialises the check-then-insert of one cooldown key
/// (VEZHA-110 TL review): the same cluster, server and key on two connections get the same name.
pub fn cooldown_lock_name(cluster_id: Uuid, server_id: Uuid, key: &CooldownKey<'_>) -> String {
    match key {
        CooldownKey::Rule { rule_id, dim_hash } => {
            format!("vezha:alert-cooldown:{cluster_id}:{server_id}:rule:{rule_id}:{dim_hash}")
        }
        CooldownKey::Group { group_id } => {
            format!("vezha:alert-cooldown:{cluster_id}:{server_id}:group:{group_id}")
        }
    }
}

/// The spellings of the comparator that mean "fire when the average is at or above the
/// threshold" (VEZHA-107). This and [`BELOW_SPELLINGS`] are the ONE list of comparators the
/// evaluator understands: [`evaluate_threshold`] reads them through [`Comparator::parse`], and
/// the alert-rule create / update validators (`alert_rule::validate_alert_rule_input`) read the
/// same constants, so a spelling can not be accepted by the API and ignored here, or the other
/// way round.
pub const ABOVE_SPELLINGS: [&str; 2] = ["Above", "above"];
/// The spellings of the comparator that mean "at or below the threshold" (see
/// [`ABOVE_SPELLINGS`]).
pub const BELOW_SPELLINGS: [&str; 2] = ["Below", "below"];

/// The direction of an alert rule's comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparator {
    Above,
    Below,
}

impl Comparator {
    /// The comparator a stored or submitted text means; `None` for every other text (matching
    /// is exact and case sensitive: `ABOVE`, `>` and ` Above` mean nothing).
    pub fn parse(text: &str) -> Option<Self> {
        if ABOVE_SPELLINGS.contains(&text) {
            Some(Self::Above)
        } else if BELOW_SPELLINGS.contains(&text) {
            Some(Self::Below)
        } else {
            None
        }
    }

    /// Every accepted spelling, for error messages.
    pub fn spellings() -> String {
        ABOVE_SPELLINGS
            .iter()
            .chain(BELOW_SPELLINGS.iter())
            .copied()
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn evaluate_threshold(rule: &EvaluatorRule, avg: f64) -> Option<Severity> {
    match Comparator::parse(rule.comparator.as_str()) {
        Some(Comparator::Above) => {
            if rule.crit_enabled && avg >= rule.crit_threshold as f64 {
                Some(Severity::Crit)
            } else if rule.warn_enabled && avg >= rule.warn_threshold as f64 {
                Some(Severity::Warn)
            } else {
                None
            }
        }
        Some(Comparator::Below) => {
            if rule.crit_enabled && avg <= rule.crit_threshold as f64 {
                Some(Severity::Crit)
            } else if rule.warn_enabled && avg <= rule.warn_threshold as f64 {
                Some(Severity::Warn)
            } else {
                None
            }
        }
        None => None,
    }
}
