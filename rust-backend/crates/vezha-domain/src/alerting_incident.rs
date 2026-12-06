//! The semantics of an alert INCIDENT (VEZHA-208 E-INC), as pure functions: what identifies one, when it notifies again
//! and when an agent is offline. The evaluator (`vezha-backend/src/alert_eval.rs`) keeps the database; the decisions
//! are here so that they are testable with a clock that is an argument.
//!
//! # One open incident per condition
//!
//! A condition is a rule and the dimension that breached (`rule:<rule id>:<dim hash>`), an AND-group
//! (`group:<group id>`) or the agent of a server being offline ([`AGENT_OFFLINE_KEY`]), always inside one
//! (cluster, server). At most ONE incident of a condition is open at a time (the partial unique index
//! `idx_incidents_one_open_per_alert` of the schema enforces it). A breach that goes on does not open another incident:
//! once the cooldown of the rule has passed since the last notice ([`is_renotify_due`]) the SAME incident notifies
//! again (`last_notified_at`, `repeat_count`), and it stays open until the condition is positively clear.
//!
//! This is the same unit the notification policy engine keys its alerts by (`notification_policy::AlertKey`: cluster,
//! server, rule or group id, dimension): one open incident is one alert episode, and a re-notification is its
//! `Repeat` notice (`legacy.rs` models the evaluator on that reading).
//!
//! # The agent offline condition
//!
//! A server is OFFLINE when it is not platform-paused and its `servers.last_seen_at` is at least the offline
//! threshold old ([`is_agent_offline`]). That is the one definition of "online" the cluster statistics already use
//! (`ONLINE_SERVERS_SQL`: seen within the cluster's `offline_threshold_seconds`), read from the same column that the
//! agent hello and the 30-second presence refresh of a live stream write: there is no second clock. A server that was
//! never seen is not offline (it has not gone anywhere), and the threshold is at least [`MIN_OFFLINE_SECS`] for
//! alerting (two presence refreshes), whatever the cluster stores.
//!
//! A stale column is not yet a dead agent (a database outage, an ingress that starts late): the evaluator opens the
//! incident only when `crate::alerting_offline::OfflineWatch` lets the server through (two sightings 30 s apart, no
//! pass before some presence is fresh, no mass flip), and says WHY an offline incident closes
//! (`crate::alerting_offline::OfflineClose`). A raise of the severity is announced at once and clears the
//! acknowledgement ([`raises_severity`]); every notice carries the stored severity ([`touch_event`], [`repeat_label`]).
use crate::alerting::{Severity, effective_cooldown_secs};
use crate::notification_policy::AlertKey;
use serde_json::Value;
use uuid::Uuid;

/// The alert key of the agent-offline condition of a server.
pub const AGENT_OFFLINE_KEY: &str = "agent-offline";

/// The incident type of an offline agent (the API's `Connectivity`, which the incident enum has always listed).
pub const CONNECTIVITY_TYPE: &str = "Connectivity";

/// The incident type of a metric rule or group incident.
pub const METRIC_ALERT_TYPE: &str = "MetricAlert";

/// The shortest offline threshold alerting uses, in seconds: the presence refresh of a live stream is every 30 s, so
/// a smaller threshold would open an incident for a single late beat.
pub const MIN_OFFLINE_SECS: i32 = 60;

/// How long an offline agent's open incident waits between two reminders, in seconds. An offline agent has no rule and
/// so no cooldown of its own: the reminder is hourly, and an acknowledged incident gets none.
pub const OFFLINE_REPEAT_SECS: i32 = 3600;

/// How long the offline pass waits after the evaluator starts, in seconds, before its first look: a stack that was
/// restarted as a whole leaves every `last_seen_at` stale until the agents reconnect (a few seconds), and an incident
/// per server for that would be noise.
pub const OFFLINE_START_DELAY_SECS: u64 = 60;

/// The longest `dim_hash` a stored incident may carry and still be keyed by the migration (`compute_dim_hash` makes 16
/// hex characters or `default`; the SQL of the migration reads the same bound, `char_length(...) <= 64`).
pub const MAX_DIM_HASH_CHARS: usize = 64;

/// The alert key of a rule's breach of one dimension (`compute_dim_hash`).
pub fn rule_alert_key(rule_id: Uuid, dim_hash: &str) -> String {
    format!("rule:{rule_id}:{dim_hash}")
}

/// The alert key of an AND-group.
pub fn group_alert_key(group_id: Uuid) -> String {
    format!("group:{group_id}")
}

/// The `rule` of the policy engine's alert key for the agent-offline condition (an offline agent has no rule): a fixed
/// id that no generated rule id can be (`Uuid::new_v4` sets the version and variant bits, this one is not a v4).
pub const AGENT_OFFLINE_RULE_ID: Uuid = Uuid::from_u128(0xa6e7_0ff1_14e0_0000_8000_0000_0000_0001);

/// What an incident is a condition OF: the unit the evaluator keeps ONE open incident for, and the unit the
/// notification policy engine keeps ONE alert for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertCondition<'a> {
    /// A rule and the dimension (`compute_dim_hash`) that breached.
    Rule { rule_id: Uuid, dim_hash: &'a str },
    /// An AND-group.
    Group { group_id: Uuid },
    /// The agent of the server is offline.
    AgentOffline,
}

impl AlertCondition<'_> {
    /// The text stored in `incidents.alert_key` (inside one cluster and server).
    pub fn alert_key(&self) -> String {
        match self {
            AlertCondition::Rule { rule_id, dim_hash } => rule_alert_key(*rule_id, dim_hash),
            AlertCondition::Group { group_id } => group_alert_key(*group_id),
            AlertCondition::AgentOffline => AGENT_OFFLINE_KEY.to_string(),
        }
    }

    /// The same condition as the policy engine's alert key, so that the evaluator's one open incident and the engine's
    /// one alert are the same thing the day the evaluator feeds the engine: a rule keeps its id and dimension, a
    /// group is keyed by its id in `rule` with an empty dimension (as the engine documents), the offline agent by
    /// [`AGENT_OFFLINE_RULE_ID`].
    pub fn policy_key(&self, cluster: Uuid, server: Uuid) -> AlertKey {
        let (rule, dim) = match self {
            AlertCondition::Rule { rule_id, dim_hash } => (*rule_id, (*dim_hash).to_string()),
            AlertCondition::Group { group_id } => (*group_id, String::new()),
            AlertCondition::AgentOffline => (AGENT_OFFLINE_RULE_ID, String::new()),
        };
        AlertKey {
            cluster,
            server,
            rule,
            dim,
        }
    }
}

/// A uuid in its canonical 36-character form, as the key spells it (lower case); anything else is not one. The SQL of
/// the migration reads the same set (`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`, then `lower`).
fn canonical_uuid(text: &str) -> Option<Uuid> {
    if text.len() != 36 {
        return None;
    }
    Uuid::parse_str(text).ok()
}

/// The alert key of an incident stored BEFORE the keys existed, read from its type and `metadata_json`: the backfill of
/// the migration does the same in SQL (a test compares the two over a table of cases). A `MetricAlert` with a valid
/// `group_id` is that group's; else one with a valid `rule_id` is that rule's, in the dimension of its `dim_hash`
/// (`default` when the incident has none, as every incident of a rule written before VEZHA-110 held every dimension).
/// Every other incident, and a `MetricAlert` whose metadata is missing or unreadable, has no key (it is not
/// constrained: auto-resolve closes it as an orphan, as before). So has one whose `dim_hash` is longer than
/// [`MAX_DIM_HASH_CHARS`]: the evaluator writes 16 hex characters or `default`, only a direct write makes a longer
/// one, and an incompressible one of 2.7 kB cannot be indexed (it stopped the unique index for good, F-8 of the E-INC
/// QA review).
pub fn legacy_alert_key(incident_type: &str, metadata_json: Option<&str>) -> Option<String> {
    if incident_type != METRIC_ALERT_TYPE {
        return None;
    }
    let meta: Value = serde_json::from_str(metadata_json?).ok()?;
    let text = |field: &str| meta.get(field).and_then(Value::as_str);
    if let Some(group) = text("group_id").and_then(canonical_uuid) {
        return Some(group_alert_key(group));
    }
    let rule = text("rule_id").and_then(canonical_uuid)?;
    let dim = text("dim_hash").unwrap_or("default");
    (dim.chars().count() <= MAX_DIM_HASH_CHARS).then(|| rule_alert_key(rule, dim))
}

/// Does an open incident notify again at the cooldown? `since_last_notice_secs` is how long ago it last notified (the
/// database's own clock, read as an age, so that this function has no clock), `cooldown_secs` the rule's or group's
/// configured cooldown (at least 60 s, [`effective_cooldown_secs`]). An acknowledged incident stays quiet at the
/// cooldown: somebody has it (the policy engine's `on_ack` stops the chains of an acknowledged alert the same way).
/// An ESCALATION is the exception and is not decided here: [`raises_severity`] notifies at once whatever the cooldown
/// and the acknowledgement say, and clears the acknowledgement (the engine's `upgrade` does both: one semantics).
/// Exactly at the window it is due: the cooldown of the old evaluator held for `age < window`.
pub fn is_renotify_due(
    since_last_notice_secs: f64,
    cooldown_secs: i32,
    acknowledged: bool,
) -> bool {
    !acknowledged && since_last_notice_secs >= f64::from(effective_cooldown_secs(cooldown_secs))
}

/// Does a breach of `observed` raise the severity of an incident stored as `stored`? Only upwards (a severity only
/// rises inside an episode, as in the policy engine), and only the one step that exists: a warning becoming critical.
/// A raise is announced AT ONCE and clears the acknowledgement, exactly as the policy engine's escalation does
/// (`notification_policy::engine::upgrade`: `held.acked = None`, the chains built again): an acknowledged Warning that
/// becomes Critical is a new alert for whoever acknowledged the old one. The stored severity is then the highest the
/// incident has had, and every later notice carries it, whatever the breach that triggers the notice observes.
pub fn raises_severity(stored: &str, observed: Severity) -> bool {
    observed == Severity::Crit && stored != Severity::Crit.to_string()
}

/// The offline threshold alerting uses for a cluster that stores `configured` seconds.
pub fn effective_offline_secs(configured: i32) -> i32 {
    configured.max(MIN_OFFLINE_SECS)
}

/// Is the agent of a server offline at `now_secs` (Unix seconds)? `last_seen_secs` is `servers.last_seen_at`
/// (`None`: never seen), `threshold_secs` the cluster's offline threshold as stored.
pub fn is_agent_offline(
    last_seen_secs: Option<i64>,
    now_secs: i64,
    threshold_secs: i32,
    platform_paused: bool,
) -> bool {
    if platform_paused {
        return false;
    }
    let Some(seen) = last_seen_secs else {
        return false;
    };
    now_secs.saturating_sub(seen) >= i64::from(effective_offline_secs(threshold_secs))
}

/// The text of the event an offline agent's incident opens with.
pub fn offline_event_message(silent_secs: i64, threshold_secs: i32) -> String {
    format!(
        "No heartbeat from the agent for {} s (offline after {} s)",
        silent_secs.max(0),
        effective_offline_secs(threshold_secs)
    )
}

/// The most characters of a database message the log line carries.
pub const DB_FAILURE_MESSAGE_CHARS: usize = 160;

/// A bounded, secret-free description of a failed statement for the log: the SQLSTATE (five characters of `0-9A-Z`,
/// else `?`), the constraint it names, and the database's own PRIMARY message cut to [`DB_FAILURE_MESSAGE_CHARS`]
/// characters with every control character turned into a space. Never the detail (it quotes the row's values), the
/// statement or its parameters: the driver's `Display` of such an error is only "db error" (VEZHA-208 finding 13),
/// which hid why an incident could not be created.
pub fn describe_db_failure(
    sqlstate: Option<&str>,
    message: Option<&str>,
    constraint: Option<&str>,
) -> String {
    let mut out = format!("sqlstate={}", clean_sqlstate(sqlstate));
    if let Some(name) = constraint.filter(|n| !n.is_empty()) {
        out.push_str(&format!(" constraint={}", clean_constraint(name)));
    }
    if let Some(message) = message {
        out.push_str(&format!(" message={}", clean_message(message)));
    }
    out
}

/// The SQLSTATE if it is five characters of `0-9A-Z`, else `?`.
fn clean_sqlstate(sqlstate: Option<&str>) -> &str {
    let well_formed = |s: &&str| {
        s.len() == 5
            && s.bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    };
    sqlstate.filter(well_formed).unwrap_or("?")
}

/// A constraint name as an identifier: letters, digits and `_` (every other character a `?`), at most 63 characters.
fn clean_constraint(name: &str) -> String {
    let keep = |c: char| {
        if c.is_ascii_alphanumeric() || c == '_' {
            c
        } else {
            '?'
        }
    };
    name.chars().map(keep).take(63).collect()
}

/// A message with every control character turned into a space, cut to [`DB_FAILURE_MESSAGE_CHARS`] characters.
fn clean_message(message: &str) -> String {
    message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(DB_FAILURE_MESSAGE_CHARS)
        .collect()
}

/// The words that say a notice is not the first one: `repeat N`, or `severity raised, repeat N` when the notice is the
/// announcement of an escalation (it carries the repeat count too: the escalation notified the incident again).
pub fn repeat_label(repeat: i32, raised: bool) -> String {
    if raised {
        format!("severity raised, repeat {repeat}")
    } else {
        format!("repeat {repeat}")
    }
}

/// The event a touched incident stores, as (type, message): a re-notification (`AlertRepeated`, the notice went out
/// again, `repeat` times now) or the escalation of the severity (`SeverityRaised`: stored at once, the acknowledgement
/// cleared, the incident announced at once, as the policy engine does). `severity` is the STORED one, the highest the
/// incident has had.
pub fn touch_event(
    raised: bool,
    detail: &str,
    repeat: i32,
    severity: &str,
) -> (&'static str, String) {
    if raised {
        let note = format!(
            "Severity raised to {severity}: {detail}; the acknowledgement, if any, was cleared and \
             the incident was announced at once (repeat {repeat})"
        );
        ("SeverityRaised", note)
    } else {
        let note = format!(
            "Still breaching: {detail}; notified again (repeat {repeat}, severity {severity})"
        );
        ("AlertRepeated", note)
    }
}

/// The rule of a metric incident as it is NOW (the closing words are judged against it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleNow {
    pub warn_enabled: bool,
    pub warn_threshold: i32,
    pub crit_enabled: bool,
    pub crit_threshold: i32,
}

/// Why an open metric incident closes, which the words of its event and its notice must say (F-7 of the E-INC QA
/// review: "returned to normal range" was said when the rule had been edited or switched off and the metric had not
/// moved; QF-5 of the E-INC-2 QA review: and when the rule was deleted, and for a group incident).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricClose {
    /// The series was evaluated and is clear of the thresholds of the rule as it was.
    Returned,
    /// The rule's threshold of the incident's severity is not the one the incident carries (`was`): the metric is
    /// within the current one.
    ThresholdEdited { was: i64 },
    /// The alert of the incident's severity was disabled on the rule.
    Disabled { severity: String },
    /// The rule of the incident no longer exists (or the incident's metadata names none): there was nothing to judge
    /// the metric by, the incident closed after its grace.
    RuleDeleted,
    /// A group incident: one of its rules is positively clear on the message, so the AND-condition no longer holds.
    GroupCleared,
    /// A group incident whose rules were all deleted or taken out of the group (or the group itself was deleted):
    /// there is no condition left to be met, the incident closed after its grace.
    GroupRulesGone,
}

/// Why the metric incident of `stored_severity` whose metadata carries `carried_threshold` closes while the rule is
/// `rule` now. The threshold the metadata carries is the threshold of the STORED severity: the one the incident opened
/// with, replaced by the Critical threshold when a breach raised the incident to Critical (`TOUCH_INCIDENT_SQL`, and
/// the carry of the migration's collapse). So only the rule's threshold OF THAT SEVERITY is compared: an incident
/// raised after it opened, whose Critical threshold was edited, names the edit (QF-5 of the E-INC-2 QA review); the
/// other level's value cannot make an edit read as a return. No rule (deleted, or no rule id in the metadata) is
/// [`MetricClose::RuleDeleted`]: the metric was never judged.
pub fn metric_close_reason(
    stored_severity: &str,
    carried_threshold: Option<i64>,
    rule: Option<&RuleNow>,
) -> MetricClose {
    let Some(rule) = rule else {
        return MetricClose::RuleDeleted;
    };
    let critical = stored_severity == Severity::Crit.to_string();
    let (enabled, current) = if critical {
        (rule.crit_enabled, rule.crit_threshold)
    } else {
        (rule.warn_enabled, rule.warn_threshold)
    };
    if !enabled {
        return MetricClose::Disabled {
            severity: stored_severity.to_string(),
        };
    }
    match carried_threshold {
        Some(was) if was != i64::from(current) => MetricClose::ThresholdEdited { was },
        _ => MetricClose::Returned,
    }
}

/// Why a GROUP incident closes: one of its rules is clear (`rules_left`: some of them still belong to the group), or
/// none is left. A group incident has no rule of its own to compare thresholds with, and never said "returned to normal
/// range" truthfully (it names no metric that returned).
pub fn group_close_reason(rules_left: bool) -> MetricClose {
    if rules_left {
        MetricClose::GroupCleared
    } else {
        MetricClose::GroupRulesGone
    }
}

impl MetricClose {
    /// The message of the `AutoResolved` event.
    pub fn event_message(&self) -> String {
        match self {
            MetricClose::Returned => "Metric returned to normal range".to_string(),
            MetricClose::ThresholdEdited { was } => format!(
                "The rule's threshold was changed (it was {was} when the incident opened); \
                 the metric is within the current threshold"
            ),
            MetricClose::Disabled { severity } => {
                format!("The {severity} alert of the rule was disabled")
            }
            MetricClose::RuleDeleted => "The rule of this incident no longer exists, or the incident names none; \
                 it was closed after its grace period (the metric was not judged)"
                .to_string(),
            MetricClose::GroupCleared => {
                "A rule of the alert group is no longer breaching: the group's conditions are not all met".to_string()
            }
            MetricClose::GroupRulesGone => "The rules of the alert group no longer exist or left the group; the \
                 incident was closed after its grace period"
                .to_string(),
        }
    }

    /// The text of the `Resolved` notice after the metric's key (only a rule incident has a notice: a closed group
    /// incident, or one whose rule is gone, has nobody to address it to).
    pub fn notice_text(&self) -> String {
        match self {
            MetricClose::Returned => "returned to normal range".to_string(),
            MetricClose::ThresholdEdited { was } => format!(
                "is within the rule's current threshold (it was changed from {was}; \
                 the metric has not necessarily moved)"
            ),
            MetricClose::Disabled { severity } => {
                format!("is no longer alerted on: the {severity} alert of the rule was disabled")
            }
            MetricClose::RuleDeleted => {
                "is no longer alerted on: the rule no longer exists (the metric was not judged)"
                    .to_string()
            }
            MetricClose::GroupCleared => {
                "is no longer breaching as part of its alert group".to_string()
            }
            MetricClose::GroupRulesGone => {
                "is no longer alerted on: the rules of its alert group are gone".to_string()
            }
        }
    }
}
