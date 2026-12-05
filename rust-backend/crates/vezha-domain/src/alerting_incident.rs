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
/// constrained: auto-resolve closes it as an orphan, as before).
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
    Some(rule_alert_key(rule, text("dim_hash").unwrap_or("default")))
}

/// Does an open incident notify again? `since_last_notice_secs` is how long ago it last notified (the database's own
/// clock, read as an age, so that this function has no clock), `cooldown_secs` the rule's or group's configured
/// cooldown (at least 60 s, [`effective_cooldown_secs`]). An acknowledged incident stays quiet: somebody has it (the
/// policy engine suppresses a repeat of an acknowledged alert the same way). Exactly at the window it is due: the
/// cooldown of the old evaluator held for `age < window`.
pub fn is_renotify_due(
    since_last_notice_secs: f64,
    cooldown_secs: i32,
    acknowledged: bool,
) -> bool {
    !acknowledged && since_last_notice_secs >= f64::from(effective_cooldown_secs(cooldown_secs))
}

/// Does a breach of `observed` raise the severity of an incident stored as `stored`? Only upwards (a severity only
/// rises inside an episode, as in the policy engine), and only the one step that exists: a warning becoming critical.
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

/// The event a touched incident stores, as (type, message): a re-notification (`AlertRepeated`, the notice went out
/// again, `repeat` times now) or a quiet raise of the severity (`SeverityRaised`, nobody was told).
pub fn touch_event(
    notice: bool,
    detail: &str,
    repeat: i32,
    severity: &str,
) -> (&'static str, String) {
    if notice {
        let note = format!(
            "Still breaching: {detail}; notified again (repeat {repeat}, severity {severity})"
        );
        ("AlertRepeated", note)
    } else {
        (
            "SeverityRaised",
            format!("Severity raised to {severity}: {detail}"),
        )
    }
}
