//! The stored forms the evaluator writes and reads for an incident, moved out of `alert_eval.rs` unchanged apart from
//! visibility (VEZHA-208 E-INC: that file is at the 2000-line size limit of the architecture gate): the two
//! `metadata_json` texts, the alert group row and, new with E-INC, a server of the offline pass with the recipient of
//! its notices. Pure data: no database, no clock.
use super::channel_selection::NotifyTo;
use serde::Serialize;
use std::collections::HashMap;
use tracing::{info, warn};
use uuid::Uuid;
use vezha_domain::alerting::{
    CooldownKey, EvaluatorRule, RuleTrigger, Severity, cooldown_lock_name, is_past_resolve_window,
    is_worse_breach,
};
use vezha_domain::alerting_incident::{
    AGENT_OFFLINE_KEY, AGENT_OFFLINE_RULE_ID, CONNECTIVITY_TYPE, METRIC_ALERT_TYPE, MetricClose,
    OFFLINE_REPEAT_SECS, RuleNow, effective_offline_secs, group_alert_key, is_agent_offline,
    metric_close_reason,
};
use vezha_domain::alerting_judge::GroupIncidentRef;
use vezha_domain::alerting_offline::{OfflinePlan, StaleServer};

/// The open incident that notifies again: its id, its repeat count now, the STORED severity (the highest it has had,
/// which the notice carries whatever this breach observes) and whether this notice announces an escalation.
pub(super) struct Renotice {
    pub(super) id: Uuid,
    pub(super) repeat: i32,
    pub(super) severity: String,
    pub(super) raised: bool,
}

/// What `open_or_renotify` did.
pub(super) enum Opened {
    /// A new incident was stored.
    New(Uuid),
    /// The open incident notifies again (the cooldown passed, or its severity was raised).
    Repeat(Renotice),
    /// Nothing to announce (inside the window, or acknowledged).
    Held,
}

/// What the open incident of a key, if there is one, needs from this breach: a notice at the cooldown, or at once for a
/// raise of the severity (which also clears the acknowledgement).
pub(super) enum Existing {
    Missing,
    Quiet,
    Needs {
        id: Uuid,
        raise: bool,
    },
    /// No keyed incident, but one stored WITHOUT a key by the release before the keys is open for this very condition:
    /// it is keyed now and stays the incident of the condition (E-INC-3, QF-1); `raise`: this breach also raises it.
    Adopt {
        id: Uuid,
        raise: bool,
    },
}

impl Renotice {
    pub(super) fn of(id: Uuid, repeat: i32, severity: String, how: Touch) -> Self {
        Self {
            id,
            repeat,
            severity,
            raised: how.raise,
        }
    }
}

/// What a touch of an open incident does: raise its severity, and/or adopt it (key a legacy incident, not announced).
#[derive(Clone, Copy)]
pub(super) struct Touch {
    pub(super) raise: bool,
    pub(super) adopt: bool,
}

impl Touch {
    /// A notice again (the cooldown passed), which also raises the severity when `raise`.
    pub(super) fn repeat(raise: bool) -> Self {
        Self {
            raise,
            adopt: false,
        }
    }

    /// The adoption of a legacy incident, which also raises the severity when `raise`.
    pub(super) fn adopt(raise: bool) -> Self {
        Self { raise, adopt: true }
    }
}

/// What an incident is about when the evaluator asks to open it, or to notify about it again.
pub(super) struct Condition<'a> {
    pub(super) cluster_id: Uuid,
    pub(super) server_id: Uuid,
    /// `alert_key` of the condition, the incident type and the advisory lock that serialises the key.
    pub(super) key: &'a str,
    pub(super) kind: &'static str,
    /// Visible to every member of the cluster, not only to the people the rule's recipient selection names (an
    /// offline agent has no rule).
    pub(super) is_global: bool,
    pub(super) lock_name: &'a str,
    pub(super) title: &'a str,
    pub(super) severity: Severity,
    pub(super) metadata: &'a str,
    /// The threshold this breach was measured against (a rule incident's; none for a group or an offline agent): a
    /// raise stores it in the metadata, so that the threshold the incident carries is the one of its stored severity.
    pub(super) threshold: Option<i32>,
    /// The event a NEW incident opens with (its type and message) and the facts a repeat or a raise tells.
    pub(super) opened: (&'static str, &'a str),
    pub(super) detail: &'a str,
    pub(super) cooldown_secs: i32,
}

/// The `vezha.incident.started` event of an incident, rule or group alike (VEZHA-111: one
/// publisher, so a group incident cannot drift from a rule incident). For a group incident
/// `metric_key`, `avg_value` and `threshold` are those of its worst breaching rule.
pub(super) struct IncidentStarted<'a> {
    pub(super) incident_id: Uuid,
    pub(super) cluster_id: Uuid,
    pub(super) server_id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) metric_key: &'a str,
    pub(super) severity: &'a str,
    pub(super) avg_value: f64,
    pub(super) threshold: i32,
}

#[derive(Clone)]
pub(super) struct AlertRuleGroup {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) name: String,
    pub(super) cooldown_seconds: i32,
    pub(super) channels_json: Option<String>,
}

#[derive(Serialize)]
pub(super) struct IncidentMetadata {
    pub(super) rule_id: String,
    pub(super) metric_key: String,
    pub(super) avg_value: f64,
    pub(super) threshold: i32,
    /// The dimension of the breach (VEZHA-110): part of the cooldown key.
    pub(super) dim_hash: String,
}

impl IncidentMetadata {
    /// The `metadata_json` text of the incident a breach of `severity` opens: the threshold is the one of that severity
    /// (E-INC-3: moved out of `fire_incident`).
    pub(super) fn text(
        rule: &EvaluatorRule,
        severity: Severity,
        avg_value: f64,
        dim_hash: &str,
    ) -> String {
        let metadata = Self {
            rule_id: rule.id.to_string(),
            metric_key: rule.metric_key.clone(),
            avg_value,
            threshold: threshold_of(rule, severity),
            dim_hash: dim_hash.to_string(),
        };
        serde_json::to_string(&metadata).unwrap_or_default()
    }
}

/// Stored on a group incident: the counterpart of [`IncidentMetadata`] for an AND-group, whose
/// incident has no single rule and no single metric.
///
/// * `group_id` (VEZHA-110): the cooldown key, and what auto-resolve joins `alert_rule_groups`
///   on to read the group's own cooldown (VEZHA-111);
/// * `rule_ids` (VEZHA-111): the rules whose breach opened the incident, its condition. A group
///   incident is resolved only when one of them is positively clear (`Verdicts::group_is_clear`),
///   as a rule incident is resolved only when its rule is. Their presence is also what marks an
///   incident as written by VEZHA-111 or later: an incident stored before it carries the group id
///   alone, and keeps the orphan grace (`ORPHAN_GRACE_SECS`) it always had (`GroupIncidentRef`);
/// * `metric_keys` (VEZHA-111): the distinct metrics of those rules, the series whose samples are
///   copied for the incident (`copy_group_snapshots`), so its metrics route is not empty.
#[derive(Serialize)]
pub(super) struct GroupIncidentMetadata {
    pub(super) group_id: String,
    pub(super) rule_ids: Vec<String>,
    pub(super) metric_keys: Vec<String>,
}

/// One server of the offline pass.
pub(super) struct OfflineServer {
    pub(super) server_id: Uuid,
    pub(super) cluster_id: Uuid,
    /// The cluster's owner: whom the notices are for (an offline agent has no rule, so no recipient of its own).
    pub(super) owner_id: Uuid,
    pub(super) threshold_secs: i32,
    pub(super) seen_secs: i64,
}

/// One row of the offline scan: the server, its open offline incident if it has one, and whether the platform paused
/// it.
pub(super) struct OfflineRow {
    pub(super) server: OfflineServer,
    pub(super) incident: Option<Uuid>,
    pub(super) paused: bool,
    /// The second its open incident started (the reason of a closing is judged against it).
    pub(super) opened_secs: Option<i64>,
    /// The servers of its cluster that can be judged (seen once, not paused), and the newest `last_seen_at` of every
    /// server of the installation: what the guards of `OfflineWatch` judge by.
    pub(super) cluster_total: usize,
    pub(super) newest_all: Option<i64>,
    /// The servers of the WHOLE installation that can be judged: what the installation-wide cap judges by (QF-2).
    pub(super) installation_total: usize,
}

/// What a pass reads: the rows of `OFFLINE_SCAN_SQL` and the facts they carry, gathered.
pub(super) struct OfflineScan {
    pub(super) rows: Vec<OfflineRow>,
    pub(super) totals: HashMap<Uuid, usize>,
    pub(super) newest_seen: Option<i64>,
    /// The servers of the whole installation that can be judged (the clusters without a row count too).
    pub(super) installation: usize,
}

impl OfflineScan {
    pub(super) fn of(rows: Vec<OfflineRow>) -> Self {
        let totals = rows
            .iter()
            .map(|r| (r.server.cluster_id, r.cluster_total))
            .collect();
        let newest_seen = rows.iter().filter_map(|r| r.newest_all).max();
        let installation = rows.iter().map(|r| r.installation_total).max();
        Self {
            rows,
            totals,
            newest_seen,
            installation: installation.unwrap_or(0),
        }
    }

    /// The servers that can be judged, per cluster and in the whole installation (`OfflineWatch::plan_for`).
    pub(super) fn census(&self) -> (&HashMap<Uuid, usize>, usize) {
        (&self.totals, self.installation)
    }

    /// The servers with no open offline incident that are offline at `now_secs` (what `OfflineWatch` judges).
    pub(super) fn stale(&self, now_secs: i64) -> Vec<StaleServer> {
        let is_stale = |r: &&OfflineRow| r.incident.is_none() && r.is_offline(now_secs);
        let stale_of = |r: &OfflineRow| StaleServer {
            server: r.server.server_id,
            cluster: r.server.cluster_id,
        };
        self.rows.iter().filter(is_stale).map(stale_of).collect()
    }
}

impl OfflineRow {
    /// The one definition of an offline agent (`is_agent_offline`) applied to this row at `now_secs`.
    pub(super) fn is_offline(&self, now_secs: i64) -> bool {
        let threshold = self.server.threshold_secs;
        is_agent_offline(
            Some(self.server.seen_secs),
            now_secs,
            threshold,
            self.paused,
        )
    }
}

/// What the guards of the offline pass say, once each: no presence yet, and a mass flip held.
pub(super) fn log_offline_plan(plan: &OfflinePlan) {
    if plan.warming_up_first {
        info!(
            "alert_eval: the offline pass is idle until some agent has reported since this evaluator started"
        );
    }
    for (cluster, held, total) in &plan.newly_held {
        warn!(
            %cluster, held, total,
            "alert_eval: {held} of {total} servers of a cluster look offline at once: held, \
             they open an incident only if still silent after the grace"
        );
    }
    if let Some((held, total)) = plan.newly_held_all {
        warn!(
            held,
            total,
            "alert_eval: {held} of {total} servers of the installation look offline at once (across clusters): held, \
             they open an incident only if still silent after the grace"
        );
    }
}

/// The threshold a rule's breach of `severity` was measured against (the one the incident records).
pub(super) fn threshold_of(rule: &EvaluatorRule, severity: Severity) -> i32 {
    if severity == Severity::Crit {
        rule.crit_threshold
    } else {
        rule.warn_threshold
    }
}

/// Why the metric incident of a row of the auto-resolve query closes (`MetricClose`): the rule as it is now against the
/// threshold of the incident's stored severity (the metadata's, which a raise replaces). A group incident has no rule
/// of its own to compare with (`group_close_reason`).
///
/// The row's values are read by the caller (this file names no driver type): the incident's `severity`, the `threshold`
/// text of its metadata, and the rule's `(warn_enabled, warn_threshold, crit_enabled, crit_threshold)` as it is now
/// (`None`: no rule, which closes as `RuleDeleted`).
pub(super) fn closing_reason(
    severity: &str,
    breached: Option<&str>,
    limits: Option<(bool, i32, bool, i32)>,
) -> MetricClose {
    let rule = limits.map(
        |(warn_enabled, warn_threshold, crit_enabled, crit_threshold)| RuleNow {
            warn_enabled,
            warn_threshold,
            crit_enabled,
            crit_threshold,
        },
    );
    let breached = breached.and_then(|text| text.parse::<i64>().ok());
    metric_close_reason(severity, breached, rule.as_ref())
}

impl OfflineServer {
    /// The lock of this server's offline condition: the group-shaped name of the fixed offline id, which no rule group
    /// can carry (no new literal: the text of the name lives in `cooldown_lock_name`).
    pub(super) fn lock_name(&self) -> String {
        let key = CooldownKey::Group {
            group_id: AGENT_OFFLINE_RULE_ID,
        };
        cooldown_lock_name(self.cluster_id, self.server_id, &key)
    }

    /// The `metadata_json` of its incident.
    pub(super) fn metadata(&self) -> String {
        serde_json::json!({
            "kind": "agent_offline",
            "threshold_secs": effective_offline_secs(self.threshold_secs),
            "last_seen_secs": self.seen_secs,
        })
        .to_string()
    }

    /// The condition of its incident (`open_or_renotify`): global, critical, kept `OFFLINE_REPEAT_SECS` apart.
    pub(super) fn condition<'a>(
        &self,
        lock_name: &'a str,
        metadata: &'a str,
        message: &'a str,
    ) -> Condition<'a> {
        Condition {
            cluster_id: self.cluster_id,
            server_id: self.server_id,
            key: AGENT_OFFLINE_KEY,
            kind: CONNECTIVITY_TYPE,
            is_global: true,
            lock_name,
            title: "Agent offline",
            severity: Severity::Crit,
            metadata,
            threshold: None,
            opened: ("AgentOffline", message),
            detail: message,
            cooldown_secs: OFFLINE_REPEAT_SECS,
        }
    }

    /// The `vezha.incident.started` event of its incident: the silence in seconds stands for the average.
    pub(super) fn started(&self, incident_id: Uuid, now_secs: i64) -> IncidentStarted<'static> {
        IncidentStarted {
            incident_id,
            cluster_id: self.cluster_id,
            server_id: self.server_id,
            user_id: self.owner_id,
            metric_key: "agent.offline",
            severity: "Critical",
            avg_value: (now_secs - self.seen_secs) as f64,
            threshold: effective_offline_secs(self.threshold_secs),
        }
    }

    /// Who its notices are for: the owner of its cluster, through every verified channel of theirs.
    pub(super) fn recipient(&self) -> NotifyTo<'static> {
        NotifyTo {
            source: self.server_id,
            cluster: self.cluster_id,
            what: "agent-offline",
            creator: self.owner_id,
            target: None,
            channels_json: None,
        }
    }
}

/// What an AND-condition of a group incident is on this message (`group_condition_state`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GroupState {
    /// Every rule of the group still breaches, or no verdict is known: the incident stays open.
    StillMet,
    /// One of its rules is positively clear.
    Cleared,
    /// None of its rules belongs to the group any more (deleted, taken out, or the group deleted).
    RulesGone,
}

/// An open metric incident of the server, as the auto-resolve query reads it (E-INC-3: moved out of
/// `resolve_stale_incidents`).
pub(super) struct ActiveIncident {
    pub(super) id: Uuid,
    pub(super) rule_id: Option<Uuid>,
    pub(super) metadata_json: Option<String>,
    /// A group incident written by VEZHA-111 or later (rule ids in its metadata); an older one, a rule incident and
    /// anything without readable metadata is `None` and keeps its road.
    pub(super) group: Option<GroupIncidentRef>,
    pub(super) rule_cooldown: Option<i32>,
    pub(super) group_cooldown: Option<i32>,
    pub(super) age_secs: f64,
    pub(super) severity: String,
    pub(super) breached: Option<String>,
    /// `(warn_enabled, warn_threshold, crit_enabled, crit_threshold)` of its rule as it is now; none for a group
    /// incident or a deleted rule.
    pub(super) limits: Option<(bool, i32, bool, i32)>,
}

impl ActiveIncident {
    /// Not before the window of the incident's rule or group (`is_past_resolve_window`: the same effective cooldown as
    /// firing; the orphan grace when there is neither, or when the group row is gone), VEZHA-113, VEZHA-111.
    pub(super) fn past_window(&self) -> bool {
        let (age_secs, rule_cooldown, group_cooldown) =
            (self.age_secs, self.rule_cooldown, self.group_cooldown);
        is_past_resolve_window(age_secs, rule_cooldown.or(group_cooldown))
    }
}

/// The rule of a closed incident, read ONCE for the post-incident samples and the resolved notice.
pub(super) struct ClosedRule {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) metric_key: String,
    pub(super) cooldown_secs: i32,
    pub(super) channels_json: Option<String>,
    pub(super) target_user_id: Option<Uuid>,
}

impl ClosedRule {
    /// Whom the resolved notice is for: where the alert went (VEZHA-132).
    pub(super) fn notify_to(&self, cluster: Uuid) -> NotifyTo<'_> {
        NotifyTo {
            source: self.id,
            cluster,
            what: "rule",
            creator: self.user_id,
            target: self.target_user_id,
            channels_json: self.channels_json.as_deref(),
        }
    }
}

/// One row of `OFFLINE_SCAN_SQL` as an [`OfflineRow`] (a macro, as `sql_failure!`, so that the evaluator names no row
/// type).
macro_rules! offline_row {
    ($row:expr) => {{
        let row = $row;
        let count = |column: &str| row.get::<_, i64>(column).max(0) as usize;
        OfflineRow {
            server: OfflineServer {
                server_id: row.get("server_id"),
                cluster_id: row.get("cluster_id"),
                owner_id: row.get("owner_id"),
                threshold_secs: row.get("threshold"),
                seen_secs: row.get("seen_secs"),
            },
            incident: row.get("incident_id"),
            paused: row.get("paused"),
            opened_secs: row.get("opened_secs"),
            cluster_total: count("cluster_total"),
            newest_all: row.get("newest_all"),
            installation_total: count("all_total"),
        }
    }};
}
pub(super) use offline_row;

/// One row of the auto-resolve query (`ACTIVE_INCIDENTS_SQL`) as an [`ActiveIncident`] (a macro, as `sql_failure!`).
macro_rules! active_incident {
    ($row:expr) => {{
        let row = $row;
        let metadata_json: Option<String> = row.try_get("metadata_json").ok().flatten();
        let group = GroupIncidentRef::parse(metadata_json.as_deref());
        let group_cooldown = group
            .as_ref()
            .and_then(|_| row.try_get("group_cooldown_seconds").ok().flatten());
        let limits = row
            .try_get::<_, Option<bool>>("warn_enabled")
            .ok()
            .flatten()
            .filter(|_| group.is_none())
            .and_then(|warn_on| {
                Some((
                    warn_on,
                    row.try_get("warn_threshold").ok()?,
                    row.try_get("crit_enabled").ok()?,
                    row.try_get("crit_threshold").ok()?,
                ))
            });
        ActiveIncident {
            id: row.get("id"),
            rule_id: row.try_get("rule_id").ok().flatten(),
            rule_cooldown: row.try_get("rule_cooldown_seconds").ok().flatten(),
            age_secs: row.try_get("age_secs").unwrap_or(0.0),
            severity: row.try_get("severity").unwrap_or_default(),
            breached: row.try_get("breached_threshold").ok().flatten(),
            metadata_json,
            group,
            group_cooldown,
            limits,
        }
    }};
}
pub(super) use active_incident;

/// What a group's breach is, made from its worst breaching rule (E-INC-3: moved out of `fire_group_incident`, pure).
pub(super) struct GroupBreach<'a> {
    pub(super) worst: &'a RuleTrigger,
    pub(super) title: String,
    pub(super) key: String,
    pub(super) lock_name: String,
    pub(super) metadata: String,
    pub(super) detail: String,
    pub(super) metric_keys: Vec<String>,
}

/// The worst of the breaching rules (`is_worse_breach`), `None` when none breaches.
fn worst_breach<'a>(breaching: &[&'a RuleTrigger]) -> Option<&'a RuleTrigger> {
    breaching.iter().copied().reduce(|held, candidate| {
        if is_worse_breach(candidate, held) {
            candidate
        } else {
            held
        }
    })
}

/// The `metadata_json` text of a group incident and the distinct metrics of the rules that breach.
fn group_metadata(group: &AlertRuleGroup, breaching: &[&RuleTrigger]) -> (String, Vec<String>) {
    let mut rule_ids: Vec<String> = breaching.iter().map(|t| t.rule.id.to_string()).collect();
    rule_ids.sort();
    let mut metric_keys: Vec<String> = breaching
        .iter()
        .map(|t| t.rule.metric_key.clone())
        .collect();
    metric_keys.sort();
    metric_keys.dedup();
    let metadata = GroupIncidentMetadata {
        group_id: group.id.to_string(),
        rule_ids,
        metric_keys: metric_keys.clone(),
    };
    (
        serde_json::to_string(&metadata).unwrap_or_default(),
        metric_keys,
    )
}

impl<'a> GroupBreach<'a> {
    /// The breach of `group` on server `at.1` of cluster `at.0`; the severity, and the metric, average and threshold of
    /// the event, are those of the worst breach. `None`: no rule breaches.
    pub(super) fn of(
        group: &AlertRuleGroup,
        breaching: &[&'a RuleTrigger],
        at: (Uuid, Uuid),
    ) -> Option<Self> {
        let worst = worst_breach(breaching)?;
        let (metadata, metric_keys) = group_metadata(group, breaching);
        let key = CooldownKey::Group { group_id: group.id };
        let threshold = threshold_of(&worst.rule, worst.severity);
        Some(Self {
            worst,
            title: format!("Alert group '{}' triggered", group.name),
            key: group_alert_key(group.id),
            lock_name: cooldown_lock_name(at.0, at.1, &key),
            metadata,
            detail: format!(
                "{} avg={:.2}, threshold={threshold}",
                worst.rule.metric_key, worst.avg_value
            ),
            metric_keys,
        })
    }

    /// The condition of its incident (`open_or_renotify`): a metric alert of the group, with no threshold of its own.
    pub(super) fn condition(&self, group: &AlertRuleGroup, at: (Uuid, Uuid)) -> Condition<'_> {
        Condition {
            cluster_id: at.0,
            server_id: at.1,
            key: &self.key,
            kind: METRIC_ALERT_TYPE,
            is_global: false,
            lock_name: &self.lock_name,
            title: &self.title,
            severity: self.worst.severity,
            metadata: &self.metadata,
            threshold: None,
            opened: ("GroupAlertTriggered", &self.title),
            detail: &self.detail,
            cooldown_secs: group.cooldown_seconds,
        }
    }

    /// The `vezha.incident.started` event of its new incident (`severity` is the text of the worst breach's).
    pub(super) fn started<'b>(
        &'b self,
        group: &AlertRuleGroup,
        at: (Uuid, Uuid),
        incident_id: Uuid,
        severity: &'b str,
    ) -> IncidentStarted<'b> {
        IncidentStarted {
            incident_id,
            cluster_id: at.0,
            server_id: at.1,
            user_id: group.user_id,
            metric_key: &self.worst.rule.metric_key,
            severity,
            avg_value: self.worst.avg_value,
            threshold: threshold_of(&self.worst.rule, self.worst.severity),
        }
    }
}
