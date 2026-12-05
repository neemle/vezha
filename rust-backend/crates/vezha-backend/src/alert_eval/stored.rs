//! The stored forms the evaluator writes and reads for an incident, moved out of `alert_eval.rs` unchanged apart from
//! visibility (VEZHA-208 E-INC: that file is at the 2000-line size limit of the architecture gate): the two
//! `metadata_json` texts, the alert group row and, new with E-INC, a server of the offline pass with the recipient of
//! its notices. Pure data: no database, no clock.
use super::channel_selection::NotifyTo;
use super::{Condition, IncidentStarted};
use serde::Serialize;
use std::collections::HashMap;
use tracing::{info, warn};
use uuid::Uuid;
use vezha_domain::alerting::{CooldownKey, Severity, cooldown_lock_name};
use vezha_domain::alerting_incident::{
    AGENT_OFFLINE_KEY, AGENT_OFFLINE_RULE_ID, CONNECTIVITY_TYPE, MetricClose, OFFLINE_REPEAT_SECS,
    RuleNow, effective_offline_secs, is_agent_offline, metric_close_reason,
};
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
    Needs { id: Uuid, raise: bool },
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
}

/// What a pass reads: the rows of `OFFLINE_SCAN_SQL` and the facts they carry, gathered.
pub(super) struct OfflineScan {
    pub(super) rows: Vec<OfflineRow>,
    pub(super) totals: HashMap<Uuid, usize>,
    pub(super) newest_seen: Option<i64>,
}

impl OfflineScan {
    pub(super) fn of(rows: Vec<OfflineRow>) -> Self {
        let totals = rows
            .iter()
            .map(|r| (r.server.cluster_id, r.cluster_total))
            .collect();
        let newest_seen = rows.iter().filter_map(|r| r.newest_all).max();
        Self {
            rows,
            totals,
            newest_seen,
        }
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
}

/// Why the metric incident of a row of the auto-resolve query closes (`MetricClose`): the rule as it is now against the
/// threshold the incident opened with. A group incident has no rule of its own to compare with.
pub(super) fn closing_reason(row: &tokio_postgres::Row, is_group: bool) -> MetricClose {
    let rule = row
        .try_get::<_, Option<bool>>("warn_enabled")
        .ok()
        .flatten()
        .filter(|_| !is_group)
        .and_then(|warn_enabled| {
            Some(RuleNow {
                warn_enabled,
                warn_threshold: row.try_get("warn_threshold").ok()?,
                crit_enabled: row.try_get("crit_enabled").ok()?,
                crit_threshold: row.try_get("crit_threshold").ok()?,
            })
        });
    let breached = row
        .try_get::<_, Option<String>>("breached_threshold")
        .ok()
        .flatten()
        .and_then(|text| text.parse::<i64>().ok());
    let severity: String = row.try_get("severity").unwrap_or_default();
    metric_close_reason(&severity, breached, rule.as_ref())
}

impl OfflineRow {
    /// A row of `OFFLINE_SCAN_SQL`.
    pub(super) fn from_row(row: &tokio_postgres::Row) -> Self {
        Self {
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
            cluster_total: row.get::<_, i64>("cluster_total").max(0) as usize,
            newest_all: row.get("newest_all"),
        }
    }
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
