//! The stored forms the evaluator writes and reads for an incident, moved out of `alert_eval.rs` unchanged apart from
//! visibility (VEZHA-208 E-INC: that file is at the 2000-line size limit of the architecture gate): the two
//! `metadata_json` texts, the alert group row and, new with E-INC, a server of the offline pass with the recipient of
//! its notices. Pure data: no database, no clock.
use super::channel_selection::NotifyTo;
use super::{Condition, IncidentStarted};
use serde::Serialize;
use uuid::Uuid;
use vezha_domain::alerting::{CooldownKey, Severity, cooldown_lock_name};
use vezha_domain::alerting_incident::{
    AGENT_OFFLINE_KEY, AGENT_OFFLINE_RULE_ID, CONNECTIVITY_TYPE, OFFLINE_REPEAT_SECS,
    effective_offline_secs,
};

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
