//! The stored forms the evaluator writes and reads for an incident, moved out of `alert_eval.rs` unchanged apart from
//! visibility (VEZHA-208 E-INC: that file is at the 2000-line size limit of the architecture gate): the two
//! `metadata_json` texts, the alert group row and, new with E-INC, a server of the offline pass with the recipient of its
//! notices. Pure data: no database, no clock.
use super::channel_selection::NotifyTo;
use serde::Serialize;
use uuid::Uuid;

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

/// Who an offline agent's notices are for: the owner of its cluster, through every verified channel of theirs.
pub(super) fn notify_owner(server: &OfflineServer) -> NotifyTo<'static> {
    NotifyTo {
        source: server.server_id,
        cluster: server.cluster_id,
        what: "agent-offline",
        creator: server.owner_id,
        target: None,
        channels_json: None,
    }
}
