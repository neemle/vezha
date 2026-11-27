// VEZHA-37: the alerts request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // cluster_id taken from URL path, DTO mirrors the public API
pub(crate) struct CreateAlertRuleGroupRequest {
    pub(crate) cluster_id: String,
    pub(crate) name: String,
    pub(crate) cooldown_seconds: Option<i32>,
    pub(crate) channels_json: Option<String>,
}

/// For a field of an UPDATE body that can be cleared (VEZHA-119): `Option<Option<T>>` with
/// `#[serde(default, deserialize_with = "present_or_null")]` tells an ABSENT field (`None`: keep
/// the stored value) from an explicit `null` (`Some(None)`: clear it) and from a value
/// (`Some(Some(v))`). A plain `Option<T>` reads absent and `null` alike.
pub(crate) fn present_or_null<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// What an update does with a `channelsJson` (VEZHA-119): `null` and a blank text (nothing but
/// whitespace, which the dispatch reads as no selection too) clear it, so the column is NULL;
/// any other text is stored as sent. `None`: the field was absent, keep the stored value.
pub(crate) fn channels_json_change(field: Option<Option<String>>) -> Option<Option<String>> {
    field.map(|value| value.filter(|text| !text.trim().is_empty()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateAlertRuleGroupRequest {
    pub(crate) name: Option<String>,
    pub(crate) cooldown_seconds: Option<i32>,
    /// Absent keeps, `null` or a blank text clears (VEZHA-119). A group has no `targetUserId`
    /// (no column, nothing on create or in any answer), so one in the body is not a field.
    #[serde(default, deserialize_with = "present_or_null")]
    pub(crate) channels_json: Option<Option<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AlertRuleGroupResponse {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) cluster_id: String,
    pub(crate) name: String,
    pub(crate) cooldown_seconds: i32,
    pub(crate) channels_json: Option<String>,
    pub(crate) created_at: String,
    pub(crate) rules: Vec<AlertRuleResponse>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // cluster_id taken from URL path, DTO mirrors the public API
pub(crate) struct CreateAlertRuleRequest {
    pub(crate) cluster_id: String,
    pub(crate) metric_key: String,
    pub(crate) dimension_filter_json: Option<String>,
    pub(crate) comparator: String,
    pub(crate) warn_enabled: bool,
    /// Absent (or `null`) is refused when `warnEnabled` is true (VEZHA-107); a disabled level
    /// stores 0.
    pub(crate) warn_threshold: Option<i32>,
    pub(crate) crit_enabled: bool,
    /// As `warn_threshold`.
    pub(crate) crit_threshold: Option<i32>,
    pub(crate) cooldown_seconds: Option<i32>,
    pub(crate) channels_json: Option<String>,
    pub(crate) target_user_id: Option<String>,
    pub(crate) group_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateAlertRuleRequest {
    pub(crate) metric_key: Option<String>,
    pub(crate) dimension_filter_json: Option<String>,
    pub(crate) comparator: Option<String>,
    pub(crate) warn_enabled: Option<bool>,
    pub(crate) warn_threshold: Option<i32>,
    pub(crate) crit_enabled: Option<bool>,
    pub(crate) crit_threshold: Option<i32>,
    pub(crate) cooldown_seconds: Option<i32>,
    /// Absent keeps; `null` or a blank text clears (VEZHA-119).
    #[serde(default, deserialize_with = "present_or_null")]
    pub(crate) channels_json: Option<Option<String>>,
    /// Absent keeps; `null` detaches the rule from its group (VEZHA-119); a value is checked as
    /// on create (VEZHA-108).
    #[serde(default, deserialize_with = "present_or_null")]
    pub(crate) group_id: Option<Option<String>>,
    /// Absent keeps; `null` clears the target (the rule's creator is notified again); a value is
    /// checked as on create (VEZHA-108) and stored (VEZHA-119).
    #[serde(default, deserialize_with = "present_or_null")]
    pub(crate) target_user_id: Option<Option<String>>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AlertRuleResponse {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) cluster_id: String,
    pub(crate) metric_key: String,
    pub(crate) dimension_filter_json: Option<String>,
    pub(crate) comparator: String,
    pub(crate) warn_enabled: bool,
    pub(crate) warn_threshold: i32,
    pub(crate) crit_enabled: bool,
    pub(crate) crit_threshold: i32,
    pub(crate) cooldown_seconds: i32,
    pub(crate) channels_json: Option<String>,
    pub(crate) target_user_id: Option<String>,
    pub(crate) group_id: Option<String>,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IncidentResponse {
    pub(crate) id: String,
    pub(crate) cluster_id: String,
    pub(crate) server_id: Option<String>,
    pub(crate) server_name: Option<String>,
    #[serde(rename = "type")]
    pub(crate) incident_type: String,
    pub(crate) severity: String,
    pub(crate) is_global: bool,
    pub(crate) started_at: Option<String>,
    pub(crate) ended_at: Option<String>,
    pub(crate) metadata_json: Option<String>,
    pub(crate) acknowledged_at: Option<String>,
    pub(crate) acknowledged_by: Option<String>,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IncidentListResponse {
    pub(crate) total: i64,
    pub(crate) page: i64,
    pub(crate) page_size: i64,
    pub(crate) items: Vec<IncidentResponse>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IncidentEventResponse {
    pub(crate) id: String,
    pub(crate) event_type: String,
    pub(crate) message: String,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IncidentMetricSnapshotResponse {
    pub(crate) metric_key: String,
    pub(crate) labels_json: Option<String>,
    pub(crate) metric_value: f64,
    pub(crate) recorded_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IncidentListQuery {
    pub(crate) page: Option<i64>,
    #[serde(rename = "pageSize")]
    pub(crate) page_size: Option<i64>,
}
