// VEZHA-37: the clusters request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateClusterRequest {
    pub(crate) name: String,
    pub(crate) offline_threshold_seconds: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateClusterRequest {
    pub(crate) name: Option<String>,
    pub(crate) offline_threshold_seconds: Option<i32>,
    pub(crate) metric_window_config_json: Option<String>,
    pub(crate) selected_charts: Option<Vec<String>>,
    pub(crate) enabled_collectors: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClusterResponse {
    pub(crate) id: String,
    pub(crate) owner_id: String,
    pub(crate) name: String,
    pub(crate) offline_threshold_seconds: i32,
    pub(crate) selected_charts: Option<Vec<String>>,
    pub(crate) enabled_collectors: Option<Vec<String>>,
    pub(crate) created_at: String,
}

#[derive(Deserialize)]
pub(crate) struct ClusterListQuery {
    pub(crate) search: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct AddClusterMemberRequest {
    pub(crate) email: String,
    pub(crate) role: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OtpResponse {
    pub(crate) otp: String,
    pub(crate) expires_at: String,
    /// VEZHA-208 E-UX1, join code only: a code that was still valid was voided by this one (a cluster
    /// holds one outstanding join code). Absent on a reconnect code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) replaced_previous: Option<bool>,
    /// Join code only, with `replacedPrevious`: when the voided code would have expired. Never the
    /// voided code itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_expires_at: Option<String>,
    /// VEZHA-208 E-UX3 (finding Q2), reconnect code only: the server the code is for (the one of the
    /// route). It is what makes a reconnect code a reconnect code on the wire: a client that has the
    /// answer alone can tell the two kinds apart, and a reconnect command needs this id. Absent on a
    /// join code (a join code belongs to the cluster, not to a server). Additive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) server_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClusterMemberResponse {
    pub(crate) user_id: String,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) role: String,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClusterMyRoleResponse {
    pub(crate) role: Option<String>,
    pub(crate) is_platform_admin: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClusterInvitationResponse {
    pub(crate) id: String,
    pub(crate) cluster_id: String,
    pub(crate) email: String,
    pub(crate) role: String,
    pub(crate) invited_by_user_id: String,
    pub(crate) created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateClusterInvitationRequest {
    pub(crate) role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateClusterMemberRequest {
    pub(crate) role: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClusterStatsResponse {
    pub(crate) total_servers: i64,
    pub(crate) online_servers: i64,
    pub(crate) unacknowledged_incidents: i64,
    pub(crate) active_incidents: i64,
}
