// VEZHA-37: the platform-admin request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CustomerListQuery {
    pub(crate) page: Option<u32>,
    #[serde(rename = "pageSize")]
    pub(crate) page_size: Option<u32>,
    pub(crate) search: Option<String>,
    #[serde(rename = "sortField")]
    pub(crate) sort_field: Option<String>,
    #[serde(rename = "sortOrder")]
    pub(crate) sort_order: Option<String>,
    pub(crate) from: Option<String>,
    pub(crate) to: Option<String>,
    #[serde(default)]
    pub(crate) include_deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CustomerListResponse {
    pub(crate) total: u32,
    pub(crate) page: u32,
    pub(crate) page_size: u32,
    pub(crate) items: Vec<CustomerRowResponse>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CustomerRowResponse {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) is_platform_admin: bool,
    pub(crate) created_at: String,
    pub(crate) cluster_count: i64,
    pub(crate) server_count: i64,
    pub(crate) license_count: i64,
    pub(crate) active_ssh_sessions: i64,
    pub(crate) active_vnc_sessions: i64,
    pub(crate) blocked_at: Option<String>,
    pub(crate) deleted_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateGeoBlockRequest {
    pub(crate) user_id: String,
    pub(crate) level: String,
    pub(crate) code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GeoBlockResponse {
    pub(crate) id: String,
    pub(crate) customer_id: String,
    pub(crate) level: String,
    pub(crate) code: String,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GlobalGeoBlockResponse {
    pub(crate) id: String,
    pub(crate) level: String,
    pub(crate) code: String,
    pub(crate) block_type: String,
    pub(crate) created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateGlobalGeoBlockRequest {
    pub(crate) level: String,
    pub(crate) code: String,
    pub(crate) block_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateUserRoleRequest {
    pub(crate) is_platform_admin: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminUserResponse {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) is_platform_admin: bool,
    pub(crate) license_level: String,
    pub(crate) created_at: String,
    pub(crate) platform_paused: bool,
    pub(crate) ip_mismatch_policy: String,
    pub(crate) blocked_at: Option<String>,
    pub(crate) deleted_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UserLicenseResponse {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) is_platform_admin: bool,
    pub(crate) license_level: String,
    pub(crate) license_expires_at: Option<String>,
    pub(crate) platform_paused: bool,
    pub(crate) ip_mismatch_policy: String,
    pub(crate) created_at: String,
    /// Always `false`: the live platform has no definition of a customer grace period (owner
    /// decision, VEZHA-93, TESTING.md). Kept for the contract; nothing in the UI reads it.
    pub(crate) is_in_grace_period: bool,
    /// Always the stored `licenseLevel`: no customer-level effective-level resolver exists (the
    /// resolver is per server). Owner decision, VEZHA-93, TESTING.md.
    pub(crate) effective_license_level: String,
    /// When a platform admin blocked the account (the value `PUT .../users/{id}/...` answers
    /// carry as `blockedAt`, one mapper of the instant: VEZHA-93); `null` when not blocked. A
    /// deleted account is not listed at all, so there is no `deletedAt` here.
    pub(crate) blocked_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminServerSummaryResponse {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) hostname: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) last_seen_at: Option<String>,
    pub(crate) active_license_level: Option<String>,
    pub(crate) active_license_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminClusterDetailResponse {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) owner_id: String,
    pub(crate) owner_email: String,
    pub(crate) customer_id: String,
    pub(crate) customer_name: String,
    pub(crate) created_at: String,
    pub(crate) servers: Vec<AdminServerSummaryResponse>,
    pub(crate) selected_charts: Vec<String>,
    pub(crate) server_count: i64,
    pub(crate) active_license_count: i64,
    pub(crate) alert_count: i64,
    pub(crate) last_incident_title: Option<String>,
    pub(crate) last_incident_started_at: Option<String>,
    pub(crate) last_incident_ended_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminClusterQuery {
    pub(crate) owner_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminServerQuery {
    pub(crate) owner_id: Option<String>,
    pub(crate) cluster_id: Option<String>,
    /// `customer` | `cluster` | `name` (VEZHA-1); absent = by name
    pub(crate) sort: Option<String>,
    /// `asc` | `desc` (VEZHA-1); absent = ascending
    pub(crate) order: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminServerRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) alias: Option<String>,
    pub(crate) hostname: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) cluster_id: String,
    pub(crate) cluster_name: String,
    pub(crate) owner_id: String,
    pub(crate) owner_email: String,
    pub(crate) platform_paused: bool,
    pub(crate) ip_stick_mode: bool,
    pub(crate) ingest_mode: String,
    pub(crate) active_license_level: Option<String>,
    pub(crate) active_license_id: Option<String>,
    pub(crate) license_days_remaining: Option<i64>,
    pub(crate) active_ssh_session: bool,
    pub(crate) active_vnc_session: bool,
    /// `servers.pinned_ip`: the address the hub last accepted the server from (VEZHA-1); `null`
    /// while none is known (an empty stored text is shown as `null` too)
    pub(crate) pinned_ip: Option<String>,
    /// LIVE, from the hub of this node: an ingress stream of the server is decided Ignore with the
    /// reason IP_MISMATCH right now (VEZHA-1 TL review)
    pub(crate) ip_mismatch_ignored: bool,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminDashboardSnapshotResponse {
    pub(crate) total_users: i64,
    pub(crate) total_admins: i64,
    pub(crate) total_customers: i64,
    pub(crate) total_clusters: i64,
    pub(crate) total_servers: i64,
    pub(crate) online_servers: i64,
    pub(crate) servers_by_license: HashMap<String, i64>,
    pub(crate) active_terminal_sessions: i64,
    pub(crate) active_vnc_sessions: i64,
}
