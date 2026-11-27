// VEZHA-37: the licences request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CancelLicenseRequest {
    pub(crate) reason: Option<String>,
    pub(crate) comment: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateLicenseRequest {
    pub(crate) customer_id: String,
    pub(crate) level: String,
    pub(crate) duration_months: i32,
    pub(crate) start_date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PauseLicenseRequest {
    pub(crate) reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IssueLicenseToServerRequest {
    pub(crate) level: String,
    pub(crate) start_date: String,
    pub(crate) end_date: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateLicenseRequest {
    pub(crate) license_level: String,
    pub(crate) license_expires_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LicenseResponse {
    pub(crate) id: String,
    pub(crate) customer_id: String,
    pub(crate) level: String,
    pub(crate) start_date: String,
    pub(crate) duration_months: i32,
    pub(crate) end_date: String,
    pub(crate) paused_at: Option<String>,
    pub(crate) pause_reason: Option<String>,
    pub(crate) created_by_user_id: String,
    pub(crate) created_at: String,
    pub(crate) is_active: bool,
    pub(crate) cancelled_at: Option<String>,
    pub(crate) cancel_reason: Option<String>,
    pub(crate) cancel_comment: Option<String>,
    pub(crate) deleted_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServerLicenseAssignmentResponse {
    pub(crate) id: String,
    pub(crate) server_id: String,
    pub(crate) license_id: String,
    pub(crate) activates_at: String,
    pub(crate) deactivated_at: Option<String>,
    pub(crate) is_pending: bool,
    pub(crate) level: String,
    pub(crate) duration_months: i32,
    pub(crate) end_date: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AssignLicenseRequest {
    pub(crate) license_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DailyLicenseLogResponse {
    pub(crate) id: String,
    pub(crate) server_id: String,
    pub(crate) server_name: String,
    pub(crate) license_id: Option<String>,
    pub(crate) date: String,
    pub(crate) level: String,
}
