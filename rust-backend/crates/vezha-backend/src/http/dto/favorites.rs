// VEZHA-37: the favorites request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // cluster_id taken from URL path, DTO mirrors the public API
pub(crate) struct CreateProcessFavoriteRequest {
    pub(crate) cluster_id: String,
    pub(crate) cmdline_pattern: String,
    pub(crate) display_name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessFavoriteResponse {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) cluster_id: String,
    pub(crate) cmdline_pattern: String,
    pub(crate) display_name: String,
    pub(crate) created_at: String,
}
