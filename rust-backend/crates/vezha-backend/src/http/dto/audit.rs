// VEZHA-37: the audit request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditQuery {
    pub(crate) page: Option<u32>,
    #[serde(rename = "pageSize")]
    pub(crate) page_size: Option<u32>,
    pub(crate) from: Option<String>,
    pub(crate) to: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditResponse {
    pub(crate) total: u32,
    pub(crate) page: u32,
    pub(crate) page_size: u32,
    pub(crate) items: Vec<serde_json::Value>,
}
