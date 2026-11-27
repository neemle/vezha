// VEZHA-37: the notifications request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateChannelDisplayNameRequest {
    pub(crate) display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateNotificationChannelRequest {
    #[serde(rename = "type")]
    pub(crate) channel_type: String,
    #[serde(default)]
    pub(crate) config_json: String,
    pub(crate) email: Option<String>,
    pub(crate) display_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NotificationChannelResponse {
    pub(crate) id: String,
    pub(crate) user_id: String,
    #[serde(rename = "type")]
    pub(crate) channel_type: String,
    pub(crate) config_json: String,
    pub(crate) display_name: Option<String>,
    pub(crate) verified: bool,
    pub(crate) created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TelegramLinkResponse {
    pub(crate) token: String,
    pub(crate) expires_at: String,
}
