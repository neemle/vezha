// VEZHA-37: the servers request / response structs (slice H1).

use crate::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServerResponse {
    pub(crate) id: String,
    pub(crate) cluster_id: String,
    pub(crate) name: String,
    pub(crate) hostname: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) pinned_ip: Option<String>,
    pub(crate) platform_paused: bool,
    pub(crate) ingest_mode: String,
    pub(crate) alias: Option<String>,
    pub(crate) ip_stick_mode: bool,
    pub(crate) created_at: String,
    pub(crate) effective_license_level: Option<String>,
    /// VEZHA-208 E-UX1: why the agent of this server is told to ignore its telemetry although the server
    /// is online: `ownerBlocked` (the cluster's owner is blocked, deleted or paused, so the agent is refused at
    /// its hello: E-UX2), `licenceRequired` (no licence that counts), `platformPaused` or `ignoreMode` (the
    /// row's own setting), or `licenceUnknown` (the licence lookup failed and nothing else blocks it: not
    /// known). Absent while the server ingests. The geo rules and the address check are decided per
    /// connection and are not reflected here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ingest_blocked_reason: Option<&'static str>,
    pub(crate) agent_version: Option<String>,
    pub(crate) latest_agent_version: String,
    pub(crate) arch: Option<String>,
    pub(crate) last_ip: Option<String>,
    /// Capability advertisement from the most recent telemetry sample.
    /// Used by the UI to decide whether to render the "Web Stats" and/or
    /// "Stream Web" sub-nav. Null when no telemetry has been seen yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) web_native_detected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) web_stream_detected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) web_stream_containers: Option<Vec<String>>,
    /// Web servers detected running but with access logging disabled
    /// (/dev/null or access_log off). UI shows a warning instead of
    /// silently hiding the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) web_logs_disabled: Option<Vec<String>>,
    /// Whether the server has a graphical session (X11/Wayland on
    /// Linux, assumed true on Windows/macOS). Reported by the agent
    /// on Hello; `None` on legacy agents or before the first connect.
    /// UI hides the "Remote Desktop" action when this is explicitly
    /// false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) has_gui: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateServerRequest {
    pub(crate) name: Option<String>,
    pub(crate) ingest_mode: Option<String>,
    pub(crate) alias: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PauseServerRequest {
    pub(crate) platform_paused: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IpStickModeRequest {
    pub(crate) enabled: bool,
}

#[derive(Deserialize)]
pub(crate) struct UpdatePauseRequest {
    pub(crate) paused: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateIpPolicyRequest {
    pub(crate) ip_mismatch_policy: String,
}
