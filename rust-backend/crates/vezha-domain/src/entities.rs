//! The entities of the platform as plain data (VEZHA-34 D5): the rows the business database holds, as the backend reads
//! them. Moved verbatim (field names, order, types) out of `vezha-backend/src/app_state.rs`; `pub(crate)` became `pub`, the
//! `#[allow(dead_code)]` attributes went (a public item is never dead), the comments stayed as doc comments. See
//! `rust-backend/TESTING.md`, `## VEZHA-34 D5`.
//!
//! These are DATA: no row mapping (`user_from_row` and its siblings stay in the backend's `http/dto/convert.rs`, over
//! `tokio_postgres::Row`), no serde (none of them is a wire type; the DTOs of the API are the backend's), no behaviour. The
//! only derive is `Clone`, as before.
//!
//! `AlertRule` here is the STORED rule (every column, `created_at` included). The evaluator's own slice of it, the fourteen
//! columns it selects, is `alerting::EvaluatorRule` (renamed from `alerting::AlertRule` in D5 so that the name `AlertRule`
//! has ONE home).
use crate::datetime::Timestamp;
use uuid::Uuid;

#[derive(Clone)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub password: String,
    pub name: String,
    pub is_admin: bool,
    pub created_at: Timestamp,
    pub license_level: String,
    pub license_expires_at: Option<Timestamp>,
    pub platform_paused: bool,
    pub ip_mismatch_policy: String,
    pub blocked_at: Option<Timestamp>,
    pub deleted_at: Option<Timestamp>,
}

#[derive(Clone)]
pub struct Cluster {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub offline_threshold_seconds: i32,
    // The column is stored and returned by the SQL; no response carries it
    pub metric_window_config_json: Option<String>,
    pub selected_charts_json: Option<String>,
    pub enabled_collectors_json: Option<String>,
    pub created_at: Timestamp,
}

// last_seen_at reserved for heartbeat-based presence calc
#[derive(Clone, Debug)]
pub struct Server {
    pub id: Uuid,
    pub cluster_id: Uuid,
    pub name: String,
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub pinned_ip: Option<String>,
    pub platform_paused: bool,
    pub ingest_mode: String,
    pub alias: Option<String>,
    pub ip_stick_mode: bool,
    pub created_at: Timestamp,
    pub agent_version: Option<String>,
    pub arch: Option<String>,
    pub last_ip: Option<String>,
    pub last_seen_at: Option<Timestamp>,
    pub has_gui: Option<bool>,
}

#[derive(Clone)]
pub struct AlertRule {
    pub id: Uuid,
    pub user_id: Uuid,
    pub cluster_id: Uuid,
    pub metric_key: String,
    pub dimension_filter_json: Option<String>,
    pub comparator: String,
    pub warn_enabled: bool,
    pub warn_threshold: i32,
    pub crit_enabled: bool,
    pub crit_threshold: i32,
    pub cooldown_seconds: i32,
    pub channels_json: Option<String>,
    pub target_user_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub created_at: Timestamp,
}

#[derive(Clone)]
pub struct Incident {
    pub id: Uuid,
    pub cluster_id: Uuid,
    pub server_id: Option<Uuid>,
    pub title: String,
    pub incident_type: String,
    pub severity: String,
    pub is_global: bool,
    pub started_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    pub metadata_json: Option<String>,
    pub acknowledged_at: Option<Timestamp>,
    pub acknowledged_by: Option<Uuid>,
    pub created_at: Timestamp,
}

#[derive(Clone)]
pub struct NotificationChannel {
    pub id: Uuid,
    pub user_id: Uuid,
    pub channel_type: String,
    pub config_json: String,
    pub display_name: Option<String>,
    pub verified: bool,
    pub created_at: Timestamp,
}

#[derive(Clone)]
pub struct GeoBlock {
    pub id: Uuid,
    pub customer_id: Uuid,
    pub level: String,
    pub code: String,
    pub created_at: Timestamp,
}

#[derive(Clone)]
pub struct GlobalGeoBlock {
    pub id: Uuid,
    pub level: String,
    pub code: String,
    pub block_type: String,
    pub created_at: Timestamp,
}
