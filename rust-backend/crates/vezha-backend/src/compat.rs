// VEZHA-37 (rule M2 of the VEZHA-30 plan): `pub(crate) use` facades of the modules the main.rs split moves code
// into, one blank-line-separated block per slice, so every old path keeps resolving (`use compat::*;` in main.rs).
// Slice F1 makes this file `#[cfg(test)]`-only. Written by scripts/dev/move-region.py.

#[allow(unused_imports)]
pub(crate) use crate::app_state::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::auth::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::clusters::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::servers::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::notifications::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::alerts::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::favorites::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::licences::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::audit::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::platform_admin::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::metrics::*;

#[allow(unused_imports)]
pub(crate) use crate::http::health_docs::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::config::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::modes::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::utility::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::enrolment_ingress::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::mail::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::business_api::*;

#[allow(unused_imports)]
pub(crate) use crate::http::router::*;

#[allow(unused_imports)]
pub(crate) use crate::integration::keycloak::*;

#[allow(unused_imports)]
pub(crate) use crate::http::auth::*;

#[allow(unused_imports)]
pub(crate) use crate::http::auth_support::*;

#[allow(unused_imports)]
pub(crate) use crate::http::clusters::*;

#[allow(unused_imports)]
pub(crate) use crate::http::alerts::*;

#[allow(unused_imports)]
pub(crate) use crate::http::notifications::*;

#[allow(unused_imports)]
pub(crate) use crate::http::audit::*;

#[allow(unused_imports)]
pub(crate) use crate::http::servers::*;

#[allow(unused_imports)]
pub(crate) use crate::http::favorites::*;

#[allow(unused_imports)]
pub(crate) use crate::http::licences::*;

#[allow(unused_imports)]
pub(crate) use crate::http::metrics_routes::*;

#[allow(unused_imports)]
pub(crate) use crate::http::middleware::*;

#[allow(unused_imports)]
pub(crate) use crate::http::notification_channel_kinds::*;
pub(crate) use crate::http::notification_channels::*;

#[allow(unused_imports)]
pub(crate) use crate::http::platform_admin_lists::*;

#[allow(unused_imports)]
pub(crate) use crate::http::platform_admin_ops::*;

#[allow(unused_imports)]
pub(crate) use crate::http::telemetry_live::*;

#[allow(unused_imports)]
pub(crate) use crate::http::server_ops::*;

#[allow(unused_imports)]
pub(crate) use crate::http::ws::*;

#[allow(unused_imports)]
pub(crate) use crate::http::ws_terminal::*;

#[allow(unused_imports)]
pub(crate) use crate::http::ws_session::*;

#[allow(unused_imports)]
pub(crate) use crate::http::access::*;

#[allow(unused_imports)]
pub(crate) use crate::bootstrap::schema::*;

#[allow(unused_imports)]
pub(crate) use crate::integration::mail::*;

#[allow(unused_imports)]
pub(crate) use crate::http::dto::convert::*;

#[allow(unused_imports)]
pub(crate) use crate::http::support::*;

#[allow(unused_imports)]
pub(crate) use crate::http::api_error::*;

#[allow(unused_imports)]
pub(crate) use crate::mcp::endpoint::*;

// VEZHA-34 D1 (rule M2): the modules that moved into the domain crate (crates/vezha-domain) keep their old paths.
// `datetime` is not here: it is a local facade module (datetime.rs) that re-exports the domain's and adds the clock.
#[allow(unused_imports)]
pub(crate) use vezha_domain::{
    audit_command, hello_text, integrity_input, licence_resolver, license_duration, log_gate,
    pagination,
};

// VEZHA-34 D4 (rule M2): the rules that moved into the domain crate keep the names the tests use. The `validate_*` wrappers
// that answer an `ApiError` stay in `http/support.rs` and `http/server_ops.rs` under their old names; the domain's own
// `validate_*` (which return a plain `ValidationError`) are NOT re-exported here (the names would clash). The SQL form of the
// incident views (`IncidentVisibilitySql`) is a trait of the backend: its method needs it in scope.
#[allow(unused_imports)]
pub(crate) use crate::incident_visibility::IncidentVisibilitySql;
#[allow(unused_imports)]
pub(crate) use vezha_domain::access::{cluster_role_rank, is_valid_cluster_role};
#[allow(unused_imports)]
pub(crate) use vezha_domain::licensing::is_valid_license_level;
#[allow(unused_imports)]
pub(crate) use vezha_domain::validation::{
    DEFAULT_LOG_TAIL, GEO_CITY_MAX_CHARS, GEO_CONTINENT_CODES, MAX_CONTAINER_ID_LEN, MAX_LOG_TAIL,
    MAX_SERVICE_NAME_LEN, is_valid_container_id, is_valid_geo_code, is_valid_geo_level,
    is_valid_global_block_type, is_valid_ingest_mode, is_valid_ip_policy, is_valid_service_name,
    parse_log_tail,
};

// VEZHA-34 D3b (rule M2): the alert-rule input types that moved into `vezha_domain::alert_rule` keep their old paths for
// the test modules (`crate::AlertRuleInput`, `crate::AlertThresholds`, ..). The production code names them directly.
#[allow(unused_imports)]
pub(crate) use vezha_domain::alert_rule::{
    ALERT_COOLDOWN_MAX_SECONDS, ALERT_COOLDOWN_MIN_SECONDS, AlertLevelInput, AlertRuleInput,
    AlertThresholds,
};

// VEZHA-34 D5 (rule M2): the entity structs moved into `vezha_domain::entities`; the TEST modules (`use super::*;`) keep the
// old names through this re-export. It is `cfg(test)` on purpose: a production file that still named an entity through
// `crate::*` would stop compiling, so every production file imports the entities it uses directly (and the arch checker,
// which does not see through a glob re-export, sees the edge).
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use vezha_domain::entities::{
    AlertRule, Cluster, GeoBlock, GlobalGeoBlock, Incident, NotificationChannel, Server, User,
};
