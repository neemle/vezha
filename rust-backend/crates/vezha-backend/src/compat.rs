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

// VEZHA-34 D5 (rule M2): the entity structs moved into `vezha_domain::entities`; the TEST modules (`use super::*;`) keep the
// old names through this re-export. It is `cfg(test)` on purpose: a production file that still named an entity through
// `crate::*` would stop compiling, so every production file imports the entities it uses directly (and the arch checker,
// which does not see through a glob re-export, sees the edge).
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use vezha_domain::entities::{
    AlertRule, Cluster, GeoBlock, GlobalGeoBlock, Incident, NotificationChannel, Server, User,
};
