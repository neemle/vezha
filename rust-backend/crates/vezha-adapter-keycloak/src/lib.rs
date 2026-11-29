//! The Keycloak adapter of the hexagon (VEZHA-36 O3; layer `adapters`): [`KeycloakIdentity`] implements the `IdentityAdmin` and
//! `TokenVerifier` ports of `vezha-application` over `reqwest` and `jsonwebtoken`, the HTTP exchanges of
//! `vezha-backend/src/integration/keycloak.rs` and `http/auth_support.rs` moved here step for step: the admin REST API, the token
//! endpoint, userinfo, the key set and its cache.
//!
//! Since VEZHA-36 O3b the backend's composition root builds ONE [`KeycloakIdentity`] and holds it as both identity ports; the
//! backend's own `reqwest` / `jsonwebtoken` code for this is gone. The behaviour is the backend's of before (the URLs, the statuses
//! that count as a result, the timeouts, the key-set cache), with three hardenings each pinned by a test:
//! redirects go to the same host only, an answer is read up to a bound, and a user id is one encoded path segment (see
//! `http.rs`). No secret is ever in a `Debug`, a `Display` or a log line.
//!
//! The contract suites of the application crate (`port_contract_*`) run against the in-memory double (the plain tier) and against
//! this adapter on a real Keycloak (`tests/real_keycloak.rs`, `#[ignore]`, `scripts/ci/adapter-keycloak-tests.sh`).

#![forbid(unsafe_code)]

mod admin;
mod config;
mod http;
mod jwks;
mod oidc;
mod provider;
mod verify;

#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod pure_tests;

pub use admin::{registration_payload, split_name};
pub use config::{
    ADMIN_UNVERIFIED_WARN_WINDOW, ConfigError, DEFAULT_HTTP_TIMEOUT, DEFAULT_TOKEN_LEEWAY,
    JWKS_CACHE_TTL, JWKS_FAILURE_BACKOFF, JWKS_TTL_MAX, JWKS_TTL_MIN, JWKS_UNKNOWN_KID_BURST,
    JWKS_UNKNOWN_KID_WINDOW, KeycloakConfig, KeycloakSettings, MAX_BODY_BYTES,
    PLATFORM_ADMIN_REALM_ROLE, audiences_from_setting, jwks_ttl_from_setting,
    parse_keycloak_base_and_realm,
};
pub use http::{BuildError, redirect_allowed};
pub use jwks::{JwksClock, SystemJwksClock};
pub use provider::KeycloakIdentity;
pub use verify::token_audience_matches;
