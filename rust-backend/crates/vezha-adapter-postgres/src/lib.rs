//! The Postgres adapter of the Vezha backend (VEZHA-35): the ONE crate that names the ORM (diesel 2.4 with diesel-async 0.10 on
//! deadpool). Layer `adapters` of `ci/arch/architecture.toml`; it depends on the domain crate and on the application crate (it
//! implements the persistence ports that crate owns); never on the backend and never on another adapter. See `Cargo.toml` for the
//! dependency rule and `rust-backend/TESTING.md` (`## VEZHA-35 PG0b`, `## VEZHA-35 PG1`) for the design.
//!
//! What is here: the configuration ([`PgConfig`]), the pool with the semantics the in-tree `PgPool` pinned ([`PgPool`],
//! [`PooledConn`], the single-flight [`ConnectGate`]), the error mapping ([`RepoError`]; the port's error is the application
//! crate's, `From<RepoError>` maps onto it), the per-transaction timeouts ([`set_local_timeouts`]), the declared tables
//! ([`schema`]: all 40 tables of the business and the metrics schemas since VEZHA-29 S-RAW-2; [`catalog`]: the catalogue relations;
//! [`functions`]: the typed bindings of the PostgreSQL built-ins and the regular-expression operators) and the repositories: [`PgProcessFavorites`] (PG1), [`PgClusterDirectory`] (PG2a) and [`PgClusterAccess`] (PG2b), the
//! implementations of the application's `ProcessFavorites`, `ClusterDirectory` and `ClusterAccess` ports, built together over TWO pools (the favourites alone on one, PG2c-1)
//! by [`PgRepositories`]. The backend builds them in its composition root and holds each as its port; no other code names this crate.
//!
//! No raw driver error leaves the crate (QA F6): the public functions answer [`RepoError`], and the repositories answer the
//! port's error.

pub mod access;
pub mod accounts;
pub mod activity;
pub mod agent_runtime;
pub mod audit_log;
pub mod audit_retention;
pub mod bounds;
// `pub` for the ONE reader of the crate, `call::FirstRow` (S-RAW-12c; its contract test is in tests/): the rest of the module is `pub(crate)`
pub mod call;
pub mod catalog;
mod channel_json;
pub mod channels;
pub mod clusters;
pub mod config;
mod conn_url;
mod deliveries;
pub mod error;
pub mod favorites;
pub mod functions;
pub mod gate;
pub mod incident_reads;
pub mod licences;
pub mod mail_guard;
pub mod mcp_store;
pub mod migrator;
pub mod personal_channels;
pub mod plan_cache;
pub mod platform_admin_read;
pub mod policy;
mod policy_json;
pub mod pool;
pub mod repositories;
pub mod schema;
pub mod schema_partitioned;
pub mod server_registry;
pub mod tx;
pub mod views;

pub use access::PgClusterAccess;
pub use accounts::{PgAccounts, by_email_statement, by_id_statement};
pub use activity::{ActivityCounts, PoolActivity};
pub use agent_runtime::{PgAgentRuntime, policy_row_statement, take_statement, touch_statement};
pub use audit_log::{DEFAULT_PAGE_CONCURRENCY, PgAuditLog};
pub use audit_retention::PgAuditRetention;
pub use bounds::{BoundCause, BoundSide, DisabledBound, disabled_bounds, disabled_bounds_for_pool};
pub use channels::PgChannels;
pub use clusters::PgClusterDirectory;
pub use config::{
    ConfigError, DB_POOL_MAX_SIZE_ENV, PgConfig, PlanCacheMode, ServerKeepalive, SocketGuard,
    names_connection_parameter, normalize_connection_string, refuse_ssl_negotiation_in_url,
    refuse_tls_requirement_in, resolve_max_size,
};
pub use deliveries::{cluster_page_statement, last_per_channel_statement};
pub use error::{RepoError, Retryable, Unavailable};
pub use favorites::PgProcessFavorites;
pub use gate::{CallerClass, ConnectGate, GateError, GateLimits, as_session_tick};
pub use incident_reads::{PgIncidentReads, legacy_candidates_statement, legacy_judge_statement};
pub use licences::{PgLicences, assignments_statement};
pub use mail_guard::PgMailGuard;
pub use mcp_store::{
    PgMcpStore, call_facts_statement, token_by_hash_statement, unfinished_statement,
};
pub use migrator::{
    BUSINESS_LOCK_NAME, BuiltIndex, CLIENT_CHECK_INTERVAL, LOCK_POLL_INTERVAL, METRICS_LOCK_NAME,
    MigrateError, MigrationLimits, MigrationOutcome, MigrationSet, concurrent_index_names,
    concurrent_indexes, migrate_up, migrate_up_with,
};
pub use personal_channels::{PgPersonalChannels, sweep_statement};
pub use platform_admin_read::{
    PgPlatformAdminRead, clusters_statement, customers_count_statement, customers_page_statement,
    customers_ranked_statement, owner_counts_statements, servers_statement,
};
pub use policy::PgNotificationPolicy;
pub use pool::{Conn, GatedManager, Health, PgPool, PoolStats, PooledConn};
pub use repositories::{
    AGENT_POOL_MAX_SIZE, NOTIFICATION_POOL_MAX_SIZE, PgAgentRepositories, PgAuditRepositories,
    PgNotificationRepositories, PgRepositories,
};
pub use server_registry::PgServerRegistry;
pub use tx::{TxOptions, set_config, set_local_timeouts};
