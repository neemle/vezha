//! The Postgres adapter of the Vezha backend (VEZHA-35 PG0b): the ONE crate that names the ORM (diesel 2.4 with
//! diesel-async 0.10 on deadpool). Layer `adapters` of `ci/arch/architecture.toml`; it depends on the domain crate and,
//! when the outbound ports land (VEZHA-36 O0), on the application crate; never on the backend and never on another
//! adapter. See `Cargo.toml` for the dependency rule and `rust-backend/TESTING.md` (`## VEZHA-35 PG0b`) for the design.
//!
//! What is here: the configuration ([`PgConfig`]), the pool with the semantics the in-tree `PgPool` pinned
//! ([`PgPool`], [`PooledConn`], the single-flight [`ConnectGate`]), the error mapping ([`RepoError`]) and the
//! per-transaction timeouts ([`set_local_timeouts`]). What is NOT here yet: any repository, any query, any schema
//! (`schema.rs`, the migrations): PG1 brings the first (process favorites), and the backend does not call this crate.

pub mod config;
pub mod error;
pub mod gate;
pub mod pool;
pub mod tx;

pub use config::{
    ConfigError, DB_POOL_MAX_SIZE_ENV, PgConfig, normalize_connection_string, resolve_max_size,
};
pub use error::{RepoError, Unavailable};
pub use gate::{CallerClass, ConnectGate, GateError, GateLimits};
pub use pool::{Conn, GatedManager, Health, PgPool, PoolStats, PooledConn};
pub use tx::{TxOptions, set_config, set_local_timeouts};
