//! The Postgres adapter of the Vezha backend (VEZHA-35 PG0b): the ONE crate that names the ORM (diesel 2.4 with
//! diesel-async 0.10 on deadpool). Layer `adapters` of `ci/arch/architecture.toml`. Skeleton: the configuration only;
//! the pool, the error mapping and the transaction helper follow in the next commit of the slice.

pub mod config;

pub use config::{
    ConfigError, DB_POOL_MAX_SIZE_ENV, PgConfig, normalize_connection_string, resolve_max_size,
};
