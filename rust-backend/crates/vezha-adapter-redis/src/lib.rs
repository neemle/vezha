//! The Redis adapter of the Vezha backend (VEZHA-36 O2): [`RedisCache`] implements the `CacheStore` port of `vezha-application`
//! over the `redis` client the backend already uses (the workspace entry, its feature set: no new client, no new package).
//!
//! The dependency rule (rulebook 201.1, `ci/arch/architecture.toml`, `scripts/ci/check-adapter-redis-deps.sh`): this crate depends
//! on `vezha-application` and, of the closed edge set (adapters -> application + domain), on nothing else of the workspace; on the ONE
//! client crate `redis`, and on `async-trait`, `bytes`, `tokio` (the timer), `tracing` and `uuid`. Never on the backend, never on
//! another adapter.
//!
//! What lives here and nowhere else: the key families (`keys`: `vezha:telemetry:{server}`, `vezha:hello-nonce:{server}:{hex}`), the
//! three commands and their arguments (`cache`), the classification of the client's errors (`classify`), the connect with its
//! start-up backoff (`connect`) and the cache of a deployment that has none (`disabled`). What stays with the CALLERS: the bounds
//! around a call (`TELEMETRY_REDIS_TIMEOUT` 2 s, `REDIS_PUBLISH_BOUND` 1.5 s, `REDIS_BOUND` 500 ms: the adapter has a backstop of its
//! own), the fail-open / fail-closed choice and the pause of the hello's shared layer, the counters, and what a miss or an error
//! means for an answer.
//!
//! The backend links this crate since O2b (`bootstrap/config.rs`: `cache_from_addr` builds ONE `RedisCache` or a `DisabledCache` per process; the
//! telemetry write, the telemetry read and the hello nonce claim call the port). The start-up never waits for Redis beyond one bounded attempt
//! and the cache reconnects in seconds (`connect`). The tests: the units (keys, time to live, error text, address redaction, the pauses and
//! the background loop on paused time), `tests/startup_o2b.rs` (the four listeners of the F1 measurement), the plain tests that run the adapter through a real
//! `ConnectionManager` against an in-process RESP server (`tests/support`: a model of `SET` / `GET` with a hand-moved clock, whose
//! answers on the points the adapter depends on are the ones a real Redis 7 gives: `tests/real_redis.rs` runs the same checks
//! against it), the contract suites of the application crate through the adapter on that server and on the in-memory double, and, in
//! `tests/real_redis.rs` (`#[ignore]`d, `scripts/ci/adapter-redis-tests.sh`), the same suites against a REAL Redis.

#![forbid(unsafe_code)]

mod cache;
mod classify;
mod connect;
mod disabled;
pub mod keys;

pub use cache::{DEFAULT_COMMAND_TIMEOUT, MAX_TTL_SECONDS, RedisCache};
pub use connect::{ATTEMPT_MARGIN, ConnectPolicy, redacted, redis_url};
pub use disabled::DisabledCache;

#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod classify_tests;
#[cfg(test)]
mod connect_tests;
#[cfg(test)]
mod keys_tests;
