//! The cache port: what the backend keeps in Redis today (`AppState::redis_conn`, `GrpcRuntimeState::redis_conn`).
//! The adapter is `vezha-adapter-redis` (O2); the KEY FORMATS (`vezha:telemetry:{server}`,
//! `vezha:hello-nonce:{server}:{hex}`) live there and nowhere else.
//!
//! Classification (rulebook 201.1): non-authoritative, discardable, reconstructible: a cache that is down or empty
//! never changes an answer except by making it slower or, for the nonce claim, by the fail-open / fail-closed choice
//! the caller already makes. It is not Persistence.
//!
//! Enumerated from the current call sites (the handoff narrowed the port to the telemetry; the second use found while
//! deriving the trait is the replay guard of the agent hello, `nonce_cache.rs`; the window state of the alert evaluator
//! left Redis in VEZHA-21 and its old implementation is a test oracle only):
//! * `publish_telemetry_to_redis` (`SET key bytes EX 30`) and `read_telemetry_from_redis` (`GET key`, the protobuf of a
//!   `TelemetrySample`, bounded at 2 s by the caller);
//! * `ReplayGuard::admit_inner` (`SET key 1 NX EX n`: the second level of the hello replay guard, bounded by the caller).
//!
//! Bounds: the redis crate's connection manager has no response timeout, so the CALLERS wrap each call in
//! `tokio::time::timeout` (they do today); this crate has no timer to offer.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::error::NotWired;

/// Why a cache call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheError {
    /// The cache did not answer or answered with an error (the text is for the log, never for a caller).
    Unavailable(String),
    /// The configuration has no cache (`REDIS_CONNECTION` unset). Callers that skip the cache today when `redis_conn` is
    /// `None` skip it on this.
    NotConfigured,
    /// No adapter is wired ([`crate::Ports::unwired`]).
    NotWired(NotWired),
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheError::Unavailable(e) => write!(f, "cache unavailable: {e}"),
            CacheError::NotConfigured => f.write_str("no cache is configured"),
            CacheError::NotWired(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for CacheError {}

/// The answer of [`CacheStore::claim_hello_nonce`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceClaim {
    /// Nobody had claimed it: this call did (`SET .. NX` set the key).
    Fresh,
    /// Another replica, or an earlier life of this one, already used it (`SET .. NX` answered nil): a replay.
    Replayed,
}

/// The cache.
#[async_trait]
pub trait CacheStore: Send + Sync {
    /// Stores the latest telemetry sample of `server` (the encoded protobuf, opaque here) for `ttl`; an older one is
    /// replaced. `ttl` is rounded UP to whole seconds, one second at least (Redis `EX` takes whole seconds), and a `ttl`
    /// longer than the store can hold is CLAMPED to what it can (Redis answers `ERR invalid expire time` above its maximum):
    /// never an error and never a panic, whatever `Duration` the caller passes (`Duration::MAX` included).
    async fn put_latest_telemetry(
        &self,
        server: Uuid,
        snapshot: Bytes,
        ttl: Duration,
    ) -> Result<(), CacheError>;

    /// The latest sample stored for `server` that has not expired; `None` when there is none.
    async fn latest_telemetry(&self, server: Uuid) -> Result<Option<Bytes>, CacheError>;

    /// Claims the hello nonce whose digest is `nonce_digest` for `server` for `ttl` (rounded as above), atomically: of
    /// any number of concurrent claims of the same `(server, digest)` exactly one is [`NonceClaim::Fresh`] until the claim
    /// expires. A different server or digest is an independent claim.
    async fn claim_hello_nonce(
        &self,
        server: Uuid,
        nonce_digest: &[u8],
        ttl: Duration,
    ) -> Result<NonceClaim, CacheError>;
}
