//! `DisabledCache`: the cache of a deployment that has none (VEZHA-36 O2).
//!
//! `REDIS_CONNECTION` is optional: unset (or a connection that never came up, see `connect`) the backend runs with `redis_conn:
//! None`, and every call site tests that `Option` and does without. Behind the port that state is this adapter: every call answers
//! [`CacheError::NotConfigured`], and a caller that skips the cache on `None` today skips it on that error. What each of today's three
//! call sites does with it (the facades of O2b keep these):
//!
//! * the telemetry write: nothing (the sample is in the hub);
//! * the telemetry read: no sample (the hub's own copy is the only source);
//! * the nonce claim: the hello is admitted on the local cache alone, for `admit` AND for `admit_closed` (the documented limit: a
//!   replica that has no shared layer degrades to its local one; failing closed covers only the errors that happen AFTER a
//!   successful connect).
//!
//! This is what `Ports` holds when the configuration names no Redis; `Ports::unwired` is what it holds when nobody wired one at all
//! (a bug of the composition root, not a configuration).

use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;
use vezha_application::{CacheError, CacheStore, NonceClaim};

/// A cache that is not configured: every call is [`CacheError::NotConfigured`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledCache;

#[async_trait]
impl CacheStore for DisabledCache {
    async fn put_latest_telemetry(
        &self,
        _server: Uuid,
        _snapshot: Bytes,
        _ttl: Duration,
    ) -> Result<(), CacheError> {
        Err(CacheError::NotConfigured)
    }

    async fn latest_telemetry(&self, _server: Uuid) -> Result<Option<Bytes>, CacheError> {
        Err(CacheError::NotConfigured)
    }

    async fn claim_hello_nonce(
        &self,
        _server: Uuid,
        _nonce_digest: &[u8],
        _ttl: Duration,
    ) -> Result<NonceClaim, CacheError> {
        Err(CacheError::NotConfigured)
    }
}
