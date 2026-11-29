//! The cache double: Redis semantics (`SET .. EX`, `SET .. NX EX`) over an injected clock, so expiry is moved by hand.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};

use crate::cache::{CacheError, CacheStore, NonceClaim};
use crate::clock::Clock;

/// The longest time to live the double keeps: a century. Longer ones are clamped to it.
pub const MAX_TTL_SECONDS: u64 = 100 * 365 * 24 * 3600;

#[derive(Default)]
struct State {
    telemetry: HashMap<Uuid, (Bytes, Timestamp)>,
    nonces: HashMap<(Uuid, Vec<u8>), Timestamp>,
    down: Option<String>,
}

/// The in-memory cache. Entries expire when the clock passes their deadline.
pub struct InMemoryCache {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

impl InMemoryCache {
    /// An empty cache that reads time from `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        InMemoryCache {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// `Some(reason)`: every call fails with `Unavailable(reason)` until it is called again with `None` (the stored
    /// entries are kept, like a Redis that is unreachable and not flushed).
    pub fn set_unavailable(&self, reason: Option<&str>) {
        self.lock().down = reason.map(str::to_string);
    }

    /// How many telemetry entries and nonce claims are stored, expired ones included.
    pub fn stored(&self) -> (usize, usize) {
        let state = self.lock();
        (state.telemetry.len(), state.nonces.len())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn up(&self) -> Result<MutexGuard<'_, State>, CacheError> {
        let state = self.lock();
        match &state.down {
            Some(reason) => Err(CacheError::Unavailable(reason.clone())),
            None => Ok(state),
        }
    }

    /// The deadline of an entry written now: `ttl` rounded up to whole seconds, one at least, and at most
    /// [`MAX_TTL_SECONDS`] (a longer one is clamped: `Duration::MAX` must neither panic in the date arithmetic nor wrap; Redis
    /// answers `ERR invalid expire time` above what it can hold, so an adapter clamps as well: VEZHA-36 O0 QA F11).
    fn deadline(&self, ttl: Duration) -> Timestamp {
        let seconds = ttl
            .as_secs()
            .saturating_add(u64::from(ttl.subsec_nanos() > 0));
        let seconds = i64::try_from(seconds.clamp(1, MAX_TTL_SECONDS)).unwrap_or(i64::MAX / 2);
        datetime::plus_seconds(self.clock.now(), seconds)
    }

    fn alive(&self, deadline: Timestamp) -> bool {
        datetime::millis_between(deadline, self.clock.now()) > 0
    }
}

#[async_trait]
impl CacheStore for InMemoryCache {
    async fn put_latest_telemetry(
        &self,
        server: Uuid,
        snapshot: Bytes,
        ttl: Duration,
    ) -> Result<(), CacheError> {
        let mut state = self.up()?;
        let deadline = self.deadline(ttl);
        state.telemetry.insert(server, (snapshot, deadline));
        Ok(())
    }

    async fn latest_telemetry(&self, server: Uuid) -> Result<Option<Bytes>, CacheError> {
        let mut state = self.up()?;
        match state.telemetry.get(&server) {
            Some((bytes, deadline)) if self.alive(*deadline) => Ok(Some(bytes.clone())),
            Some(_) => {
                state.telemetry.remove(&server);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn claim_hello_nonce(
        &self,
        server: Uuid,
        nonce_digest: &[u8],
        ttl: Duration,
    ) -> Result<NonceClaim, CacheError> {
        let mut state = self.up()?;
        let key = (server, nonce_digest.to_vec());
        if let Some(deadline) = state.nonces.get(&key)
            && self.alive(*deadline)
        {
            return Ok(NonceClaim::Replayed);
        }
        let deadline = self.deadline(ttl);
        state.nonces.insert(key, deadline);
        Ok(NonceClaim::Fresh)
    }
}
