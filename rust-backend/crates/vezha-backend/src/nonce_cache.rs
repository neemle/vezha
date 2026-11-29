//! The replay memory of the agent hello's identity proof (VEZHA-159).
//!
//! The proof of a hello is `HMAC(secret, identity_v1|server|session|nonce|timestamp)` and is
//! accepted while the timestamp is within the identity window of the server's clock. Without a
//! memory a captured hello is a valid credential for the whole window: it can be played again
//! after the agent's connection ended, and on a second connection while the first is live.
//! [`NonceCache`] remembers `(server id, nonce)` of every hello whose proof VERIFIED, and refuses
//! the second use of a pair until the window that could still accept it has passed.
//!
//! Design (all in this file; the one call site is `resolve_admission` in `grpc_modes.rs`, right
//! after the proof verified):
//!
//! * Only a VERIFIED proof is remembered. A caller without the secret cannot make an entry, so a
//!   flood of hellos with invalid proofs touches nothing here (and cannot evict anything).
//! * One `Mutex` guards the whole structure and the check and the insert are one critical
//!   section: of two identical hellos that arrive at the same time exactly one is admitted.
//! * An entry is remembered until `timestamp + IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS`: the
//!   last second at which the server would still accept that timestamp, plus a margin for the
//!   clocks of other replicas and for rounding. (Not `now + window`: a proof dated 100 s in the
//!   future is accepted for 220 s from now.)
//! * Bounded: [`MAX_ENTRIES`] in all and [`MAX_PER_SERVER`] per server. Expired entries are
//!   purged at every insert; a full cache drops the entry that expires first. A dropped LIVE
//!   entry only weakens the protection for that one old nonce, and is counted ([`Counters`]).
//!   A server's own agent can only evict its own older nonces (the cap is per server), and an
//!   agent reconnecting every 5 s holds about 30 entries, far below the cap.
//! * Memory at the global cap: an entry is a 16 byte digest of the nonce, a server id, an expiry
//!   and a sequence number in two indexes. MEASURED (counting allocator, `nonce_cache_tests`):
//!   136 bytes per entry with the entries spread over 1 000 servers, so [`MAX_ENTRIES`] is about
//!   27 MB; the worst shape the global cap allows, one nonce for each of 200 000 servers (every
//!   server pays for a map of its own), is 326 bytes per entry, about 65 MB. Whatever the nonce
//!   was (the text may be megabytes), only the 16 byte digest is stored.
//! * Cost: the entries are also ordered by expiry, so a purge removes exactly the expired
//!   entries (amortised O(1) per insert) and a full cache evicts the first to expire in
//!   O(log n); only a server at its own cap scans its own (at most [`MAX_PER_SERVER`]) entries.
//! * The clock is the wall clock (`datetime::unix_now`), the same one the proof's window uses: an
//!   entry is kept until an ABSOLUTE second, so a clock that steps back neither frees an entry
//!   early nor makes it immortal (it lives until the clock reaches that second again).
//! * The clock is injected (`with_clock`), so the window edges are tested without sleeping.
//!
//! The limit of the cache alone: it is per process. [`ReplayGuard`] adds, when the ingress has a
//! Redis connection, a shared `SET NX EX` that catches a replay made on ANOTHER replica; it fails
//! open (Redis down means the local cache alone). Without Redis the limit stands (TESTING.md,
//! "Hello replay memory").

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The window of the proof's timestamp around the server's clock, in seconds (`verify_hello_identity`
/// accepts `|now - timestamp| <= 120`). The cache must not forget a nonce before the window that
/// could accept it has closed: keep this at or above that window.
pub(crate) const IDENTITY_WINDOW_SECS: i64 = 120;

/// Added to the window: the clocks of two replicas of the ingress are not the same clock.
pub(crate) const SAFETY_MARGIN_SECS: i64 = 30;

/// Entries in all (about 26 MB).
pub(crate) const MAX_ENTRIES: usize = 200_000;

/// Entries of one server: far above what a real agent holds (a hello per reconnect, 150 s each).
pub(crate) const MAX_PER_SERVER: usize = 512;

/// The key of a nonce: the first 16 bytes of its SHA-256. The nonce is the peer's string (the
/// agent sends 32 hex characters, a holder of the secret may send any length): a fixed key keeps
/// the entry small whatever it sent.
type NonceKey = [u8; 16];

fn nonce_key(nonce: &str) -> NonceKey {
    let digest = Sha256::digest(nonce.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// When a nonce of a hello dated `hello_timestamp`, remembered at `now`, can be forgotten. The
/// server accepts a timestamp within the window of ITS clock; a caller that passes a wilder value
/// is clamped, so that one entry never outlives the window by more than the margin and a bad
/// caller cannot make an entry that lasts for years.
fn expiry_of(now: i64, hello_timestamp: i64) -> i64 {
    let timestamp = hello_timestamp.clamp(
        now.saturating_sub(IDENTITY_WINDOW_SECS),
        now.saturating_add(IDENTITY_WINDOW_SECS),
    );
    timestamp + IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS
}

/// The pair was remembered and has not expired: the hello is a replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Replayed;

/// What the cache did, for tests (the operator reads the log line of a full cache).
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    /// Hellos refused because their nonce was remembered.
    pub replays_refused: u64,
    /// Live entries dropped for room (the cache was full): each is a nonce that could be
    /// replayed once more before its window closes.
    pub evicted_live: u64,
}

#[derive(Default)]
struct Inner {
    /// server -> nonce key -> (expiry, sequence)
    servers: HashMap<Uuid, HashMap<NonceKey, (i64, u64)>>,
    /// every entry by expiry then insertion order: the front is the next to expire
    by_expiry: BTreeSet<(i64, u64, Uuid, NonceKey)>,
    sequence: u64,
    /// Entries touched so far: removed (purge, eviction) or examined by the scan of a server at
    /// its cap. The tests assert the cost of an insert as a COUNT of these (it does not depend on
    /// how loaded the host is, which a wall-clock bound does).
    #[cfg(test)]
    work: u64,
}

impl Inner {
    fn len(&self) -> usize {
        self.by_expiry.len()
    }

    fn remove(&mut self, server: Uuid, key: NonceKey) {
        #[cfg(test)]
        {
            self.work += 1;
        }
        let Some(nonces) = self.servers.get_mut(&server) else {
            return;
        };
        if let Some((expiry, sequence)) = nonces.remove(&key) {
            self.by_expiry.remove(&(expiry, sequence, server, key));
        }
        if nonces.is_empty() {
            self.servers.remove(&server);
        }
    }

    /// Drops every entry whose time is up.
    fn purge(&mut self, now: i64) {
        while let Some(&(expiry, _, server, key)) = self.by_expiry.first() {
            if expiry > now {
                break;
            }
            self.remove(server, key);
        }
    }
}

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// See the module documentation.
pub(crate) struct NonceCache {
    inner: Mutex<Inner>,
    clock: Clock,
    max_entries: usize,
    max_per_server: usize,
    replays_refused: AtomicU64,
    evicted_live: AtomicU64,
}

impl NonceCache {
    /// The production cache: the real clock and the documented bounds.
    pub(crate) fn new() -> Self {
        Self::with_clock(
            MAX_ENTRIES,
            MAX_PER_SERVER,
            Arc::new(crate::datetime::unix_now),
        )
    }

    /// A cache with its own bounds and clock (tests).
    pub(crate) fn with_clock(max_entries: usize, max_per_server: usize, clock: Clock) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            clock,
            max_entries: max_entries.max(1),
            max_per_server: max_per_server.max(1),
            replays_refused: AtomicU64::new(0),
            evicted_live: AtomicU64::new(0),
        }
    }

    /// Remembers `(server, nonce)` of a hello whose proof VERIFIED and whose timestamp is
    /// `hello_timestamp`, or says it was already remembered. The caller must call this only after
    /// the proof verified: the cache trusts that and does not look at anything else.
    pub(crate) fn remember(
        &self,
        server: Uuid,
        nonce: &str,
        hello_timestamp: i64,
    ) -> Result<(), Replayed> {
        let now = (self.clock)();
        let expiry = expiry_of(now, hello_timestamp);
        let key = nonce_key(nonce);

        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.purge(now);
        if inner
            .servers
            .get(&server)
            .is_some_and(|nonces| nonces.contains_key(&key))
        {
            drop(inner);
            self.replays_refused.fetch_add(1, Ordering::Relaxed);
            return Err(Replayed);
        }

        // room: this server's cap first (its oldest entry), then the global cap (the next to expire)
        let mut dropped_live = 0u64;
        let server_full = inner
            .servers
            .get(&server)
            .is_some_and(|nonces| nonces.len() >= self.max_per_server);
        if server_full {
            #[cfg(test)]
            {
                inner.work += self.max_per_server as u64;
            }
            let oldest = inner.servers.get(&server).and_then(|nonces| {
                nonces
                    .iter()
                    .min_by_key(|(_, (expiry, sequence))| (*expiry, *sequence))
                    .map(|(key, _)| *key)
            });
            if let Some(oldest) = oldest {
                inner.remove(server, oldest);
                dropped_live += 1;
            }
        }
        while inner.len() >= self.max_entries {
            let Some(&(_, _, oldest_server, oldest_key)) = inner.by_expiry.first() else {
                break;
            };
            inner.remove(oldest_server, oldest_key);
            dropped_live += 1;
        }

        inner.sequence += 1;
        let sequence = inner.sequence;
        inner
            .servers
            .entry(server)
            .or_default()
            .insert(key, (expiry, sequence));
        inner.by_expiry.insert((expiry, sequence, server, key));
        drop(inner);

        if dropped_live > 0 {
            let total = self.evicted_live.fetch_add(dropped_live, Ordering::Relaxed) + dropped_live;
            // one line per doubling: a full cache under load must not flood the log
            if total.is_power_of_two() || dropped_live > 1 {
                tracing::warn!(
                    evicted_live = total,
                    max_entries = self.max_entries,
                    max_per_server = self.max_per_server,
                    "hello nonce cache is full: live entries were dropped for room (those nonces can be replayed again within their window)"
                );
            }
        }
        Ok(())
    }

    /// The cache's clock.
    fn now(&self) -> i64 {
        (self.clock)()
    }

    /// Entries held now (expired ones not yet purged included).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Entries touched so far (see `Inner::work`).
    #[cfg(test)]
    pub(crate) fn work(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .work
    }

    /// What the cache has done so far.
    #[cfg(test)]
    pub(crate) fn counters(&self) -> Counters {
        Counters {
            replays_refused: self.replays_refused.load(Ordering::Relaxed),
            evicted_live: self.evicted_live.load(Ordering::Relaxed),
        }
    }
}

/// The bound of the Redis step of one hello. The connection manager has no response timeout of
/// its own, and a Redis that accepted the command and hangs must not hold a handshake for long
/// (the same reason as `REDIS_PUBLISH_BOUND` of the telemetry `SET`).
pub(crate) const REDIS_BOUND: Duration = Duration::from_millis(500);

/// After a Redis step failed or timed out, the Redis layer is skipped for this long: a dead Redis
/// costs one bound, not one per hello.
pub(crate) const REDIS_PAUSE: Duration = Duration::from_secs(5);

/// The replay memory of the hello as the ingress uses it: the local [`NonceCache`] and, when the
/// ingress has a Redis connection, a shared layer in front of other replicas' replays
/// (`SET key 1 NX EX <seconds the nonce is remembered>`). The shared layer FAILS OPEN: an error, a
/// timeout or a paused layer admits the hello on the strength of the local cache alone, counted
/// in `redis_fail_open` and logged. The renewal and the acknowledgement of an identity rotation
/// use [`ReplayGuard::admit_closed`] instead, which fails CLOSED (VEZHA-178 TL F7).
pub(crate) struct ReplayGuard {
    local: NonceCache,
    cache: Arc<dyn vezha_application::CacheStore>,
    redis_bound_ms: AtomicU64,
    redis_paused_until: Mutex<Option<tokio::time::Instant>>,
    redis_replays: AtomicU64,
    redis_fail_open: AtomicU64,
    redis_fail_closed: AtomicU64,
}

/// Why [`ReplayGuard::admit_closed`] did not admit a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The pair was remembered (here or by another replica): the proof is a replay.
    Replayed,
    /// The shared layer errored, timed out or could not be reached: nothing is admitted on the
    /// strength of the local cache alone.
    SharedLayerUnavailable,
}

impl ReplayGuard {
    pub(crate) fn new(cache: Arc<dyn vezha_application::CacheStore>) -> Self {
        Self::with_cache(NonceCache::new(), cache)
    }

    pub(crate) fn with_cache(
        local: NonceCache,
        cache: Arc<dyn vezha_application::CacheStore>,
    ) -> Self {
        Self {
            local,
            cache,
            redis_bound_ms: AtomicU64::new(
                u64::try_from(REDIS_BOUND.as_millis()).unwrap_or(u64::MAX),
            ),
            redis_paused_until: Mutex::new(None),
            redis_replays: AtomicU64::new(0),
            redis_fail_open: AtomicU64::new(0),
            redis_fail_closed: AtomicU64::new(0),
        }
    }

    /// Admits the hello of `server` with `nonce` and `hello_timestamp` ONCE: the caller has
    /// verified the proof, and this is the step that makes the proof single use. The shared layer
    /// FAILS OPEN (see the type's documentation): this is the hello's admission.
    pub(crate) async fn admit(
        &self,
        server: Uuid,
        nonce: &str,
        hello_timestamp: i64,
    ) -> Result<(), Replayed> {
        match self
            .admit_inner(server, nonce, hello_timestamp, false)
            .await
        {
            Err(Refused::Replayed) => Err(Replayed),
            // (open mode never answers this: a failing shared layer admits)
            Ok(()) | Err(Refused::SharedLayerUnavailable) => Ok(()),
        }
    }

    /// [`ReplayGuard::admit`] for the calls whose replay hands out a secret (the renewal and the
    /// acknowledgement of an identity rotation, VEZHA-178 TL F7): the shared layer FAILS CLOSED.
    /// An error, a timeout or a pause of the shared layer refuses the call
    /// ([`Refused::SharedLayerUnavailable`]) instead of admitting it on the local cache alone: a
    /// replayed renewal proof returns a private key and the live pending secret, and a renewal
    /// can wait for the shared layer to come back. The pause that a failing Hello started is NOT
    /// honoured here (the layer is asked, within its bound, so that a recovered layer is used at
    /// once). A deployment with no shared layer configured (`REDIS_CONNECTION` unset: a
    /// `DisabledCache`) has only the local cache, as before.
    ///
    /// **A replica whose Redis was not reachable at start (VEZHA-36 O2b).** Before O2b such a replica
    /// waited for Redis for minutes, then ran with NO shared layer for the life of the process, and
    /// `admit_closed` degraded to the local cache for it exactly like `admit`. The process starts at
    /// once now, and its cache answers `Unavailable` until the background connect succeeds (seconds
    /// after Redis is up, no restart), so for that time it is the same state as a Redis that went
    /// down after the connect: `admit` admits on the local cache (counted, logged, the layer
    /// paused), and `admit_closed` REFUSES (a renewal waits; the agent asks again). That is the safe
    /// side for a call that hands out a secret, and it ends by itself; the price is that a replica
    /// pointed at a Redis that is never reachable refuses renewals and rotation acknowledgements
    /// for ever (and says so in its log), where it used to admit them on the local cache after the
    /// long wait. A deployment that wants no shared layer leaves `REDIS_CONNECTION` unset.
    pub(crate) async fn admit_closed(
        &self,
        server: Uuid,
        nonce: &str,
        hello_timestamp: i64,
    ) -> Result<(), Refused> {
        self.admit_inner(server, nonce, hello_timestamp, true).await
    }

    async fn admit_inner(
        &self,
        server: Uuid,
        nonce: &str,
        hello_timestamp: i64,
        closed: bool,
    ) -> Result<(), Refused> {
        self.local
            .remember(server, nonce, hello_timestamp)
            .map_err(|Replayed| Refused::Replayed)?;
        let now = self.local.now();
        if !closed {
            let paused = self
                .redis_paused_until
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if paused.is_some_and(|until| tokio::time::Instant::now() < until) {
                drop(paused);
                self.redis_fail_open.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
        let seconds = u64::try_from((expiry_of(now, hello_timestamp) - now).max(1)).unwrap_or(1);
        let bound = Duration::from_millis(self.redis_bound_ms.load(Ordering::Relaxed));
        // the claim through the port (VEZHA-36 O2b; the command is `SET vezha:hello-nonce:{server}:{hex(digest)} 1 NX EX seconds`, which
        // the adapter owns): `digest` is the first 16 bytes of the SHA-256 of the nonce, computed here
        let digest = nonce_key(nonce);
        let claim = self.cache.claim_hello_nonce(
            server,
            &digest,
            Duration::from_secs(seconds),
        );
        match tokio::time::timeout(bound, claim).await {
            // set: nobody had it
            Ok(Ok(vezha_application::NonceClaim::Fresh)) => Ok(()),
            // nil: another replica (or a past life of this one) already used this nonce
            Ok(Ok(vezha_application::NonceClaim::Replayed)) => {
                self.redis_replays.fetch_add(1, Ordering::Relaxed);
                Err(Refused::Replayed)
            }
            // no shared layer in this deployment (`REDIS_CONNECTION` unset): the local layer alone, in BOTH modes, as when there was no
            // connection to ask (nothing is counted, logged or paused)
            Ok(Err(vezha_application::CacheError::NotConfigured)) => Ok(()),
            Ok(Err(error)) => {
                self.redis_failed(&format!("answered with an error: {error}"), closed);
                Self::failed_verdict(closed)
            }
            Err(_) => {
                self.redis_failed("did not answer within its bound", closed);
                Self::failed_verdict(closed)
            }
        }
    }

    /// What a failed Redis step means for the call: open admits, closed refuses.
    fn failed_verdict(closed: bool) -> Result<(), Refused> {
        if closed {
            Err(Refused::SharedLayerUnavailable)
        } else {
            Ok(())
        }
    }

    /// The Redis step failed: count it and pause the layer (a call that fails closed counts in
    /// `redis_fail_closed`, one that fails open in `redis_fail_open`).
    fn redis_failed(&self, what: &str, closed: bool) {
        if closed {
            let total = self.redis_fail_closed.fetch_add(1, Ordering::Relaxed) + 1;
            *self
                .redis_paused_until
                .lock()
                .unwrap_or_else(PoisonError::into_inner) =
                Some(tokio::time::Instant::now() + REDIS_PAUSE);
            if total.is_power_of_two() {
                tracing::warn!(
                    redis_fail_closed = total,
                    "replay memory: Redis {what}; the renewal or acknowledgement is refused (it fails closed)"
                );
            }
            return;
        }
        let total = self.redis_fail_open.fetch_add(1, Ordering::Relaxed) + 1;
        *self
            .redis_paused_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            Some(tokio::time::Instant::now() + REDIS_PAUSE);
        // one line per doubling: a Redis that is down must not flood the log
        if total.is_power_of_two() {
            tracing::warn!(
                redis_fail_open = total,
                "hello nonce memory: Redis {what}; the hello is admitted on the local cache alone and the Redis layer is paused for {} s",
                REDIS_PAUSE.as_secs()
            );
        }
    }

    /// TEST ONLY: the bound of the Redis step.
    #[cfg(test)]
    pub(crate) fn set_redis_bound(&self, bound: Duration) {
        self.redis_bound_ms.store(
            u64::try_from(bound.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    #[cfg(test)]
    pub(crate) fn local(&self) -> &NonceCache {
        &self.local
    }

    /// TEST ONLY: (replays the shared layer refused, hellos admitted without the shared layer).
    #[cfg(test)]
    pub(crate) fn redis_counters(&self) -> (u64, u64) {
        (
            self.redis_replays.load(Ordering::Relaxed),
            self.redis_fail_open.load(Ordering::Relaxed),
        )
    }

    /// TEST ONLY: calls refused because the shared layer failed (`admit_closed`).
    #[cfg(test)]
    pub(crate) fn redis_fail_closed(&self) -> u64 {
        self.redis_fail_closed.load(Ordering::Relaxed)
    }
}
