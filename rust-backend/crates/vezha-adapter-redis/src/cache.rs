//! `RedisCache`: the `CacheStore` port over a `redis` `ConnectionManager` (VEZHA-36 O2).
//!
//! # The three operations, command for command
//!
//! | port call | command (the arguments, in this order) | reply read as | today's call site |
//! |---|---|---|---|
//! | `put_latest_telemetry(server, bytes, ttl)` | `SET vezha:telemetry:{server} <bytes> EX <seconds>` | `()` (`+OK`) | `publish_telemetry_to_redis` (`EX 30`) |
//! | `latest_telemetry(server)` | `GET vezha:telemetry:{server}` | `Option<Vec<u8>>` | `read_telemetry_from_redis` |
//! | `claim_hello_nonce(server, digest, ttl)` | `SET vezha:hello-nonce:{server}:{hex(digest)} 1 NX EX <seconds>` | `Option<String>` | `ReplayGuard::admit_inner` |
//!
//! # Decisions
//!
//! * **A miss is `None` (F5).** Today `read_telemetry_from_redis` reads the reply of `GET` as a `Vec<u8>`, and the redis client turns
//!   a nil reply (the key is not there) into an EMPTY vector: a miss decodes as the empty `TelemetrySample` and the live stream
//!   sends an empty event instead of the `no data` comment (found by the QA of O0, characterized against a real Redis 7 in
//!   `tests/real_redis.rs`: `f5_*`). The port says a miss is `None` and so does this adapter: it reads the reply as an
//!   `Option<Vec<u8>>`, so a nil is `None` and a key that holds the EMPTY string is `Some(empty)` (the two are different on the wire
//!   and are kept different; an empty sample is a sample). O2b changed the call site from "miss = empty sample" to the
//!   port's (`## VEZHA-36 O2b` in `TESTING.md`: the live stream sends the `no data` comment for a server with no sample anywhere).
//! * **The time to live** is rounded UP to whole seconds (`EX` takes whole seconds), one second at least (`EX 0` is
//!   `ERR invalid expire time`), and clamped to [`MAX_TTL_SECONDS`] (a century, what the in-memory double holds; Redis refuses a
//!   time that overflows its millisecond clock): never an error, never a panic, whatever `Duration` is passed.
//! * **The bound.** The client's default `ConnectionManager` has no response timeout (a manager built by `connect` has the policy's 2 s, but a
//!   cache over a manager of the caller's own, `RedisCache::new`, may not): a Redis that accepts a command and never answers would hold the
//!   caller for ever. The callers keep their own, shorter bounds around a port call (2 s for the telemetry read, 1.5 s for the write: shorter than the adapter's, or the PublishGate never sees a timeout, QA of O2b F-A; 500 ms for
//!   a hello's claim: `TELEMETRY_REDIS_TIMEOUT`, `REDIS_PUBLISH_BOUND`, `REDIS_BOUND`); this adapter adds a BACKSTOP of its own,
//!   [`DEFAULT_COMMAND_TIMEOUT`] (2 s, the longest of those), so that no port call can hang whatever its caller does. A command that
//!   does not answer in time is `Unavailable`, the same answer as one that failed. [`RedisCache::with_timeout`] changes it.
//! * **Errors** are classified in one place (`classify`): `Unavailable` with a text from a fixed vocabulary. No key, no value, no
//!   address, no part of a reply is in it.
//! * **Cancel safety.** A call may be dropped at any `.await` (a caller's own timeout does): the connection manager multiplexes, a
//!   dropped command's reply is read and discarded, and the next command is unaffected.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use redis::RedisResult;
use redis::aio::ConnectionManager;
use uuid::Uuid;
use vezha_application::{CacheError, CacheStore, NonceClaim};

use crate::classify;
use crate::connect::Link;
use crate::keys;

/// The longest time to live the adapter sets: a century. A longer one is clamped to it (the in-memory double clamps at the same
/// value, so the two agree; Redis answers `ERR invalid expire time` above what its millisecond clock holds).
pub const MAX_TTL_SECONDS: u64 = 100 * 365 * 24 * 3600;

/// The backstop bound of one command (see the module doc): the longest of the callers' own bounds.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

/// The whole seconds of a time to live: rounded up, one at least, [`MAX_TTL_SECONDS`] at most.
pub(crate) fn ttl_seconds(ttl: Duration) -> u64 {
    let whole = ttl
        .as_secs()
        .saturating_add(u64::from(ttl.subsec_nanos() > 0));
    whole.clamp(1, MAX_TTL_SECONDS)
}

/// The cache port over Redis.
///
/// A cache is a handle: its connection lives in a slot shared by every clone, filled at once ([`RedisCache::new`]) or, for a cache whose
/// start-up attempt failed, by a task of the adapter that keeps trying (`connect`). A call on a slot that is still empty is
/// `Unavailable` at once.
#[derive(Clone)]
pub struct RedisCache {
    link: Arc<Link>,
    timeout: Duration,
}

impl RedisCache {
    /// A cache over an established connection (the manager reconnects on its own), with [`DEFAULT_COMMAND_TIMEOUT`].
    pub fn new(connection: ConnectionManager) -> Self {
        RedisCache::from_link(Link::connected(connection))
    }

    /// A cache over a slot (the connect of `connect.rs` hands one out, empty or full).
    pub(crate) fn from_link(link: Arc<Link>) -> Self {
        RedisCache {
            link,
            timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }

    /// Whether the cache has a connection (it may still be dropped and be reconnecting: the manager does that on its own).
    pub fn is_connected(&self) -> bool {
        self.link.manager().is_some()
    }

    /// The same cache with another backstop bound per command. A bound too short for the server to answer in (`Duration::ZERO` included: the
    /// command gets one poll) makes the call fail as `Unavailable`.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The backstop bound of one command.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Runs one command under the bound and files its failure. A cache that has no connection yet fails at once, without a wait.
    async fn bounded<T, Fut>(
        &self,
        command: impl FnOnce(ConnectionManager) -> Fut,
    ) -> Result<T, CacheError>
    where
        Fut: Future<Output = RedisResult<T>>,
    {
        let Some(connection) = self.link.manager() else {
            return Err(classify::not_connected());
        };
        match tokio::time::timeout(self.timeout, command(connection)).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(error)) => Err(classify::unavailable(&error)),
            Err(_) => Err(classify::timed_out()),
        }
    }
}

impl std::fmt::Debug for RedisCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the connection holds the address and its credentials: it is not printed
        f.debug_struct("RedisCache")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl CacheStore for RedisCache {
    async fn put_latest_telemetry(
        &self,
        server: Uuid,
        snapshot: Bytes,
        ttl: Duration,
    ) -> Result<(), CacheError> {
        let key = keys::telemetry_key(server);
        let mut command = redis::cmd("SET");
        command
            .arg(&key)
            .arg(snapshot.as_ref())
            .arg("EX")
            .arg(ttl_seconds(ttl));
        self.bounded(move |mut connection| async move {
            command.query_async::<()>(&mut connection).await
        })
        .await
    }

    async fn latest_telemetry(&self, server: Uuid) -> Result<Option<Bytes>, CacheError> {
        let key = keys::telemetry_key(server);
        let mut command = redis::cmd("GET");
        command.arg(&key);
        let reply: Option<Vec<u8>> = self
            .bounded(move |mut connection| async move {
                command
                    .query_async::<Option<Vec<u8>>>(&mut connection)
                    .await
            })
            .await?;
        Ok(reply.map(Bytes::from))
    }

    async fn claim_hello_nonce(
        &self,
        server: Uuid,
        nonce_digest: &[u8],
        ttl: Duration,
    ) -> Result<NonceClaim, CacheError> {
        let key = keys::hello_nonce_key(server, nonce_digest);
        let mut command = redis::cmd("SET");
        command
            .arg(&key)
            .arg(1u8)
            .arg("NX")
            .arg("EX")
            .arg(ttl_seconds(ttl));
        let reply: Option<String> = self
            .bounded(move |mut connection| async move {
                command.query_async::<Option<String>>(&mut connection).await
            })
            .await?;
        Ok(match reply {
            // set: nobody had it
            Some(_) => NonceClaim::Fresh,
            // nil: another replica (or a past life of this one) already used this nonce
            None => NonceClaim::Replayed,
        })
    }
}
