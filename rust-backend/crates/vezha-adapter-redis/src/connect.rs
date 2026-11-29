//! Getting a connection: `connect_redis_at` of the backend (`bootstrap/config.rs`), step for step (VEZHA-36 O2).
//!
//! * the address is `REDIS_CONNECTION`: `host:port` (the deployment's `redis:6379`) or a full `redis://` URL; a bare form gets the
//!   scheme in front (`redis_url`). An address the client cannot parse gives `None` at once;
//! * the connection is a `ConnectionManager`, which reconnects on its own after a drop (a single Redis hiccup must not break every
//!   telemetry-backed page until the binary restarts: the v1.11.10 redeploy hit that);
//! * the INITIAL connect is retried (Redis may be slower to come up than this binary during a redeploy): four attempts, each
//!   followed by a pause of 1, 2, 5 and 10 seconds, so about 18 s in all, then `None` for the life of the process (the callers run
//!   without a cache: the telemetry relay is off and the hello replay guard has its local layer alone). The pause after the LAST
//!   failure is kept: it is today's loop, and the caller's start-up waits it out;
//! * a log line says what happened and to which address. Today the address is logged as it is configured; here the userinfo and
//!   the query of a URL are removed first (`redacted`), and the client's own message is replaced by the fixed vocabulary of
//!   `classify::describe` (no echo of a password, a key or a reply).

use std::time::Duration;

use tracing::{info, warn};

use crate::cache::RedisCache;
use crate::classify;

/// The pauses after a failed connect attempt, in seconds: one attempt per entry.
pub const CONNECT_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 10];

/// The URL the client opens for a configured address: a `redis://` address as it is, anything else with the scheme put in front.
pub fn redis_url(addr: &str) -> String {
    if addr.starts_with("redis://") {
        addr.to_string()
    } else {
        format!("redis://{addr}")
    }
}

/// The address as it may be logged: no userinfo (`user:password@`), no query, no fragment. A `@` anywhere after the scheme drops
/// everything before the LAST one (a password that holds a `/` or an `@` unescaped must not leak its tail).
pub fn redacted(addr: &str) -> String {
    let (scheme, rest) = match addr.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, addr),
    };
    let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let rest = &rest[..end];
    match scheme {
        Some(scheme) => format!("{scheme}://{rest}"),
        None => rest.to_string(),
    }
}

/// One attempt per pause, a failure reported to `failed` with its pause and followed by that sleep; `None` when every attempt
/// failed. The loop of `connect_redis_at`, kept apart from the client so a test can run it on paused time.
pub(crate) async fn retry<T, E>(
    backoff: &[Duration],
    mut attempt: impl AsyncFnMut() -> Result<T, E>,
    mut failed: impl FnMut(&E, Duration),
) -> Option<T> {
    for &pause in backoff {
        match attempt().await {
            Ok(value) => return Some(value),
            Err(error) => {
                failed(&error, pause);
                tokio::time::sleep(pause).await;
            }
        }
    }
    None
}

impl RedisCache {
    /// Connects to `addr` as the backend does at start-up: four attempts, 1, 2, 5 and 10 s apart ([`CONNECT_BACKOFF_SECS`]);
    /// `None` when none succeeded (logged).
    pub async fn connect(addr: &str) -> Option<RedisCache> {
        let backoff = CONNECT_BACKOFF_SECS.map(Duration::from_secs);
        RedisCache::connect_with(addr, &backoff).await
    }

    /// [`RedisCache::connect`] with the pauses given (one attempt per entry; an empty list makes no attempt).
    pub async fn connect_with(addr: &str, backoff: &[Duration]) -> Option<RedisCache> {
        let shown = redacted(addr);
        let client = match redis::Client::open(redis_url(addr)) {
            Ok(client) => client,
            Err(error) => {
                warn!(addr = %shown, reason = %classify::describe(&error), "Redis address is not usable; telemetry relay disabled");
                return None;
            }
        };
        let connected = retry(
            backoff,
            async || redis::aio::ConnectionManager::new(client.clone()).await,
            |error, pause| {
                warn!(reason = %classify::describe(error), addr = %shown, backoff_secs = pause.as_secs(), "Redis connect failed; retrying");
            },
        )
        .await;
        match connected {
            Some(manager) => {
                info!(addr = %shown, "connected to Redis (auto-reconnecting)");
                Some(RedisCache::new(manager))
            }
            None => {
                warn!(addr = %shown, "Redis connect exhausted retries; telemetry relay disabled");
                None
            }
        }
    }
}
