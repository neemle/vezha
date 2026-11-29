//! Getting a connection (VEZHA-36 O2, start-up and reconnect redone in O2b).
//!
//! * the address is `REDIS_CONNECTION`: `host:port` (the deployment's `redis:6379`) or a full `redis://` URL; a bare form gets the
//!   scheme in front (`redis_url`). An address the client cannot parse gives `None` at once;
//! * the connection is a `ConnectionManager`, which reconnects on its own after a drop (a single Redis hiccup must not break every
//!   telemetry-backed page until the binary restarts: the v1.11.10 redeploy hit that);
//! * a log line says what happened and to which address, with the userinfo and the query of a URL removed (`redacted`) and the
//!   client's own message replaced by the fixed vocabulary of `classify::describe` (no echo of a password, a key or a reply).
//!
//! # Why the connect of the backend was replaced (F1 and F2 of `## VEZHA-36 O2 QA and TL review`, decided in O2b)
//!
//! The backend used to call `ConnectionManager::new(client)` in a loop of four attempts (pauses of 1, 2, 5 and 10 seconds) BEFORE it
//! listened. `ConnectionManager::new` retries a refused connection INSIDE the call: seven times, the redis 0.27.6 `factor` of 100 is
//! handed to `backon::ExponentialBuilder::with_factor`, a MULTIPLIER, on top of backon's default `max_delay` of 60 s and up to +100 %
//! jitter. A Redis that was down at start therefore held the process for **473 s per attempt on a refused port, 478 s on an
//! unresolvable host, 1415 s on a blackholed address, and for ever on a server that accepts and never answers** (no connection and no
//! response timeout): 32 minutes, 95 minutes, never, before the backend listened and said "no cache". The same default backoff made a
//! reconnect after a Redis restart take two minutes (a 4 s outage: 122 s), and every claim of the closed replay guard was refused
//! meanwhile. Both are measured in `rust-backend/TESTING.md`, `## VEZHA-36 O2 QA and TL review`, section (3), and again in `## VEZHA-36
//! O2b` after the fix.
//!
//! # What happens now
//!
//! * [`RedisCache::connect`] makes ONE attempt, with a bound ([`ConnectPolicy::attempt_timeout`], 2 s: the manager's connection and
//!   response timeout, and an outer bound on the whole attempt), and returns. At the worst the start-up costs that bound plus the margin
//!   of the outer one, whatever Redis does (refused: 0 ms; blackholed or mute: the bound; unresolvable: the resolver's answer).
//! * When the attempt failed the cache is returned all the same, NOT CONNECTED: every call answers `Unavailable` at once (no wait), and a
//!   task of the adapter keeps trying in the background with a pause that starts at [`ConnectPolicy::first_pause`], doubles and stops
//!   growing at [`ConnectPolicy::max_pause`], FOR EVER: when Redis comes up, the cache becomes usable within one pause and one attempt,
//!   with no restart. "None for the life of the process" no longer exists. The task holds no strong reference: it ends when the last
//!   clone of the cache is dropped. The log says so once per power of two of failures (a Redis that is down for an hour is about a dozen
//!   lines), and once when it connects.
//! * Once connected, the manager reconnects after a drop on its own. Its retries are the ones of the policy
//!   ([`ConnectPolicy::reconnect_retries`], [`ConnectPolicy::reconnect_max_delay`]), not the client's defaults; the measured numbers and
//!   the choice are in `## VEZHA-36 O2b`.

use std::future::Future;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use tracing::{info, warn};

use crate::cache::RedisCache;
use crate::classify;

/// How a connect goes: the bound of one attempt, the pauses of the background loop and the reconnect knobs of the manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectPolicy {
    /// The longest one attempt (the TCP connect, the handshake) may take. It is the manager's `connection_timeout` and `response_timeout`
    /// and, plus [`ATTEMPT_MARGIN`], the bound on the whole attempt (a resolver that never answers included).
    pub attempt_timeout: Duration,
    /// The pause after the first failed attempt of the background loop; each further failure doubles it up to `max_pause`.
    pub first_pause: Duration,
    /// The longest pause of the background loop.
    pub max_pause: Duration,
    /// The number of retries of ONE reconnect of the manager after a drop (the client's default is 6 on a base of 100 with a 60 s cap).
    /// 0 means a reconnect is a single bounded attempt and the next call after a failure starts the next one.
    pub reconnect_retries: usize,
    /// The longest wait between two retries of a reconnect of the manager (the client's default is 60 s).
    pub reconnect_max_delay: Duration,
}

/// What the outer bound of an attempt adds to [`ConnectPolicy::attempt_timeout`]: the manager's own timeouts fire first and say what
/// went wrong; the outer one is for what they do not cover.
pub const ATTEMPT_MARGIN: Duration = Duration::from_millis(500);

impl Default for ConnectPolicy {
    /// What the backend runs with: an attempt of 2 s at the most, pauses of 250 ms doubling to 2 s, and a manager that reconnects with
    /// no retries of its own (the next call after a failure is the next attempt: measured in `## VEZHA-36 O2b`).
    fn default() -> Self {
        ConnectPolicy {
            attempt_timeout: Duration::from_secs(2),
            first_pause: Duration::from_millis(250),
            max_pause: Duration::from_secs(2),
            reconnect_retries: 0,
            reconnect_max_delay: Duration::from_secs(2),
        }
    }
}

impl ConnectPolicy {
    /// The manager's configuration for this policy.
    fn manager_config(&self) -> ConnectionManagerConfig {
        let max_delay = u64::try_from(self.reconnect_max_delay.as_millis()).unwrap_or(u64::MAX);
        ConnectionManagerConfig::new()
            .set_number_of_retries(self.reconnect_retries)
            .set_max_delay(max_delay)
            .set_connection_timeout(self.attempt_timeout)
            .set_response_timeout(self.attempt_timeout)
    }

    /// The pause after the `failures`-th failure in a row (1 is the first): `first_pause` doubled `failures - 1` times, at most
    /// `max_pause`.
    pub(crate) fn pause_after(&self, failures: u64) -> Duration {
        let doublings = u32::try_from(failures.saturating_sub(1))
            .unwrap_or(31)
            .min(31);
        self.first_pause
            .saturating_mul(1u32 << doublings)
            .min(self.max_pause)
    }
}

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

/// The slot the connection lands in: shared by every clone of a cache and by the background task (which holds it weakly).
#[derive(Default)]
pub(crate) struct Link {
    manager: OnceLock<ConnectionManager>,
}

impl Link {
    pub(crate) fn connected(manager: ConnectionManager) -> Arc<Link> {
        let link = Link::default();
        let _ = link.manager.set(manager);
        Arc::new(link)
    }

    /// The manager, once there is one (a clone: the manager is a handle).
    pub(crate) fn manager(&self) -> Option<ConnectionManager> {
        self.manager.get().cloned()
    }
}

/// One attempt, bounded: `Err` carries the reason in the adapter's vocabulary.
async fn attempt(
    client: &redis::Client,
    policy: &ConnectPolicy,
) -> Result<ConnectionManager, String> {
    let connecting = ConnectionManager::new_with_config(client.clone(), policy.manager_config());
    match tokio::time::timeout(policy.attempt_timeout + ATTEMPT_MARGIN, connecting).await {
        Ok(Ok(manager)) => Ok(manager),
        Ok(Err(error)) => Err(classify::describe(&error)),
        Err(_) => Err("the attempt did not finish within its bound".to_string()),
    }
}

/// The background loop: attempts with growing pauses until one works (`Some`) or nobody wants the result any more (`None`). The pause
/// before the first attempt is `policy.pause_after(failures_so_far)`: the caller has made `failures_so_far` attempts already. `failed`
/// is told each failure (with the number of failures so far and the pause that follows). Kept apart from the client so a test can run
/// it on paused time.
pub(crate) async fn keep_trying<T, E, Attempt>(
    policy: &ConnectPolicy,
    mut failures: u64,
    mut try_once: impl FnMut() -> Attempt,
    mut wanted: impl FnMut() -> bool,
    mut failed: impl FnMut(&E, u64, Duration),
) -> Option<T>
where
    Attempt: Future<Output = Result<T, E>>,
{
    loop {
        tokio::time::sleep(policy.pause_after(failures)).await;
        if !wanted() {
            return None;
        }
        match try_once().await {
            Ok(value) => return Some(value),
            Err(error) => {
                failures = failures.saturating_add(1);
                failed(&error, failures, policy.pause_after(failures));
            }
        }
    }
}

/// A line is written for the first failure, the second, the fourth, the eighth and so on: a Redis that is down for hours costs a dozen
/// lines, not one per attempt.
pub(crate) fn is_logged(failures: u64) -> bool {
    failures.is_power_of_two()
}

impl RedisCache {
    /// Connects to `addr` with the default policy ([`ConnectPolicy::default`]); `None` only for an address the client cannot parse.
    /// Returns within the bound of one attempt whatever Redis does (see the module doc): a cache that could not connect yet is returned
    /// NOT CONNECTED and keeps trying in the background.
    pub async fn connect(addr: &str) -> Option<RedisCache> {
        RedisCache::connect_with_policy(addr, &ConnectPolicy::default()).await
    }

    /// [`RedisCache::connect`] under a [`ConnectPolicy`].
    pub async fn connect_with_policy(addr: &str, policy: &ConnectPolicy) -> Option<RedisCache> {
        let shown = redacted(addr);
        let client = match redis::Client::open(redis_url(addr)) {
            Ok(client) => client,
            Err(error) => {
                warn!(addr = %shown, reason = %classify::describe(&error), "Redis address is not usable; telemetry relay disabled");
                return None;
            }
        };
        match attempt(&client, policy).await {
            Ok(manager) => {
                info!(addr = %shown, "connected to Redis (auto-reconnecting)");
                Some(RedisCache::new(manager))
            }
            Err(reason) => {
                warn!(%reason, addr = %shown, "Redis connect failed; the cache answers `unavailable` and keeps trying in the background");
                let link = Arc::new(Link::default());
                tokio::spawn(connect_in_background(
                    Arc::downgrade(&link),
                    client,
                    policy.clone(),
                    shown,
                ));
                Some(RedisCache::from_link(link))
            }
        }
    }
}

/// The task behind a cache that could not connect at once.
async fn connect_in_background(
    link: Weak<Link>,
    client: redis::Client,
    policy: ConnectPolicy,
    shown: String,
) {
    let connected = keep_trying(
        &policy,
        1,
        || attempt(&client, &policy),
        || link.strong_count() > 0,
        |reason, failures, pause| {
            if is_logged(failures) {
                warn!(%reason, addr = %shown, failures, retry_in_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX), "Redis connect failed; retrying in the background");
            }
        },
    )
    .await;
    if let (Some(manager), Some(link)) = (connected, link.upgrade()) {
        info!(addr = %shown, "connected to Redis (auto-reconnecting)");
        let _ = link.manager.set(manager);
    }
}
