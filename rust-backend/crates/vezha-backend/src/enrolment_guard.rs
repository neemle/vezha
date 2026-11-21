//! What keeps a stranger from locking the enrolment codes out (VEZHA-230).
//!
//! VEZHA-165 limits the guesses per stored join / reconnect code to five and then locks it until
//! a new code is minted. The lock belongs to the CODE, and the only thing needed to reach a code
//! is the id of its cluster or server, which many people know: anyone who knows an id could lock
//! the outstanding code with five wrong guesses and, repeating that, keep every fresh mint locked
//! (a denial of enrolment, no takeover). Two rules, both here and in `grpc_modes`, take the
//! denial away without giving the guessing back:
//!
//! 1. **A lock expires by itself.** The code keeps when its last counted guess was made
//!    (`last_attempt_at`); once `ENROLMENT_LOCK_COOLDOWN_SECONDS` have passed since the guess that
//!    used it up, the counter starts again. While it lasts the right code is refused exactly like
//!    a wrong one (nothing tells a caller that a lock exists). Refused attempts do not renew it:
//!    hammering a locked code does not keep it locked longer.
//! 2. **A peer that keeps failing is stopped before it touches any code.** The failed guesses of
//!    each client address (an IPv6 client counts as its /64, see `client_ip::throttle_key`) are
//!    counted in memory; past `ENROLMENT_PEER_FAILURE_LIMIT` in a window of
//!    `ENROLMENT_PEER_FAILURE_WINDOW_SECONDS` the peer is refused the same way WITHOUT its guess
//!    being taken from any code: a flood from one address cannot burn the five guesses of the
//!    legitimate code, which is what made the lock a denial.
//!
//! What this does not do (the numbers and the arithmetic are in `rust-backend/TESTING.md`): it
//! does not make a 6-digit code harder to guess per mint (a code is now tried more often in its
//! ten minutes than the single lock allowed, ten times more with the defaults), and an attacker
//! with many addresses is not stopped by rule 2. Longer codes and binding the code to the agent
//! are VEZHA-179 and VEZHA-233.
//!
//! The peer table is process memory (one replica of the enrollment service has one table, the
//! same as the login throttle of VEZHA-209); it is bounded and swept.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

use crate::client_ip::ClientIpPolicy;
use crate::datetime::{self, Timestamp};

/// The environment variable of the cooldown of a locked code.
pub(crate) const LOCK_COOLDOWN_KEY: &str = "ENROLMENT_LOCK_COOLDOWN_SECONDS";
/// The environment variable of the failures one peer may make in a window (0 = no limit).
pub(crate) const PEER_FAILURE_LIMIT_KEY: &str = "ENROLMENT_PEER_FAILURE_LIMIT";
/// The environment variable of the window of the per-peer limit.
pub(crate) const PEER_FAILURE_WINDOW_KEY: &str = "ENROLMENT_PEER_FAILURE_WINDOW_SECONDS";

/// Default cooldown of a locked code: 60 s (five guesses per minute, about fifty in the ten
/// minutes a code lives, see TESTING.md). A product parameter the owner may change.
pub(crate) const DEFAULT_LOCK_COOLDOWN_SECONDS: i64 = 60;
/// Default failures per peer and window: 20 (four locks' worth of guesses of one code).
pub(crate) const DEFAULT_PEER_FAILURE_LIMIT: u32 = 20;
/// Default window of the per-peer limit: 10 minutes, the life of a code.
pub(crate) const DEFAULT_PEER_FAILURE_WINDOW_SECONDS: u64 = 600;

/// The largest cooldown and window accepted: a day. A cooldown above the life of a code (10
/// minutes) is the behaviour of VEZHA-165 (locked until the next mint).
const MAX_SECONDS: u64 = 86_400;
/// The largest per-peer limit accepted.
const MAX_PEER_FAILURE_LIMIT: u32 = 1_000_000;

/// Most peers tracked at once. A rotating-address attacker cannot grow the table past this;
/// swept entries come first, then the oldest windows.
pub(crate) const PEER_TABLE_CAP: usize = 10_000;

/// The numbers of the enrolment lock-out protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EnrolmentLimits {
    /// Seconds a code stays locked after its last allowed guess, then its counter starts again.
    pub(crate) lock_cooldown_seconds: i64,
    /// Failed guesses one peer may make per window before it is refused outright; 0 = no limit.
    pub(crate) peer_failure_limit: u32,
    /// The window of the per-peer limit, in seconds.
    pub(crate) peer_window_seconds: u64,
}

impl Default for EnrolmentLimits {
    fn default() -> Self {
        Self {
            lock_cooldown_seconds: DEFAULT_LOCK_COOLDOWN_SECONDS,
            peer_failure_limit: DEFAULT_PEER_FAILURE_LIMIT,
            peer_window_seconds: DEFAULT_PEER_FAILURE_WINDOW_SECONDS,
        }
    }
}

fn parse_number(key: &str, raw: &str, min: u64, max: u64) -> Result<u64, String> {
    match raw.trim().parse::<u64>() {
        Ok(value) if (min..=max).contains(&value) => Ok(value),
        _ => Err(format!(
            "{key} must be a whole number from {min} to {max}, got {raw:?}"
        )),
    }
}

impl EnrolmentLimits {
    /// The limits from the environment (`lookup` is `env_lookup` in production). Unset or blank
    /// is the default; anything else that is not a whole number in range is an error that stops
    /// the start: a typo that silently became the default would change how strict the lock is
    /// without anyone noticing.
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let read = |key: &str| lookup(key).filter(|raw| !raw.trim().is_empty());
        let mut limits = Self::default();
        if let Some(raw) = read(LOCK_COOLDOWN_KEY) {
            limits.lock_cooldown_seconds =
                parse_number(LOCK_COOLDOWN_KEY, &raw, 1, MAX_SECONDS)? as i64;
        }
        if let Some(raw) = read(PEER_FAILURE_LIMIT_KEY) {
            limits.peer_failure_limit = parse_number(
                PEER_FAILURE_LIMIT_KEY,
                &raw,
                0,
                u64::from(MAX_PEER_FAILURE_LIMIT),
            )? as u32;
        }
        if let Some(raw) = read(PEER_FAILURE_WINDOW_KEY) {
            limits.peer_window_seconds =
                parse_number(PEER_FAILURE_WINDOW_KEY, &raw, 1, MAX_SECONDS)?;
        }
        Ok(limits)
    }
}

/// One peer's failures in its current window.
#[derive(Clone, Copy)]
struct Bucket {
    window_started: Instant,
    failures: u32,
}

struct PeerTable {
    buckets: HashMap<String, Bucket>,
    last_sweep: Option<Instant>,
}

/// Failed guesses per peer key, in a fixed window, in memory.
pub(crate) struct PeerFailures {
    limit: u32,
    window: Duration,
    cap: usize,
    table: Mutex<PeerTable>,
}

impl PeerFailures {
    pub(crate) fn new(limit: u32, window: Duration) -> Self {
        Self::with_cap(limit, window, PEER_TABLE_CAP)
    }

    pub(crate) fn with_cap(limit: u32, window: Duration, cap: usize) -> Self {
        Self {
            limit,
            window,
            cap: cap.max(2),
            table: Mutex::new(PeerTable {
                buckets: HashMap::new(),
                last_sweep: None,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PeerTable> {
        match self.table.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn expired(&self, bucket: &Bucket, now: Instant) -> bool {
        now.saturating_duration_since(bucket.window_started) >= self.window
    }

    /// Has `key` used up its failures of the current window? Read only: asking costs nothing.
    pub(crate) fn is_throttled(&self, key: &str, now: Instant) -> bool {
        if self.limit == 0 {
            return false;
        }
        self.lock()
            .buckets
            .get(key)
            .is_some_and(|bucket| !self.expired(bucket, now) && bucket.failures >= self.limit)
    }

    /// Counts one failed guess of `key`. A window that has run out starts again with this one.
    pub(crate) fn record_failure(&self, key: &str, now: Instant) {
        if self.limit == 0 {
            return;
        }
        let mut table = self.lock();
        if let Some(bucket) = table.buckets.get_mut(key) {
            if now.saturating_duration_since(bucket.window_started) >= self.window {
                *bucket = Bucket {
                    window_started: now,
                    failures: 1,
                };
            } else {
                bucket.failures = bucket.failures.saturating_add(1);
            }
            return;
        }
        // A new peer: sweep first when it is time (once a window) or the table is full, and when
        // that does not make room drop the oldest tenth. The table never refuses a new peer for
        // being full, and never grows past the cap: a flood of addresses only costs the
        // flooder's neighbours their count (their window starts again), never a refusal.
        let sweep_due = table
            .last_sweep
            .is_none_or(|at| now.saturating_duration_since(at) >= self.window);
        if sweep_due || table.buckets.len() >= self.cap {
            let window = self.window;
            table
                .buckets
                .retain(|_, bucket| now.saturating_duration_since(bucket.window_started) < window);
            table.last_sweep = Some(now);
        }
        if table.buckets.len() >= self.cap {
            let mut oldest: Vec<(Instant, String)> = table
                .buckets
                .iter()
                .map(|(key, bucket)| (bucket.window_started, key.clone()))
                .collect();
            oldest.sort_unstable();
            for (_, key) in oldest.into_iter().take((self.cap / 10).max(1)) {
                table.buckets.remove(&key);
            }
        }
        table.buckets.insert(
            key.to_string(),
            Bucket {
                window_started: now,
                failures: 1,
            },
        );
    }

    /// How many peers are tracked (tests).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.lock().buckets.len()
    }
}

/// The protection of one running enrollment service: its numbers, the peer table and the
/// client-address decision.
pub(crate) struct EnrolmentGuard {
    limits: EnrolmentLimits,
    peers: PeerFailures,
    client_ip: ClientIpPolicy,
    /// TEST ONLY: how far the clock of this guard is ahead of the real one, in milliseconds
    /// (both the database timestamps of the attempts and the peer windows read it).
    #[cfg(test)]
    clock_ahead_ms: AtomicI64,
}

impl EnrolmentGuard {
    pub(crate) fn new(limits: EnrolmentLimits, trusted_proxy_count: usize) -> Self {
        Self {
            limits,
            peers: PeerFailures::new(
                limits.peer_failure_limit,
                Duration::from_secs(limits.peer_window_seconds),
            ),
            client_ip: ClientIpPolicy::new(trusted_proxy_count),
            #[cfg(test)]
            clock_ahead_ms: AtomicI64::new(0),
        }
    }

    pub(crate) fn limits(&self) -> EnrolmentLimits {
        self.limits
    }

    /// The instant of this request, for the database (the attempt's timestamp and the lock
    /// arithmetic) and for the peer windows: one reading, so the two agree.
    pub(crate) fn now(&self) -> (Timestamp, Instant) {
        #[cfg(test)]
        {
            let ahead = self.clock_ahead_ms.load(Ordering::SeqCst);
            (
                datetime::test_support::minus_millis(datetime::now(), -ahead),
                Instant::now() + Duration::from_millis(ahead.max(0) as u64),
            )
        }
        #[cfg(not(test))]
        {
            (datetime::now(), Instant::now())
        }
    }

    /// TEST ONLY: moves the clock of this guard forward.
    #[cfg(test)]
    pub(crate) fn advance_clock(&self, by: Duration) {
        self.clock_ahead_ms
            .fetch_add(by.as_millis() as i64, Ordering::SeqCst);
    }

    /// The per-peer key of a request (see `ClientIpPolicy::failure_limit_key`): the TCP peer and
    /// the metadata the caller sent, or `None` when the peer cannot be told apart.
    pub(crate) fn peer_key(
        &self,
        headers: &HeaderMap,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> Option<String> {
        self.client_ip
            .failure_limit_key(headers, remote.map(|addr| addr.ip()), now)
    }

    /// Has this peer used up its failures? `None` (a peer that cannot be told apart) never is.
    pub(crate) fn peer_throttled(&self, key: Option<&str>, now: Instant) -> bool {
        key.is_some_and(|key| self.peers.is_throttled(key, now))
    }

    /// Counts a failed guess against the peer, if it can be told apart.
    pub(crate) fn record_peer_failure(&self, key: Option<&str>, now: Instant) {
        if let Some(key) = key {
            self.peers.record_failure(key, now);
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked_peers(&self) -> usize {
        self.peers.tracked()
    }
}
