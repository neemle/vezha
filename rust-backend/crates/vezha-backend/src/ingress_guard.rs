//! What keeps a stranger from holding the agent ingress open (VEZHA-170).
//!
//! The ingress (`MODE=ingress`, `grpc_modes::run_ingress_server`) is a publicly reachable h2c
//! listener. Before this module a stream that never said hello was waited for for ever, a stream
//! whose hello was rejected (unknown server, no identity proof, licence, policy) was held open
//! for ever, and one client could open any number of them (40 of 40 were still open after an hour
//! of stream time; only the h2 keep-alive of 15 s + 20 s removes a PEER THAT IS DEAD, a live one
//! was never removed). Each held stream costs a task and a 2048-slot channel. Three rules, here
//! and in `grpc_modes::agent_stream`:
//!
//! 1. **A hello deadline** ([`HELLO_TIMEOUT`]): a stream that has not delivered its first message
//!    within it is ended with `DEADLINE_EXCEEDED`. The wait is the only thing the deadline covers;
//!    once the hello has arrived the stream is judged by the admission, not by the clock.
//! 2. **A bounded linger after a rejection** ([`REJECT_LINGER`]): the rejected `Welcome` is sent
//!    and the stream is closed (cleanly, as an agent already handles) after at most that long, so
//!    the reason is delivered and the stream is not kept.
//! 3. **Per-peer limits**: at most [`MAX_UNAUTHENTICATED_STREAMS_PER_PEER`] streams of one peer
//!    that have not been admitted yet (the wait for the hello, the admission, the linger of a
//!    rejection), refused at once with `RESOURCE_EXHAUSTED` when over, and at most
//!    [`MAX_STREAMS_PER_PEER`] ADMITTED streams of one peer (so at most the sum of the two
//!    streams of one peer are open), refused with `RESOURCE_EXHAUSTED` instead of the `Welcome`.
//!
//! # The peer
//!
//! The peer is the client address as the existing trusted-proxy handling sees it
//! (`client_ip::ClientIpPolicy`, `TRUSTED_PROXY_COUNT`): the Nth entry from the right of
//! `X-Forwarded-For` behind N proxies, the TCP peer without one; an IPv6 client is its /64. A
//! caller that cannot be told apart from the others (the proxy's address would be shared by every
//! client: `TRUSTED_PROXY_COUNT` 0 behind a proxy, or the entry is missing) has NO per-peer limit,
//! exactly as the enrolment limit of VEZHA-230: a shared bucket would let one attacker use up the
//! allowance of every agent. The hello deadline and the linger apply to everybody. Set
//! `TRUSTED_PROXY_COUNT` on the ingress service (stack/DEPLOY.md) to make the limits effective
//! behind Traefik.
//!
//! # A legitimate agent is not blocked by its own stale stream
//!
//! The total limit is checked when the hello has been ADMITTED, not when the stream arrives, and
//! a hello for a server that is online right now (the agent reconnecting after a drop the server
//! has not noticed yet: the new stream replaces and evicts the old one, `AgentHub`) is let through
//! even when the peer is at the limit: the stream it replaces ends and gives its slot back. The
//! limit on streams that are not admitted yet has no such exception (it never needs one: an
//! agent holds a slot only for the time of its handshake).
//!
//! # Counters
//!
//! Each stream holds a [`StreamPermit`], released by its `Drop` on every way out: a hello that
//! never came, a rejection, an error between the hello and the registration, a handler dropped by
//! tonic when the client resets the call, the end of the registered stream's task (a panic too).
//! The table is process memory (one ingress process has one table), a peer's entry is removed when
//! its last stream ends, and an entry exists only for the streams that are open, so the table is
//! as large as the number of open streams.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use tonic::Code;
use tracing::warn;

use crate::client_ip::{ClientIpPolicy, IndistinctPeer};
use crate::fixed_status::fixed;

/// How long a stream may take to deliver its first message (the `AgentHello`): 10 s. A real agent
/// sends it as the first frame of the call; 10 s is far above a slow link (the agent's own
/// connect timeout is shorter) and low enough that holding a stream costs the holder a
/// reconnect every 10 s.
pub(crate) const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a stream whose hello was rejected stays open after the rejection is queued: 3 s, so
/// the `Welcome` with the reason reaches the agent (it is written as the stream is closed, the
/// linger covers a slow reader) and a client that keeps sending is not read for ever.
pub(crate) const REJECT_LINGER: Duration = Duration::from_secs(3);

/// Streams of one peer that are not admitted yet (waiting for the hello, being admitted, lingering
/// after a rejection) before more are refused: 32. A legitimate peer holds one for the time of its
/// handshake (milliseconds to a few seconds); a restart of the ingress makes every agent behind
/// one NAT reconnect at once, which 32 covers with the agents' own retry for the rest.
pub(crate) const MAX_UNAUTHENTICATED_STREAMS_PER_PEER: usize = 32;

/// Admitted streams of one peer: 512. Far above the agents behind one address of a real
/// deployment (one stream per agent), small enough that one address cannot hold the ingress. An
/// admitted stream is a real, enrolled server (a hello that names a server that does not exist or
/// fails its identity proof is a rejection, which is an unauthenticated stream for its linger).
pub(crate) const MAX_STREAMS_PER_PEER: usize = 512;

/// The environment variable of [`MAX_UNAUTHENTICATED_STREAMS_PER_PEER`] (0 = no limit).
pub(crate) const MAX_UNAUTHENTICATED_KEY: &str = "INGRESS_MAX_UNAUTHENTICATED_STREAMS_PER_PEER";
/// The environment variable of [`MAX_STREAMS_PER_PEER`] (0 = no limit).
pub(crate) const MAX_STREAMS_KEY: &str = "INGRESS_MAX_STREAMS_PER_PEER";

/// The largest limit the environment may set.
const MAX_LIMIT: u64 = 1_000_000;

// The status messages are fixed literals in the calls below and in `grpc_modes` (`[0x000C0013]` no
// hello in time, `[0x000C0014]` too many unauthenticated streams, `[0x000C0015]` too many streams):
// the source scan of `db_outage_tests` accepts nothing but a literal in a `Status` (never a peer's
// bytes or an error), so they are not constants.

/// The least time between two warn lines of one kind.
const LOG_INTERVAL: Duration = Duration::from_secs(1);
/// The least time between two warnings that the callers cannot be told apart.
const INDISTINCT_WARN_INTERVAL: Duration = Duration::from_secs(600);

/// The numbers of the ingress protection. `0` in a count is "no limit".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IngressLimits {
    /// See [`HELLO_TIMEOUT`].
    pub(crate) hello_timeout: Duration,
    /// See [`REJECT_LINGER`].
    pub(crate) reject_linger: Duration,
    /// See [`MAX_UNAUTHENTICATED_STREAMS_PER_PEER`].
    pub(crate) max_unauthenticated: usize,
    /// See [`MAX_STREAMS_PER_PEER`].
    pub(crate) max_streams: usize,
}

impl Default for IngressLimits {
    fn default() -> Self {
        Self {
            hello_timeout: HELLO_TIMEOUT,
            reject_linger: REJECT_LINGER,
            max_unauthenticated: MAX_UNAUTHENTICATED_STREAMS_PER_PEER,
            max_streams: MAX_STREAMS_PER_PEER,
        }
    }
}

impl IngressLimits {
    /// The limits from the environment (`lookup` is `env_lookup` in production): the two counts
    /// may be changed (a deployment with more agents behind one address than the defaults allow),
    /// the two times are the constants. Unset or blank is the default; anything that is not a
    /// whole number from 0 to a million stops the start: a typo that silently became the default
    /// would change how strict the ingress is without anyone noticing.
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let read = |key: &str| -> Result<Option<usize>, String> {
            let Some(raw) = lookup(key).filter(|raw| !raw.trim().is_empty()) else {
                return Ok(None);
            };
            match raw.trim().parse::<u64>() {
                Ok(value) if value <= MAX_LIMIT => Ok(Some(value as usize)),
                _ => Err(format!(
                    "{key} must be a whole number from 0 to {MAX_LIMIT} (0 = no limit), got {raw:?}"
                )),
            }
        };
        let mut limits = Self::default();
        if let Some(value) = read(MAX_UNAUTHENTICATED_KEY)? {
            limits.max_unauthenticated = value;
        }
        if let Some(value) = read(MAX_STREAMS_KEY)? {
            limits.max_streams = value;
        }
        Ok(limits)
    }
}

/// Why a stream was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The peer holds [`IngressLimits::max_unauthenticated`] streams that are not admitted yet.
    TooManyUnauthenticated,
    /// The peer holds [`IngressLimits::max_streams`] streams.
    TooManyStreams,
}

impl Refusal {
    /// The status the refused stream is answered with: `RESOURCE_EXHAUSTED`, a fixed message.
    pub(crate) fn status(self) -> tonic::Status {
        match self {
            Refusal::TooManyUnauthenticated => fixed(
                Code::ResourceExhausted,
                "[0x000C0014] too many unauthenticated streams from this client",
            ),
            Refusal::TooManyStreams => fixed(
                Code::ResourceExhausted,
                "[0x000C0015] too many streams from this client",
            ),
        }
    }
}

/// What this process has done with streams. Process-lifetime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IngressStats {
    /// Streams open now (held by a [`StreamPermit`]), keyed peer or not.
    pub(crate) open_streams: u64,
    /// Of them, the ones not admitted yet.
    pub(crate) unauthenticated_streams: u64,
    /// Streams ended because no hello came in time.
    pub(crate) hello_timeouts: u64,
    /// Streams refused over the limit of unauthenticated streams of their peer.
    pub(crate) refused_unauthenticated: u64,
    /// Streams refused over the limit of streams of their peer.
    pub(crate) refused_streams: u64,
    /// Rejected streams that were closed by the linger bound (not by their client first).
    pub(crate) rejects_closed_by_linger: u64,
}

impl std::fmt::Display for IngressStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "open_streams={} unauthenticated_streams={} hello_timeouts={} \
             refused_unauthenticated={} refused_streams={} rejects_closed_by_linger={}",
            self.open_streams,
            self.unauthenticated_streams,
            self.hello_timeouts,
            self.refused_unauthenticated,
            self.refused_streams,
            self.rejects_closed_by_linger
        )
    }
}

#[derive(Default)]
struct PeerStreams {
    /// Streams of this peer, admitted or not (a peer has an entry only while this is not 0).
    total: usize,
    /// Of them, the ones not admitted yet.
    unauthenticated: usize,
}

/// A "is a line due now" gate: one line per interval per kind, with the number held back.
struct LineGate {
    interval: Duration,
    last: Mutex<Option<Instant>>,
    held_back: AtomicU64,
}

impl LineGate {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: Mutex::new(None),
            held_back: AtomicU64::new(0),
        }
    }

    /// `Some(lines held back since the last one)` when a line may be written now.
    fn due(&self, now: Instant) -> Option<u64> {
        let mut last = match self.last.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match *last {
            Some(at) if now.saturating_duration_since(at) < self.interval => {
                self.held_back.fetch_add(1, Ordering::Relaxed);
                None
            }
            _ => {
                *last = Some(now);
                Some(self.held_back.swap(0, Ordering::Relaxed))
            }
        }
    }
}

/// The protection of one running ingress: its numbers, the table of open streams per peer and
/// the client-address decision.
pub(crate) struct IngressGuard {
    limits: IngressLimits,
    client_ip: ClientIpPolicy,
    peers: Mutex<HashMap<String, PeerStreams>>,
    open_streams: AtomicU64,
    unauthenticated_streams: AtomicU64,
    hello_timeouts: AtomicU64,
    refused_unauthenticated: AtomicU64,
    refused_streams: AtomicU64,
    rejects_closed_by_linger: AtomicU64,
    timeout_log: LineGate,
    refusal_log: LineGate,
    indistinct_log: LineGate,
}

impl IngressGuard {
    pub(crate) fn new(limits: IngressLimits, trusted_proxy_count: usize) -> Self {
        Self {
            limits,
            client_ip: ClientIpPolicy::new(trusted_proxy_count),
            peers: Mutex::new(HashMap::new()),
            open_streams: AtomicU64::new(0),
            unauthenticated_streams: AtomicU64::new(0),
            hello_timeouts: AtomicU64::new(0),
            refused_unauthenticated: AtomicU64::new(0),
            refused_streams: AtomicU64::new(0),
            rejects_closed_by_linger: AtomicU64::new(0),
            timeout_log: LineGate::new(LOG_INTERVAL),
            refusal_log: LineGate::new(LOG_INTERVAL),
            indistinct_log: LineGate::new(INDISTINCT_WARN_INTERVAL),
        }
    }

    pub(crate) fn limits(&self) -> IngressLimits {
        self.limits
    }

    fn table(&self) -> MutexGuard<'_, HashMap<String, PeerStreams>> {
        match self.peers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// The per-peer key of a call: the TCP peer and the metadata it sent decide, through
    /// `TRUSTED_PROXY_COUNT` (see the module comment); `None` when the callers cannot be told
    /// apart and no per-peer limit applies (said, rate limited, when that is likely a missing
    /// setting).
    pub(crate) fn peer_key(
        &self,
        metadata: &tonic::metadata::MetadataMap,
        remote: Option<SocketAddr>,
    ) -> Option<String> {
        let headers: HeaderMap = metadata.clone().into_headers();
        match self
            .client_ip
            .limit_key(&headers, remote.map(|addr| addr.ip()))
        {
            Ok(key) => Some(key),
            Err(IndistinctPeer::NoAddress) => None,
            Err(reason) => {
                if let Some(held_back) = self.indistinct_log.due(Instant::now()) {
                    warn!(
                        held_back,
                        reason = reason.as_str(),
                        "ingress callers cannot be told apart (TRUSTED_PROXY_COUNT is 0 behind a \
                         proxy, or the client entry of X-Forwarded-For is missing): the per-peer \
                         stream limits are NOT applied to such calls, only the hello deadline \
                         protects the ingress. Set TRUSTED_PROXY_COUNT on the ingress service to the \
                         number of proxy hops (stack/DEPLOY.md). Logged at most once every 10 minutes"
                    );
                }
                None
            }
        }
    }

    /// Takes a slot for a new stream of `key` (the peer, `None` = no per-peer limit). The permit
    /// is the stream's life: it is released by its `Drop`. Refused when the peer already holds
    /// [`IngressLimits::max_unauthenticated`] streams that are not admitted yet.
    pub(crate) fn admit(self: &Arc<Self>, key: Option<String>) -> Result<StreamPermit, Refusal> {
        if let Some(key) = &key {
            let mut table = self.table();
            let unauthenticated = table.get(key).map_or(0, |peer| peer.unauthenticated);
            if self.limits.max_unauthenticated > 0
                && unauthenticated >= self.limits.max_unauthenticated
            {
                drop(table);
                self.refused_unauthenticated.fetch_add(1, Ordering::Relaxed);
                self.log_refusal(key, Refusal::TooManyUnauthenticated);
                return Err(Refusal::TooManyUnauthenticated);
            }
            let peer = table.entry(key.clone()).or_default();
            peer.total += 1;
            peer.unauthenticated += 1;
        }
        self.open_streams.fetch_add(1, Ordering::AcqRel);
        self.unauthenticated_streams.fetch_add(1, Ordering::AcqRel);
        Ok(StreamPermit {
            guard: self.clone(),
            key,
            authenticated: false,
        })
    }

    /// Counts a stream that got no hello in time and says so (rate limited; the peer is the
    /// validated address text, never bytes of the call).
    pub(crate) fn note_hello_timeout(&self, key: Option<&str>) {
        self.hello_timeouts.fetch_add(1, Ordering::Relaxed);
        if let Some(held_back) = self.timeout_log.due(Instant::now()) {
            warn!(
                held_back,
                peer = key.unwrap_or("unresolved"),
                stats = %self.stats(),
                "agent stream closed: no hello within the deadline"
            );
        }
    }

    /// Counts a rejected stream that the linger bound closed.
    pub(crate) fn note_reject_closed_by_linger(&self) {
        self.rejects_closed_by_linger
            .fetch_add(1, Ordering::Relaxed);
    }

    fn log_refusal(&self, key: &str, refusal: Refusal) {
        if let Some(held_back) = self.refusal_log.due(Instant::now()) {
            warn!(
                held_back,
                peer = key,
                ?refusal,
                stats = %self.stats(),
                "agent stream refused: per-peer stream limit"
            );
        }
    }

    /// What this process has done with streams (tests, and anything that exports counters).
    pub(crate) fn stats(&self) -> IngressStats {
        IngressStats {
            open_streams: self.open_streams.load(Ordering::Acquire),
            unauthenticated_streams: self.unauthenticated_streams.load(Ordering::Acquire),
            hello_timeouts: self.hello_timeouts.load(Ordering::Relaxed),
            refused_unauthenticated: self.refused_unauthenticated.load(Ordering::Relaxed),
            refused_streams: self.refused_streams.load(Ordering::Relaxed),
            rejects_closed_by_linger: self.rejects_closed_by_linger.load(Ordering::Relaxed),
        }
    }

    /// How many peers have a stream open (tests): the table never keeps an entry of a peer
    /// whose streams have all ended.
    #[cfg(test)]
    pub(crate) fn tracked_peers(&self) -> usize {
        self.table().len()
    }

    /// The streams of one peer: `(open, of them not admitted yet)` (tests).
    #[cfg(test)]
    pub(crate) fn peer_streams(&self, key: &str) -> (usize, usize) {
        self.table()
            .get(key)
            .map_or((0, 0), |peer| (peer.total, peer.unauthenticated))
    }
}

/// One open stream's slot. Dropping it gives the slot back, whatever way the stream ends.
#[must_use = "a permit that is dropped at once releases the slot at once"]
pub(crate) struct StreamPermit {
    guard: Arc<IngressGuard>,
    key: Option<String>,
    authenticated: bool,
}

impl StreamPermit {
    /// The stream's hello was admitted: it no longer counts as unauthenticated, and its slot
    /// counts against the limit of streams of the peer. `replaces_live` is true when the hello is
    /// for a server that is online right now: the new stream replaces (evicts) that one, so it
    /// is let through whatever the count (see the module comment).
    pub(crate) fn authenticate(&mut self, replaces_live: bool) -> Result<(), Refusal> {
        if self.authenticated {
            return Ok(());
        }
        if let Some(key) = &self.key {
            let mut table = self.guard.table();
            let max = self.guard.limits.max_streams;
            // the streams of this peer that are admitted already (this one is not counted yet:
            // it is among the unauthenticated ones)
            let over = table
                .get(key)
                .is_some_and(|peer| max > 0 && peer.total - peer.unauthenticated >= max);
            if over && !replaces_live {
                drop(table);
                self.guard.refused_streams.fetch_add(1, Ordering::Relaxed);
                self.guard.log_refusal(key, Refusal::TooManyStreams);
                return Err(Refusal::TooManyStreams);
            }
            if let Some(peer) = table.get_mut(key) {
                peer.unauthenticated = peer.unauthenticated.saturating_sub(1);
            }
        }
        self.authenticated = true;
        self.guard
            .unauthenticated_streams
            .fetch_sub(1, Ordering::AcqRel);
        Ok(())
    }

    /// Is this stream admitted?
    #[cfg(test)]
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        if let Some(key) = &self.key {
            let mut table = self.guard.table();
            if let Some(peer) = table.get_mut(key) {
                peer.total = peer.total.saturating_sub(1);
                if !self.authenticated {
                    peer.unauthenticated = peer.unauthenticated.saturating_sub(1);
                }
                if peer.total == 0 {
                    table.remove(key);
                }
            }
        }
        if !self.authenticated {
            self.guard
                .unauthenticated_streams
                .fetch_sub(1, Ordering::AcqRel);
        }
        self.guard.open_streams.fetch_sub(1, Ordering::AcqRel);
    }
}
