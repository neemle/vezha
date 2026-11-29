//! Message authentication and connection settings of the NATS side (VEZHA-210, an orchestrator
//! default pending owner veto, see TESTING.md "VEZHA-210").
//!
//! Without this module every NATS client can publish a command, a configuration push or a tunnel
//! byte for any agent (the ingress handlers trusted whatever arrived on `vezha.cmd.*`,
//! `vezha.tunnel.*` and `vezha.config.*`) and can forge the reply and the stream data the
//! business node believes (`vezha.tunnel-out.*`, the inbox of a command). The NATS server's own
//! authentication and per-subject permissions are the owner's work (`stack/`); this module is the
//! application half: every such message travels in a signed envelope.
//!
//! # Envelope
//!
//! ```text
//! "VZN1" | timestamp u64 BE (ms since the epoch) | nonce 16 random bytes | mac 32 | payload
//! mac = HMAC-SHA256(key, "vezha-nats-v1\0" | len(subject) u32 BE | subject | timestamp | nonce | payload)
//! ```
//!
//! The subject is part of the MAC, so a captured message cannot be replayed on another subject
//! (another agent, another session, the reply path instead of the command path). The 60 byte
//! overhead is the only size change.
//!
//! The REPLY subject of a command (the NATS reply header: where the ingress sends the answer) is
//! bound too, without changing the layout above: a message published WITH a reply subject is
//! MACed under a second domain tag and carries `len(reply) u32 BE | reply` after the subject:
//!
//! ```text
//! mac = HMAC-SHA256(key, "vezha-nats-v1r\0" | len(subject) | subject | len(reply) u32 BE | reply
//!                        | timestamp | nonce | payload)
//! ```
//!
//! A receiver verifies with the reply subject the message arrived with (none when there was
//! none), so a signed command re-published with another reply subject, with one added or with
//! the reply removed does not verify: an attacker cannot redirect the answer (the terminal or
//! container output of a command) to an inbox it listens on. Messages without a reply keep the
//! original MAC input byte for byte.
//!
//! # Verification ([`NatsAuth::verify_at`])
//!
//! In this order, the first failure drops the message:
//! 1. the envelope is complete and starts with the magic (else [`AuthError::Unsigned`]);
//! 2. the MAC verifies, constant time (`Mac::verify_slice`) (else [`AuthError::BadSignature`]).
//!    Nothing unauthenticated reaches the replay memory, so a flood of forged messages evicts
//!    nothing;
//! 3. the timestamp is within [`FRESHNESS_WINDOW_MS`] of the receiver's clock, either side
//!    ([`AuthError::Stale`]);
//! 4. the nonce was not seen inside the window ([`AuthError::Replayed`]).
//!
//! The replay memory is bounded ([`REPLAY_CACHE_CAPACITY`] nonces). Expired entries are purged at
//! every insert; when it is still full the oldest entry is evicted AND the timestamp of the
//! evicted entry becomes a low-water mark: a message dated at or before it is refused as stale
//! (it can no longer be told from a replay). The entries are ordered by TIMESTAMP, so expiry and
//! eviction take the smallest one: a message dated ahead of the clock cannot raise the mark to its
//! future timestamp and make honest traffic stale. So the bound never opens a replay hole; under an
//! overload the price is a refused old message, never an accepted replayed one.
//!
//! The sender's timestamp is `max(now, last timestamp of this process)`: NON-DECREASING, never
//! ahead of the wall clock. It used to be strictly increasing (`max(now, last + 1)`), which capped
//! a process at 1000 signed messages a second: above that the timestamps ran ahead of the wall
//! clock and after about a minute every receiver refused everything as stale. Uniqueness is the
//! nonce's job (16 random bytes), not the timestamp's: two messages of the same millisecond
//! verify and are remembered as two entries. The low-water mark above only refuses a message
//! dated at or before an EVICTED entry, which with equal timestamps can include a new message of
//! the same millisecond (a full memory cannot tell it from the evicted one, so it refuses: the
//! price is a refusal, never an accepted replay).
//!
//! # Unset key
//!
//! With no `NATS_MESSAGE_KEY` nothing changes on the wire for plain messages and ONE startup warn
//! says so ([`install`]). `NATS_REQUIRE_SIGNED=true` without a key fails the startup. With a key
//! the receivers FAIL CLOSED: an unsigned message is dropped (one rate-limited warn, never the
//! payload or the key).
//!
//! An UNKEYED receiver drops every message that starts with the envelope magic `VZN1`
//! ([`open_reply_with`]): a keyed peer is talking to it (a mixed deployment), and handing the 60
//! byte envelope on as the payload would write it into an agent's terminal or VNC input and fail
//! to parse as JSON anywhere else. One warn per minute, with the number held back.
//!
//! The module also holds [`NatsSettings`]: the key and the connection options (user and password,
//! token, credentials file, TLS) read through the application config, and the URL stripped of its
//! user info for the logs.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use tracing::{info, warn};

use vezha_domain::log_gate::AtomicGate;

/// First bytes of every signed message.
pub(crate) const ENVELOPE_MAGIC: &[u8; 4] = b"VZN1";
const TS_LEN: usize = 8;
const NONCE_LEN: usize = 16;
const MAC_LEN: usize = 32;
/// Bytes the envelope adds to a payload.
pub(crate) const ENVELOPE_OVERHEAD: usize = 4 + TS_LEN + NONCE_LEN + MAC_LEN;
/// How far the timestamp of a message may be from the receiver's clock, either side.
pub(crate) const FRESHNESS_WINDOW_MS: u64 = 60_000;
/// Nonces the replay memory holds at most (see the module doc for what a full memory does).
pub(crate) const REPLAY_CACHE_CAPACITY: usize = 16_384;
/// The shortest key accepted, in bytes after decoding.
pub(crate) const MIN_KEY_BYTES: usize = 32;
/// At most one rejection warn per this long (the rest is counted and reported in the next one).
const WARN_INTERVAL_MS: u64 = 60_000;
/// The most of a subject a log line shows.
const SUBJECT_LOG_MAX: usize = 80;

const MAC_DOMAIN: &[u8] = b"vezha-nats-v1\0";
const MAC_DOMAIN_REPLY: &[u8] = b"vezha-nats-v1r\0";

type HmacSha256 = Hmac<Sha256>;

/// Why a message was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthError {
    /// No envelope (or a truncated one).
    Unsigned,
    /// The MAC does not verify: wrong key, altered payload, altered subject.
    BadSignature,
    /// Dated outside the freshness window (or at/before the low-water mark of the replay memory).
    Stale,
    /// A nonce already seen inside the window.
    Replayed,
}

impl AuthError {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            AuthError::Unsigned => "unsigned",
            AuthError::BadSignature => "bad signature",
            AuthError::Stale => "stale",
            AuthError::Replayed => "replayed",
        }
    }
}

struct ReplayCache {
    seen: HashSet<[u8; NONCE_LEN]>,
    /// The remembered messages ordered by TIMESTAMP (then by arrival): expiry and eviction take
    /// the smallest timestamp. Ordered by arrival instead, a message dated ahead of the clock sat
    /// at the front, blocked the purge of everything behind it and, evicted from a full memory,
    /// raised the low-water mark to its FUTURE timestamp: every honest message was then refused
    /// as stale (BERSERK QA).
    order: BTreeMap<(u64, u64), [u8; NONCE_LEN]>,
    arrivals: u64,
    low_water: u64,
    capacity: usize,
}

impl ReplayCache {
    fn new(capacity: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: BTreeMap::new(),
            arrivals: 0,
            low_water: 0,
            capacity: capacity.max(1),
        }
    }

    /// Remembers a message that VERIFIED and is inside the window, or says why not.
    fn admit(&mut self, ts: u64, nonce: [u8; NONCE_LEN], now: u64) -> Result<(), AuthError> {
        // an entry older than the window cannot be accepted any more: forget it
        while let Some(entry) = self.order.first_entry() {
            if entry.key().0.saturating_add(FRESHNESS_WINDOW_MS) < now {
                self.seen.remove(&entry.remove());
            } else {
                break;
            }
        }
        if ts <= self.low_water {
            return Err(AuthError::Stale);
        }
        if self.seen.contains(&nonce) {
            return Err(AuthError::Replayed);
        }
        if self.order.len() >= self.capacity {
            if let Some(((evicted_ts, _), evicted_nonce)) = self.order.pop_first() {
                self.seen.remove(&evicted_nonce);
                self.low_water = self.low_water.max(evicted_ts);
            }
            // the new message may itself be at or before the mark just raised
            if ts <= self.low_water {
                return Err(AuthError::Stale);
            }
        }
        self.seen.insert(nonce);
        self.arrivals += 1;
        self.order.insert((ts, self.arrivals), nonce);
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.order.len()
    }
}

/// The signing key, the replay memory and the rejection counters of one process.
pub(crate) struct NatsAuth {
    key: Vec<u8>,
    replay: Mutex<ReplayCache>,
    last_ts: AtomicU64,
    rejected: AtomicU64,
    warn_gate: AtomicGate,
}

impl std::fmt::Debug for NatsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsAuth")
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl NatsAuth {
    pub(crate) fn new(key: Vec<u8>) -> Self {
        Self::with_capacity(key, REPLAY_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(key: Vec<u8>, capacity: usize) -> Self {
        Self {
            key,
            replay: Mutex::new(ReplayCache::new(capacity)),
            last_ts: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            warn_gate: AtomicGate::new(),
        }
    }

    fn mac(
        &self,
        subject: &str,
        reply: Option<&str>,
        ts: u64,
        nonce: &[u8; NONCE_LEN],
        payload: &[u8],
    ) -> HmacSha256 {
        // HMAC takes a key of any length
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length");
        // a second domain tag for a message with a reply subject: the two MAC inputs can never
        // be confused, and a message without a reply keeps its original input
        mac.update(if reply.is_some() {
            MAC_DOMAIN_REPLY
        } else {
            MAC_DOMAIN
        });
        mac.update(&(subject.len() as u32).to_be_bytes());
        mac.update(subject.as_bytes());
        if let Some(reply) = reply {
            mac.update(&(reply.len() as u32).to_be_bytes());
            mac.update(reply.as_bytes());
        }
        mac.update(&ts.to_be_bytes());
        mac.update(nonce);
        mac.update(payload);
        mac
    }

    /// Wraps `payload` for `subject`.
    #[cfg(test)]
    pub(crate) fn sign(&self, subject: &str, payload: &[u8]) -> Vec<u8> {
        self.sign_reply(subject, None, payload)
    }

    /// Wraps `payload` for `subject` published with the reply subject `reply` (bound by the MAC).
    pub(crate) fn sign_reply(&self, subject: &str, reply: Option<&str>, payload: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        self.sign_at_reply(subject, reply, payload, self.next_ts(now_ms()), nonce)
    }

    /// The timestamp of the next message: the wall clock, never below an earlier timestamp of
    /// this process (non-decreasing). NOT forced to increase: the nonce makes a message unique,
    /// and a forced increase ran the timestamps ahead of the clock above 1000 messages a second.
    pub(crate) fn next_ts(&self, now: u64) -> u64 {
        self.last_ts.fetch_max(now, Ordering::Relaxed).max(now)
    }

    #[cfg(test)]
    pub(crate) fn sign_at(
        &self,
        subject: &str,
        payload: &[u8],
        ts: u64,
        nonce: [u8; NONCE_LEN],
    ) -> Vec<u8> {
        self.sign_at_reply(subject, None, payload, ts, nonce)
    }

    pub(crate) fn sign_at_reply(
        &self,
        subject: &str,
        reply: Option<&str>,
        payload: &[u8],
        ts: u64,
        nonce: [u8; NONCE_LEN],
    ) -> Vec<u8> {
        let tag = self
            .mac(subject, reply, ts, &nonce, payload)
            .finalize()
            .into_bytes();
        let mut out = Vec::with_capacity(ENVELOPE_OVERHEAD + payload.len());
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(payload);
        out
    }

    /// Verifies `bytes` received on `subject`; the payload it carries, or why it is dropped.
    #[cfg(test)]
    pub(crate) fn verify<'a>(&self, subject: &str, bytes: &'a [u8]) -> Result<&'a [u8], AuthError> {
        self.verify_reply(subject, None, bytes)
    }

    /// [`Self::verify`] for a message that arrived with the reply subject `reply` (none: without).
    pub(crate) fn verify_reply<'a>(
        &self,
        subject: &str,
        reply: Option<&str>,
        bytes: &'a [u8],
    ) -> Result<&'a [u8], AuthError> {
        self.verify_at_reply(subject, reply, bytes, now_ms())
    }

    #[cfg(test)]
    pub(crate) fn verify_at<'a>(
        &self,
        subject: &str,
        bytes: &'a [u8],
        now: u64,
    ) -> Result<&'a [u8], AuthError> {
        self.verify_at_reply(subject, None, bytes, now)
    }

    pub(crate) fn verify_at_reply<'a>(
        &self,
        subject: &str,
        reply: Option<&str>,
        bytes: &'a [u8],
        now: u64,
    ) -> Result<&'a [u8], AuthError> {
        if bytes.len() < ENVELOPE_OVERHEAD || &bytes[..4] != ENVELOPE_MAGIC {
            return Err(AuthError::Unsigned);
        }
        let ts = u64::from_be_bytes(bytes[4..4 + TS_LEN].try_into().expect("8 bytes"));
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[4 + TS_LEN..4 + TS_LEN + NONCE_LEN]);
        let tag = &bytes[4 + TS_LEN + NONCE_LEN..ENVELOPE_OVERHEAD];
        let payload = &bytes[ENVELOPE_OVERHEAD..];
        // constant time (subtle under the hood)
        self.mac(subject, reply, ts, &nonce, payload)
            .verify_slice(tag)
            .map_err(|_| AuthError::BadSignature)?;
        if ts.abs_diff(now) > FRESHNESS_WINDOW_MS {
            return Err(AuthError::Stale);
        }
        self.replay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(ts, nonce, now)?;
        Ok(payload)
    }

    /// Total messages [`open_with`] dropped.
    #[cfg(test)]
    pub(crate) fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Messages dropped without a warn since the last warn.
    #[cfg(test)]
    pub(crate) fn warn_suppressed(&self) -> u64 {
        self.warn_gate.held_back()
    }

    /// [`NatsAuth::warn_if_due`] for a test (a deterministic interleaving of two droppers).
    #[cfg(test)]
    pub(crate) fn warn_if_due_for_test(&self, last: u64, now: u64, subject: &str, why: AuthError) {
        self.warn_if_due(last, now, subject, why);
    }

    /// Time of the last warn, ms since the epoch (0: none yet).
    #[cfg(test)]
    pub(crate) fn warn_last_ms(&self) -> u64 {
        self.warn_gate.last_ms()
    }

    #[cfg(test)]
    pub(crate) fn replay_len(&self) -> usize {
        self.replay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// ONE bounded warn: at most one per [`WARN_INTERVAL_MS`], with the number dropped since the
    /// last. Never the payload, never the key; the subject is cut.
    fn note_rejection(&self, subject: &str, why: AuthError) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        self.warn_if_due(self.warn_gate.last_ms(), now, subject, why);
    }

    /// The warn decision, given the time of the last warn as the caller READ it (`last`) and the
    /// time now. A caller whose `last` was replaced by a concurrent warn before it could claim the
    /// slot loses the claim and only counts (the lost `compare_exchange`); split out so a test can
    /// hand it the stale value a racing thread would have held.
    fn warn_if_due(&self, last: u64, now: u64, subject: &str, why: AuthError) {
        let Some(suppressed) = self.warn_gate.admit_from(last, now, WARN_INTERVAL_MS) else {
            return;
        };
        let subject: String = subject.chars().take(SUBJECT_LOG_MAX).collect();
        warn!(
            reason = why.as_str(),
            subject = ?subject,
            suppressed_since_last = suppressed,
            "dropped a NATS message that failed authentication (at most one such warn a minute)"
        );
    }
}

static GLOBAL: OnceLock<Option<Arc<NatsAuth>>> = OnceLock::new();

/// Sets the process-wide authentication from the settings, once (the first call wins; production
/// calls it at startup, tests never do and pass a [`NatsAuth`] to the `_with` functions). Fails
/// when `NATS_REQUIRE_SIGNED` is on and there is no key.
pub(crate) fn install(settings: &NatsSettings) -> Result<(), String> {
    if settings.require_signed && settings.message_key.is_none() {
        return Err(MISSING_KEY_MESSAGE.to_string());
    }
    let auth = settings
        .message_key
        .as_ref()
        .map(|key| Arc::new(NatsAuth::new(key.clone())));
    let keyed = auth.is_some();
    if GLOBAL.set(auth).is_ok() {
        if keyed {
            info!("NATS messages are signed and verified (NATS_MESSAGE_KEY is set)");
        } else {
            warn!(
                "NATS messages are NOT authenticated: NATS_MESSAGE_KEY is not set, so any NATS \
                 client can command any agent; set it (32+ bytes, base64 or hex) on every \
                 backend and set NATS_REQUIRE_SIGNED=true to refuse to start without it"
            );
        }
    }
    Ok(())
}

const MISSING_KEY_MESSAGE: &str = "NATS_REQUIRE_SIGNED is on but NATS_MESSAGE_KEY is not set: \
     refusing to start without message authentication";

/// The process-wide authentication, `None` while unset (unchanged behaviour).
pub(crate) fn global() -> Option<&'static NatsAuth> {
    GLOBAL.get().and_then(|auth| auth.as_deref())
}

/// What goes on the wire for `payload` on `subject`: the envelope when signing is on.
pub(crate) fn seal_with(auth: Option<&NatsAuth>, subject: &str, payload: Vec<u8>) -> Bytes {
    seal_reply_with(auth, subject, None, payload)
}

/// [`seal_with`] for a message published with the reply subject `reply` (bound by the MAC).
pub(crate) fn seal_reply_with(
    auth: Option<&NatsAuth>,
    subject: &str,
    reply: Option<&str>,
    payload: Vec<u8>,
) -> Bytes {
    match auth {
        Some(auth) => auth.sign_reply(subject, reply, &payload).into(),
        None => payload.into(),
    }
}

/// The payload of a message received on `subject`, or `None` (dropped, one bounded warn) when
/// signing is on and the message does not verify. With signing off: the bytes as they are, except
/// that a message starting with the envelope magic is dropped (see [`open_reply_with`]).
pub(crate) fn open_with<'a>(
    auth: Option<&NatsAuth>,
    subject: &str,
    bytes: &'a [u8],
) -> Option<&'a [u8]> {
    open_reply_with(auth, subject, None, bytes)
}

/// Warn gate of the unkeyed receiver (a keyed peer's envelope arrived).
static UNKEYED_GATE: AtomicGate = AtomicGate::new();

/// [`open_with`] for a message that arrived with the reply subject `reply`.
///
/// With signing OFF the bytes are the payload, EXCEPT a message that starts with the envelope
/// magic `VZN1`: that is a signed message of a keyed peer (a mixed deployment), and delivering its
/// 60 byte envelope as the payload would put it into the input of an agent's terminal or VNC
/// session (and a JSON command would fail to parse and vanish silently). It is dropped with one
/// bounded warn. A plain payload that really starts with those four bytes is dropped too: the
/// payloads of the signed subjects are JSON or terminal data, and failing closed is the point.
pub(crate) fn open_reply_with<'a>(
    auth: Option<&NatsAuth>,
    subject: &str,
    reply: Option<&str>,
    bytes: &'a [u8],
) -> Option<&'a [u8]> {
    let Some(auth) = auth else {
        if bytes.starts_with(ENVELOPE_MAGIC) {
            warn_unkeyed_if_due(&UNKEYED_GATE, now_ms(), subject);
            return None;
        }
        return Some(bytes);
    };
    match auth.verify_reply(subject, reply, bytes) {
        Ok(payload) => Some(payload),
        Err(why) => {
            auth.note_rejection(subject, why);
            None
        }
    }
}

/// [`open_with`] on the process-wide authentication.
pub(crate) fn open<'a>(subject: &str, bytes: &'a [u8]) -> Option<&'a [u8]> {
    open_with(global(), subject, bytes)
}

/// The one bounded warn of an unkeyed receiver that was sent a signed message.
fn warn_unkeyed_if_due(gate: &AtomicGate, now: u64, subject: &str) {
    let Some(suppressed) = gate.admit(now, WARN_INTERVAL_MS) else {
        return;
    };
    let subject: String = subject.chars().take(SUBJECT_LOG_MAX).collect();
    warn!(
        subject = ?subject,
        suppressed_since_last = suppressed,
        "dropped a signed NATS message: this node has no NATS_MESSAGE_KEY but a peer signs its \
         messages (set the same key on every backend; at most one such warn a minute)"
    );
}

/// `nats.publish` of a payload, signed when signing is on.
pub(crate) async fn publish(
    nats: &async_nats::Client,
    subject: String,
    payload: Vec<u8>,
) -> Result<(), async_nats::client::PublishError> {
    let body = seal_with(global(), &subject, payload);
    nats.publish(subject, body).await
}

/// `nats.publish_with_reply` of a payload, signed when signing is on.
pub(crate) async fn publish_with_reply(
    nats: &async_nats::Client,
    subject: String,
    reply: String,
    payload: Vec<u8>,
) -> Result<(), async_nats::client::PublishError> {
    let body = seal_reply_with(global(), &subject, Some(&reply), payload);
    nats.publish_with_reply(subject, reply, body).await
}

// ---------------------------------------------------------------------------------------------
// the sealer of the NATS adapter
// ---------------------------------------------------------------------------------------------

/// VEZHA-36 O1a: this module's envelope code handed to `vezha-adapter-nats` through the `Sealer` trait of the application crate.
///
/// The adapter decides WHICH subjects are sealed (the subject registry, `vezha_application::Subjects::seal_of`) and calls the
/// sealer for those; the bytes are made by the functions above (`seal_reply_with`, `open_reply_with`), the same ones every call
/// site uses today, so the wire is byte-identical by construction (`nats_wire_golden_tests` pins the bytes and the
/// round trip through this type). Nothing in the production build constructs it yet: O1b wires the adapter, and the compiler
/// says so (the expectation below becomes unfulfilled) in the slice that does.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "VEZHA-36 O1a: no call site yet; O1b wires the adapter, which takes this sealer"
    )
)]
pub(crate) mod adapter_sealer {
    use std::sync::Arc;

    use bytes::Bytes;
    use vezha_application::{Sealer, Subject};

    use super::{NatsAuth, global, open_reply_with, seal_reply_with};

    /// Where the sealer reads the authentication from.
    enum Source {
        /// The process-wide one installed at startup (`nats_auth::install`), read at every call: unset means unkeyed.
        Process,
        /// An authentication of its own (a test, or a second keyed bus).
        Own(Option<Arc<NatsAuth>>),
    }

    /// `Sealer` over this module: keyed, it seals into the `VZN1` envelope and opens with the replay memory; unkeyed, it seals
    /// nothing and drops what starts with the envelope magic (`open_reply_with`).
    pub(crate) struct AuthSealer {
        source: Source,
    }

    impl AuthSealer {
        /// The sealer of the process: what `global()` says at each call.
        pub(crate) fn process_wide() -> Self {
            Self {
                source: Source::Process,
            }
        }

        /// A sealer over its own authentication (`None`: unkeyed).
        pub(crate) fn with_auth(auth: Option<Arc<NatsAuth>>) -> Self {
            Self {
                source: Source::Own(auth),
            }
        }

        fn auth(&self) -> Option<&NatsAuth> {
            match &self.source {
                Source::Process => global(),
                Source::Own(auth) => auth.as_deref(),
            }
        }
    }

    impl Sealer for AuthSealer {
        fn seal(&self, subject: &Subject, reply: Option<&Subject>, payload: Bytes) -> Bytes {
            seal_reply_with(
                self.auth(),
                subject.as_str(),
                reply.map(Subject::as_str),
                payload.to_vec(),
            )
        }

        fn open(&self, subject: &Subject, reply: Option<&Subject>, wire: Bytes) -> Option<Bytes> {
            let payload = open_reply_with(
                self.auth(),
                subject.as_str(),
                reply.map(Subject::as_str),
                &wire,
            )?;
            // the opened payload is a slice of the received bytes: no copy
            Some(wire.slice_ref(payload))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------------------------------

/// How the backend authenticates itself to the NATS server.
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) enum NatsCredentials {
    #[default]
    None,
    UserPassword {
        user: String,
        password: String,
    },
    Token(String),
    CredsFile(PathBuf),
}

impl std::fmt::Debug for NatsCredentials {
    /// The form only, never a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NatsCredentials::None => "NatsCredentials::None",
            NatsCredentials::UserPassword { .. } => "NatsCredentials::UserPassword(<redacted>)",
            NatsCredentials::Token(_) => "NatsCredentials::Token(<redacted>)",
            NatsCredentials::CredsFile(_) => "NatsCredentials::CredsFile(<path>)",
        })
    }
}

/// The NATS part of the configuration. Its `Debug` never shows a secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) struct NatsSettings {
    pub(crate) url: Option<String>,
    /// `NATS_MESSAGE_KEY`, decoded.
    pub(crate) message_key: Option<Vec<u8>>,
    /// `NATS_REQUIRE_SIGNED`.
    pub(crate) require_signed: bool,
    pub(crate) credentials: NatsCredentials,
    /// `NATS_TLS_CA_FILE`: an extra root certificate (PEM).
    pub(crate) tls_ca_file: Option<PathBuf>,
    /// `NATS_TLS_REQUIRED` (a `tls://` URL requires TLS as well, see [`Self::tls_required`]).
    pub(crate) tls_required_flag: bool,
}

impl std::fmt::Debug for NatsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsSettings")
            .field("url", &self.url.as_deref().map(strip_userinfo))
            .field("message_key", &self.message_key.as_ref().map(|_| "<set>"))
            .field("require_signed", &self.require_signed)
            .field(
                "credentials",
                &match self.credentials {
                    NatsCredentials::None => "none",
                    NatsCredentials::UserPassword { .. } => "user/password",
                    NatsCredentials::Token(_) => "token",
                    NatsCredentials::CredsFile(_) => "creds file",
                },
            )
            .field("tls_ca_file", &self.tls_ca_file)
            .field("tls_required", &self.tls_required())
            .finish()
    }
}

fn truthy(name: &str, raw: Option<String>) -> Result<bool, String> {
    match raw.as_deref().map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(false),
        Some(v) if matches!(v.as_str(), "" | "0" | "false" | "no" | "off") => Ok(false),
        Some(v) if matches!(v.as_str(), "1" | "true" | "yes" | "on") => Ok(true),
        // a typo must not silently turn a security switch off
        Some(_) => Err(format!("{name} must be true or false")),
    }
}

fn present(lookup: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    lookup(name).filter(|v| !v.trim().is_empty())
}

/// Decodes a key given as hex (preferred when the text is all hex digits) or base64 (standard or
/// URL-safe alphabet, padded or not). The error never contains the value.
pub(crate) fn decode_key(raw: &str) -> Result<Vec<u8>, String> {
    let raw = raw.trim();
    let bytes = if raw.len().is_multiple_of(2) && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(raw).map_err(|_| "NATS_MESSAGE_KEY is not valid hex".to_string())?
    } else {
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(raw).ok())
            .ok_or_else(|| "NATS_MESSAGE_KEY is neither valid hex nor valid base64".to_string())?
    };
    if bytes.len() < MIN_KEY_BYTES {
        return Err(format!(
            "NATS_MESSAGE_KEY must be at least {MIN_KEY_BYTES} bytes after decoding (hex or base64)"
        ));
    }
    Ok(bytes)
}

impl NatsSettings {
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let message_key = match present(lookup, "NATS_MESSAGE_KEY") {
            Some(raw) => Some(decode_key(&raw)?),
            None => None,
        };
        let require_signed = truthy("NATS_REQUIRE_SIGNED", lookup("NATS_REQUIRE_SIGNED"))?;
        if require_signed && message_key.is_none() {
            return Err(MISSING_KEY_MESSAGE.to_string());
        }
        let user = present(lookup, "NATS_USER");
        let password = lookup("NATS_PASSWORD").filter(|v| !v.is_empty());
        let token = present(lookup, "NATS_TOKEN");
        let creds_file = present(lookup, "NATS_CREDS_FILE");
        let methods = usize::from(user.is_some() || password.is_some())
            + usize::from(token.is_some())
            + usize::from(creds_file.is_some());
        if methods > 1 {
            return Err(
                "set only one of NATS_USER with NATS_PASSWORD, NATS_TOKEN and NATS_CREDS_FILE"
                    .to_string(),
            );
        }
        let credentials = match (user, password, token, creds_file) {
            (Some(user), Some(password), None, None) => {
                NatsCredentials::UserPassword { user, password }
            }
            (None, None, Some(token), None) => NatsCredentials::Token(token),
            (None, None, None, Some(path)) => NatsCredentials::CredsFile(PathBuf::from(path)),
            (None, None, None, None) => NatsCredentials::None,
            _ => return Err("NATS_USER and NATS_PASSWORD must be set together".to_string()),
        };
        Ok(Self {
            url: lookup("NATS_URL"),
            message_key,
            require_signed,
            credentials,
            tls_ca_file: present(lookup, "NATS_TLS_CA_FILE").map(PathBuf::from),
            tls_required_flag: truthy("NATS_TLS_REQUIRED", lookup("NATS_TLS_REQUIRED"))?,
        })
    }

    /// TLS is required by `NATS_TLS_REQUIRED=true` or by a `tls://` scheme in the URL.
    pub(crate) fn tls_required(&self) -> bool {
        self.tls_required_flag
            || self.url.as_deref().is_some_and(|url| {
                url.split(',')
                    .any(|part| part.trim().to_ascii_lowercase().starts_with("tls://"))
            })
    }

    /// The connect options: credentials, TLS. The error never contains a secret.
    pub(crate) async fn connect_options(&self) -> Result<async_nats::ConnectOptions, String> {
        let mut options = match &self.credentials {
            NatsCredentials::None => async_nats::ConnectOptions::new(),
            NatsCredentials::UserPassword { user, password } => {
                async_nats::ConnectOptions::with_user_and_password(user.clone(), password.clone())
            }
            NatsCredentials::Token(token) => async_nats::ConnectOptions::with_token(token.clone()),
            NatsCredentials::CredsFile(path) => {
                async_nats::ConnectOptions::with_credentials_file(path)
                    .await
                    .map_err(|e| {
                        format!(
                            "NATS_CREDS_FILE {} cannot be used: {}",
                            path.display(),
                            e.kind()
                        )
                    })?
            }
        };
        if let Some(ca) = &self.tls_ca_file {
            options = options.add_root_certificates(ca.clone());
        }
        if self.tls_required() {
            options = options.require_tls(true);
        }
        Ok(options)
    }
}

/// The URL (or comma separated URL list) with the user info of each removed, for the logs.
pub(crate) fn strip_userinfo(url: &str) -> String {
    url.split(',')
        .map(|part| {
            let part = part.trim();
            let (scheme, rest) = match part.find("://") {
                Some(i) => (&part[..i + 3], &part[i + 3..]),
                None => ("", part),
            };
            // The user info ends at the LAST '@' of the part, wherever the '/', '?' or '#' that a
            // careless password holds (base64 passwords contain '/' and '+') would have ended
            // the authority: cutting at the authority left such a password in the log (BERSERK
            // QA). A NATS URL has no path or query, so nothing real is lost.
            match rest.rfind('@') {
                Some(at) => format!("{scheme}{}", &rest[at + 1..]),
                None => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}
