//! The message sealer: what the NATS adapter calls to put a payload into the `VZN1` envelope and to take it out again
//! (VEZHA-36 O1a).
//!
//! # Why a trait here and not the code
//!
//! The envelope code (`nats_auth` of the backend: HMAC-SHA256 over the domain tag, the subject, the reply subject, the
//! timestamp, the nonce and the payload) is NOT pure: it holds the key, a replay memory of the nonces seen inside the freshness
//! window, a non-decreasing timestamp, a random source, the wall clock and rate-limited warnings. This crate may read no clock,
//! hold no random source and log nothing (`scripts/ci/check-application-deps.sh`), and the adapter crate may not hold MAC code
//! (`scripts/ci/check-adapter-nats-deps.sh` bans `hmac`, `sha2` and `rand`); a second copy of the MAC would be a second place
//! to keep byte-identical. So the backend keeps the one implementation and hands it to the adapter through this trait
//! (`nats_auth::AuthSealer`): the bytes on the wire are what they are today because the same functions make them.
//!
//! Which subjects are sealed is NOT the sealer's business: the adapter asks the registry ([`crate::Subjects::seal_of`]) and
//! calls the sealer for the sealed ones only.

use bytes::Bytes;

use crate::subjects::Subject;

/// Seals the payloads of the sealed subjects and opens what arrives on them.
///
/// Both methods are synchronous and cheap (a MAC over the payload): they are called on the adapter's task, one message at a
/// time. An implementation with no key (an unkeyed node) seals nothing (`seal` returns the payload as it is) and still
/// refuses what looks like a keyed peer's envelope on `open` (`nats_auth::open_reply_with`): that is the implementation's
/// rule, not the adapter's.
pub trait Sealer: Send + Sync {
    /// The bytes that go on the wire for `payload` published to `subject` (with `reply` as its reply subject, when it has
    /// one: the envelope binds it, so a captured command cannot be re-published with another inbox).
    fn seal(&self, subject: &Subject, reply: Option<&Subject>, payload: Bytes) -> Bytes;

    /// The payload of a message received on `subject` (with the reply subject it arrived with, if any), or `None` when it must
    /// be dropped (unsigned, bad MAC, stale, replayed). The implementation does its own bounded logging of a drop; the
    /// adapter counts it.
    fn open(&self, subject: &Subject, reply: Option<&Subject>, wire: Bytes) -> Option<Bytes>;
}
