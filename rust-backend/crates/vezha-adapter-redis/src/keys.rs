//! The key families of the backend's Redis, the only place that spells them (VEZHA-36 O2).
//!
//! Two families exist today (the census of `## VEZHA-36 O2` in `rust-backend/TESTING.md`), each written by one call site and read by
//! at most one other:
//!
//! * `vezha:telemetry:{server}`: the latest `TelemetrySample` of a server (the encoded protobuf), `SET .. EX 30` by the ingress's
//!   agent loop, `GET` by the live-telemetry stream and the REST reads of the services and containers lists;
//! * `vezha:hello-nonce:{server}:{hex(digest)}`: the shared layer of the hello replay guard, `SET .. 1 NX EX n`; `digest` is the
//!   first 16 bytes of the SHA-256 of the nonce, which the CALLER computes (`nonce_cache::nonce_key`): the adapter only spells it as
//!   lower-case hexadecimal.
//!
//! `{server}` is the hyphenated lower-case form of the UUID (`Uuid`'s `Display`), as the backend's `format!("{server_id}")` prints
//! it. The strings are pinned three ways: golden values written out by hand (this crate), the golden of the backend's call sites through the
//! port (the 20 hello-nonce vectors and the keys the scripted server received; O2b deleted the census of the backend's own literals together
//! with them), and a read of the keys a real Redis holds after each operation.

use uuid::Uuid;

/// The prefix of the telemetry keys.
pub const TELEMETRY_PREFIX: &str = "vezha:telemetry:";

/// The prefix of the hello-nonce keys.
pub const HELLO_NONCE_PREFIX: &str = "vezha:hello-nonce:";

/// `vezha:telemetry:{server}`.
pub fn telemetry_key(server: Uuid) -> String {
    format!("{TELEMETRY_PREFIX}{server}")
}

/// `vezha:hello-nonce:{server}:{hex(digest)}`; `digest` is whatever bytes the caller computed, any length.
pub fn hello_nonce_key(server: Uuid, digest: &[u8]) -> String {
    format!("{HELLO_NONCE_PREFIX}{server}:{}", hex_lower(digest))
}

/// Lower-case hexadecimal, two digits a byte (what `hex::encode` prints; the crate has no `hex` dependency for ten lines).
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}
