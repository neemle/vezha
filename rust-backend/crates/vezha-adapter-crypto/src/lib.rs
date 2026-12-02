//! The secret cipher of the hexagon (VEZHA-208 S7b-2): [`AesGcmCipher`] implements the `SecretCipher` port of `vezha-application` with
//! AES-256-GCM from `ring`, so that the secrets of the notification channels (a webhook URL that is a secret, a token, a signing
//! key) are stored SEALED and never in clear.
//!
//! | file | what it is |
//! |---|---|
//! | `aead.rs` | the two primitives, AES-256-GCM and HKDF-SHA-256, as thin as they can be (the known-answer tests run against these) |
//! | `envelope.rs` | the sealed form `vz1.<key id>.<base64url(nonce \|\| ciphertext \|\| tag)>`, the additional data `vz1\|<key id>\|<context>` |
//! | `keys.rs` | the key ring: keys from the deployment's secret text, the first the primary, validated and derived with HKDF |
//! | `cipher.rs` | [`AesGcmCipher`]: seal under the primary key with a fresh random nonce, open under the key the envelope names |
//!
//! The profile (primitive, key size, nonce, AAD, derivation, rotation, key custody) is the Architecture Decision recorded in
//! `rust-backend/TESTING.md`, `## VEZHA-208 S7b-2`. The crate reads no environment and no file (the composition root passes the key text
//! in), has no logging, and holds no unsafe code. The dependency guard is `scripts/ci/check-adapter-crypto-deps.sh`.

#![forbid(unsafe_code)]

mod aead;
mod cipher;
mod envelope;
mod keys;

pub use cipher::{AesGcmCipher, CipherStats, MAX_CONTEXT_BYTES, SEALS_PER_KEY_PER_PROCESS};
pub use envelope::envelope_key_id;
pub use keys::{KeyConfigError, KeyConfigErrorKind, KeyRing, MAX_KEYS, MIN_DISTINCT_BYTES};
/// The wiping wrapper the composition root holds the key text in until the ring is made (re-exported so that the backend needs no
/// `zeroize` dependency of its own).
pub use zeroize::Zeroizing;

#[cfg(test)]
mod battery_tests;
#[cfg(test)]
mod kat_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod qa_tests;
