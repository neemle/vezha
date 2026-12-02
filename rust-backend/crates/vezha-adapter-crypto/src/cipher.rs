//! [`AesGcmCipher`]: the real [`SecretCipher`] (VEZHA-208 S7b-2): AES-256-GCM, a fresh 96-bit nonce from the system CSPRNG for EVERY seal,
//! the context in the additional data, a versioned envelope that names its key (see [`crate::envelope`]), keys from the deployment
//! ([`crate::keys`]).
//!
//! # What it promises (the contract suite `port_contract_secret_cipher` and the battery of this crate pin each point)
//!
//! * A seal under the primary key; an open under whichever configured key the envelope names; a key that is not configured is not
//!   guessed at: the envelope is `Unreadable`.
//! * The CONTEXT is authenticated: the same envelope offered for another context does not open. The KEY ID is authenticated too.
//! * The random source failing is a failed seal ([`SecretError::Failed`]): never a repeated, zero or guessed nonce, never an envelope.
//! * A secret is at most [`MAX_SECRET_BYTES`]; an envelope longer than [`MAX_SEALED_BYTES`] is not even decoded.
//! * No error, no `Debug`, no log carries a plaintext, an envelope, a context or a key: the crate has no logging at all and
//!   [`SecretError`] has fixed texts.
//!
//! # Nonce discipline (rulebook 810.1.2)
//!
//! Random 96-bit nonces under one key are safe up to about 2^32 seals (NIST SP 800-38D, 8.3). The volume here is a handful of seals per
//! channel change (a deployment seals thousands over its life, not billions), and the key is rotated by the owner's procedure long
//! before; the cipher counts what it sealed ([`CipherStats::sealed`]) so that an operator can see the number, and keeps no counter
//! across restarts (it would need shared state between replicas for a risk that the volume does not create).

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::rand::{SecureRandom, SystemRandom};
use vezha_application::secret_cipher::{MAX_SEALED_BYTES, MAX_SECRET_BYTES};
use vezha_application::{SecretCipher, SecretError};
use zeroize::Zeroizing;

use crate::aead::NONCE_BYTES;
use crate::envelope::{self, aad};
use crate::keys::KeyRing;

/// The longest context `seal` accepts, in bytes (a context is `cluster/<uuid>/channel/<uuid>/<field>`: about 100).
pub const MAX_CONTEXT_BYTES: usize = 1024;

/// Where the nonces come from. The system random source in production; a test supplies its own to prove that a failing or a
/// repeating source is not silently accepted.
pub(crate) trait NonceSource: Send + Sync {
    /// Fills `nonce` with 96 fresh random bits; `false` when the source failed (nothing may be sealed then).
    fn fill(&self, nonce: &mut [u8; NONCE_BYTES]) -> bool;
}

struct SystemNonces(SystemRandom);

impl NonceSource for SystemNonces {
    fn fill(&self, nonce: &mut [u8; NONCE_BYTES]) -> bool {
        self.0.fill(nonce).is_ok()
    }
}

/// What the cipher counted since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CipherStats {
    /// Secrets sealed.
    pub sealed: u64,
    /// Envelopes opened.
    pub opened: u64,
    /// Opens that failed: damaged, another context, another key, a key id that is not configured, not an envelope.
    pub open_failed: u64,
    /// Opens that failed because the envelope names a key id that is NOT configured (a key removed too early, or a database restored into
    /// an environment without the key): a subset of `open_failed`.
    pub unknown_key: u64,
}

/// The most seals one PROCESS makes under its primary key before it refuses to seal (fail closed, until it is restarted onto another key).
/// Random 96-bit nonces under one key are safe up to 2^32 invocations (NIST SP 800-38D, 8.3: the recorded usage limit of the profile, see
/// `rust-backend/TESTING.md`, `## VEZHA-208 S7b-2`); 2^22 per process keeps 1024 processes (and any number of restarts onto the same key
/// within the rotation period the owner sets) under it, and is a runaway-loop guard at the volume of this product (a handful of seals
/// per channel change).
pub const SEALS_PER_KEY_PER_PROCESS: u64 = 1 << 22;

/// The AES-256-GCM implementation of the secret cipher port.
pub struct AesGcmCipher {
    keys: KeyRing,
    nonces: Box<dyn NonceSource>,
    seal_limit: u64,
    sealed: AtomicU64,
    opened: AtomicU64,
    open_failed: AtomicU64,
    unknown_key: AtomicU64,
}

impl fmt::Debug for AesGcmCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmCipher")
            .field("keys", &self.keys)
            .field("stats", &self.stats())
            .finish()
    }
}

impl AesGcmCipher {
    /// The cipher over `keys`, with the system random source.
    pub fn new(keys: KeyRing) -> Self {
        Self::with_nonces(keys, Box::new(SystemNonces(SystemRandom::new())))
    }

    pub(crate) fn with_nonces(keys: KeyRing, nonces: Box<dyn NonceSource>) -> Self {
        AesGcmCipher {
            keys,
            nonces,
            seal_limit: SEALS_PER_KEY_PER_PROCESS,
            sealed: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            open_failed: AtomicU64::new(0),
            unknown_key: AtomicU64::new(0),
        }
    }

    /// The same cipher with another per-process seal limit (the seam of the test of the limit).
    #[cfg(test)]
    pub(crate) fn with_seal_limit(mut self, limit: u64) -> Self {
        self.seal_limit = limit;
        self
    }

    /// The id of the key new secrets are sealed under.
    pub fn primary_key_id(&self) -> &str {
        self.keys.primary_key_id()
    }

    /// Every configured key id, the primary first.
    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.key_ids()
    }

    /// What the cipher counted.
    pub fn stats(&self) -> CipherStats {
        CipherStats {
            sealed: self.sealed.load(Ordering::Relaxed),
            opened: self.opened.load(Ordering::Relaxed),
            open_failed: self.open_failed.load(Ordering::Relaxed),
            unknown_key: self.unknown_key.load(Ordering::Relaxed),
        }
    }

    fn refuse_open(&self) -> SecretError {
        self.open_failed.fetch_add(1, Ordering::Relaxed);
        SecretError::Unreadable
    }
}

impl SecretCipher for AesGcmCipher {
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(SecretError::TooLong);
        }
        if context.len() > MAX_CONTEXT_BYTES {
            return Err(SecretError::Failed);
        }
        // the recorded usage limit of the key (810.1.2): a process that has sealed this many under its primary key seals no more
        if self.sealed.load(Ordering::Relaxed) >= self.seal_limit {
            return Err(SecretError::Failed);
        }
        let primary = self.keys.primary();
        let mut nonce = [0u8; NONCE_BYTES];
        if !self.nonces.fill(&mut nonce) {
            return Err(SecretError::Failed);
        }
        let body = primary
            .key
            .seal(nonce, &aad(&primary.id, context), plaintext.as_bytes())
            .ok_or(SecretError::Failed)?;
        let sealed = envelope::format(&primary.id, nonce, &body);
        if sealed.len() > MAX_SEALED_BYTES {
            return Err(SecretError::Failed);
        }
        self.sealed.fetch_add(1, Ordering::Relaxed);
        Ok(sealed)
    }

    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        // a text longer than any envelope is not decoded at all
        if sealed.len() > MAX_SEALED_BYTES {
            return Err(self.refuse_open());
        }
        let Some(parsed) = envelope::parse(sealed) else {
            return Err(self.refuse_open());
        };
        let Some(entry) = self.keys.get(parsed.key_id) else {
            self.unknown_key.fetch_add(1, Ordering::Relaxed);
            return Err(self.refuse_open());
        };
        let Some(plain) = entry
            .key
            .open(parsed.nonce, &aad(parsed.key_id, context), &parsed.body)
        else {
            return Err(self.refuse_open());
        };
        // the plaintext buffer is wiped when it drops; the String the port returns is the caller's
        let text = match String::from_utf8(plain.to_vec()) {
            Ok(text) => text,
            Err(error) => {
                drop(Zeroizing::new(error.into_bytes()));
                return Err(self.refuse_open());
            }
        };
        self.opened.fetch_add(1, Ordering::Relaxed);
        Ok(text)
    }
}
