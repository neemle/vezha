//! The secret cipher port (VEZHA-208 S7b-1): how a SECRET VALUE is put at rest and taken out again. A notification channel's config
//! holds tokens, signing secrets and webhook URLs that are themselves secrets; they are stored SEALED (`channel_repo` splits a config
//! by [`crate::NotificationChannel::secret_fields`] and seals each secret through this port), never in clear, in no column, in no log.
//!
//! # What exists, and what does not (an honest account)
//!
//! The repository had NO at-rest sealing of a secret before this port: the Telegram bot token and the SMTP password are environment
//! values of the process (never stored), and [`crate::Sealer`] is the message-integrity envelope of the NATS bus (an HMAC over a
//! payload in flight, no confidentiality, no storage), so it cannot seal a value for a table. This port is therefore NEW. It states what
//! a cipher must do (the contract suite [`crate::testing::port_contract_secret_cipher`] pins it for the double and for every real
//! implementation) and nothing about HOW: the real implementation is application-layer cryptography, which rulebook 810.1 governs
//! (an approved AEAD only, a CSPRNG nonce, a key version in the envelope, a pinned profile, the known-answer / tamper / wrong-key /
//! nonce / rotation test battery, its own key-rotation procedure) and 804.1 (the library enters through the dependency intake). It
//! is NOT written in this slice: it needs an `Architecture Decision` that only the orchestrator and the owner can make (the proposal
//! is in `rust-backend/TESTING.md`, section `## VEZHA-208 S7b-1`). Until it exists the composition root wires
//! [`DisabledSecretCipher`], which REFUSES to seal or open ([`SecretError::NotConfigured`]): a channel whose kind has a secret field
//! cannot be stored (fail closed), one without a secret field can.
//!
//! # The contract
//!
//! * [`SecretCipher::seal`] takes the CONTEXT of the value (what it belongs to, e.g. `channel/<id>/<field>`) and binds it into what
//!   it returns: the same envelope offered for another context is refused by [`SecretCipher::open`] (a sealed value cannot be moved
//!   from one channel or field to another).
//! * What it returns is one printable ASCII token with no whitespace, at most [`MAX_SEALED_BYTES`] long, that does not contain the
//!   plaintext; two seals of the same value in the same context differ (a fresh nonce), and all of them open.
//! * [`SecretCipher::open`] of anything that was not produced by `seal` for this context (a changed byte, a truncation, another key,
//!   another context, an empty string, text of any other shape) is [`SecretError::Unreadable`] and returns NO plaintext. No error text
//!   holds the value, the envelope or the key.
//! * A secret is at most [`MAX_SECRET_BYTES`]; a longer one is refused by `seal` ([`SecretError::TooLong`]).

use std::fmt;

/// The longest secret value `seal` accepts, in bytes (a PEM-sized bearer token is well under it; a config as a whole is capped at
/// 8 KiB).
pub const MAX_SECRET_BYTES: usize = 4096;

/// The longest envelope `seal` returns, in bytes: room for the version, the key id, the nonce, the tag and the growth of
/// [`MAX_SECRET_BYTES`] under an encoding that doubles it (hex): a base-64 envelope is far inside it.
pub const MAX_SEALED_BYTES: usize = 12_288;

/// Why a seal or an open failed. Fixed texts: no value, no envelope, no key, no context in any of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// No cipher is configured (no key): nothing can be sealed or opened.
    NotConfigured,
    /// The secret is longer than [`MAX_SECRET_BYTES`].
    TooLong,
    /// The sealed value cannot be opened: tampered, truncated, for another context, under another key, or not an envelope.
    Unreadable,
    /// The cipher itself failed (the random source, the key store): nothing was sealed.
    Failed,
}

impl SecretError {
    /// The fixed word of the failure.
    pub fn as_str(self) -> &'static str {
        match self {
            SecretError::NotConfigured => "secret_cipher_not_configured",
            SecretError::TooLong => "secret_too_long",
            SecretError::Unreadable => "secret_unreadable",
            SecretError::Failed => "secret_cipher_failed",
        }
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SecretError::NotConfigured => "no secret cipher is configured",
            SecretError::TooLong => "the secret is too long",
            SecretError::Unreadable => "the sealed secret cannot be opened",
            SecretError::Failed => "the secret cipher failed",
        })
    }
}

impl std::error::Error for SecretError {}

/// Seals secret values for storage and opens them again.
pub trait SecretCipher: Send + Sync {
    /// The sealed form of `plaintext`, bound to `context` (see the module doc for what the result is).
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError>;

    /// The plaintext of `sealed`, if and only if it was produced by [`SecretCipher::seal`] for exactly this `context`.
    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError>;

    /// Whether this cipher can seal at all: `false` only for [`DisabledSecretCipher`] (no key is configured). A fact for the channel
    /// catalog (VEZHA-208 S7d-1), so a page can show the administrator notice before the first save; it says nothing of the key (no id,
    /// no path, no count). A real cipher keeps the default.
    fn is_configured(&self) -> bool {
        true
    }
}

/// The cipher of a process that has no key: refuses everything ([`SecretError::NotConfigured`]), so a secret is never stored in clear
/// because no cipher was there.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledSecretCipher;

impl SecretCipher for DisabledSecretCipher {
    fn seal(&self, _context: &str, _plaintext: &str) -> Result<String, SecretError> {
        Err(SecretError::NotConfigured)
    }

    fn open(&self, _context: &str, _sealed: &str) -> Result<String, SecretError> {
        Err(SecretError::NotConfigured)
    }

    fn is_configured(&self) -> bool {
        false
    }
}
