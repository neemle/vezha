//! The key ring: the keys the deployment configured, by key id, the first of them the PRIMARY (the one new secrets are sealed under).
//!
//! # Where a key comes from
//!
//! From a deployment secret, never from the database or the repository. The composition root reads the text (an environment variable
//! or a file a secret manager mounts: `rust-backend/TESTING.md`, `## VEZHA-208 S7b-2`) and hands it to [`KeyRing::parse`]; this crate
//! reads no environment and no file. The text is a list of entries `<key id>:<base64 of 32 bytes>`, separated by commas or white
//! space; the FIRST entry is the primary, the others only open (a key that is being rotated out). The base64 is standard or URL-safe,
//! with or without padding, strictly decoded.
//!
//! # What is refused (the start of the process, with the NAME of the problem and the position of the entry, never a value)
//!
//! no entry; more than [`MAX_KEYS`]; an entry that is not `id:key`; a key id that is not `[a-z0-9][a-z0-9_-]{0,15}`; two entries with
//! one id; a key that is not valid base64; a key that is not 32 bytes; an all-zero key and any key with fewer than
//! [`MIN_DISTINCT_BYTES`] different byte values (a typed pattern is not a CSPRNG key); two entries with the same key under two ids
//! (a "rotation" that rotates nothing).
//!
//! # What the ring holds
//!
//! Not the configured key: the DATA key derived from it with HKDF-SHA-256 (the salt is a fixed domain word, the info names the
//! purpose, the algorithm and the key id), so that the same master key never serves another purpose and the key id is an input of
//! the key. The master bytes are wiped as soon as the data key is made. `Debug` prints the key ids and the primary, never a key.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::aead::{DataKey, KEY_LEN, hkdf_sha256};
use crate::envelope::is_valid_key_id;

/// The most keys a ring holds (the primary and the ones being rotated out).
pub const MAX_KEYS: usize = 8;

/// A key has at least this many different byte values (a random 32-byte key has about 31; fewer than eight is a typed pattern).
pub const MIN_DISTINCT_BYTES: usize = 8;

/// The HKDF salt: a fixed domain word (the master is already a uniform random key, the salt only separates the use).
pub(crate) const HKDF_SALT: &[u8] = b"vezha/secret-cipher/v1/salt";

/// The HKDF info of the data key of `key_id`: the purpose, the algorithm and the key id.
pub(crate) fn hkdf_info(key_id: &str) -> Vec<u8> {
    format!("vezha/secret-cipher/v1/aes-256-gcm/{key_id}").into_bytes()
}

/// What is wrong with a key configuration (a fixed word; the entry's position, never its text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyConfigErrorKind {
    /// No entry at all.
    Empty,
    /// More than [`MAX_KEYS`] entries.
    TooMany,
    /// An entry that is not `<key id>:<key>`.
    NotKeyIdAndKey,
    /// A key id that is not `[a-z0-9][a-z0-9_-]{0,15}`.
    BadKeyId,
    /// Two entries with one key id.
    DuplicateKeyId,
    /// A key that is not valid base64.
    BadEncoding,
    /// A key that is not 32 bytes long.
    WrongLength,
    /// An all-zero key, or one with fewer than [`MIN_DISTINCT_BYTES`] different byte values.
    WeakKey,
    /// Two entries with the same key.
    DuplicateKey,
    /// The cryptographic library refused the key.
    Rejected,
}

impl KeyConfigErrorKind {
    fn text(self) -> &'static str {
        match self {
            KeyConfigErrorKind::Empty => "no key is configured",
            KeyConfigErrorKind::TooMany => "too many keys are configured",
            KeyConfigErrorKind::NotKeyIdAndKey => "the entry is not <key id>:<key>",
            KeyConfigErrorKind::BadKeyId => "the key id is not [a-z0-9][a-z0-9_-]{0,15}",
            KeyConfigErrorKind::DuplicateKeyId => "the key id is used by an earlier entry",
            KeyConfigErrorKind::BadEncoding => "the key is not valid base64",
            KeyConfigErrorKind::WrongLength => "the key is not 32 bytes",
            KeyConfigErrorKind::WeakKey => "the key is all zero or has too few different bytes",
            KeyConfigErrorKind::DuplicateKey => "the key is the same as an earlier entry's",
            KeyConfigErrorKind::Rejected => "the key was refused by the cryptographic library",
        }
    }
}

/// A key configuration that cannot be used: what is wrong and, for an entry, which one (1-based). It holds no key, no key id and no text of
/// the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyConfigError {
    /// What is wrong.
    pub kind: KeyConfigErrorKind,
    /// The entry it is about (1 for the first), `None` for a problem of the whole text.
    pub entry: Option<usize>,
}

impl fmt::Display for KeyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.entry {
            Some(n) => write!(f, "key entry {n}: {}", self.kind.text()),
            None => f.write_str(self.kind.text()),
        }
    }
}

impl std::error::Error for KeyConfigError {}

fn fail(kind: KeyConfigErrorKind, entry: usize) -> KeyConfigError {
    KeyConfigError {
        kind,
        entry: Some(entry),
    }
}

/// The key bytes of one configured entry (strict decoding in the four spellings a deployment tool produces).
fn decode_key(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
        .into_iter()
        .find_map(|engine| engine.decode(text).ok())
        .map(Zeroizing::new)
}

pub(crate) struct Entry {
    pub(crate) id: String,
    pub(crate) key: DataKey,
}

/// The configured keys, the first one the primary.
pub struct KeyRing {
    entries: Vec<Entry>,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRing")
            .field("primary", &self.primary_key_id())
            .field("key_ids", &self.key_ids())
            .finish()
    }
}

impl KeyRing {
    /// The ring of the configuration `text` (see the module doc for the format and for what is refused).
    pub fn parse(text: &str) -> Result<KeyRing, KeyConfigError> {
        let mut entries: Vec<Entry> = Vec::new();
        let mut masters: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let items: Vec<&str> = text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|item| !item.is_empty())
            .collect();
        if items.is_empty() {
            return Err(KeyConfigError {
                kind: KeyConfigErrorKind::Empty,
                entry: None,
            });
        }
        if items.len() > MAX_KEYS {
            return Err(KeyConfigError {
                kind: KeyConfigErrorKind::TooMany,
                entry: None,
            });
        }
        for (index, item) in items.into_iter().enumerate() {
            let n = index + 1;
            let (id, encoded) = item
                .split_once(':')
                .ok_or_else(|| fail(KeyConfigErrorKind::NotKeyIdAndKey, n))?;
            if !is_valid_key_id(id) {
                return Err(fail(KeyConfigErrorKind::BadKeyId, n));
            }
            if entries.iter().any(|entry| entry.id == id) {
                return Err(fail(KeyConfigErrorKind::DuplicateKeyId, n));
            }
            let master =
                decode_key(encoded).ok_or_else(|| fail(KeyConfigErrorKind::BadEncoding, n))?;
            if master.len() != KEY_LEN {
                return Err(fail(KeyConfigErrorKind::WrongLength, n));
            }
            if distinct_bytes(&master) < MIN_DISTINCT_BYTES {
                return Err(fail(KeyConfigErrorKind::WeakKey, n));
            }
            if masters.iter().any(|earlier| earlier[..] == master[..]) {
                return Err(fail(KeyConfigErrorKind::DuplicateKey, n));
            }
            let mut derived = Zeroizing::new([0u8; KEY_LEN]);
            hkdf_sha256(&master, HKDF_SALT, &hkdf_info(id), &mut *derived)
                .ok_or_else(|| fail(KeyConfigErrorKind::Rejected, n))?;
            let key =
                DataKey::new(&*derived).ok_or_else(|| fail(KeyConfigErrorKind::Rejected, n))?;
            entries.push(Entry {
                id: id.to_string(),
                key,
            });
            masters.push(master);
        }
        Ok(KeyRing { entries })
    }

    /// The id of the primary key: the one new secrets are sealed under.
    pub fn primary_key_id(&self) -> &str {
        &self.entries[0].id
    }

    /// Every configured key id, the primary first.
    pub fn key_ids(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.id.as_str()).collect()
    }

    pub(crate) fn primary(&self) -> &Entry {
        &self.entries[0]
    }

    pub(crate) fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.id == id)
    }
}

/// How many different byte values `bytes` holds.
fn distinct_bytes(bytes: &[u8]) -> usize {
    let mut seen = [false; 256];
    for byte in bytes {
        seen[usize::from(*byte)] = true;
    }
    seen.iter().filter(|s| **s).count()
}
