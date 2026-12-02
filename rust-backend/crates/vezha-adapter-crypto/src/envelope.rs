//! The envelope: what a sealed secret looks like in a column, and the additional data it is authenticated with.
//!
//! ```text
//! vz1.<key id>.<base64url, no padding>( nonce[12] || ciphertext || tag[16] )
//! ```
//!
//! * `vz1` is the VERSION of the format; an envelope of another version is not read (it is `Unreadable`, not guessed at).
//! * `<key id>` names the key the secret was sealed under (`[a-z0-9][a-z0-9_-]{0,15}`: it can hold neither `.` nor `|`), so a key can be
//!   rotated: new seals use the primary key, an open picks the key by this word. It is not secret.
//! * The additional data (AAD) is the text `vz1|<key id>|<context>`: the version, the key id and the CONTEXT the caller bound the value to
//!   (`cluster/<id>/channel/<id>/<field>`). An envelope moved to another cluster, channel or field, or one whose key id was rewritten
//!   (to a key that exists), fails the tag check. The key id is also an input of the key derivation ([`crate::keys`]), so a rewritten
//!   id fails twice.
//! * The base64 decoding is strict: the URL-safe alphabet, no padding, no non-zero trailing bits (a character that changes only bits no
//!   byte uses would otherwise open to the same secret: two spellings of one envelope).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::aead::{NONCE_BYTES, TAG_BYTES};

/// The version word of the envelope.
pub(crate) const VERSION: &str = "vz1";

/// The longest key id, in characters.
pub(crate) const MAX_KEY_ID_CHARACTERS: usize = 16;

/// Whether `id` is a key id: lowercase letters, digits, `_` and `-`, starting with a letter or a digit, at most 16 characters.
pub(crate) fn is_valid_key_id(id: &str) -> bool {
    let mut characters = id.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    id.len() <= MAX_KEY_ID_CHARACTERS
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// The additional data of a seal: `vz1|<key id>|<context>`.
pub(crate) fn aad(key_id: &str, context: &str) -> Vec<u8> {
    format!("{VERSION}|{key_id}|{context}").into_bytes()
}

/// The envelope of `nonce` and `body` (`ciphertext || tag`) under `key_id`.
pub(crate) fn format(key_id: &str, nonce: [u8; NONCE_BYTES], body: &[u8]) -> String {
    let mut raw = Vec::with_capacity(NONCE_BYTES + body.len());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(body);
    format!("{VERSION}.{key_id}.{}", URL_SAFE_NO_PAD.encode(raw))
}

/// An envelope taken apart (nothing is decrypted).
pub(crate) struct Parsed<'a> {
    pub(crate) key_id: &'a str,
    pub(crate) nonce: [u8; NONCE_BYTES],
    /// `ciphertext || tag`.
    pub(crate) body: Vec<u8>,
}

/// The key id an envelope names, without decoding or opening anything; `None` when it does not start `vz1.<valid key id>.`.
pub fn envelope_key_id(sealed: &str) -> Option<&str> {
    let rest = sealed.strip_prefix(VERSION)?.strip_prefix('.')?;
    let (id, _) = rest.split_once('.')?;
    is_valid_key_id(id).then_some(id)
}

/// Takes `sealed` apart: the version, a valid key id, a strictly decoded body of at least a nonce and a tag. `None` for anything else.
pub(crate) fn parse(sealed: &str) -> Option<Parsed<'_>> {
    let rest = sealed.strip_prefix(VERSION)?.strip_prefix('.')?;
    let (key_id, encoded) = rest.split_once('.')?;
    if !is_valid_key_id(key_id) || encoded.contains('.') {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    if raw.len() < NONCE_BYTES + TAG_BYTES {
        return None;
    }
    let (nonce, body) = raw.split_at(NONCE_BYTES);
    Some(Parsed {
        key_id,
        nonce: nonce.try_into().ok()?,
        body: body.to_vec(),
    })
}
