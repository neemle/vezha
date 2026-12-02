//! The signed definition pack, format 1 (VEZHA-208 S3): the container, the signed message, the key
//! list and the verification. PURE: this file names nothing of the rest of the agent (no `crate::`), so
//! that the signer tool (`agent/tools/pack_sign.rs`) includes the very same text with `#[path]` and the
//! signer and the verifier cannot disagree about a byte.
//!
//! # The container
//!
//! One file, ASCII header lines and then bytes. Nothing in it is parsed before the signature is
//! verified except the four header lines (a fixed grammar, 512 bytes at most):
//!
//! ```text
//! VEZHA-PACK 1\n
//! kid <kid>\n                    key id: [A-Za-z0-9._-]{1,32}
//! sig <base64>\n                 Ed25519 signature, 64 bytes
//! manifest <N>\n                 the length of the manifest in bytes, decimal, N <= 131072
//! <N bytes of manifest>          TOML, signed AS THESE BYTES (no canonical form to get wrong)
//! <entry 0><entry 1>...          the definition files, back to back, in the manifest's order
//! ```
//!
//! The manifest (TOML, `deny_unknown_fields`, read only after the signature verified):
//!
//! ```toml
//! format = 1                     the container format
//! name = "vezha-community"       [a-z][a-z0-9_-]{0,31}
//! pack_version = 7               monotonic, 0..=2^63-1 (a TOML integer): the agent never goes back (store.rs)
//! schema = 1                     the definition schema of every entry
//! [[entries]]                    sorted by name, no duplicate
//! name = "redis.toml"            [a-z][a-z0-9_]{0,47}.toml, ASCII: no path, no dot but the suffix
//! sha256 = "<64 lowercase hex>"
//! size = 1234                    <= 65536
//! ```
//!
//! The sizes of the entries come from the SIGNED manifest, so there is no unsigned framing to forge:
//! the bytes after the manifest must be exactly the sum of the sizes (a truncated pack and trailing
//! bytes are both refused) and every entry must hash to its listed value.
//!
//! # The signed message
//!
//! Ed25519 (`verify_strict`) over `"vezha-definition-pack/v1" 0x00 || u16be(len kid) || kid ||
//! u32be(len manifest) || manifest bytes`. The domain tag differs from the update bundle's
//! (`vezha-agent-update/v2`), so a signature made for one is never valid for the other.
//!
//! # The keys
//!
//! `pack-keys.txt` (the repository's, compiled in): `key <kid> <64 hex>` and `revoke <kid>` lines, at
//! most one `floor <n>` line, `#` comments, at most [`MAX_KEYS`] keys (the current one and the next:
//! rotation by list). EMPTY by default: with no key no pack is ever loaded. A list that does not parse is
//! an error and loads nothing (it never reads as "no key").
//!
//! # The version floor (VEZHA-208 S3b, the S3 QA's F-1)
//!
//! `floor <n>` is the lowest `pack_version` this BUILD accepts: a validly signed pack below it is refused
//! (`BelowFloor`) whether or not the agent has a `state.toml`, so a fresh install, a wiped data directory or
//! a deleted state file cannot take back an old, superseded (say, vulnerable) pack. The counter in the data
//! directory still protects above the floor. The floor is the owner's lever: it is raised in the same
//! reviewed commit as the fix that supersedes a pack, and it is read from the build, never from a file a
//! local writer or a network input can change. No `floor` line is a floor of 0. A floor that is not a plain
//! decimal number in `0..=2^63-1`, or a second `floor` line, makes the whole list invalid: nothing loads.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const MAGIC_LINE: &str = "VEZHA-PACK 1";
pub const FORMAT_VERSION: u32 = 1;
/// The definition schema a pack of this format carries (the agent reads schema 1 only).
pub const SUPPORTED_SCHEMA: u32 = 1;
pub const DOMAIN: &[u8] = b"vezha-definition-pack/v1\0";
/// The most a pack file may be. Checked before anything is read from it.
pub const MAX_PACK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 512;
pub const MAX_MANIFEST_BYTES: usize = 128 * 1024;
pub const MAX_ENTRIES: usize = 512;
/// The size of one definition (the engine's own limit: a test pins that they are equal).
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;
pub const MAX_KEYS: usize = 4;
pub const MAX_REVOKED: usize = 64;
const MAX_KID_LEN: usize = 32;

/// The public keys the build trusts (the repository's `agent/collectors/pack-keys.txt`).
pub const EMBEDDED_KEYS: &str = include_str!("../../../../collectors/pack-keys.txt");

/// Why a pack was refused. [`PackError::class`] is the fixed sentence that is logged: never a byte of
/// the pack, a name from it or a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    /// No key is configured (the default): packs are not loaded.
    NoKeys,
    /// The key list of the build does not parse: nothing is loaded.
    BadKeyList,
    TooLarge,
    Truncated,
    Header,
    UnknownKey,
    RevokedKey,
    BadSignature,
    Manifest,
    Limits,
    EntryName,
    DuplicateEntry,
    EntryHash,
    EntrySize,
    TrailingBytes,
    NotUtf8,
    /// A definition of the pack is not valid, or the pack breaks the content policy (policy.rs).
    Definition(String),
    /// Older than the last pack this agent saw (store.rs).
    Rollback,
    /// Older than the version floor of this build (the `floor` line of the key list).
    BelowFloor,
    /// The same `pack_version` as the last pack, other content (store.rs).
    Replay,
    /// The pack state of this agent is not readable: nothing is installed or loaded (store.rs).
    State,
    Io(&'static str),
    /// The pack directory or a pack file is writable by everyone, or belongs to neither root nor the agent's
    /// user (store.rs): nothing is read from it, installed or loaded. The text is a fixed sentence.
    Unsafe(&'static str),
}

impl PackError {
    pub fn class(&self) -> &str {
        match self {
            PackError::NoKeys => "no pack key is configured in this build: packs are not loaded",
            PackError::BadKeyList => {
                "the pack key list of this build (keys, revocations, version floor) does not parse: packs are not loaded"
            }
            PackError::TooLarge => "the pack is larger than the limit",
            PackError::Truncated => "the pack is truncated",
            PackError::Header => "the pack header is malformed",
            PackError::UnknownKey => "the pack is signed with a key this agent does not trust",
            PackError::RevokedKey => "the pack is signed with a revoked key",
            PackError::BadSignature => "the pack signature does not verify",
            PackError::Manifest => "the pack manifest is malformed",
            PackError::Limits => "the pack is over a size or count limit",
            PackError::EntryName => "a pack entry has a name that is not allowed",
            PackError::DuplicateEntry => "a pack lists an entry twice or out of order",
            PackError::EntryHash => "a pack entry does not match its signed hash",
            PackError::EntrySize => "the pack entries are not the sizes the manifest signed",
            PackError::TrailingBytes => "the pack has bytes after its last entry",
            PackError::NotUtf8 => "a pack entry is not UTF-8 text",
            PackError::Definition(why) => why,
            PackError::Rollback => {
                "the pack is older than the last pack this agent saw (rollback refused)"
            }
            PackError::BelowFloor => {
                "the pack is older than the minimum version this build accepts (version floor)"
            }
            PackError::Replay => {
                "the pack has the version of the last pack this agent saw but other content"
            }
            PackError::State => {
                "the pack state file is not readable: no pack is installed or loaded"
            }
            PackError::Io(what) => what,
            PackError::Unsafe(what) => what,
        }
    }
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.class())
    }
}

pub fn kid_ok(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= MAX_KID_LEN
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `[a-z][a-z0-9_]{0,47}.toml`: ASCII, no separator, no `.` but the suffix.
pub fn entry_name_ok(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".toml") else {
        return false;
    };
    let b = stem.as_bytes();
    !b.is_empty()
        && b.len() <= 48
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn pack_name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// Lowercase hex only (the one spelling a manifest or a key list may use).
pub fn hex_decode_lower(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    Some(
        s.as_bytes()
            .chunks(2)
            .map(|p| (nibble(p[0]) << 4) | nibble(p[1]))
            .collect(),
    )
}

// ── the key list ─────────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackKeys {
    keys: Vec<(String, VerifyingKey)>,
    revoked: Vec<String>,
    /// The lowest `pack_version` this build accepts (0 = no floor): see the module documentation.
    floor: u64,
}

impl PackKeys {
    /// The list of this build. `Err` = the text does not parse (nothing may be loaded);
    /// `Ok` with no key = packs are off.
    pub fn embedded() -> Result<Self, PackError> {
        Self::parse(EMBEDDED_KEYS)
    }

    /// Strict: a malformed kid or key, a weak key, a repeated kid or key, more than [`MAX_KEYS`] keys
    /// or [`MAX_REVOKED`] revocations, a malformed or repeated `floor` line, and a line of any other shape
    /// are errors.
    pub fn parse(text: &str) -> Result<Self, PackError> {
        let mut set = PackKeys::default();
        let mut floor_seen = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["key", kid, hex] => {
                    let bytes: [u8; 32] = hex_decode_lower(hex)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(PackError::BadKeyList)?;
                    let key =
                        VerifyingKey::from_bytes(&bytes).map_err(|_| PackError::BadKeyList)?;
                    if !kid_ok(kid)
                        || key.is_weak()
                        || set.keys.len() >= MAX_KEYS
                        || set.keys.iter().any(|(k, v)| k == kid || *v == key)
                    {
                        return Err(PackError::BadKeyList);
                    }
                    set.keys.push(((*kid).to_string(), key));
                }
                ["revoke", kid] => {
                    if !kid_ok(kid) || set.revoked.len() >= MAX_REVOKED {
                        return Err(PackError::BadKeyList);
                    }
                    set.revoked.push((*kid).to_string());
                }
                ["floor", n] => {
                    // one floor, a plain decimal number: no sign, no leading zero, no padding, and
                    // at most the largest TOML integer (the type of `pack_version`)
                    if floor_seen
                        || n.len() > 19
                        || !n.bytes().all(|b| b.is_ascii_digit())
                        || (n.len() > 1 && n.starts_with('0'))
                    {
                        return Err(PackError::BadKeyList);
                    }
                    let value: u64 = n.parse().map_err(|_| PackError::BadKeyList)?;
                    if i64::try_from(value).is_err() {
                        return Err(PackError::BadKeyList);
                    }
                    floor_seen = true;
                    set.floor = value;
                }
                _ => return Err(PackError::BadKeyList),
            }
        }
        Ok(set)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The lowest `pack_version` this build accepts (0 when the list has no `floor` line). `verify_pack` reads
    /// the field itself; this accessor is for the tests and the signer.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn floor(&self) -> u64 {
        self.floor
    }

    fn key_for(&self, kid: &str) -> Result<&VerifyingKey, PackError> {
        if self.revoked.iter().any(|k| k == kid) {
            return Err(PackError::RevokedKey);
        }
        self.keys
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, v)| v)
            .ok_or(PackError::UnknownKey)
    }
}

// ── the signed message ───────────────────────────────────────────────────────────────────────────

/// The exact bytes the signature is made over (see the module documentation).
pub fn signed_message(kid: &str, manifest: &[u8]) -> Result<Vec<u8>, PackError> {
    let kid_len = u16::try_from(kid.len()).map_err(|_| PackError::Header)?;
    let manifest_len = u32::try_from(manifest.len()).map_err(|_| PackError::Limits)?;
    let mut out = Vec::with_capacity(DOMAIN.len() + 6 + kid.len() + manifest.len());
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&kid_len.to_be_bytes());
    out.extend_from_slice(kid.as_bytes());
    out.extend_from_slice(&manifest_len.to_be_bytes());
    out.extend_from_slice(manifest);
    Ok(out)
}

// ── the verified pack ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackEntry {
    /// `<definition id>.toml`
    pub name: String,
    pub text: String,
}

/// A pack whose signature verified and whose entries match the signed manifest. The definitions in
/// it are STILL TEXT: nothing has parsed them (policy.rs does, next).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPack {
    pub kid: String,
    pub name: String,
    pub pack_version: u64,
    pub schema: u32,
    pub entries: Vec<PackEntry>,
    /// SHA-256 of the whole pack file.
    pub sha256: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    name: String,
    pack_version: u64,
    schema: u32,
    #[serde(default)]
    entries: Vec<ManifestEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    name: String,
    sha256: String,
    size: u64,
}

struct Header<'a> {
    kid: &'a str,
    signature: [u8; 64],
    manifest_len: usize,
    /// The offset of the first manifest byte.
    body: usize,
}

fn parse_header(bytes: &[u8]) -> Result<Header<'_>, PackError> {
    use base64::Engine;
    // four lines, each ended by \n, inside the first MAX_HEADER_BYTES bytes
    let limit = bytes.len().min(MAX_HEADER_BYTES);
    let mut lines: Vec<&[u8]> = Vec::with_capacity(4);
    let mut start = 0usize;
    for (i, b) in bytes[..limit].iter().enumerate() {
        if *b == b'\n' {
            lines.push(&bytes[start..i]);
            start = i + 1;
            if lines.len() == 4 {
                break;
            }
        }
    }
    if lines.len() < 4 {
        return Err(if bytes.len() < MAX_HEADER_BYTES {
            PackError::Truncated
        } else {
            PackError::Header
        });
    }
    fn text(l: &[u8]) -> Result<&str, PackError> {
        if l.iter().all(|b| (0x20..0x7f).contains(b)) {
            std::str::from_utf8(l).map_err(|_| PackError::Header)
        } else {
            Err(PackError::Header)
        }
    }
    if text(lines[0])? != MAGIC_LINE {
        return Err(PackError::Header);
    }
    let kid = text(lines[1])?
        .strip_prefix("kid ")
        .ok_or(PackError::Header)?;
    if !kid_ok(kid) {
        return Err(PackError::Header);
    }
    let sig_b64 = text(lines[2])?
        .strip_prefix("sig ")
        .ok_or(PackError::Header)?;
    if sig_b64.len() > 128 {
        return Err(PackError::Header);
    }
    let signature: [u8; 64] = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(PackError::Header)?;
    let n = text(lines[3])?
        .strip_prefix("manifest ")
        .ok_or(PackError::Header)?;
    // decimal digits only, no sign, no leading zero, no padding
    if n.is_empty()
        || n.len() > 7
        || !n.bytes().all(|b| b.is_ascii_digit())
        || (n.len() > 1 && n.starts_with('0'))
    {
        return Err(PackError::Header);
    }
    let manifest_len: usize = n.parse().map_err(|_| PackError::Header)?;
    if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
        return Err(PackError::Limits);
    }
    Ok(Header {
        kid,
        signature,
        manifest_len,
        body: start,
    })
}

/// Verify a pack file against the key list: the whole of section "The container". The order matters
/// and is the contract: size, header, key, SIGNATURE, and only then the manifest is parsed, the entries
/// are cut and hashed. Never panics, whatever the bytes.
pub fn verify_pack(bytes: &[u8], keys: &PackKeys) -> Result<VerifiedPack, PackError> {
    if keys.is_empty() {
        return Err(PackError::NoKeys);
    }
    if bytes.len() > MAX_PACK_BYTES {
        return Err(PackError::TooLarge);
    }
    let header = parse_header(bytes)?;
    let key = keys.key_for(header.kid)?;
    let manifest_end = header
        .body
        .checked_add(header.manifest_len)
        .filter(|end| *end <= bytes.len())
        .ok_or(PackError::Truncated)?;
    let manifest_bytes = &bytes[header.body..manifest_end];

    // 1. the signature, before a byte of the manifest is parsed
    let message = signed_message(header.kid, manifest_bytes)?;
    key.verify_strict(&message, &Signature::from_bytes(&header.signature))
        .map_err(|_| PackError::BadSignature)?;

    // 2. the manifest (signed, so from here on the publisher's own words)
    let manifest_text = std::str::from_utf8(manifest_bytes).map_err(|_| PackError::Manifest)?;
    let manifest: Manifest = toml::from_str(manifest_text).map_err(|_| PackError::Manifest)?;
    if manifest.format != FORMAT_VERSION || manifest.schema != SUPPORTED_SCHEMA {
        return Err(PackError::Manifest);
    }
    if !pack_name_ok(&manifest.name) {
        return Err(PackError::Manifest);
    }
    // the version floor of the BUILD (VEZHA-208 S3b): the version is the signed manifest's own, so this is
    // judged after the signature and before a byte of an entry is cut; no file of the host is consulted
    if manifest.pack_version < keys.floor {
        return Err(PackError::BelowFloor);
    }
    if manifest.entries.is_empty() || manifest.entries.len() > MAX_ENTRIES {
        return Err(PackError::Limits);
    }

    // 3. the entries: names, order, sizes, hashes
    let mut offset = manifest_end;
    let mut previous: Option<&str> = None;
    let mut entries = Vec::with_capacity(manifest.entries.len());
    for listed in &manifest.entries {
        if !entry_name_ok(&listed.name) {
            return Err(PackError::EntryName);
        }
        if previous.is_some_and(|p| p >= listed.name.as_str()) {
            return Err(PackError::DuplicateEntry);
        }
        previous = Some(&listed.name);
        let size = usize::try_from(listed.size)
            .ok()
            .filter(|s| *s > 0 && *s <= MAX_ENTRY_BYTES)
            .ok_or(PackError::Limits)?;
        let end = offset
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or(PackError::EntrySize)?;
        let body = &bytes[offset..end];
        let want = hex_decode_lower(&listed.sha256)
            .filter(|h| h.len() == 32)
            .ok_or(PackError::Manifest)?;
        if Sha256::digest(body).as_slice() != want.as_slice() {
            return Err(PackError::EntryHash);
        }
        let text = std::str::from_utf8(body).map_err(|_| PackError::NotUtf8)?;
        entries.push(PackEntry {
            name: listed.name.clone(),
            text: text.to_string(),
        });
        offset = end;
    }
    if offset != bytes.len() {
        return Err(PackError::TrailingBytes);
    }
    Ok(VerifiedPack {
        kid: header.kid.to_string(),
        name: manifest.name,
        pack_version: manifest.pack_version,
        schema: manifest.schema,
        entries,
        sha256: Sha256::digest(bytes).into(),
    })
}

// ── building a pack (the signer tool and the tests) ──────────────────────────────────────────────

/// Make a pack. `entries` are `(file name, bytes)`; they are sorted by name here. The signer tool and
/// the tests use it; the agent itself never signs.
#[cfg_attr(not(test), allow(dead_code))]
pub fn build_pack(
    key: &SigningKey,
    kid: &str,
    name: &str,
    pack_version: u64,
    entries: &[(String, Vec<u8>)],
) -> Result<Vec<u8>, String> {
    use base64::Engine;
    if !kid_ok(kid) {
        return Err("the key id is not [A-Za-z0-9._-]{1,32}".into());
    }
    // a manifest is TOML and a TOML integer is 64 bits SIGNED: a larger version would be a pack no agent reads
    if i64::try_from(pack_version).is_err() {
        return Err("the pack version is above 9223372036854775807 (a TOML integer)".into());
    }
    if !pack_name_ok(name) {
        return Err("the pack name is not [a-z][a-z0-9_-]{0,31}".into());
    }
    let mut sorted: Vec<&(String, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest = format!(
        "format = {FORMAT_VERSION}\nname = \"{name}\"\npack_version = {pack_version}\nschema = {SUPPORTED_SCHEMA}\n"
    );
    for (entry_name, body) in &sorted {
        manifest.push_str(&format!(
            "\n[[entries]]\nname = \"{entry_name}\"\nsha256 = \"{}\"\nsize = {}\n",
            hex_encode(&Sha256::digest(body)),
            body.len()
        ));
    }
    let message = signed_message(kid, manifest.as_bytes()).map_err(|e| e.class().to_string())?;
    let signature = key.sign(&message);
    let mut out = format!(
        "{MAGIC_LINE}\nkid {kid}\nsig {}\nmanifest {}\n",
        base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        manifest.len()
    )
    .into_bytes();
    out.extend_from_slice(manifest.as_bytes());
    for (_, body) in sorted {
        out.extend_from_slice(body);
    }
    Ok(out)
}
