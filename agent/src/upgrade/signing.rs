//! Update signing, scheme v2 (VEZHA-61 slice A): a signed BUNDLE, a build-time KEY SET with a deny
//! list, and the checks an agent that embeds a key set makes before it downloads anything.
//!
//! # The bundle
//!
//! One JSON object, at most [`MAX_BUNDLE_BYTES`] bytes, in the `signature_b64` parameter of the
//! `UpgradeAgent` command (the backend already forwards the `<binary>.sig` sidecar verbatim in that
//! parameter; slice D makes the sidecar a bundle; the agent verifies everything, so the backend
//! cannot alter what was signed):
//!
//! ```json
//! {"v":2,"kid":"k2026a","scope":{"version":"0.9.0","os":"linux","arch":"x86_64","sha256":"<64 lowercase hex>"},"expiry":1900000000,"signature":"<base64, 64 bytes>"}
//! ```
//!
//! No other field is accepted (`deny_unknown_fields`, a repeated field is an error).
//!
//! # The signed message
//!
//! Ed25519 (`verify_strict`) over [`canonical_message`]:
//!
//! ```text
//! "vezha-agent-update/v2" 0x00
//! || u16be(len kid)     || kid
//! || u16be(len version) || version
//! || u16be(len os)      || os
//! || u16be(len arch)    || arch
//! || sha256 (the 32 raw bytes)
//! || expiry (u64 big endian, unix seconds)
//! ```
//!
//! The domain tag differs from v1 (`vezha-agent-update/v1\n...`), so a v1 signature is never a v2
//! one; every variable field is length-prefixed, so two different tuples never give the same
//! bytes. `os` and `arch` are Rust's `std::env::consts::{OS, ARCH}` names (`linux`, `macos`,
//! `windows`; `x86_64`, `aarch64`), `sha256` is the hash of the file AS SERVED. The golden vectors
//! are in `rust-backend/TESTING.md` (`## VEZHA-61 slice A`) and pinned by the tests of this module.
//!
//! # The key set
//!
//! Configured when the agent is BUILT (environment variables read by `option_env!`; unset or empty
//! means "no key set": the legacy flow, unsigned updates accepted with a warning):
//!
//! * `VEZHA_UPDATE_KEYS`: `kid:pubkeyhex[,kid:pubkeyhex]`, up to [`MAX_ACTIVE_KEYS`] keys;
//! * `VEZHA_UPDATE_REVOKED_KIDS`: `kid[,kid...]`, a kid that no bundle may use any more;
//! * `VEZHA_UPDATE_REVOKED_SHA256`: `hex[,hex...]`, binaries that may never be installed.
//!
//! With a key set the agent ENFORCES (see [`verify_offer`] and [`require_https`]). A key set that
//! does not parse never falls back to the legacy flow: every update is refused.
use super::{hex_decode, is_strictly_newer, parse_version, RunningBuild, UpdateScope};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

/// The bundle is a few hundred bytes; anything longer than this is refused before it is parsed.
pub(crate) const MAX_BUNDLE_BYTES: usize = 4096;
/// Two active keys: the current one and the next one (rotation without the ordering trap).
pub(crate) const MAX_ACTIVE_KEYS: usize = 2;
const MAX_REVOKED_KIDS: usize = 64;
const MAX_REVOKED_SHA256: usize = 256;
const MAX_KID_LEN: usize = 32;
const MAX_VERSION_LEN: usize = 64;
const MAX_PLATFORM_LEN: usize = 16;
/// Longest stretch of text from a bundle or a command that is quoted in a log line or a refusal.
pub(crate) const MAX_ECHO_CHARS: usize = 64;
/// Longest quoted parser message (it names a field and a position).
pub(crate) const MAX_ECHO_PARSER_CHARS: usize = 160;
/// The bundle format version the agent reads.
pub(crate) const BUNDLE_FORMAT: u32 = 2;
/// The domain-separation prefix of the signed message.
pub(crate) const DOMAIN: &[u8] = b"vezha-agent-update/v2\0";
/// The lowest floor of the clock: 2026-01-01T00:00:00Z. Used when the build does not say when it
/// was made (`VEZHA_BUILD_UNIX` unset or empty), and as the lower bound of every other floor.
pub(crate) const CLOCK_FLOOR_CONSTANT_UNIX: u64 = 1_767_225_600;

/// When the agent was built, unix seconds, set by the RELEASE (for instance from
/// `SOURCE_DATE_EPOCH` or the commit time): never read from the clock by a build script, which
/// would make the build irreproducible. Unset or empty: the constant floor alone.
const EMBEDDED_BUILD_UNIX: &str = match option_env!("VEZHA_BUILD_UNIX") {
    Some(s) => s,
    None => "",
};

/// Reads the build time written by the release: `Ok(None)` for an empty text, `Ok(Some(secs))` for
/// decimal digits that fit a `u64`, `Err(())` for anything else. `const`, so that a build with a
/// garbled `VEZHA_BUILD_UNIX` does not compile instead of silently losing its floor.
pub(crate) const fn parse_build_unix(text: &str) -> Result<Option<u64>, ()> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut value: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return Err(());
        }
        value = match value.checked_mul(10) {
            Some(v) => match v.checked_add((b - b'0') as u64) {
                Some(v) => v,
                None => return Err(()),
            },
            None => return Err(()),
        };
        i += 1;
    }
    Ok(Some(value))
}

/// The instant before which the system clock is taken as NOT SET (a dead RTC reads 1970; with it
/// an expired bundle would look unexpired, so nothing is verified): the larger of the constant and
/// the build time. A binary cannot be older than itself, so the floor rises with every release
/// without a code change, and no signer cooperation is needed.
pub(crate) const fn clock_floor(build_unix: Option<u64>) -> u64 {
    match build_unix {
        Some(t) if t > CLOCK_FLOOR_CONSTANT_UNIX => t,
        _ => CLOCK_FLOOR_CONSTANT_UNIX,
    }
}

/// The floor of this build (see [`clock_floor`]).
pub(crate) const CLOCK_FLOOR_UNIX: u64 = match parse_build_unix(EMBEDDED_BUILD_UNIX) {
    Ok(build) => clock_floor(build),
    Err(()) => panic!("VEZHA_BUILD_UNIX must be empty or unix seconds (decimal digits)"),
};

/// The key set configured at build time (see the module documentation).
pub(crate) const EMBEDDED_KEYS: &str = match option_env!("VEZHA_UPDATE_KEYS") {
    Some(s) => s,
    None => "",
};
pub(crate) const EMBEDDED_REVOKED_KIDS: &str = match option_env!("VEZHA_UPDATE_REVOKED_KIDS") {
    Some(s) => s,
    None => "",
};
pub(crate) const EMBEDDED_REVOKED_SHA256: &str = match option_env!("VEZHA_UPDATE_REVOKED_SHA256") {
    Some(s) => s,
    None => "",
};

/// The keys an update may be signed with, and what is revoked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct KeySet {
    keys: Vec<(String, VerifyingKey)>,
    revoked_kids: Vec<String>,
    revoked_sha256: Vec<[u8; 32]>,
}

/// Text that came from a bundle or from a command, made safe to put in a log line or in the
/// `CommandResult` of a refusal: at most `max` characters (then `...`), every character that is
/// not printable ASCII (a control character, an escape sequence, a newline, a bidi override, any
/// non-ASCII text) written as an escape (`\n`, `\u{1b}`). Log forging needs a raw newline or ESC.
pub(crate) fn echo(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i == max {
            out.push_str("...");
            break;
        }
        out.extend(c.escape_default());
    }
    out
}

fn kid_ok(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= MAX_KID_LEN
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn platform_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PLATFORM_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A SHA-256 as 64 lowercase hex characters (the only spelling a bundle or a deny list may use).
fn sha256_from_lower_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex_decode(s)?.try_into().ok()
}

/// `a,b,c` into its parts: a blank string is no entries; an empty entry is an error.
fn list_entries<'a>(spec: &'a str, what: &str, max: usize) -> Result<Vec<&'a str>, String> {
    if spec.trim().is_empty() {
        return Ok(Vec::new());
    }
    let entries: Vec<&str> = spec.split(',').map(str::trim).collect();
    if entries.iter().any(|e| e.is_empty()) {
        return Err(format!("{what}: an empty entry"));
    }
    if entries.len() > max {
        return Err(format!("{what}: more than {max} entries"));
    }
    Ok(entries)
}

impl KeySet {
    /// The key set the build embeds; an `Err` means the configuration is malformed and every
    /// update must be refused (it must never read as "no key set").
    pub(crate) fn embedded() -> Result<Self, String> {
        Self::parse(
            EMBEDDED_KEYS,
            EMBEDDED_REVOKED_KIDS,
            EMBEDDED_REVOKED_SHA256,
        )
    }

    /// Parses the three build-time specifications (see the module documentation). Strict: a
    /// malformed kid, a key that is not 32 bytes of hex or a weak point, a repeated kid or key, more
    /// than [`MAX_ACTIVE_KEYS`] keys, an empty list entry and an upper-case or short hash are errors.
    pub(crate) fn parse(
        keys: &str,
        revoked_kids: &str,
        revoked_sha256: &str,
    ) -> Result<Self, String> {
        let mut set = KeySet::default();
        for entry in list_entries(keys, "VEZHA_UPDATE_KEYS", MAX_ACTIVE_KEYS)? {
            let (kid, hex) = entry
                .split_once(':')
                .ok_or_else(|| "VEZHA_UPDATE_KEYS: an entry is not kid:hex".to_string())?;
            if !kid_ok(kid) {
                return Err("VEZHA_UPDATE_KEYS: a malformed kid".to_string());
            }
            let bytes: [u8; 32] =
                hex_decode(hex)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| {
                        format!("VEZHA_UPDATE_KEYS: the key of {kid} is not 32 bytes of hex")
                    })?;
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| format!("VEZHA_UPDATE_KEYS: the key of {kid} is not a curve point"))?;
            if key.is_weak() {
                return Err(format!("VEZHA_UPDATE_KEYS: the key of {kid} is a weak key"));
            }
            if set.keys.iter().any(|(k, v)| k == kid || *v == key) {
                return Err(format!("VEZHA_UPDATE_KEYS: {kid} repeats a kid or a key"));
            }
            set.keys.push((kid.to_string(), key));
        }
        for kid in list_entries(revoked_kids, "VEZHA_UPDATE_REVOKED_KIDS", MAX_REVOKED_KIDS)? {
            if !kid_ok(kid) {
                return Err("VEZHA_UPDATE_REVOKED_KIDS: a malformed kid".to_string());
            }
            set.revoked_kids.push(kid.to_string());
        }
        for hash in list_entries(
            revoked_sha256,
            "VEZHA_UPDATE_REVOKED_SHA256",
            MAX_REVOKED_SHA256,
        )? {
            set.revoked_sha256
                .push(sha256_from_lower_hex(hash).ok_or_else(|| {
                    "VEZHA_UPDATE_REVOKED_SHA256: an entry is not 64 lowercase hex characters"
                        .to_string()
                })?);
        }
        Ok(set)
    }

    /// With at least one key configured the agent enforces; with none it is the legacy flow.
    pub(crate) fn is_enforcing(&self) -> bool {
        !self.keys.is_empty()
    }

    fn is_kid_revoked(&self, kid: &str) -> bool {
        self.revoked_kids.iter().any(|k| k == kid)
    }

    fn is_sha_revoked(&self, sha: &[u8; 32]) -> bool {
        self.revoked_sha256.iter().any(|s| s == sha)
    }

    fn key_for(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.iter().find(|(k, _)| k == kid).map(|(_, v)| v)
    }
}

/// The key set and the transport rule that goes with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdatePolicy {
    pub(crate) keys: KeySet,
    /// The download URL must be `https` (always true when a key set is embedded).
    pub(crate) https_only: bool,
}

impl UpdatePolicy {
    pub(crate) fn from_keys(keys: KeySet) -> Self {
        let https_only = keys.is_enforcing();
        Self { keys, https_only }
    }

    /// The policy of this build; an `Err` (a malformed key set) refuses every update.
    pub(crate) fn embedded() -> Result<Self, String> {
        KeySet::embedded().map(Self::from_keys)
    }

    /// TESTS ONLY: let the keyed flow download from a plain-http listener on 127.0.0.1.
    #[cfg(test)]
    #[allow(dead_code)] // used by the unix-only `keyed` tests
    pub(crate) fn plaintext_for_tests(mut self) -> Self {
        self.https_only = false;
        self
    }
}

/// The download URL of an enforcing agent: `https`, with a host and no user info. (Redirects are
/// held to the same host and never from https to http by `redirect_allowed`.)
pub(crate) fn require_https(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid download_url: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "download refused: this agent verifies signed updates and downloads them over https \
             only, the url uses {:?}",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("download refused: the url has no host or carries user info".to_string());
    }
    Ok(())
}

/// First pass over a bundle: only the format number, whatever else the object holds.
#[derive(Deserialize)]
struct FormatProbe {
    v: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBundle {
    v: u32,
    kid: String,
    scope: WireScope,
    expiry: u64,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireScope {
    version: String,
    os: String,
    arch: String,
    sha256: String,
}

/// A parsed bundle: every field is in its final, validated form. Nothing here is TRUSTED until
/// [`verify_offer`] has checked the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bundle {
    pub kid: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub sha256: [u8; 32],
    pub expiry: u64,
    pub signature: [u8; 64],
}

/// Parses and validates a bundle (see the module documentation); never panics, whatever the text.
pub(crate) fn parse_bundle(text: &str) -> Result<Bundle, String> {
    use base64::Engine;
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "the signature bundle is longer than {MAX_BUNDLE_BYTES} bytes"
        ));
    }
    let text = text.trim();
    if !text.starts_with('{') {
        return Err(
            "the signature is not a v2 bundle (an unscoped v1 signature is no longer accepted)"
                .to_string(),
        );
    }
    // The format number first, with a parser that tolerates every other field: a bundle of a
    // format this agent does not read is refused as such, not for the field it added. Anything the
    // probe cannot read (not an object, a repeated or missing `v`) is left to the strict parse
    // below, which says why.
    if let Ok(FormatProbe { v: Some(v) }) = serde_json::from_str::<FormatProbe>(text) {
        if v.as_u64() != Some(u64::from(BUNDLE_FORMAT)) {
            return Err(format!(
                "bundle format {} is not supported by this agent (it reads {BUNDLE_FORMAT})",
                echo(&v.to_string(), MAX_ECHO_CHARS)
            ));
        }
    }
    let wire: WireBundle = serde_json::from_str(text).map_err(|e| {
        format!(
            "the signature bundle is malformed: {}",
            echo(&e.to_string(), MAX_ECHO_PARSER_CHARS)
        )
    })?;
    if wire.v != BUNDLE_FORMAT {
        return Err(format!(
            "the signature bundle has format {}, this agent reads {BUNDLE_FORMAT}",
            wire.v
        ));
    }
    if !kid_ok(&wire.kid) {
        return Err("the signature bundle has a malformed kid".to_string());
    }
    let scope = wire.scope;
    if scope.version.len() > MAX_VERSION_LEN || parse_version(&scope.version).is_none() {
        return Err("the signature bundle has a version that is not a version number".to_string());
    }
    if !platform_ok(&scope.os) || !platform_ok(&scope.arch) {
        return Err("the signature bundle has a malformed os or arch".to_string());
    }
    let sha256 = sha256_from_lower_hex(&scope.sha256).ok_or_else(|| {
        "the signature bundle has a sha256 that is not 64 lowercase hex characters".to_string()
    })?;
    if wire.signature.len() > 128 {
        return Err("the signature bundle has an oversized signature".to_string());
    }
    let signature: [u8; 64] = base64::engine::general_purpose::STANDARD
        .decode(wire.signature.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "the signature bundle's signature is not 64 bytes of base64".to_string())?;
    Ok(Bundle {
        kid: wire.kid,
        version: scope.version,
        os: scope.os,
        arch: scope.arch,
        sha256,
        expiry: wire.expiry,
        signature,
    })
}

fn push_prefixed(out: &mut Vec<u8>, field: &str) -> Result<(), String> {
    let len = u16::try_from(field.len()).map_err(|_| "a signed field is too long".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field.as_bytes());
    Ok(())
}

/// The exact bytes a bundle's signature is made over (see the module documentation).
pub(crate) fn canonical_message(
    kid: &str,
    version: &str,
    os: &str,
    arch: &str,
    sha256: &[u8; 32],
    expiry: u64,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(DOMAIN.len() + 8 + kid.len() + version.len() + 48);
    out.extend_from_slice(DOMAIN);
    push_prefixed(&mut out, kid)?;
    push_prefixed(&mut out, version)?;
    push_prefixed(&mut out, os)?;
    push_prefixed(&mut out, arch)?;
    out.extend_from_slice(sha256);
    out.extend_from_slice(&expiry.to_be_bytes());
    Ok(out)
}

/// What the `UpgradeAgent` command says, to be matched against the signed scope.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Offer<'a> {
    /// `target_version`
    pub target_version: &'a str,
    /// `expected_sha256` (hex, any case)
    pub expected_sha256: &'a str,
    /// `target_os`, `target_arch`, `signature_expires`, when the command carries them
    pub command_scope: &'a UpdateScope,
}

/// A bundle that passed every check made before the download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    pub kid: String,
    pub version: String,
    pub sha256_hex: String,
    pub expiry: u64,
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every refusal an enforcing agent makes BEFORE it downloads anything: the bundle is present and
/// well formed; its kid is not revoked and is in the key set; the signature verifies (strictly)
/// over the canonical message; the signed version is the offered one and strictly newer than the
/// running one (no downgrade, no repeat); the platform is the running one; the signed hash is the
/// offered one and is not on the deny list; the bundle has not expired; the clock is set. After
/// the download the caller compares the hash of what arrived with [`Verified::sha256_hex`].
pub(crate) fn verify_offer(
    keys: &KeySet,
    bundle_text: &str,
    offer: &Offer<'_>,
    running: &RunningBuild,
    now_unix: u64,
) -> Result<Verified, String> {
    // The length comes first: `trim` of a long blank text is a scan of all of it.
    if bundle_text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "the signature bundle is longer than {MAX_BUNDLE_BYTES} bytes"
        ));
    }
    if bundle_text.trim().is_empty() {
        return Err(
            "signed updates required but cloud sent no signature; refusing to upgrade".into(),
        );
    }
    let bundle = parse_bundle(bundle_text)?;
    if keys.is_kid_revoked(&bundle.kid) {
        return Err(format!("the signing key {} is revoked", bundle.kid));
    }
    let key = keys.key_for(&bundle.kid).ok_or_else(|| {
        format!(
            "the signing key {} is not in this agent's key set",
            bundle.kid
        )
    })?;
    let message = canonical_message(
        &bundle.kid,
        &bundle.version,
        &bundle.os,
        &bundle.arch,
        &bundle.sha256,
        bundle.expiry,
    )?;
    key.verify_strict(&message, &Signature::from_bytes(&bundle.signature))
        .map_err(|e| format!("signature verification failed: {e}"))?;

    // The signature is genuine: now the scope it covers must be the update on offer, for this
    // build, and still valid.
    if now_unix < CLOCK_FLOOR_UNIX {
        return Err(format!(
            "the system clock is not set (it reads {now_unix}); a signature's expiry cannot be judged"
        ));
    }
    if bundle.version != offer.target_version {
        return Err(format!(
            "the signature is for version {}, the update offered is {}",
            bundle.version,
            echo(offer.target_version, MAX_ECHO_CHARS)
        ));
    }
    if !is_strictly_newer(&bundle.version, &running.version)? {
        return Err(format!(
            "refusing a downgrade or a repeat: the update is version {}, this agent is {}",
            bundle.version, running.version
        ));
    }
    if bundle.os != running.os {
        return Err(format!(
            "the update is for the operating system {}, this agent runs on {}",
            bundle.os, running.os
        ));
    }
    if bundle.arch != running.arch {
        return Err(format!(
            "the update is for the architecture {}, this agent runs on {}",
            bundle.arch, running.arch
        ));
    }
    let cmd = offer.command_scope;
    if cmd.os.as_ref().is_some_and(|o| *o != bundle.os)
        || cmd.arch.as_ref().is_some_and(|a| *a != bundle.arch)
        || cmd.expiry_unix.is_some_and(|e| e != bundle.expiry)
    {
        return Err("the command's platform or expiry contradicts the signed bundle".to_string());
    }
    let sha256_hex = lower_hex(&bundle.sha256);
    if !offer.expected_sha256.eq_ignore_ascii_case(&sha256_hex) {
        return Err("the signed checksum is not the checksum offered".to_string());
    }
    if keys.is_sha_revoked(&bundle.sha256) {
        return Err(format!("the binary {sha256_hex} is on the deny list"));
    }
    if bundle.expiry <= now_unix {
        return Err(format!(
            "the signature expired (at {}, it is now {now_unix})",
            bundle.expiry
        ));
    }
    Ok(Verified {
        kid: bundle.kid,
        version: bundle.version,
        sha256_hex,
        expiry: bundle.expiry,
    })
}
