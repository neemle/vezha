//! The MCP access token (VEZHA-25 A3): its shape, its generation, its hash, its name and lifetime
//! rules, and the ONE reader of it from a request.
//!
//! A token is `vzm_` and 43 characters of unpadded base64url (32 random bytes from the operating
//! system's generator). It is shown once, when it is minted. Only its SHA-256 is stored
//! (`mcp_tokens.token_hash`, with the first 12 characters as `token_prefix` for the list); the plain
//! token is held by [`GeneratedToken`] until the caller has shown it, which prints nothing of itself
//! (`Debug` is redacted), and it never reaches a log line, an audit row or a query.
//!
//! The credential of `/mcp` is read from `Authorization: Bearer ...` and from nowhere else
//! ([`bearer_from_headers`]): not the `auth_token` cookie the browser routes accept, so a page in a
//! browser can never act with a cookie it did not choose to send, and an MCP token is never mistaken
//! for a Keycloak token (it has its own prefix; `/mcp` never asks the identity provider, and on the REST
//! API `fetch_oidc_profile`, the one call that reaches the provider, refuses a `vzm_` credential locally,
//! so a token pointed at the wrong URL is never forwarded; slice A4, tested with the provider's call count).

use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::TryRngCore;
use sha2::{Digest, Sha256};

/// The prefix every MCP token has. A leak scan of a repository or a log can look for it.
pub(crate) const TOKEN_PREFIX: &str = "vzm_";
/// Random bytes behind a token (256 bits).
const SECRET_BYTES: usize = 32;
/// Characters of the encoded secret (unpadded base64url of 32 bytes).
const ENCODED_LEN: usize = 43;
/// Characters of a whole token.
pub(crate) const TOKEN_LEN: usize = TOKEN_PREFIX.len() + ENCODED_LEN;
/// How much of a token is kept in the clear (for the list): the prefix and 8 characters.
pub(crate) const DISPLAY_PREFIX_LEN: usize = TOKEN_PREFIX.len() + 8;

/// The default lifetime of a token, 7 days, and the longest one, 30 days. Every token expires.
pub(crate) const TTL_DEFAULT_SECS: i64 = 7 * 24 * 3600;
pub(crate) const TTL_MAX_SECS: i64 = 30 * 24 * 3600;
/// The longest name of a token (the column's CHECK says the same).
pub(crate) const NAME_MAX_CHARS: usize = 64;

/// A token just minted: the plain text (to show once), its stored prefix and its hash.
pub(crate) struct GeneratedToken {
    plain: String,
    pub(crate) prefix: String,
    pub(crate) hash: [u8; 32],
}

impl GeneratedToken {
    /// The plain token. The caller shows it once and drops this value; nothing else may keep it.
    pub(crate) fn expose(&self) -> &str {
        &self.plain
    }
}

impl std::fmt::Debug for GeneratedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedToken")
            .field("prefix", &self.prefix)
            .field("plain", &"<redacted>")
            .finish()
    }
}

/// Mints a token from the operating system's generator. `Err` when the generator fails: no token is
/// made from a weaker source.
pub(crate) fn generate() -> Result<GeneratedToken, String> {
    let mut secret = [0u8; SECRET_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut secret)
        .map_err(|err| format!("the system random generator failed: {err}"))?;
    Ok(from_secret(&secret))
}

/// The token a secret makes (split out so a test can build a known one).
pub(crate) fn from_secret(secret: &[u8; SECRET_BYTES]) -> GeneratedToken {
    let plain = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(secret));
    GeneratedToken {
        prefix: plain[..DISPLAY_PREFIX_LEN].to_string(),
        hash: hash(&plain),
        plain,
    }
}

/// The SHA-256 of a token: what is stored and what a lookup compares.
pub(crate) fn hash(plain: &str) -> [u8; 32] {
    Sha256::digest(plain.as_bytes()).into()
}

/// Does `text` have the shape of a token (`vzm_` and 43 base64url characters)? A text that does not
/// is refused before the database is asked: a flood of garbage costs no query.
pub(crate) fn looks_like_token(text: &str) -> bool {
    text.len() == TOKEN_LEN
        && text.starts_with(TOKEN_PREFIX)
        && text[TOKEN_PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The token of an `Authorization: Bearer <token>` header and NOTHING else: not the `auth_token`
/// cookie, not another scheme, not a query parameter. The one reader of an MCP credential; the
/// existing `extract_bearer_token` falls back to the cookie and must never be used for `/mcp`.
pub(crate) fn bearer_from_headers(headers: &HeaderMap) -> Option<&str> {
    crate::authorization_bearer_token(headers)
}

/// The lifetime of a new token: the requested seconds, the default when none, never over 30 days
/// and never under one minute.
pub(crate) fn clamp_ttl(requested_secs: Option<i64>) -> i64 {
    requested_secs
        .unwrap_or(TTL_DEFAULT_SECS)
        .clamp(60, TTL_MAX_SECS)
}

/// The name of a token as it is stored: trimmed, 1 to 64 characters, no control character. `None`
/// when it is not one.
pub(crate) fn valid_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    let chars = name.chars().count();
    if chars == 0 || chars > NAME_MAX_CHARS || name.chars().any(char::is_control) {
        return None;
    }
    Some(name.to_string())
}
