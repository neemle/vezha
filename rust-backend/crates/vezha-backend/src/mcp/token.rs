//! The MCP access token (VEZHA-25 A3): its shape, its generation, its hash, its name and lifetime
//! rules, and the ONE reader of it from a request.
//!
//! A token is `vzm_`, a 6 character PUBLIC id and 43 characters of unpadded base64url (the SECRET: 32
//! random bytes from the operating system's generator). The public id is a separate random value that is
//! never computed from the secret, so showing it leaks no bit of the secret (QA-A3-17). The token is
//! shown once, when it is minted. Only its SHA-256 is stored (`mcp_tokens.token_hash`, with `vzm_` and
//! the public id, 10 characters, as `token_prefix` for the list: enough to tell a token apart on the
//! list and in a client's configuration); the plain token is held by [`GeneratedToken`] until the caller
//! has shown it, which prints nothing of itself (`Debug` is redacted), and it never reaches a log line,
//! an audit row or a query.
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
/// Characters of the public id (36 random bits, independent of the secret) and the random bytes they
/// are made of (6 bytes encode to 8 characters, the first 6 are kept).
pub(crate) const PUBLIC_ID_LEN: usize = 6;
const PUBLIC_ID_BYTES: usize = 6;
/// Characters of a whole token.
pub(crate) const TOKEN_LEN: usize = TOKEN_PREFIX.len() + PUBLIC_ID_LEN + ENCODED_LEN;
/// How much of a token is kept in the clear (for the list): `vzm_` and the public id, NOTHING of the
/// secret.
pub(crate) const DISPLAY_PREFIX_LEN: usize = TOKEN_PREFIX.len() + PUBLIC_ID_LEN;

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
    let mut public = [0u8; PUBLIC_ID_BYTES];
    let mut os = rand::rngs::OsRng;
    os.try_fill_bytes(&mut secret)
        .and_then(|()| os.try_fill_bytes(&mut public))
        .map_err(|err| format!("the system random generator failed: {err}"))?;
    Ok(from_parts(&public, &secret))
}

/// The token a public id and a secret make (split out so a test can build a known one). The public id
/// is its own random value: it is never computed from the secret.
pub(crate) fn from_parts(
    public: &[u8; PUBLIC_ID_BYTES],
    secret: &[u8; SECRET_BYTES],
) -> GeneratedToken {
    let public_id = &URL_SAFE_NO_PAD.encode(public)[..PUBLIC_ID_LEN];
    let plain = format!(
        "{TOKEN_PREFIX}{public_id}{}",
        URL_SAFE_NO_PAD.encode(secret)
    );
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

/// Does `text` have the shape of a token (`vzm_`, the 6 character public id and the 43 character secret, all base64url)? A text that does not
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
///
/// The scheme is matched case-insensitively (RFC 7235; QA-A3-02: some MCP clients send `bearer`) and
/// one run of spaces may follow it; a tab, a comma list or a trailing blank is no credential (the shape
/// check, [`looks_like_token`], refuses what is left). Only THIS reader is lenient: the shared one the
/// browser routes use is unchanged.
pub(crate) fn bearer_from_headers(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| rest.trim_start_matches(' '))
}

/// The lifetime of a new token: the requested seconds, the default when none, never over 30 days
/// and never under one minute.
#[cfg_attr(not(test), allow(dead_code))] // A4 refuses a lifetime over the limit instead of clamping it; the tests pin the clamp
pub(crate) fn clamp_ttl(requested_secs: Option<i64>) -> i64 {
    requested_secs
        .unwrap_or(TTL_DEFAULT_SECS)
        .clamp(60, TTL_MAX_SECS)
}

/// A character that must never reach a stored name or an audit text: a control character (C0, DEL, C1),
/// a character that reorders or hides text (the bidi marks and overrides U+061C, U+200E, U+200F,
/// U+202A to U+202E, U+2066 to U+2069), the line and paragraph separators (U+2028, U+2029) and the
/// zero-width and invisible ones (U+180E, U+200B to U+200D, U+2060 to U+2064, U+FEFF). QA-A3-08: a name
/// that carries them can render as something else, or as a line break, in a screen that does not strip
/// them.
pub(crate) fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// The name of a token as it is stored: trimmed, 1 to 64 characters, no control, bidi, separator or
/// zero-width character ([`is_unsafe_char`]). `None` when it is not one.
pub(crate) fn valid_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    let chars = name.chars().count();
    if chars == 0 || chars > NAME_MAX_CHARS || name.chars().any(is_unsafe_char) {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// QA-A3-17: what the list shows (`vzm_` and the public id) is independent of the secret: the same
    /// public id with another secret gives the same prefix, another public id another prefix, and the whole
    /// rest of the token is the secret.
    #[test]
    fn the_shown_prefix_is_the_public_id_and_holds_no_bit_of_the_secret() {
        let (p1, p2) = ([1u8; 6], [2u8; 6]);
        let (s1, s2) = ([7u8; 32], [9u8; 32]);
        let (a, b, c) = (
            from_parts(&p1, &s1),
            from_parts(&p1, &s2),
            from_parts(&p2, &s1),
        );
        assert_eq!(
            a.prefix, b.prefix,
            "the prefix does not depend on the secret"
        );
        assert_ne!(a.hash, b.hash);
        assert_ne!(a.prefix, c.prefix, "it does depend on the public id");
        assert_eq!(a.prefix.len(), DISPLAY_PREFIX_LEN);
        assert_eq!(DISPLAY_PREFIX_LEN, 10);
        assert!(a.prefix.starts_with(TOKEN_PREFIX));
        assert_eq!(
            &a.expose()[DISPLAY_PREFIX_LEN..],
            URL_SAFE_NO_PAD.encode(s1)
        );
        assert!(looks_like_token(a.expose()) && a.expose().len() == TOKEN_LEN);
        // two generated tokens share nothing but the `vzm_` (36 random bits of public id each)
        let (x, y) = (generate().unwrap(), generate().unwrap());
        assert_ne!(x.prefix, y.prefix);
    }
}
