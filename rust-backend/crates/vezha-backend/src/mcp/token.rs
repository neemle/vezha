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

/// Does `text` hold an MCP token, however the reader framed it? True when `vzm_` starts a word (the
/// start of the text, or after anything that is not a character of a token or a `.`: a blank, a quote,
/// `=`, `:`, a comma ...) or when a whole token is the END of a run of token characters (`vzm_` and 49
/// more, and then no further token character: glued behind other characters, `junk` and a token). The
/// ONE test every call that would hand a credential to the identity provider makes first (the userinfo
/// call, and every field of a token-endpoint form: the code, the password and the refresh token), so a
/// token pointed at the wrong URL is never forwarded (QA-1, QA-2).
///
/// It is deliberately NOT "contains `vzm_`", and the run must END where the token does. A Keycloak JWT is
/// all base64url, so `vzm_` inside one of its segments is followed by 49 characters of the alphabet
/// almost always: the first version of this function stopped at "53 characters of the alphabet" and
/// refused about one JWT in 14 000 (4 given characters in 1 200), and the decision table of
/// `auth_f1_tl_tests` (560 signed tokens a run) tripped on it in the third database run of the final
/// tree. With the run ending at the token a JWT is refused only when a segment ENDS in `vzm_` and 49
/// characters (about 2 in 10 million), and no real token is missed: a client frames a token with a blank,
/// a quote, a separator or text in front of it, never with text on both sides of it and no separator.
pub(crate) fn mentions_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(found) = text[from..].find(TOKEN_PREFIX) {
        let at = from + found;
        let starts_a_word = at == 0 || !(is_token_byte(bytes[at - 1]) || bytes[at - 1] == b'.');
        let ends_a_run = bytes
            .get(at + TOKEN_PREFIX.len()..at + TOKEN_LEN)
            .is_some_and(|rest| rest.iter().all(|b| is_token_byte(*b)))
            && bytes
                .get(at + TOKEN_LEN)
                .is_none_or(|next| !is_token_byte(*next));
        if starts_a_word || ends_a_run {
            return true;
        }
        from = at + 1;
    }
    false
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// A character that must never reach a stored name, a root, an audit text or the text shown to an AI
/// client: a control character (C0, DEL, C1), the line and paragraph separators (U+2028, U+2029) and
/// every character that is invisible or reorders text, as a CLASS and not a list of the ones met so far
/// (QA-8, QA-11): the Unicode format characters (`Cf`: the soft hyphen, the Arabic marks, the zero-width
/// characters, the bidi marks and overrides, the invisible operators, the annotation marks), the
/// default-ignorable code points that are not `Cf` (U+034F, the Hangul fillers, the Mongolian and the
/// variation selectors U+FE00..FE0F), the whole plane-14 block U+E0000..E0FFF (the tag characters and
/// the variation selectors supplement, a way to hide text from a reader) and the unassigned code points
/// inside those blocks. QA-A3-08: a name that carries them can render as something else, or as a line
/// break, in a screen that does not strip them. The ONE predicate of the names, the roots and the shown
/// text (`tools::fs::sanitize`).
pub(crate) fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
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

    /// QA-1 and QA-2: a token is recognised however a reader framed it (a blank, a quote, `=`, a comma, a
    /// `.`, a word in front, glued to other characters, followed by more text), and a text that merely
    /// holds `vzm_` inside a long base64url run (a JWT) is not.
    #[test]
    fn a_token_is_recognised_in_every_framing_and_a_jwt_that_holds_the_prefix_is_not() {
        let token = generate().unwrap();
        let plain = token.expose();
        assert_eq!(plain.len(), TOKEN_LEN);
        for framed in [
            plain.to_string(),
            format!(" {plain}"),
            format!("  {plain}"),
            format!("\t{plain}"),
            format!("\"{plain}\""),
            format!("'{plain}'"),
            format!("={plain}"),
            format!("=\"{plain}"),
            format!("token: {plain}"),
            format!("x,{plain}"),
            format!("a;{plain}"),
            format!("Bearer {plain}"),
            format!("{plain}.more"),
            format!("{plain} trailing"),
            format!("{plain}\n"),
            format!("junk{plain}"),
            format!("a.b.{plain}"),
            format!("\u{e0041}{plain}"),
            format!("\u{e9}{plain}"),
            format!("pw!{plain}!"),
        ] {
            assert!(mentions_token(&framed), "{framed:?}");
        }
        // a prefix with nothing after it is a word of its own too
        for bare in ["vzm_", " vzm_x", "\"vzm_short", "a vzm_"] {
            assert!(mentions_token(bare), "{bare:?}");
        }
        // not tokens: the prefix inside a longer run of the alphabet, with no full token after it
        for other in [
            "",
            "eyJhbGciOiJSUzI1NiJ9.e30.not-a-token-vzm_1",
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.AAAAvzm_AAAA",
            "xvzm_short",
            "a-vzm_",
            "VZM_abc",
            "vzm-abc",
            "vz m_abc",
            "my.password.is.hunter2",
        ] {
            assert!(!mentions_token(other), "{other:?}");
        }
        // a JWT that holds the prefix INSIDE a segment, with 49 or more characters of the alphabet after
        // it (the first version of `mentions_token` refused these: one JWT in 14 000, found by the
        // decision table of `auth_f1_tl_tests`): not a token, at any place in any segment
        let (a, b) = ("A".repeat(80), "B".repeat(100));
        for jwt in [
            format!("eyJhbGciOiJSUzI1NiJ9.{a}vzm_{b}.{b}"),
            format!("eyJhbGciOiJSUzI1NiJ9.{a}vzm_{b}"),
            format!("eyJ{a}vzm_{b}.{b}.{a}"),
            format!("eyJhbGciOiJSUzI1NiJ9.{a}.{b}vzm_{a}{b}"),
            format!("eyJhbGciOiJSUzI1NiJ9.{a}vzm_{}-_", "9".repeat(60)),
        ] {
            assert!(!mentions_token(&jwt), "{jwt}");
        }
        // and a deterministic corpus of JWT-shaped texts of the size Keycloak issues (header, payload and
        // signature of base64url, 1 100 to 1 500 characters) holds no match
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for _ in 0..3000 {
            let mut jwt = String::from("eyJhbGciOiJSUzI1NiIsInR5cCI");
            for part in 0..2 {
                jwt.push('.');
                for _ in 0..(if part == 0 { 800 } else { 342 }) {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    jwt.push(char::from(alphabet[(state >> 58) as usize]));
                }
            }
            assert!(!mentions_token(&jwt), "{jwt}");
        }
    }

    /// QA-8 and QA-11: the ONE predicate of names, roots and shown text is a class, not a list.
    #[test]
    fn the_unsafe_character_predicate_is_one_class() {
        for c in [
            '\u{0}',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{600}',
            '\u{605}',
            '\u{61c}',
            '\u{6dd}',
            '\u{70f}',
            '\u{890}',
            '\u{891}',
            '\u{8e2}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180e}',
            '\u{180f}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2061}',
            '\u{2064}',
            '\u{2065}',
            '\u{2066}',
            '\u{2069}',
            '\u{206f}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{13430}',
            '\u{1343f}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            assert!(is_unsafe_char(c), "U+{:04X}", c as u32);
        }
        for c in [
            'a',
            'Z',
            '0',
            ' ',
            '/',
            '-',
            '_',
            '.',
            '\u{e9}',
            '\u{43f}',
            '\u{4f60}',
            '\u{1f600}',
            '\u{a0}',
            '\u{3000}',
            '\u{200a}',
            '\u{2010}',
            '\u{2027}',
            '\u{202f}',
            '\u{e1000}',
            '\u{fffc}',
            '\u{fffd}',
            '\u{10ffff}',
        ] {
            // (U+00A0 and the other blanks are visible spaces: trimmed or kept, not hidden)
            assert!(!is_unsafe_char(c), "U+{:04X}", c as u32);
        }
        assert_eq!(valid_name("ci bot").as_deref(), Some("ci bot"));
        for hidden in [
            "ci\u{e0041}bot",
            "ci\u{fe0f}bot",
            "ci\u{ad}bot",
            "ci\u{3164}bot",
        ] {
            assert_eq!(valid_name(hidden), None, "{hidden:?}");
        }
    }
}
