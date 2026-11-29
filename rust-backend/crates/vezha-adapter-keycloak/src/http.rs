//! The HTTP side of the adapter: the one `reqwest` client (the backend's: `json` + `rustls-tls`, the whole-call timeout of
//! `OIDC_HTTP_TIMEOUT`, the proxy behaviour of the reqwest default), the redirect rule, the bounded body read and the path
//! segment of a user id.
//!
//! Three things differ from the reference code on purpose, each a hardening that no honest answer meets (and a test that pins it):
//!
//! * **redirects**: reqwest follows up to ten redirects to ANY host by default, and a 307 / 308 re-sends the request body, which
//!   for the token endpoint is the client secret or the password. The adapter follows a redirect only to the SAME host (and the
//!   same port, unless it is the http -> https upgrade of the same host), never from https to http, at most ten of them
//!   ([`redirect_allowed`]); any other 3xx answer is returned as it is, and so reads as a refused call (SSRF, secret exfiltration).
//!   The reference followed a redirect to ANOTHER PORT of the same host (another service, with the secret re-sent on a 307 / 308);
//!   the adapter does not, and nothing in a stack's URLs needs it (the provider's own redirects stay on its host and port).
//!   The budget of ten is the reference's (eleven requests for a loop), not nine;
//! * **bodies**: an answer is read up to [`MAX_BODY_BYTES`], not without a bound ([`read_body`]);
//! * **ids**: a user id is one path segment, percent-encoded, and the ids that would walk the path (`""`, `.`, `..`) are refused
//!   before anything is sent ([`user_path`]).

use std::fmt;
use std::time::Duration;

use reqwest::redirect::{Attempt, Policy};
use reqwest::{Response, Url};

use crate::config::MAX_BODY_BYTES;

/// How many redirects one call follows: ten, the reference's (reqwest's default) budget. A loop of redirects therefore costs the
/// first request and ten follows (eleven requests), and the eleventh redirect is the "too many redirects" error.
const MAX_REDIRECTS: usize = 10;

/// The adapter could not build its HTTP client (the TLS backend failed to initialise). `Display` is the backend's message.
#[derive(Debug)]
pub struct BuildError(());

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("failed to build OIDC HTTP client")
    }
}

impl std::error::Error for BuildError {}

/// The client every exchange goes through.
#[derive(Clone)]
pub(crate) struct Http {
    pub(crate) client: reqwest::Client,
}

impl Http {
    pub(crate) fn new(timeout: Duration) -> Result<Self, BuildError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(redirect_policy())
            .build()
            .map_err(|_| BuildError(()))?;
        Ok(Http { client })
    }
}

fn redirect_policy() -> Policy {
    Policy::custom(|attempt: Attempt| {
        // `previous()` holds the URL of the first request too, so it is `MAX_REDIRECTS + 1` long at the attempt to follow the
        // `MAX_REDIRECTS + 1`-th redirect: reqwest's own `Policy::limited` compares with `>` for the same reason.
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let allowed = match attempt.previous().last() {
            Some(from) => redirect_allowed(from, attempt.url()),
            None => false,
        };
        if allowed {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Whether a redirect from `from` to `to` may be followed: the same host, and the same port or the default port of an
/// http -> https upgrade of that host. A redirect to another host, to another port of the same host, from https to http, to a
/// scheme that is neither, or to a URL that carries credentials is not.
pub fn redirect_allowed(from: &Url, to: &Url) -> bool {
    let schemes_ok = matches!(
        (from.scheme(), to.scheme()),
        ("http", "http") | ("https", "https") | ("http", "https")
    );
    if !schemes_ok {
        return false;
    }
    if !to.username().is_empty() || to.password().is_some() {
        return false;
    }
    let (Some(a), Some(b)) = (from.host_str(), to.host_str()) else {
        return false;
    };
    if !a.eq_ignore_ascii_case(b) {
        return false;
    }
    let upgrade = from.scheme() == "http" && to.scheme() == "https";
    upgrade || from.port_or_known_default() == to.port_or_known_default()
}

/// Why an answer's body could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyError {
    /// More than [`MAX_BODY_BYTES`] (announced by `Content-Length` or counted while reading).
    TooLarge,
    /// The connection failed (or timed out) while the body was read.
    Transport,
}

/// The body of `response`, read up to [`MAX_BODY_BYTES`] and not past it.
pub(crate) async fn read_body(mut response: Response) -> Result<Vec<u8>, BodyError> {
    read_body_limited(&mut response, MAX_BODY_BYTES).await
}

pub(crate) async fn read_body_limited(
    response: &mut Response,
    limit: usize,
) -> Result<Vec<u8>, BodyError> {
    if response
        .content_length()
        .is_some_and(|announced| announced > limit as u64)
    {
        return Err(BodyError::TooLarge);
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > limit {
                    return Err(BodyError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(_) => return Err(BodyError::Transport),
        }
    }
}

/// The percent-encoding of one path segment: everything but the unreserved characters of RFC 3986 (`A-Z a-z 0-9 - . _ ~`) is
/// written `%XX`, so a `/`, `?`, `#`, `\`, `%` or a control character in an id cannot leave the segment.
pub(crate) fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[usize::from(other >> 4)]));
                out.push(char::from(b"0123456789ABCDEF"[usize::from(other & 0x0F)]));
            }
        }
    }
    out
}

/// `/users/{id}{tail}` with the id as ONE encoded segment, or `None` when the id cannot be a segment: empty (the path would be
/// the user LIST), or `.` / `..` (the URL parser resolves them, and a `%2e` spelling too, so `..` would address the realm, not
/// a user).
pub(crate) fn user_path(id: &str, tail: &str) -> Option<String> {
    if id.is_empty() || id == "." || id == ".." {
        return None;
    }
    Some(format!("/users/{}{tail}", encode_segment(id)))
}
