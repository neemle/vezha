//! What an HTTP answer means for the caller (VEZHA-208 S7a): the status code to a [`ChannelErrorKind`]. One table for all fourteen
//! channels; a channel only overrides what it does with a SUCCESS (the remote id it reads out of the body).
//!
//! | status | kind | why |
//! |---|---|---|
//! | 2xx | success | |
//! | 3xx | `Redirected` | redirects are never followed |
//! | 401, 403 | `Unauthorized` | the credentials are wrong or revoked |
//! | 408 | `Unavailable` | the destination timed out waiting for us: a later attempt can pass |
//! | 429 | `RateLimited` | with the `Retry-After` seconds when the destination sent them |
//! | other 4xx | `Rejected` | the destination understood and refused (a revoked webhook is a 404 here) |
//! | 5xx | `Unavailable` | the destination failed |
//! | anything else (1xx) | `Rejected` | not an answer to a POST |
//!
//! The detail is `http <status>`, plus the destination's own error WORD when the body is one (`invalid_payload`, `no_text`: lowercase
//! letters and underscores, at most 32 of them). Any other body text is dropped: it is the destination's, it can be long, and it is
//! the one place a hostile or confused server could put text of its choosing into a log line.

use std::time::Duration;

use vezha_application::{ChannelError, ChannelErrorKind};

use crate::client::HttpResponse;

/// The longest `Retry-After` honoured (a destination that says "a day" is rate limiting us for good: the caller's own backoff
/// decides what to do with that, not an unbounded sleep).
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);

/// `Retry-After` as delta-seconds (the HTTP-date form is not read: it needs a clock and no channel uses it).
pub(crate) fn parse_retry_after(value: &str) -> Option<Duration> {
    let seconds: u64 = value.trim().parse().ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

/// The error of a non-success `response`, or `None` for a 2xx.
pub(crate) fn failure_of(response: &HttpResponse) -> Option<ChannelError> {
    let status = response.status;
    let kind = match status {
        200..=299 => return None,
        300..=399 => ChannelErrorKind::Redirected,
        401 | 403 => ChannelErrorKind::Unauthorized,
        408 => ChannelErrorKind::Unavailable,
        429 => ChannelErrorKind::RateLimited {
            retry_after: response.retry_after,
        },
        400..=499 => ChannelErrorKind::Rejected,
        500..=599 => ChannelErrorKind::Unavailable,
        _ => ChannelErrorKind::Rejected,
    };
    let mut detail = format!("http {status}");
    if let Some(word) = error_word(&response.body) {
        detail.push_str(" (");
        detail.push_str(&word);
        detail.push(')');
    }
    Some(ChannelError::new(kind, detail))
}

/// The destination's error word in a body that is nothing but one (Slack answers `invalid_payload`, `no_text`, `invalid_token`).
fn error_word(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?.trim();
    let ok = !text.is_empty()
        && text.len() <= 32
        && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    ok.then(|| text.to_string())
}
