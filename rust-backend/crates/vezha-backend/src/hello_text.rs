//! The one sanitiser for the free text an agent sends about itself (VEZHA-169).
//!
//! An agent's join request and hello carry strings the backend stores and the UI shows: the
//! hostname (it becomes the server's `name` and `hostname`), `os`, `agent_version` and `arch`.
//! They are client-supplied, so before they are stored they are cut to a documented length
//! and stripped of the characters that break a line, a log, a table cell or the direction of
//! the text around them. The call is NEVER a rejection: an agent in the field keeps
//! connecting, and a value that is empty afterwards takes the same path an empty value always
//! took (`unknown` for a hostname, `NULL` for a version, "keep the old value" for an arch).
//!
//! # The rule
//!
//! * dropped (not replaced): every `char::is_control()` (C0 and C1 controls: NUL, tab, line
//!   feed, carriage return, ESC, DEL, ...), the bidirectional controls U+061C, U+200E, U+200F,
//!   U+202A..=U+202E and U+2066..=U+2069, the line and paragraph separators U+2028 and U+2029
//!   and the byte order mark U+FEFF;
//! * leading and trailing white space is trimmed;
//! * the result is cut at `max_bytes` on a `char` boundary (never in the middle of a multi-byte
//!   character);
//! * everything else is kept as it came: other Unicode (an IDN hostname, an accented OS name),
//!   spaces inside the text, and markup (`<script>`) as inert text. HTML escaping is the
//!   renderer's job (Angular interpolation escapes), not the store's: escaping here would
//!   change what an operator reads in an API client.
//!
//! The text is a value to hand to a database parameter, never to log: callers do not echo it.
//!
//! # Where it is applied
//!
//! At the two places where the client text becomes stored values, both AFTER the check that
//! says the caller may speak at all: `JoinWithOtp` (once the one-time code is accepted) and the
//! hello (once the identity HMAC is verified). The HMAC is computed over the raw bytes the
//! agent signed (`session_id`, the nonce, the timestamp), so nothing is sanitised before it.

/// A hostname: the longest DNS name (RFC 1035).
pub(crate) const HOSTNAME_MAX_BYTES: usize = 253;
/// An agent version: semver plus build metadata is far shorter.
pub(crate) const AGENT_VERSION_MAX_BYTES: usize = 64;
/// Any other free-text field that is stored (`os`, `arch`).
pub(crate) const OTHER_TEXT_MAX_BYTES: usize = 128;
/// A server name or alias an admin types in (`PUT .../servers/{id}`): the same bound as the
/// hostname a server is first named after, so a rename cannot be longer than an enrolment.
pub(crate) const SERVER_LABEL_MAX_BYTES: usize = 253;

/// True for a character `sanitize_hello_text` drops.
fn is_dropped(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{FEFF}'
        )
}

/// `value` without the dropped characters, trimmed, and cut at the last `char` boundary that
/// fits in `max_bytes`. May be empty. Reads at most the characters it keeps plus the dropped
/// ones around them: a 100 000-byte value costs one pass and one allocation of `max_bytes`.
pub(crate) fn sanitize_hello_text(value: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(max_bytes.min(value.len()));
    for c in value.chars() {
        if is_dropped(c) {
            continue;
        }
        if out.is_empty() && c.is_whitespace() {
            continue;
        }
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out.truncate(out.trim_end().len());
    out
}

/// [`sanitize_hello_text`], `None` when nothing is left (the "field not sent" path).
pub(crate) fn stored_hello_text(value: &str, max_bytes: usize) -> Option<String> {
    let clean = sanitize_hello_text(value, max_bytes);
    if clean.is_empty() { None } else { Some(clean) }
}
