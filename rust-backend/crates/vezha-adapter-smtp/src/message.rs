//! The message of one mail: built exactly as `send_email_classified` builds it today (lettre's builder: From, To, Subject, a
//! `Content-Type: text/plain` header, the body; lettre adds `Date` and the `Content-Transfer-Encoding` it picks), in the same order, so that
//! the failure that is reported first is the one reported today (the sender, then the recipient, then the build).
//!
//! No `Message-ID` today, and none here: the relay assigns it (golden test `the_data_section_is_todays_bytes`). There was no `MIME-Version`
//! either with lettre 0.11.24; lettre 0.11.25 writes `MIME-Version: 1.0` for every message built with `MessageBuilder::body` (AUDIT-2: the
//! lock moved to 0.11.26 for RUSTSEC-2026-0665 .. -0669, and this is the one change of the bytes that comes with it, see rust-backend/TESTING.md
//! `## AUDIT-2`), so the data section differs from the one of the old implementation by that one header.
//!
//! What is new is a CHECK of the finished bytes ([`verify`]) before anything is sent: lettre encodes a subject or a display name that holds
//! a line break (RFC 2047 words) and refuses an address with one, so today no header can be injected through them; the check makes that
//! a property of THIS crate instead of one of the lettre version in the lock: the header block has exactly the seven headers the builder
//! writes, once each, with no bare CR / LF / NUL in it, no line of the message is longer than the 998 octets RFC 5322 allows (lettre does
//! not fold a long ASCII subject or display name: today such a mail is sent with a 2000-octet line and the relay decides), and the envelope
//! is one sender and one recipient.

use lettre::Message;
use lettre::address::Envelope;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use vezha_application::Mail;

/// RFC 5322 section 2.1.1: no line of a message is longer than 998 octets, CRLF excluded.
pub(crate) const MAX_LINE: usize = 998;

/// The headers of the message, lower case: the ones the builder writes and no others. `mime-version` is written by lettre >= 0.11.25 for
/// every message built with `MessageBuilder::body` (RFC 2045 section 4: a message with a `Content-Type` carries `MIME-Version: 1.0`); it is
/// the only header of this list that the previous lettre (0.11.24) did not write.
const HEADERS: [&str; 7] = [
    "from",
    "to",
    "subject",
    "content-type",
    "content-transfer-encoding",
    "mime-version",
    "date",
];

/// Why a message could not be built (the three `0x00FF0008..A` stages of the port).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuildFailure {
    /// The configured sender does not parse.
    InvalidFrom,
    /// The recipient does not parse.
    InvalidTo,
    /// lettre refused the message, or the finished bytes failed [`verify`].
    BuildMessage,
}

/// The lettre message of `mail` sent from `from`.
pub(crate) fn build_message(from: &str, mail: &Mail) -> Result<Message, BuildFailure> {
    let from: Mailbox = from.parse().map_err(|_| BuildFailure::InvalidFrom)?;
    let to: Mailbox = mail.to.parse().map_err(|_| BuildFailure::InvalidTo)?;
    // An address literal (`ops@[1.2.3.4]`, `a@[IPv6:::1]`) as the recipient stays a build failure, as it was with lettre 0.11.24: that
    // version wrote the address but could not read it back from the headers, so the message had no recipient left (`BuildMessage`).
    // lettre >= 0.11.26 reads literals back (and would send to them); the backend's address check, its per-domain budgets and its tests
    // were made for "refused", and nobody configures an IP literal as a mail recipient, so the refusal is kept, now explicit (AUDIT-2).
    if to.email.domain().starts_with('[') {
        return Err(BuildFailure::BuildMessage);
    }
    Message::builder()
        .from(from)
        .to(to)
        .subject(mail.subject.as_str())
        .header(ContentType::TEXT_PLAIN)
        .body(mail.body.clone())
        .map_err(|_| BuildFailure::BuildMessage)
}

/// The message of `mail` as it goes on the wire, checked: the envelope and the bytes of the data section (without the dot-stuffing the
/// transport adds).
pub(crate) fn build_checked(from: &str, mail: &Mail) -> Result<(Envelope, Vec<u8>), BuildFailure> {
    let message = build_message(from, mail)?;
    let bytes = message.formatted();
    verify(&bytes, message.envelope())?;
    Ok((message.envelope().clone(), bytes))
}

/// The check of the finished bytes (see the module comment). `Err(BuildMessage)` when one rule is broken.
pub(crate) fn verify(bytes: &[u8], envelope: &Envelope) -> Result<(), BuildFailure> {
    if envelope.from().is_none() || envelope.to().len() != 1 {
        return Err(BuildFailure::BuildMessage);
    }
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n");
    let head = match split {
        Some(at) => &bytes[..at],
        None => bytes,
    };
    // the header block: only CRLF breaks, no NUL, and the seven headers once each
    for (i, b) in head.iter().enumerate() {
        let bad = match b {
            0 => true,
            b'\r' => head.get(i + 1) != Some(&b'\n'),
            b'\n' => i == 0 || head[i - 1] != b'\r',
            _ => false,
        };
        if bad {
            return Err(BuildFailure::BuildMessage);
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            continue; // a folded continuation of the header above
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return Err(BuildFailure::BuildMessage);
        };
        let name = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
        if !HEADERS.contains(&name.as_str()) || seen.contains(&name) {
            return Err(BuildFailure::BuildMessage);
        }
        seen.push(name);
    }
    if seen.len() != HEADERS.len() {
        return Err(BuildFailure::BuildMessage);
    }
    // no line of the whole message is longer than RFC 5322 allows
    if bytes
        .split(|b| *b == b'\n')
        .any(|line| line.strip_suffix(b"\r").unwrap_or(line).len() > MAX_LINE)
    {
        return Err(BuildFailure::BuildMessage);
    }
    Ok(())
}
