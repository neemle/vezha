//! The message of one mail: built exactly as `send_email_classified` builds it today (lettre's builder: From, To, Subject, a
//! `Content-Type: text/plain` header, the body; lettre adds `Date` and the `Content-Transfer-Encoding` it picks), in the same order, so that
//! the failure that is reported first is the one reported today (the sender, then the recipient, then the build).
//!
//! No `Message-ID` and no `MIME-Version` today, and none here: the relay assigns the first (golden test `golden_*`).

use lettre::Message;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use vezha_application::Mail;

/// Why a message could not be built (the three `0x00FF0008..A` stages of the port).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuildFailure {
    /// The configured sender does not parse.
    InvalidFrom,
    /// The recipient does not parse.
    InvalidTo,
    /// lettre refused the message (a header or body it cannot encode).
    BuildMessage,
}

/// The lettre message of `mail` sent from `from`.
pub(crate) fn build_message(from: &str, mail: &Mail) -> Result<Message, BuildFailure> {
    let from: Mailbox = from.parse().map_err(|_| BuildFailure::InvalidFrom)?;
    let to: Mailbox = mail.to.parse().map_err(|_| BuildFailure::InvalidTo)?;
    Message::builder()
        .from(from)
        .to(to)
        .subject(mail.subject.as_str())
        .header(ContentType::TEXT_PLAIN)
        .body(mail.body.clone())
        .map_err(|_| BuildFailure::BuildMessage)
}
