//! The address parser of the sender, for the callers that must read an address the way the sender does (VEZHA-36 O4b).
//!
//! The backend decides what it may mail BEFORE it mails (`is_mailable_address` of a channel's address, the per-address and per-domain caps of
//! the verification mail) and must read the text exactly as [`crate::SmtpMailer`] will: `Name <a@x.test>` is `a@x.test` to both, and a text the
//! sender refuses is never stored. That is lettre's `Mailbox` parser, the one the message builder uses (`message::build_message`): one parser,
//! not two. It is exported here so that the backend names no mail library at all.

use lettre::message::Mailbox;
use vezha_application::Mail;

use crate::message::build_checked;

/// The sender of the probe message `parse_mailbox` builds (only its shape matters: the recipient is what is probed).
const PROBE_FROM: &str = "probe@vezha.invalid";

/// What a mailbox text names: the address part, as written (the user may be a quoted string, the domain keeps its case and its Unicode
/// spelling: nothing is folded here, the callers fold what they need for their own key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMailbox {
    /// The local part (`a` of `a@x.test`; `"a b"` with its quotes when it was written quoted).
    pub user: String,
    /// The domain (`x.test`).
    pub domain: String,
}

/// The mailbox `text` names, or `None` when the sender would refuse it (`MailStage::InvalidTo` / `InvalidFrom`): a control character, a list
/// of addresses, a second `@`, an empty part, a domain that is not one. The text is NOT trimmed (the sender does not trim it).
///
/// And a text the sender could not BUILD a message for: a display name so long that the `To:` line passes the 998 octets of RFC 5322 (about 990
/// octets of ASCII; a non-ASCII name is folded into encoded words and never does). The parser reads such a text, the sender refuses the finished
/// message (`MailStage::BuildMessage`, which the notification worker dead-letters), so the backend must not STORE it: it asks this function
/// (VEZHA-36 O4b QA, D2: the corpus of the backend's address check held one that was accepted at channel creation and refused at every send).
pub fn parse_mailbox(text: &str) -> Option<ParsedMailbox> {
    let mailbox: Mailbox = text.parse().ok()?;
    let probe = Mail {
        to: text.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    };
    build_checked(PROBE_FROM, &probe).ok()?;
    Some(ParsedMailbox {
        user: mailbox.email.user().to_string(),
        domain: mailbox.email.domain().to_string(),
    })
}
