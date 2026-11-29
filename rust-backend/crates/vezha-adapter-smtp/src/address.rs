//! The address parser of the sender, for the callers that must read an address the way the sender does (VEZHA-36 O4b).
//!
//! The backend decides what it may mail BEFORE it mails (`is_mailable_address` of a channel's address, the per-address and per-domain caps of
//! the verification mail) and must read the text exactly as [`crate::SmtpMailer`] will: `Name <a@x.test>` is `a@x.test` to both, and a text the
//! sender refuses is never stored. That is lettre's `Mailbox` parser, the one the message builder uses (`message::build_message`): one parser,
//! not two. It is exported here so that the backend names no mail library at all.

use lettre::message::Mailbox;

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
pub fn parse_mailbox(text: &str) -> Option<ParsedMailbox> {
    let mailbox: Mailbox = text.parse().ok()?;
    Some(ParsedMailbox {
        user: mailbox.email.user().to_string(),
        domain: mailbox.email.domain().to_string(),
    })
}
