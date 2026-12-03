//! From an outbox row to the message a channel sends (VEZHA-208 S9b): the part of the mapping that is the policy's and
//! needs no other store, so the dispatcher of S7d-2 does not re-derive it. The words of the message (title, body,
//! links) are the evaluator's: they need the rule name and the server name, which only the caller of the engine knows;
//! they come in as [`MessageText`].
//!
//! * the severity of a `Clear` notice is [`crate::Severity::Clear`], whatever the alert's was;
//! * the dedupe key groups the notices of ONE alert (the warning, the critical, the clear and the repeats share it):
//!   the key of the alert; a digest has no single alert, so its key is `digest:` and the notice identity;
//! * the id of the message is stable for one outbox row and different for every row: the first 128 bits of the notice
//!   identity, exclusive-or the row id, so a retry of a delivery keeps it and two rows never share it.

use std::collections::BTreeMap;

use uuid::Uuid;
use vezha_domain::notification_policy::{Notice, NoticeKind, Severity as PolicySeverity};

use crate::notification::{MessageLink, NotificationMessage, Severity};
use crate::policy_repo::OutboxEntry;

/// The words a message carries, composed by the caller of the engine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageText {
    /// A one-line summary.
    pub title: String,
    /// The details.
    pub body: String,
    /// Structured context (`host`, `rule`, ...); the policy adds `alerts` (the number of alerts a digest holds).
    pub labels: BTreeMap<String, String>,
    /// Links, in the order to show them.
    pub links: Vec<MessageLink>,
}

/// The severity a channel sees for `notice`.
pub fn message_severity(notice: &Notice) -> Severity {
    if notice.kind == NoticeKind::Clear {
        return Severity::Clear;
    }
    match notice.severity {
        PolicySeverity::Warning => Severity::Warning,
        PolicySeverity::Critical => Severity::Critical,
    }
}

/// The key that groups the messages of one alert at a destination that deduplicates.
pub fn message_dedupe_key(entry: &OutboxEntry) -> String {
    match (&entry.notice.kind, entry.notice.keys.as_slice()) {
        (NoticeKind::Digest, _) | (_, []) | (_, [_, _, ..]) => format!("digest:{}", entry.identity),
        (_, [only]) => only.dedupe_key(),
    }
}

/// The id of the message of `entry`.
pub fn message_id(entry: &OutboxEntry) -> Uuid {
    let head = entry.identity.get(..32).unwrap_or(&entry.identity);
    let bits = u128::from_str_radix(head, 16).unwrap_or_default();
    Uuid::from_u128(bits ^ u128::try_from(entry.id).unwrap_or_default())
}

/// The message of `entry` with the caller's words.
pub fn message_for(entry: &OutboxEntry, text: MessageText) -> NotificationMessage {
    let mut labels = text.labels;
    if entry.notice.keys.len() > 1 {
        labels.insert("alerts".to_string(), entry.notice.keys.len().to_string());
    }
    NotificationMessage {
        id: message_id(entry),
        severity: message_severity(&entry.notice),
        title: text.title,
        body: text.body,
        labels,
        dedupe_key: message_dedupe_key(entry),
        links: text.links,
    }
}
