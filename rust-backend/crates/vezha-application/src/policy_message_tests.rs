//! The mapping from an outbox row to the message a channel sends (VEZHA-208 S9b).

use std::collections::BTreeSet;

use uuid::Uuid;
use vezha_domain::notification_policy::{
    AlertKey, Notice, NoticeKind, Severity as PolicySeverity, Target, notice_identity,
};

use crate::notification::{MessageLink, Severity};
use crate::policy_message::{
    MessageText, message_dedupe_key, message_for, message_id, message_severity,
};
use crate::policy_repo::OutboxEntry;

fn key(rule: u128) -> AlertKey {
    AlertKey {
        cluster: Uuid::from_u128(1),
        server: Uuid::from_u128(2),
        rule: Uuid::from_u128(rule),
        dim: "d".to_string(),
    }
}

fn entry(id: i64, kind: NoticeKind, keys: Vec<AlertKey>, severity: PolicySeverity) -> OutboxEntry {
    let notice = Notice {
        kind,
        keys,
        severity,
        target: Target::Channel(Uuid::from_u128(11)),
        route: Some(Uuid::from_u128(5)),
        step: 0,
        opened_at: 100,
    };
    OutboxEntry {
        id,
        cluster: Uuid::from_u128(1),
        identity: notice_identity(&notice),
        notice,
        created_at: 100,
        sent_at: None,
    }
}

#[test]
fn a_clear_is_a_clear_whatever_the_severity_of_the_alert_was() {
    for severity in [PolicySeverity::Warning, PolicySeverity::Critical] {
        let e = entry(1, NoticeKind::Clear, vec![key(10)], severity);
        assert_eq!(message_severity(&e.notice), Severity::Clear);
    }
}

#[test]
fn every_other_kind_keeps_the_severity_of_the_alert() {
    for kind in [
        NoticeKind::Alert,
        NoticeKind::Escalation,
        NoticeKind::Repeat,
        NoticeKind::Digest,
    ] {
        let warning = entry(1, kind, vec![key(10)], PolicySeverity::Warning);
        let critical = entry(1, kind, vec![key(10)], PolicySeverity::Critical);
        assert_eq!(message_severity(&warning.notice), Severity::Warning);
        assert_eq!(message_severity(&critical.notice), Severity::Critical);
    }
}

#[test]
fn the_notices_of_one_alert_share_a_dedupe_key_and_a_digest_has_its_own() {
    let alert = key(10);
    let mut keys = BTreeSet::new();
    for kind in [
        NoticeKind::Alert,
        NoticeKind::Escalation,
        NoticeKind::Repeat,
        NoticeKind::Clear,
    ] {
        let e = entry(1, kind, vec![alert.clone()], PolicySeverity::Critical);
        keys.insert(message_dedupe_key(&e));
    }
    assert_eq!(keys, BTreeSet::from([alert.dedupe_key()]));
    let digest = entry(
        2,
        NoticeKind::Digest,
        vec![key(10), key(11)],
        PolicySeverity::Warning,
    );
    assert_eq!(
        message_dedupe_key(&digest),
        format!("digest:{}", digest.identity)
    );
    let nobody = entry(3, NoticeKind::Alert, Vec::new(), PolicySeverity::Warning);
    assert!(
        message_dedupe_key(&nobody).starts_with("digest:"),
        "no alert to key on"
    );
}

#[test]
fn the_id_of_a_message_is_stable_for_a_row_and_different_for_every_row() {
    let first = entry(7, NoticeKind::Alert, vec![key(10)], PolicySeverity::Warning);
    assert_eq!(message_id(&first), message_id(&first.clone()));
    let same_notice_next_row = OutboxEntry {
        id: 8,
        ..first.clone()
    };
    assert_ne!(message_id(&first), message_id(&same_notice_next_row));
    let other_notice = entry(
        7,
        NoticeKind::Repeat,
        vec![key(10)],
        PolicySeverity::Warning,
    );
    assert_ne!(message_id(&first), message_id(&other_notice));
    let ids: BTreeSet<Uuid> = (1..=500)
        .map(|id| {
            message_id(&OutboxEntry {
                id,
                ..first.clone()
            })
        })
        .collect();
    assert_eq!(ids.len(), 500);
}

#[test]
fn a_negative_row_id_or_a_short_identity_never_panics() {
    let mut e = entry(
        -1,
        NoticeKind::Alert,
        vec![key(10)],
        PolicySeverity::Warning,
    );
    let _ = message_id(&e);
    e.identity = "xyz".to_string();
    let _ = message_id(&e);
    e.identity = String::new();
    let _ = message_id(&e);
}

fn the_words() -> MessageText {
    MessageText {
        title: "disk".to_string(),
        body: "full".to_string(),
        labels: [("host".to_string(), "db1".to_string())].into(),
        links: vec![MessageLink {
            text: "incident".to_string(),
            url: "https://x.example/i/1".to_string(),
        }],
    }
}

#[test]
fn the_message_carries_the_words_of_the_caller() {
    let text = the_words();
    let single = entry(
        1,
        NoticeKind::Alert,
        vec![key(10)],
        PolicySeverity::Critical,
    );
    let message = message_for(&single, text.clone());
    assert_eq!(message.title, "disk");
    assert_eq!(message.body, "full");
    assert_eq!(message.links, text.links);
    assert_eq!(message.severity, Severity::Critical);
    assert_eq!(message.labels.get("host").map(String::as_str), Some("db1"));
    assert!(!message.labels.contains_key("alerts"));
}

#[test]
fn a_digest_message_counts_its_alerts() {
    let text = the_words();
    let digest = entry(
        2,
        NoticeKind::Digest,
        vec![key(10), key(11), key(12)],
        PolicySeverity::Warning,
    );
    let message = message_for(&digest, text);
    assert_eq!(message.labels.get("alerts").map(String::as_str), Some("3"));
    assert_eq!(message.id, message_id(&digest));
    assert_eq!(message.dedupe_key, message_dedupe_key(&digest));
}
