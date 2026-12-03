//! An outbox row of the policy store goes through the S7 channel service as the message the policy made of it
//! (VEZHA-208 S9b): the severity (a clear is a clear), the dedupe key that groups the notices of one alert, the id
//! that stays the same for one row, and the minimum severity of the channel, which the channel service applies and
//! the policy does not repeat. The dispatcher of S7d-2 is exactly this loop with the targets resolved into channels.

use std::sync::Arc;

use uuid::Uuid;
use vezha_domain::notification_policy::{
    AlertKey, Notice, NoticeKind, Severity as PolicySeverity, Target, notice_identity,
};

use crate::channel_repo::{MinSeverity, RetryPolicy};
use crate::channels::{ChannelService, CreateChannel, SendOutcome, SendThrough, SkipReason};
use crate::notification::{ChannelConfig, ChannelRegistry};
use crate::policy_message::{MessageText, message_for};
use crate::policy_repo::OutboxEntry;
use crate::testing::{
    CONTRACT_LIMITS, ChannelFixture, InMemoryChannels, KIND_VAULT, ManualClock, RecordingChannel,
    TestCipher, block_on,
};

struct Rig {
    service: ChannelService,
    vault: Arc<RecordingChannel>,
    cluster: Uuid,
    channel: Uuid,
}

/// The channel service over the double store with one channel kind, and the store.
fn service_over_a_store() -> (ChannelService, Arc<RecordingChannel>, Arc<InMemoryChannels>) {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let fields = (&["url", "token"][..], &["room"][..]);
    let vault = Arc::new(RecordingChannel::with_fields(
        KIND_VAULT, fields.0, fields.1,
    ));
    let registry = Arc::new(ChannelRegistry::new(vec![vault.clone()]).expect("one kind"));
    let cipher = Arc::new(TestCipher::new(9));
    let store = Arc::new(InMemoryChannels::new(
        clock.clone(),
        registry.clone(),
        cipher,
    ));
    let service = ChannelService::new(
        store.clone(),
        store.clone(),
        registry,
        clock,
        CONTRACT_LIMITS,
    );
    (service, vault, store)
}

fn rig(min_severity: MinSeverity) -> Rig {
    let (service, vault, store) = service_over_a_store();
    let owner = block_on(store.user());
    let cluster = block_on(store.cluster(owner));
    let channel = Uuid::from_u128(1);
    let config = ChannelConfig::new()
        .with("url", "u")
        .with("token", "t")
        .with("room", "r");
    let create = CreateChannel {
        id: channel,
        cluster_id: cluster,
        actor: owner,
        client_ip: None,
        kind: KIND_VAULT.to_string(),
        display_name: None,
        config,
        enabled: true,
        min_severity,
        retry: RetryPolicy::DEFAULT,
    };
    block_on(service.create(create)).expect("a channel");
    Rig {
        service,
        vault,
        cluster,
        channel,
    }
}

fn entry(rig: &Rig, id: i64, kind: NoticeKind, severity: PolicySeverity, step: u32) -> OutboxEntry {
    let key = AlertKey {
        cluster: rig.cluster,
        server: Uuid::from_u128(2),
        rule: Uuid::from_u128(10),
        dim: "d".to_string(),
    };
    let notice = Notice {
        kind,
        keys: vec![key],
        severity,
        target: Target::Channel(rig.channel),
        route: Some(Uuid::from_u128(5)),
        step,
        opened_at: 100,
    };
    OutboxEntry {
        id,
        cluster: rig.cluster,
        identity: notice_identity(&notice),
        notice,
        created_at: 100,
        sent_at: None,
    }
}

fn send(rig: &Rig, entry: &OutboxEntry) -> SendOutcome {
    let words = MessageText {
        title: "disk".to_string(),
        body: "full".to_string(),
        ..MessageText::default()
    };
    let cmd = SendThrough {
        cluster_id: rig.cluster,
        channel_id: rig.channel,
        message: message_for(entry, words),
        attempt: 1,
    };
    block_on(rig.service.send(cmd)).expect("a report").outcome
}

#[test]
fn the_channel_service_applies_the_minimum_severity_to_the_message_the_policy_made() {
    let rig = rig(MinSeverity::Critical);
    let warning = entry(&rig, 1, NoticeKind::Alert, PolicySeverity::Warning, 0);
    assert_eq!(
        send(&rig, &warning),
        SendOutcome::Skipped(SkipReason::BelowMinSeverity)
    );
    let critical = entry(&rig, 2, NoticeKind::Escalation, PolicySeverity::Critical, 1);
    assert!(matches!(
        send(&rig, &critical),
        SendOutcome::Delivered { .. }
    ));
    let clear = entry(&rig, 3, NoticeKind::Clear, PolicySeverity::Warning, 0);
    let outcome = send(&rig, &clear);
    assert!(
        matches!(outcome, SendOutcome::Delivered { .. }),
        "a clear is never below a minimum: {outcome:?}"
    );
}

#[test]
fn the_messages_of_one_alert_share_a_dedupe_key_and_each_row_has_its_own_id() {
    let rig = rig(MinSeverity::Warning);
    let rows = [
        entry(&rig, 1, NoticeKind::Alert, PolicySeverity::Warning, 0),
        entry(&rig, 2, NoticeKind::Escalation, PolicySeverity::Critical, 1),
        entry(&rig, 3, NoticeKind::Clear, PolicySeverity::Critical, 0),
    ];
    for row in &rows {
        assert!(matches!(send(&rig, row), SendOutcome::Delivered { .. }));
    }
    let sent = rig.vault.sent();
    assert_eq!(sent.len(), 3);
    assert!(
        sent.iter()
            .all(|message| message.dedupe_key == sent[0].dedupe_key)
    );
    let mut ids: Vec<Uuid> = sent.iter().map(|message| message.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3, "a message id is different for every row");
    let severities: Vec<&str> = sent.iter().map(|m| m.severity.as_str()).collect();
    assert_eq!(severities, ["warning", "critical", "clear"]);
}

#[test]
fn a_retry_of_one_row_sends_the_same_message_id() {
    let rig = rig(MinSeverity::Warning);
    let row = entry(&rig, 7, NoticeKind::Alert, PolicySeverity::Critical, 0);
    assert!(matches!(send(&rig, &row), SendOutcome::Delivered { .. }));
    assert!(matches!(send(&rig, &row), SendOutcome::Delivered { .. }));
    let sent = rig.vault.sent();
    assert_eq!(sent[0].id, sent[1].id);
}
