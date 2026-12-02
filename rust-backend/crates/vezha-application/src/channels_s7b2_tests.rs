//! Tests of the changes S7b-2 made to the channel use cases (VEZHA-208 S7b-2), over the in-memory double: the per-CLUSTER limit of the
//! test send (S7b-1 QA F-7), the cluster on `send` (F-8), the delivery log read through the cluster (F-9), a delete that opens no secret
//! (F-10), and the cluster in the context of a sealed secret (F-11).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use uuid::Uuid;

use crate::channel_repo::{ChannelRepo, MinSeverity, RetryPolicy, secret_context};
use crate::channels::{
    ChannelService, ChannelServiceError, CreateChannel, SendOutcome, SendThrough, SkipReason,
    TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW, TEST_SEND_MAX_PER_WINDOW, TEST_SEND_WINDOW, TestSend,
};
use crate::delivery_log::{DeliveryLog, OUTCOME_SKIPPED_MISSING};
use crate::notification::{ChannelConfig, ChannelRegistry, NotificationMessage, Severity};
use crate::secret_cipher::{SecretCipher, SecretError};
use crate::testing::{
    CONTRACT_LIMITS, ChannelFixture, InMemoryChannels, ManualClock, RecordingChannel, TestCipher,
    block_on, join_all,
};

const KIND: &str = "hook";

/// A cipher that counts its opens and can be switched into "no key".
struct CountingCipher {
    inner: TestCipher,
    broken: AtomicBool,
    opens: std::sync::atomic::AtomicUsize,
}

impl SecretCipher for CountingCipher {
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        self.inner.seal(context, plaintext)
    }

    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        if self.broken.load(Ordering::SeqCst) {
            return Err(SecretError::NotConfigured);
        }
        self.inner.open(context, sealed)
    }
}

struct Rig {
    clock: Arc<ManualClock>,
    store: Arc<InMemoryChannels>,
    hook: Arc<RecordingChannel>,
    cipher: Arc<CountingCipher>,
    registry: Arc<ChannelRegistry>,
    svc: ChannelService,
    cluster: Uuid,
    other: Uuid,
    owner: Uuid,
}

fn rig() -> Rig {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let hook = Arc::new(RecordingChannel::with_fields(KIND, &["url"], &["room"]));
    let registry = Arc::new(ChannelRegistry::new(vec![hook.clone()]).expect("one kind"));
    let cipher = Arc::new(CountingCipher {
        inner: TestCipher::new(7),
        broken: AtomicBool::new(false),
        opens: std::sync::atomic::AtomicUsize::new(0),
    });
    let store = Arc::new(InMemoryChannels::new(
        clock.clone(),
        registry.clone(),
        cipher.clone(),
    ));
    let svc = ChannelService::new(
        store.clone(),
        store.clone(),
        registry.clone(),
        clock.clone(),
        CONTRACT_LIMITS,
    );
    let owner = block_on(store.user());
    let cluster = block_on(store.cluster(owner));
    let other = block_on(store.cluster(owner));
    Rig {
        clock,
        store,
        hook,
        cipher,
        registry,
        svc,
        cluster,
        other,
        owner,
    }
}

fn create_in(rig: &Rig, cluster: Uuid, id: u128) {
    block_on(
        rig.svc.create(CreateChannel {
            id: Uuid::from_u128(id),
            cluster_id: cluster,
            actor: rig.owner,
            client_ip: None,
            kind: KIND.to_string(),
            display_name: Some(format!("c{id}")),
            config: ChannelConfig::new()
                .with("url", "https://hooks.example/s7b2-canary-1f3a9c")
                .with("room", "ops"),
            enabled: true,
            min_severity: MinSeverity::Warning,
            retry: RetryPolicy::DEFAULT,
        }),
    )
    .expect("create");
}

fn made(rig: &Rig, id: u128) {
    create_in(rig, rig.cluster, id);
}

fn test_in(rig: &Rig, cluster: Uuid, id: u128) -> Result<(), ChannelServiceError> {
    block_on(rig.svc.test_send(TestSend {
        cluster_id: cluster,
        id: Uuid::from_u128(id),
        actor: rig.owner,
        message_id: Uuid::from_u128(9000),
    }))
    .map(|_| ())
}

fn message() -> NotificationMessage {
    NotificationMessage {
        id: Uuid::from_u128(77),
        severity: Severity::Critical,
        title: "Disk is full".to_string(),
        body: "/ is 97% full".to_string(),
        labels: Default::default(),
        dedupe_key: "incident-17".to_string(),
        links: Vec::new(),
    }
}

fn send_in(
    rig: &Rig,
    cluster: Uuid,
    id: u128,
) -> Result<crate::channels::SendReport, ChannelServiceError> {
    block_on(rig.svc.send(SendThrough {
        cluster_id: cluster,
        channel_id: Uuid::from_u128(id),
        message: message(),
        attempt: 1,
    }))
}

fn limited(result: Result<(), ChannelServiceError>) -> bool {
    matches!(result, Err(ChannelServiceError::RateLimited { .. }))
}

// ---------------------------------------------------------------------------------------------------------------------
// F-7: the test send is limited per cluster too
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_numbers_of_the_s7b2_specification_are_pinned_by_value() {
    assert_eq!(TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW, 20);
    assert_eq!(TEST_SEND_MAX_PER_WINDOW, 5);
    assert_eq!(TEST_SEND_WINDOW, Duration::from_secs(60));
    let (cluster, channel) = (Uuid::from_u128(0xc1), Uuid::from_u128(0xc2));
    assert_eq!(
        secret_context(cluster, channel, "url"),
        format!("cluster/{cluster}/channel/{channel}/url"),
        "the context of a sealed secret names the cluster, the channel and the field"
    );
}

#[test]
fn a_cluster_takes_twenty_test_sends_a_minute_over_all_its_channels() {
    let rig = rig();
    for id in 1..=6 {
        made(&rig, id);
    }
    // four channels of five each: twenty, every channel within its own limit
    for id in 1..=4u128 {
        for _ in 0..TEST_SEND_MAX_PER_WINDOW {
            test_in(&rig, rig.cluster, id).expect("within both limits");
        }
    }
    assert_eq!(rig.hook.sent().len(), 20);
    // the twenty-first, on a channel that has sent none, is the CLUSTER's refusal
    assert!(limited(test_in(&rig, rig.cluster, 5)));
    assert_eq!(rig.hook.sent().len(), 20, "the refused one sent nothing");
    // another cluster has its own allowance
    create_in(&rig, rig.other, 50);
    test_in(&rig, rig.other, 50).expect("another cluster is not held to this one's limit");
    // a refused call took no slot of the channel it asked for: after the window all five of it are there
    rig.clock.advance_seconds(61);
    for _ in 0..TEST_SEND_MAX_PER_WINDOW {
        test_in(&rig, rig.cluster, 5).expect("the five slots of a channel that was refused once");
    }
    assert!(limited(test_in(&rig, rig.cluster, 5)));
}

#[test]
fn creating_and_deleting_channels_does_not_reset_the_cluster_limit() {
    let rig = rig();
    // twenty sends over four channels, then the four are deleted and a new one is made: the log still counts the cluster's twenty
    for id in 1..=4 {
        made(&rig, id);
        for _ in 0..TEST_SEND_MAX_PER_WINDOW {
            test_in(&rig, rig.cluster, id).unwrap();
        }
    }
    for id in 1..=4 {
        block_on(
            rig.svc
                .delete(rig.cluster, Uuid::from_u128(id), rig.owner, None),
        )
        .unwrap();
    }
    made(&rig, 9);
    assert!(
        limited(test_in(&rig, rig.cluster, 9)),
        "a channel made after the others were deleted does not get a fresh cluster allowance"
    );
    // and a second process (a restart, another replica), whose memory is empty, is held to the same number by the log
    let second = ChannelService::new(
        rig.store.clone(),
        rig.store.clone(),
        rig.registry.clone(),
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    assert!(matches!(
        block_on(second.test_send(TestSend {
            cluster_id: rig.cluster,
            id: Uuid::from_u128(9),
            actor: rig.owner,
            message_id: Uuid::from_u128(1),
        })),
        Err(ChannelServiceError::RateLimited { .. })
    ));
    rig.clock.advance_seconds(61);
    test_in(&rig, rig.cluster, 9).expect("the window moved");
}

#[test]
fn the_cluster_limit_holds_for_concurrent_callers() {
    let rig = rig();
    for id in 1..=8 {
        made(&rig, id);
    }
    // 8 channels x 5 = 40 asks at once: the channels would take them all, the cluster takes twenty
    let results = block_on(join_all(
        (0..40u128)
            .map(|n| {
                rig.svc.test_send(TestSend {
                    cluster_id: rig.cluster,
                    id: Uuid::from_u128(1 + n % 8),
                    actor: rig.owner,
                    message_id: Uuid::from_u128(5000 + n),
                })
            })
            .collect(),
    ));
    let ok = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(
        ok, 20,
        "forty at once over eight channels: twenty go, twenty are refused"
    );
    assert_eq!(rig.hook.sent().len(), 20);
}

#[test]
fn what_the_process_remembers_of_the_test_sends_is_swept() {
    let rig = rig();
    for id in 1..=3 {
        made(&rig, id);
        test_in(&rig, rig.cluster, id).unwrap();
    }
    assert_eq!(rig.svc.tracked_test_sends(), (3, 1));
    rig.clock.advance_seconds(61);
    made(&rig, 4);
    test_in(&rig, rig.cluster, 4).unwrap();
    assert_eq!(
        rig.svc.tracked_test_sends(),
        (1, 1),
        "the channels that were tested a window ago are forgotten"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// F-8: send carries the cluster
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_notification_is_never_sent_through_a_channel_of_another_cluster() {
    let rig = rig();
    made(&rig, 1);
    // the alert belongs to `other`: the channel is the other cluster's channel
    let report = send_in(&rig, rig.other, 1).expect("send");
    assert_eq!(report.outcome, SendOutcome::Skipped(SkipReason::Missing));
    assert!(
        rig.hook.sent().is_empty(),
        "nothing went to the destination"
    );
    // the attempt is in the log of the cluster the notification belongs to, never in the channel's own
    let theirs = block_on(DeliveryLog::list(
        rig.store.as_ref(),
        rig.other,
        Uuid::from_u128(1),
        None,
        10,
    ))
    .unwrap();
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].entry.outcome, OUTCOME_SKIPPED_MISSING);
    assert_eq!(theirs[0].entry.cluster_id, Some(rig.other));
    let owners = block_on(DeliveryLog::list(
        rig.store.as_ref(),
        rig.cluster,
        Uuid::from_u128(1),
        None,
        10,
    ))
    .unwrap();
    assert!(
        owners.is_empty(),
        "the channel's own cluster sees nothing of another cluster's alert"
    );
    // through its own cluster it goes
    let report = send_in(&rig, rig.cluster, 1).expect("send");
    assert!(matches!(report.outcome, SendOutcome::Delivered { .. }));
    assert_eq!(rig.hook.sent().len(), 1);
}

#[test]
fn the_cluster_of_a_send_is_decided_before_any_secret_is_opened() {
    let rig = rig();
    made(&rig, 1);
    let before = rig.cipher.opens.load(Ordering::SeqCst);
    // no key: through the wrong cluster the answer is still `Missing` (not a store failure), and nothing was opened
    rig.cipher.broken.store(true, Ordering::SeqCst);
    let report =
        send_in(&rig, rig.other, 1).expect("a foreign channel is Missing, not a store failure");
    assert_eq!(report.outcome, SendOutcome::Skipped(SkipReason::Missing));
    assert_eq!(
        rig.cipher.opens.load(Ordering::SeqCst),
        before,
        "the secrets of another cluster's channel were not unsealed"
    );
    // through the right cluster the missing key is the store's failure, as before
    assert!(matches!(
        send_in(&rig, rig.cluster, 1),
        Err(ChannelServiceError::Store(_))
    ));
}

#[test]
fn a_channel_that_is_not_there_or_is_a_legacy_one_is_missing_in_the_log_of_the_alerts_cluster() {
    let rig = rig();
    let legacy = block_on(rig.store.add_legacy(
        rig.owner,
        "Email",
        "{}",
        ChannelConfig::new().with("email", "a@example.test"),
        true,
    ));
    for id in [Uuid::from_u128(404), legacy] {
        let report = block_on(rig.svc.send(SendThrough {
            cluster_id: rig.cluster,
            channel_id: id,
            message: message(),
            attempt: 1,
        }))
        .expect("send");
        assert_eq!(report.outcome, SendOutcome::Skipped(SkipReason::Missing));
        let rows = block_on(DeliveryLog::list(
            rig.store.as_ref(),
            rig.cluster,
            id,
            None,
            10,
        ))
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.cluster_id, Some(rig.cluster));
    }
    assert!(rig.hook.sent().is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------
// F-9: the log is read through the cluster; F-10: delete opens nothing
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_channel_made_again_under_an_id_in_another_cluster_does_not_read_the_old_history() {
    let rig = rig();
    made(&rig, 1);
    test_in(&rig, rig.cluster, 1).unwrap();
    send_in(&rig, rig.cluster, 1).unwrap();
    block_on(
        rig.svc
            .delete(rig.cluster, Uuid::from_u128(1), rig.owner, None),
    )
    .unwrap();
    // the same id, in another cluster (not reachable through a route that makes its ids, which is the point of the second line)
    create_in(&rig, rig.other, 1);
    let history = block_on(rig.svc.deliveries(rig.other, Uuid::from_u128(1), None, 50)).unwrap();
    assert!(
        history.is_empty(),
        "the history of the old channel of the same id is another cluster's: {history:?}"
    );
    // and its rate limit is its own
    for _ in 0..TEST_SEND_MAX_PER_WINDOW {
        test_in(&rig, rig.other, 1).expect("a fresh allowance in the other cluster");
    }
}

#[test]
fn a_delete_opens_no_secret_and_reads_no_row_first() {
    let rig = rig();
    made(&rig, 1);
    // no key at all: every open fails, as with a removed key; the channel can still be deleted
    rig.cipher.broken.store(true, Ordering::SeqCst);
    let before = rig.cipher.opens.load(Ordering::SeqCst);
    // another cluster's delete finds nothing
    assert_eq!(
        block_on(
            rig.svc
                .delete(rig.other, Uuid::from_u128(1), rig.owner, None)
        ),
        Err(ChannelServiceError::NotFound)
    );
    assert!(block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1))).is_ok());
    assert_eq!(
        block_on(
            rig.svc
                .delete(rig.cluster, Uuid::from_u128(1), rig.owner, None)
        ),
        Ok(())
    );
    assert_eq!(
        rig.cipher.opens.load(Ordering::SeqCst),
        before,
        "a delete never unseals"
    );
    assert!(
        block_on(rig.store.get(Uuid::from_u128(1)))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        block_on(
            rig.svc
                .delete(rig.cluster, Uuid::from_u128(1), rig.owner, None)
        ),
        Err(ChannelServiceError::NotFound),
        "the second delete is NotFound"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// QA (S7b-2, F-1): a name the kind does not declare is refused, never kept as plain config
// ---------------------------------------------------------------------------------------------------------------------

fn create_with(rig: &Rig, id: u128, config: ChannelConfig) -> Result<(), ChannelServiceError> {
    block_on(rig.svc.create(CreateChannel {
        id: Uuid::from_u128(id),
        cluster_id: rig.cluster,
        actor: rig.owner,
        client_ip: None,
        kind: KIND.to_string(),
        display_name: None,
        config,
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }))
    .map(|_| ())
}

#[test]
fn qa_f1_an_unknown_field_name_is_refused_on_create_naming_the_field_and_never_the_value() {
    let rig = rig();
    let canary = "qa-f1-canary-value-5c2e7a91";
    // the kind (`hook`) declares the secret `url` and the plain `room`; a token under a misspelt or invented name is not kept
    for misspelt in ["api_key", "token", "uRl", "URL", "url_", "room2", "x"] {
        let config = ChannelConfig::new()
            .with("url", "https://hooks.example/qa-f1")
            .with("room", "ops")
            .with(misspelt, canary);
        let error = create_with(&rig, 1, config).expect_err(misspelt);
        let ChannelServiceError::Invalid(detail) = &error else {
            panic!("{misspelt}: {error:?}");
        };
        assert!(
            detail.detail.contains(misspelt),
            "{misspelt}: {}",
            detail.detail
        );
        assert!(detail.detail.contains("unknown field"), "{}", detail.detail);
        for text in [
            format!("{error}"),
            format!("{error:?}"),
            detail.detail.clone(),
        ] {
            assert!(!text.contains(canary), "the value is echoed: {text}");
        }
    }
    // nothing was stored by the refusals
    assert!(
        block_on(rig.store.get(Uuid::from_u128(1)))
            .unwrap()
            .is_none()
    );
    // the declared names, secret and plain, are accepted
    create_with(
        &rig,
        2,
        ChannelConfig::new()
            .with("url", "https://hooks.example/qa-f1")
            .with("room", "ops"),
    )
    .expect("the declared fields");
}

#[test]
fn qa_the_number_of_config_fields_is_bounded_exactly_at_the_cap() {
    // the cap is checked BEFORE the names are (a config of any size is refused cheaply): at the cap the refusal is the unknown name, one
    // over it is the count (a limit of cap + 1 survived the author's plants)
    let rig = rig();
    let cap = crate::channel_repo::MAX_CONFIG_FIELDS;
    let many = |n: usize| {
        (0..n).fold(ChannelConfig::new(), |config, i| {
            config.with(&format!("extra_{i}"), "x")
        })
    };
    let Err(ChannelServiceError::Invalid(at_cap)) = create_with(&rig, 1, many(cap)) else {
        panic!("a config of the cap's size with unknown names is refused");
    };
    assert!(at_cap.detail.contains("unknown field"), "{}", at_cap.detail);
    let Err(ChannelServiceError::Invalid(over)) = create_with(&rig, 2, many(cap + 1)) else {
        panic!("one field over the cap is refused");
    };
    assert!(over.detail.contains("too many fields"), "{}", over.detail);
}

#[test]
fn qa_f1_an_unknown_field_name_is_refused_on_update_and_the_channel_is_untouched() {
    let rig = rig();
    made(&rig, 1);
    let version_before = block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1)))
        .unwrap()
        .version;
    let update = |extra: Option<(&str, &str)>| {
        let mut config = ChannelConfig::new()
            .with("url", "********")
            .with("room", "ops");
        if let Some((name, value)) = extra {
            config = config.with(name, value);
        }
        block_on(rig.svc.update(crate::channels::UpdateChannel {
            cluster_id: rig.cluster,
            id: Uuid::from_u128(1),
            actor: rig.owner,
            client_ip: None,
            expected_version: version_before,
            display_name: None,
            config,
            enabled: true,
            min_severity: MinSeverity::Warning,
            retry: RetryPolicy::DEFAULT,
        }))
    };
    let error = update(Some(("api_key", "qa-f1-canary-value-5c2e7a91"))).expect_err("refused");
    assert!(
        matches!(error, ChannelServiceError::Invalid(_)),
        "{error:?}"
    );
    assert!(!format!("{error}").contains("qa-f1-canary-value-5c2e7a91"));
    let view = block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1))).unwrap();
    assert_eq!(
        view.version, version_before,
        "a refused update changes nothing"
    );
    assert!(!view.config.contains_key("api_key"));
    // the same update without the stranger is accepted
    update(None).expect("the declared fields");
}
