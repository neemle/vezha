//! The tests of the channel use cases (VEZHA-208 S7b-1): create, update, delete, list, the test send with its rate limit, the send
//! entry the worker calls with its retry decisions, the delivery log it writes, the redaction of every secret in every output and the
//! cluster boundary of every command. Over the in-memory double and the recording channel.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::channel_repo::{
    ChannelRepo, ChannelScope, ChannelStoreError, MAX_CHANNELS_PER_CLUSTER, MinSeverity,
    REDACTED_SECRET, RetryPolicy,
};
use crate::channels::{
    ChannelService, ChannelServiceError, CreateChannel, GiveUp, RetryDecision, SendOutcome,
    SendThrough, SkipReason, TEST_SEND_MAX_PER_WINDOW, TEST_SEND_WINDOW, TestSend, UpdateChannel,
    decide_retry,
};
use crate::delivery_log::{
    DELIVERY_LOG_RETENTION_DAYS, DeliveryLog, DeliveryOrigin, DeliveryRecord, NewDelivery,
    OUTCOME_DELIVERED, OUTCOME_SKIPPED_DISABLED, OUTCOME_SKIPPED_MISSING, OUTCOME_SKIPPED_SEVERITY,
    REDACTED_TEXT,
};
use crate::notification::{
    ChannelConfig, ChannelError, ChannelErrorKind, ChannelRegistry, NotificationMessage, Severity,
};
use crate::repo::RepoError;
use crate::secret_cipher::SecretCipher;
use crate::testing::{
    CANARY_TOKEN, CANARY_TOKEN_2, CANARY_URL, CONTRACT_LIMITS, InMemoryChannels, KIND_OPEN,
    KIND_VAULT, ManualClock, RecordingChannel, TestCipher, block_on, join_all,
};

struct Rig {
    clock: Arc<ManualClock>,
    store: Arc<InMemoryChannels>,
    vault: Arc<RecordingChannel>,
    svc: ChannelService,
    cluster: Uuid,
    other_cluster: Uuid,
    owner: Uuid,
    registry: Arc<ChannelRegistry>,
}

fn rig_with(cipher: Arc<dyn SecretCipher>) -> Rig {
    use crate::testing::ChannelFixture;
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let vault = Arc::new(RecordingChannel::with_fields(
        KIND_VAULT,
        &["url", "token"],
        &["room"],
    ));
    let open = Arc::new(RecordingChannel::with_fields(KIND_OPEN, &[], &["target"]));
    let registry = Arc::new(ChannelRegistry::new(vec![vault.clone(), open]).expect("two kinds"));
    let store = Arc::new(InMemoryChannels::new(
        clock.clone(),
        registry.clone(),
        cipher,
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
    let other_cluster = block_on(store.cluster(owner));
    assert_eq!(
        cluster, RIG_CLUSTER,
        "the rig's cluster is the constant the send commands use"
    );
    Rig {
        clock,
        store,
        vault,
        svc,
        cluster,
        other_cluster,
        owner,
        registry,
    }
}

fn rig() -> Rig {
    rig_with(Arc::new(TestCipher::new(9)))
}

fn vault_config() -> ChannelConfig {
    ChannelConfig::new()
        .with("url", CANARY_URL)
        .with("token", CANARY_TOKEN)
        .with("room", "ops")
}

fn create_cmd(rig: &Rig, id: u128) -> CreateChannel {
    CreateChannel {
        id: Uuid::from_u128(id),
        cluster_id: rig.cluster,
        actor: rig.owner,
        client_ip: Some("198.51.100.7".to_string()),
        kind: KIND_VAULT.to_string(),
        display_name: Some("Ops".to_string()),
        config: vault_config(),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }
}

fn update_cmd(rig: &Rig, id: u128, version: i64) -> UpdateChannel {
    UpdateChannel {
        cluster_id: rig.cluster,
        id: Uuid::from_u128(id),
        actor: rig.owner,
        client_ip: None,
        expected_version: version,
        display_name: Some("Ops".to_string()),
        config: ChannelConfig::new()
            .with("url", REDACTED_SECRET)
            .with("token", REDACTED_SECRET)
            .with("room", "ops"),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }
}

fn made(rig: &Rig, id: u128) {
    block_on(rig.svc.create(create_cmd(rig, id))).expect("create");
}

fn message(severity: Severity, id: u128) -> NotificationMessage {
    NotificationMessage {
        id: Uuid::from_u128(id),
        severity,
        title: "Disk is full".to_string(),
        body: "/ is 97% full".to_string(),
        labels: BTreeMap::new(),
        dedupe_key: "incident-17".to_string(),
        links: Vec::new(),
    }
}

/// The cluster of every rig (the double issues ids in order: the owner, then the cluster, then the other cluster).
const RIG_CLUSTER: Uuid = Uuid::from_u128(0xc4a0_0000_0000_0000_0000_0000_0000_0002);

fn send_cmd(id: u128, severity: Severity, attempt: u32) -> SendThrough {
    SendThrough {
        cluster_id: RIG_CLUSTER,
        channel_id: Uuid::from_u128(id),
        message: message(severity, 900),
        attempt,
    }
}

fn rows(rig: &Rig, id: u128) -> Vec<DeliveryRecord> {
    block_on(DeliveryLog::list(
        rig.store.as_ref(),
        RIG_CLUSTER,
        Uuid::from_u128(id),
        None,
        200,
    ))
    .expect("the log")
}

fn assert_no_secret(text: &str) {
    for secret in [CANARY_URL, CANARY_TOKEN, CANARY_TOKEN_2] {
        assert!(!text.contains(secret), "a secret is in: {text}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// create, list, redaction
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_created_channel_is_shown_with_its_secrets_redacted_everywhere() {
    let rig = rig();
    let view = block_on(rig.svc.create(create_cmd(&rig, 1))).expect("create");
    assert_eq!(view.kind, KIND_VAULT);
    assert_eq!(view.cluster_id, Some(rig.cluster));
    assert_eq!(view.config["url"], REDACTED_SECRET);
    assert_eq!(view.config["token"], REDACTED_SECRET);
    assert_eq!(view.config["room"], "ops", "a plain field is shown");
    assert_eq!(view.version, 1);
    assert_eq!(view.created_by, Some(rig.owner));
    assert_no_secret(&format!("{view:?}{view:#?}"));

    let listed = block_on(rig.svc.list(rig.cluster)).expect("list");
    assert_eq!(listed, vec![view.clone()]);
    assert_no_secret(&format!("{listed:?}"));
    assert_eq!(
        block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1))),
        Ok(view)
    );
    assert!(
        block_on(rig.svc.list(rig.other_cluster))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_secret_that_is_not_set_is_not_shown_at_all() {
    let rig = rig();
    let mut cmd = create_cmd(&rig, 1);
    cmd.kind = KIND_OPEN.to_string();
    cmd.config = ChannelConfig::new().with("target", "x");
    let view = block_on(rig.svc.create(cmd)).expect("create");
    assert_eq!(view.config.keys().collect::<Vec<_>>(), ["target"]);
}

#[test]
fn a_channel_that_fails_its_own_validation_is_not_stored() {
    let rig = rig();
    let mut cmd = create_cmd(&rig, 1);
    cmd.config = ChannelConfig::new()
        .with("url", CANARY_URL)
        .with("room", "ops");
    let err = block_on(rig.svc.create(cmd)).expect_err("token is required");
    match &err {
        ChannelServiceError::Invalid(e) => {
            assert_eq!(e.kind, ChannelErrorKind::InvalidConfig);
            assert!(
                e.detail.contains("token"),
                "the field is named: {}",
                e.detail
            );
        }
        other => panic!("{other:?}"),
    }
    assert_no_secret(&format!("{err:?}{err}"));
    assert!(block_on(rig.svc.list(rig.cluster)).unwrap().is_empty());
    assert_eq!(rig.store.deliveries_stored(), 0);
}

#[test]
fn an_unknown_kind_a_bad_name_a_bad_retry_and_a_bad_shape_are_refused_before_anything_is_stored() {
    let rig = rig();
    let refused = |cmd: CreateChannel| block_on(rig.svc.create(cmd));
    let mut cmd = create_cmd(&rig, 1);
    cmd.kind = "nothing".to_string();
    assert_eq!(refused(cmd), Err(ChannelServiceError::UnknownKind));

    for (name, why) in [
        ("x".repeat(101), "too long"),
        ("a\nb".to_string(), "control"),
    ] {
        let mut cmd = create_cmd(&rig, 1);
        cmd.display_name = Some(name);
        let Err(ChannelServiceError::Invalid(e)) = refused(cmd) else {
            panic!("a name that is {why} must be refused")
        };
        assert!(e.detail.starts_with("name:"), "{}", e.detail);
    }
    let mut cmd = create_cmd(&rig, 1);
    cmd.display_name = Some("   ".to_string());
    assert_eq!(
        refused(cmd).expect("a blank name is no name").display_name,
        None
    );
    block_on(
        rig.svc
            .delete(rig.cluster, Uuid::from_u128(1), rig.owner, None),
    )
    .unwrap();

    for retry in [
        RetryPolicy {
            max_attempts: 0,
            backoff_seconds: 30,
        },
        RetryPolicy {
            max_attempts: 11,
            backoff_seconds: 30,
        },
        RetryPolicy {
            max_attempts: 5,
            backoff_seconds: 0,
        },
        RetryPolicy {
            max_attempts: 5,
            backoff_seconds: 3601,
        },
    ] {
        let mut cmd = create_cmd(&rig, 1);
        cmd.retry = retry;
        let Err(ChannelServiceError::Invalid(e)) = refused(cmd) else {
            panic!("{retry:?}")
        };
        assert!(e.detail.starts_with("retry:"));
    }

    let mut cmd = create_cmd(&rig, 1);
    let mut many = vault_config();
    for n in 0..40 {
        many = many.with(&format!("f{n}"), "v");
    }
    cmd.config = many;
    assert!(
        matches!(refused(cmd), Err(ChannelServiceError::Invalid(e)) if e.detail.contains("too many"))
    );
    let mut cmd = create_cmd(&rig, 1);
    cmd.config = vault_config().with("bad name", "v");
    assert!(
        matches!(refused(cmd), Err(ChannelServiceError::Invalid(e)) if e.detail.contains("plain word"))
    );
    let mut cmd = create_cmd(&rig, 1);
    cmd.config = vault_config().with("note", &"x".repeat(9000));
    assert!(
        matches!(refused(cmd), Err(ChannelServiceError::Invalid(e)) if e.detail.contains("too large"))
    );
    let mut cmd = create_cmd(&rig, 1);
    cmd.config = vault_config().with("token", REDACTED_SECRET);
    assert!(
        matches!(refused(cmd), Err(ChannelServiceError::Invalid(e)) if e.detail.contains("token")),
        "the placeholder is not a value on a create"
    );
    let mut cmd = create_cmd(&rig, 1);
    cmd.config = vault_config().with("token", "");
    assert!(
        matches!(refused(cmd), Err(ChannelServiceError::Invalid(e)) if e.detail.contains("token")),
        "an empty secret is no secret: the required one is missing"
    );
    assert!(
        block_on(rig.svc.list(rig.cluster)).unwrap().is_empty(),
        "nothing was stored"
    );
}

#[test]
fn a_cluster_has_a_limited_number_of_channels() {
    let rig = rig();
    for n in 0..MAX_CHANNELS_PER_CLUSTER {
        made(&rig, 100 + n as u128);
    }
    assert_eq!(
        block_on(rig.svc.create(create_cmd(&rig, 1))),
        Err(ChannelServiceError::LimitReached)
    );
    // another cluster is not affected
    let mut cmd = create_cmd(&rig, 2);
    cmd.cluster_id = rig.other_cluster;
    assert!(block_on(rig.svc.create(cmd)).is_ok());
}

#[test]
fn an_id_that_exists_is_a_store_conflict_and_a_missing_cluster_a_reference() {
    let rig = rig();
    made(&rig, 1);
    let Err(ChannelServiceError::Store(ChannelStoreError::Repo(RepoError::Conflict { .. }))) =
        block_on(rig.svc.create(create_cmd(&rig, 1)))
    else {
        panic!("a duplicate id is a conflict")
    };
    let mut cmd = create_cmd(&rig, 2);
    cmd.cluster_id = Uuid::from_u128(0xdead);
    assert!(matches!(
        block_on(rig.svc.create(cmd)),
        Err(ChannelServiceError::Store(ChannelStoreError::Repo(
            RepoError::Reference { .. }
        )))
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------------------------------------------------

fn stored_config(rig: &Rig, id: u128) -> ChannelConfig {
    block_on(rig.store.open(Uuid::from_u128(id)))
        .expect("open")
        .expect("found")
        .config
}

#[test]
fn an_update_that_sends_the_placeholder_back_keeps_the_secrets() {
    let rig = rig();
    made(&rig, 1);
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.config = cmd.config.with("room", "ops2");
    cmd.display_name = Some("Ops 2".to_string());
    let view = block_on(rig.svc.update(cmd)).expect("update");
    assert_eq!(view.version, 2);
    assert_eq!(view.config["room"], "ops2");
    assert_eq!(view.config["token"], REDACTED_SECRET);
    assert_eq!(view.display_name.as_deref(), Some("Ops 2"));
    assert_eq!(view.updated_by, Some(rig.owner));
    assert_eq!(
        stored_config(&rig, 1),
        vault_config().with("room", "ops2"),
        "the secrets did not change"
    );
    assert_no_secret(&format!("{view:?}"));
}

#[test]
fn an_update_that_leaves_a_secret_out_keeps_it_and_one_with_a_value_replaces_it() {
    let rig = rig();
    made(&rig, 1);
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.config = ChannelConfig::new()
        .with("room", "ops")
        .with("token", CANARY_TOKEN_2);
    block_on(rig.svc.update(cmd)).expect("update");
    assert_eq!(
        stored_config(&rig, 1),
        ChannelConfig::new()
            .with("url", CANARY_URL)
            .with("token", CANARY_TOKEN_2)
            .with("room", "ops"),
        "the url was left out (kept), the token was replaced"
    );
}

#[test]
fn an_update_that_clears_a_required_secret_is_refused_and_changes_nothing() {
    let rig = rig();
    made(&rig, 1);
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.config = cmd.config.with("token", "");
    let Err(ChannelServiceError::Invalid(e)) = block_on(rig.svc.update(cmd)) else {
        panic!("a required secret cannot be cleared")
    };
    assert!(e.detail.contains("token"));
    assert_eq!(stored_config(&rig, 1), vault_config());
    let view = block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1))).unwrap();
    assert_eq!(view.version, 1);
}

#[test]
fn an_update_is_checked_against_the_kind_and_the_shape_before_it_is_stored() {
    let rig = rig();
    made(&rig, 1);
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.retry.max_attempts = 99;
    assert!(matches!(
        block_on(rig.svc.update(cmd)),
        Err(ChannelServiceError::Invalid(_))
    ));
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.config = cmd.config.with("room", "a\nb");
    assert!(
        matches!(block_on(rig.svc.update(cmd)), Err(ChannelServiceError::Invalid(e)) if e.detail.contains("room"))
    );
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.display_name = Some("x".repeat(500));
    assert!(matches!(
        block_on(rig.svc.update(cmd)),
        Err(ChannelServiceError::Invalid(_))
    ));
    assert_eq!(
        block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1)))
            .unwrap()
            .version,
        1
    );
}

#[test]
fn an_update_at_an_old_version_loses() {
    let rig = rig();
    made(&rig, 1);
    block_on(rig.svc.update(update_cmd(&rig, 1, 1))).expect("update");
    assert_eq!(
        block_on(rig.svc.update(update_cmd(&rig, 1, 1))),
        Err(ChannelServiceError::VersionConflict { current: 2 })
    );
}

#[test]
fn a_channel_is_addressed_through_its_own_cluster_only() {
    let rig = rig();
    made(&rig, 1);
    let id = Uuid::from_u128(1);
    // another cluster's route names this channel: every use case answers NotFound, like an unknown id
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.cluster_id = rig.other_cluster;
    assert_eq!(
        block_on(rig.svc.update(cmd)),
        Err(ChannelServiceError::NotFound)
    );
    assert_eq!(
        block_on(rig.svc.delete(rig.other_cluster, id, rig.owner, None)),
        Err(ChannelServiceError::NotFound)
    );
    assert_eq!(
        block_on(rig.svc.get(rig.other_cluster, id)),
        Err(ChannelServiceError::NotFound)
    );
    assert_eq!(
        block_on(rig.svc.deliveries(rig.other_cluster, id, None, 10)),
        Err(ChannelServiceError::NotFound)
    );
    assert_eq!(
        block_on(rig.svc.test_send(TestSend {
            cluster_id: rig.other_cluster,
            id,
            actor: rig.owner,
            message_id: Uuid::from_u128(5)
        })),
        Err(ChannelServiceError::NotFound)
    );
    assert!(
        rig.vault.sent().is_empty(),
        "nothing was sent through another cluster's channel"
    );
    assert_eq!(
        block_on(rig.svc.update(update_cmd(&rig, 777, 1))),
        Err(ChannelServiceError::NotFound),
        "an unknown id is the same answer"
    );
    // and the channel is untouched
    let view = block_on(rig.svc.get(rig.cluster, id)).unwrap();
    assert_eq!(view.version, 1);
}

#[test]
fn a_legacy_personal_channel_is_not_reachable_through_a_cluster() {
    use crate::testing::ChannelFixture;
    let rig = rig();
    let legacy = block_on(rig.store.add_legacy(
        rig.owner,
        "Email",
        "{}",
        ChannelConfig::new().with("email", "a@b.example"),
        true,
    ));
    let stored = block_on(rig.store.get(legacy)).unwrap().unwrap();
    assert_eq!(stored.scope, ChannelScope::Personal(rig.owner));
    for cluster in [rig.cluster, rig.other_cluster] {
        assert_eq!(
            block_on(rig.svc.get(cluster, legacy)),
            Err(ChannelServiceError::NotFound)
        );
        assert_eq!(
            block_on(rig.svc.delete(cluster, legacy, rig.owner, None)),
            Err(ChannelServiceError::NotFound)
        );
        let mut cmd = update_cmd(&rig, 1, 1);
        cmd.cluster_id = cluster;
        cmd.id = legacy;
        assert_eq!(
            block_on(rig.svc.update(cmd)),
            Err(ChannelServiceError::NotFound)
        );
    }
    assert!(
        block_on(rig.store.get(legacy)).unwrap().is_some(),
        "untouched"
    );
}

#[test]
fn a_delete_removes_the_channel_once() {
    let rig = rig();
    made(&rig, 1);
    let id = Uuid::from_u128(1);
    assert_eq!(
        block_on(
            rig.svc
                .delete(rig.cluster, id, rig.owner, Some("192.0.2.1"))
        ),
        Ok(())
    );
    assert_eq!(
        block_on(rig.svc.delete(rig.cluster, id, rig.owner, None)),
        Err(ChannelServiceError::NotFound)
    );
    assert!(block_on(rig.svc.list(rig.cluster)).unwrap().is_empty());
}

#[test]
fn kinds_are_the_registrys() {
    let rig = rig();
    assert_eq!(rig.svc.kinds(), [KIND_VAULT, KIND_OPEN]);
    assert_eq!(rig.registry.kinds(), rig.svc.kinds());
}

// ---------------------------------------------------------------------------------------------------------------------
// the test send
// ---------------------------------------------------------------------------------------------------------------------

fn test_cmd(rig: &Rig, message: u128) -> TestSend {
    TestSend {
        cluster_id: rig.cluster,
        id: Uuid::from_u128(1),
        actor: rig.owner,
        message_id: Uuid::from_u128(message),
    }
}

#[test]
fn a_test_send_goes_through_the_channel_and_is_recorded_with_the_user_who_asked() {
    let rig = rig();
    made(&rig, 1);
    rig.clock.advance_seconds(5);
    let report = block_on(rig.svc.test_send(test_cmd(&rig, 70))).expect("test send");
    assert!(report.delivered && report.logged);
    assert_eq!(report.outcome, OUTCOME_DELIVERED);
    assert_eq!(report.remote_id.as_deref(), Some("recorded-1"));
    assert_eq!(report.error_text, None);
    let sent = rig.vault.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].id, Uuid::from_u128(70));
    assert_eq!(sent[0].severity, Severity::Warning);
    assert_eq!(
        sent[0].dedupe_key,
        format!("vezha-test-{}", Uuid::from_u128(1))
    );
    assert!(sent[0].title.contains("test"));
    assert_eq!(
        rig.vault.configs_used()[0],
        vault_config(),
        "the channel gets the whole config, secrets unsealed"
    );
    assert_eq!(rig.vault.limits_used()[0], CONTRACT_LIMITS);
    let log = rows(&rig, 1);
    assert_eq!(log.len(), 1);
    let row = &log[0].entry;
    assert_eq!(
        (
            row.origin,
            row.actor_id,
            row.attempt,
            row.outcome.as_str(),
            row.retryable
        ),
        (DeliveryOrigin::Test, Some(rig.owner), 1, "delivered", false)
    );
    assert_eq!(row.cluster_id, Some(rig.cluster));
    assert_eq!(row.message_id, Uuid::from_u128(70));
    assert_eq!(row.at, rig.clock.now_for_test());
}

trait NowForTest {
    fn now_for_test(&self) -> Timestamp;
}

impl NowForTest for ManualClock {
    fn now_for_test(&self) -> Timestamp {
        crate::Clock::now(self)
    }
}

#[test]
fn a_test_send_works_on_a_disabled_channel_and_a_failure_is_data_not_an_error() {
    let rig = rig();
    made(&rig, 1);
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.enabled = false;
    block_on(rig.svc.update(cmd)).unwrap();
    rig.vault
        .fail_next(ChannelError::new(ChannelErrorKind::Unavailable, "http 503"));
    let report = block_on(rig.svc.test_send(test_cmd(&rig, 70))).expect("a refusal is a report");
    assert!(!report.delivered);
    assert_eq!(report.outcome, "unavailable");
    assert_eq!(report.http_status_class, Some(5));
    assert_eq!(report.error_text.as_deref(), Some("http 503"));
    let log = rows(&rig, 1);
    assert_eq!(
        (
            log[0].entry.outcome.as_str(),
            log[0].entry.retryable,
            log[0].entry.http_status_class
        ),
        ("unavailable", true, Some(5))
    );
}

#[test]
fn a_failure_text_with_an_address_or_a_secret_never_reaches_the_report_or_the_log() {
    let rig = rig();
    made(&rig, 1);
    for (n, detail) in [
        format!("failed at {}", CANARY_TOKEN),
        format!("bad url {CANARY_URL} given"),
        "cannot reach https://hooks.example.test/T000/B000".to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        rig.vault
            .fail_next(ChannelError::new(ChannelErrorKind::Network, detail));
        let report = block_on(rig.svc.test_send(test_cmd(&rig, 80 + n as u128))).expect("report");
        assert_eq!(report.error_text.as_deref(), Some(REDACTED_TEXT));
        assert_no_secret(&format!("{report:?}"));
        rig.clock.advance_seconds(61);
    }
    for row in rows(&rig, 1) {
        assert_no_secret(&format!("{row:?}"));
        assert!(!format!("{row:?}").contains("hooks.example"));
    }
}

#[test]
fn the_test_send_of_a_channel_is_rate_limited_and_the_limit_lifts_with_the_clock() {
    let rig = rig();
    made(&rig, 1);
    for n in 0..TEST_SEND_MAX_PER_WINDOW {
        block_on(rig.svc.test_send(test_cmd(&rig, 200 + u128::from(n)))).expect("within the limit");
        rig.clock.advance_seconds(1);
    }
    // the first of the five was 5 s ago: it leaves the window in 55 s
    assert_eq!(
        block_on(rig.svc.test_send(test_cmd(&rig, 300))),
        Err(ChannelServiceError::RateLimited {
            retry_after: Duration::from_secs(55)
        })
    );
    assert_eq!(
        rig.vault.sent().len(),
        TEST_SEND_MAX_PER_WINDOW as usize,
        "the refused one sent nothing"
    );
    assert_eq!(
        rows(&rig, 1).len(),
        TEST_SEND_MAX_PER_WINDOW as usize,
        "and logged nothing"
    );
    rig.clock.advance_seconds(54);
    assert!(matches!(
        block_on(rig.svc.test_send(test_cmd(&rig, 301))),
        Err(ChannelServiceError::RateLimited { .. })
    ));
    // a send counts until the window has passed it by: at exactly 60 s it still does
    rig.clock.advance_seconds(1);
    assert_eq!(
        block_on(rig.svc.test_send(test_cmd(&rig, 303))),
        Err(ChannelServiceError::RateLimited {
            retry_after: Duration::from_secs(1)
        })
    );
    rig.clock.advance_seconds(1);
    assert!(
        block_on(rig.svc.test_send(test_cmd(&rig, 302))).is_ok(),
        "one slot is free after the window moved"
    );
    assert_eq!(TEST_SEND_WINDOW, Duration::from_secs(60));
}

#[test]
fn the_rate_limit_holds_for_concurrent_callers_and_is_per_channel() {
    let rig = rig();
    made(&rig, 1);
    made(&rig, 2);
    let results = block_on(join_all(
        (0..9u128)
            .map(|n| rig.svc.test_send(test_cmd(&rig, 400 + n)))
            .collect(),
    ));
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let limited = results
        .iter()
        .filter(|r| matches!(r, Err(ChannelServiceError::RateLimited { .. })))
        .count();
    assert_eq!(
        (ok, limited),
        (5, 4),
        "nine at once: five go, four are refused"
    );
    // the other channel has its own allowance
    let mut other = test_cmd(&rig, 500);
    other.id = Uuid::from_u128(2);
    assert!(block_on(rig.svc.test_send(other)).is_ok());
}

#[test]
fn the_rate_limit_also_counts_the_log_so_another_process_or_a_restart_is_held_to_it() {
    let rig = rig();
    made(&rig, 1);
    for n in 0..TEST_SEND_MAX_PER_WINDOW {
        block_on(rig.svc.test_send(test_cmd(&rig, 600 + u128::from(n)))).unwrap();
    }
    // a second service over the same store (a restart, another replica): its own memory is empty
    let second = ChannelService::new(
        rig.store.clone(),
        rig.store.clone(),
        rig.registry.clone(),
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    assert!(matches!(
        block_on(second.test_send(test_cmd(&rig, 700))),
        Err(ChannelServiceError::RateLimited { .. })
    ));
    // the slot the refused call took in the second process is given back: after the window it can send
    rig.clock.advance_seconds(61);
    assert!(block_on(second.test_send(test_cmd(&rig, 701))).is_ok());
}

#[test]
fn a_store_failure_during_the_rate_check_is_an_error_and_takes_no_slot() {
    let rig = rig();
    made(&rig, 1);
    rig.store.fail_with(Some(RepoError::ConnectionLost));
    assert!(matches!(
        block_on(rig.svc.test_send(test_cmd(&rig, 1))),
        Err(ChannelServiceError::Store(_))
    ));
    rig.store.fail_with(None);
    for n in 0..TEST_SEND_MAX_PER_WINDOW {
        block_on(rig.svc.test_send(test_cmd(&rig, 10 + u128::from(n))))
            .expect("the five slots are all there");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the send entry of the worker
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_message_is_delivered_with_the_whole_config_and_the_attempt_is_logged() {
    let rig = rig();
    made(&rig, 1);
    let report = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 1))).expect("send");
    assert_eq!(
        report.outcome,
        SendOutcome::Delivered {
            remote_id: Some("recorded-1".to_string())
        }
    );
    assert!(report.logged);
    assert_eq!(rig.vault.configs_used()[0], vault_config());
    assert_eq!(
        rig.vault.sent()[0].id,
        Uuid::from_u128(900),
        "the notification's own id goes through"
    );
    let row = &rows(&rig, 1)[0].entry;
    assert_eq!(
        (
            row.origin,
            row.actor_id,
            row.severity,
            row.dedupe_key.as_str(),
            row.outcome.as_str()
        ),
        (
            DeliveryOrigin::Alert,
            None,
            Severity::Critical,
            "incident-17",
            "delivered"
        )
    );
}

#[test]
fn a_message_the_channel_does_not_take_is_skipped_and_logged_not_failed() {
    let rig = rig();
    made(&rig, 1);
    // below the minimum severity
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.min_severity = MinSeverity::Critical;
    block_on(rig.svc.update(cmd)).unwrap();
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Warning, 1))).unwrap();
    assert_eq!(
        r.outcome,
        SendOutcome::Skipped(SkipReason::BelowMinSeverity)
    );
    // a critical and a clear pass (a clear closes what a delivered critical opened)
    assert!(matches!(
        block_on(rig.svc.send(send_cmd(1, Severity::Critical, 1)))
            .unwrap()
            .outcome,
        SendOutcome::Delivered { .. }
    ));
    assert!(matches!(
        block_on(rig.svc.send(send_cmd(1, Severity::Clear, 1)))
            .unwrap()
            .outcome,
        SendOutcome::Delivered { .. }
    ));
    // a warning passes a warning channel
    let mut cmd = update_cmd(&rig, 1, 2);
    cmd.min_severity = MinSeverity::Warning;
    cmd.enabled = false;
    block_on(rig.svc.update(cmd)).unwrap();
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 1))).unwrap();
    assert_eq!(r.outcome, SendOutcome::Skipped(SkipReason::Disabled));
    // a channel that is gone
    let r = block_on(rig.svc.send(send_cmd(555, Severity::Critical, 1))).unwrap();
    assert_eq!(r.outcome, SendOutcome::Skipped(SkipReason::Missing));
    assert_eq!(
        rig.vault.sent().len(),
        2,
        "only the critical and the clear were sent"
    );
    let words: Vec<String> = rows(&rig, 1)
        .iter()
        .rev()
        .map(|r| r.entry.outcome.clone())
        .collect();
    assert_eq!(
        words,
        [
            OUTCOME_SKIPPED_SEVERITY,
            OUTCOME_DELIVERED,
            OUTCOME_DELIVERED,
            OUTCOME_SKIPPED_DISABLED
        ]
    );
    let gone = rows(&rig, 555);
    assert_eq!(gone[0].entry.outcome, OUTCOME_SKIPPED_MISSING);
    assert_eq!(
        gone[0].entry.cluster_id,
        Some(RIG_CLUSTER),
        "the skip is logged in the cluster the notification belongs to (S7b-1 QA F-8)"
    );
    assert!(gone.iter().all(|r| !r.entry.retryable));
    assert_eq!(
        (
            SkipReason::Missing.outcome(),
            SkipReason::Disabled.outcome(),
            SkipReason::BelowMinSeverity.outcome()
        ),
        (
            OUTCOME_SKIPPED_MISSING,
            OUTCOME_SKIPPED_DISABLED,
            OUTCOME_SKIPPED_SEVERITY
        )
    );
}

#[test]
fn the_retry_decision_follows_the_one_error_table_and_the_channels_policy() {
    let policy = RetryPolicy {
        max_attempts: 5,
        backoff_seconds: 30,
    };
    let secs = |s| RetryDecision::RetryIn(Duration::from_secs(s));
    let give = |g| RetryDecision::GiveUp(g);
    // not retryable: whatever the attempt
    for kind in [
        ChannelErrorKind::InvalidConfig,
        ChannelErrorKind::Blocked,
        ChannelErrorKind::Unauthorized,
        ChannelErrorKind::Rejected,
        ChannelErrorKind::Redirected,
        ChannelErrorKind::ResponseTooLarge,
    ] {
        assert_eq!(
            decide_retry(policy, 1, kind),
            give(GiveUp::NotRetryable),
            "{kind:?}"
        );
    }
    // retryable: the policy's back-off, doubling
    assert_eq!(
        decide_retry(policy, 1, ChannelErrorKind::Unavailable),
        secs(30)
    );
    assert_eq!(decide_retry(policy, 2, ChannelErrorKind::Network), secs(60));
    assert_eq!(
        decide_retry(policy, 3, ChannelErrorKind::Timeout),
        secs(120)
    );
    assert_eq!(
        decide_retry(policy, 4, ChannelErrorKind::Unavailable),
        secs(240)
    );
    // out of attempts
    assert_eq!(
        decide_retry(policy, 5, ChannelErrorKind::Unavailable),
        give(GiveUp::Exhausted)
    );
    assert_eq!(
        decide_retry(policy, 6, ChannelErrorKind::Timeout),
        give(GiveUp::Exhausted)
    );
    // a non-retryable failure is not "exhausted" even on the last attempt
    assert_eq!(
        decide_retry(policy, 5, ChannelErrorKind::Unauthorized),
        give(GiveUp::NotRetryable)
    );
    // the destination's advice: the larger of the two, capped
    let advice = |s| ChannelErrorKind::RateLimited {
        retry_after: Some(Duration::from_secs(s)),
    };
    assert_eq!(decide_retry(policy, 1, advice(120)), secs(120));
    assert_eq!(
        decide_retry(policy, 1, advice(10)),
        secs(30),
        "an advice shorter than the back-off does not shorten it"
    );
    assert_eq!(
        decide_retry(policy, 1, advice(99_999)),
        secs(3600),
        "and a long one is capped"
    );
    assert_eq!(
        decide_retry(
            policy,
            1,
            ChannelErrorKind::RateLimited { retry_after: None }
        ),
        secs(30)
    );
    // one attempt in all: nothing is retried
    let once = RetryPolicy {
        max_attempts: 1,
        backoff_seconds: 30,
    };
    assert_eq!(
        decide_retry(once, 1, ChannelErrorKind::Unavailable),
        give(GiveUp::Exhausted)
    );
}

#[test]
fn a_failed_send_answers_the_decision_and_logs_what_the_table_says() {
    let rig = rig();
    made(&rig, 1);
    rig.vault.fail_next(ChannelError::new(
        ChannelErrorKind::RateLimited {
            retry_after: Some(Duration::from_secs(90)),
        },
        "http 429",
    ));
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 2))).unwrap();
    assert_eq!(
        r.outcome,
        SendOutcome::Failed {
            kind: ChannelErrorKind::RateLimited {
                retry_after: Some(Duration::from_secs(90))
            },
            detail: "http 429".to_string(),
            retry: RetryDecision::RetryIn(Duration::from_secs(90)),
        }
    );
    let row = &rows(&rig, 1)[0].entry;
    assert_eq!(
        (
            row.outcome.as_str(),
            row.retryable,
            row.retry_after,
            row.http_status_class,
            row.attempt
        ),
        (
            "rate_limited",
            true,
            Some(Duration::from_secs(90)),
            Some(4),
            2
        )
    );
    rig.vault.fail_next(ChannelError::new(
        ChannelErrorKind::Unauthorized,
        "http 401",
    ));
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 1))).unwrap();
    assert!(matches!(
        r.outcome,
        SendOutcome::Failed {
            retry: RetryDecision::GiveUp(GiveUp::NotRetryable),
            kind: ChannelErrorKind::Unauthorized,
            ..
        }
    ));
    // the channel's own policy: 2 attempts, 7 s
    let mut cmd = update_cmd(&rig, 1, 1);
    cmd.retry = RetryPolicy {
        max_attempts: 2,
        backoff_seconds: 7,
    };
    block_on(rig.svc.update(cmd)).unwrap();
    rig.vault.fail_next(ChannelError::new(
        ChannelErrorKind::Network,
        "connect failed",
    ));
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 1))).unwrap();
    assert!(
        matches!(r.outcome, SendOutcome::Failed { retry: RetryDecision::RetryIn(d), .. } if d == Duration::from_secs(7))
    );
    rig.vault.fail_next(ChannelError::new(
        ChannelErrorKind::Network,
        "connect failed",
    ));
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 2))).unwrap();
    assert!(matches!(
        r.outcome,
        SendOutcome::Failed {
            retry: RetryDecision::GiveUp(GiveUp::Exhausted),
            ..
        }
    ));
}

#[test]
fn an_attempt_number_of_zero_is_the_first() {
    let rig = rig();
    made(&rig, 1);
    rig.vault
        .fail_next(ChannelError::new(ChannelErrorKind::Network, "x"));
    let r = block_on(rig.svc.send(send_cmd(1, Severity::Critical, 0))).unwrap();
    assert!(
        matches!(r.outcome, SendOutcome::Failed { retry: RetryDecision::RetryIn(d), .. } if d == Duration::from_secs(30))
    );
    assert_eq!(rows(&rig, 1)[0].entry.attempt, 1);
}

#[test]
fn a_send_through_a_channel_whose_secret_no_longer_opens_fails_for_good_and_is_logged() {
    // stored under one key, read under another (a key that was removed)
    let rig = rig();
    made(&rig, 1);
    let svc = ChannelService::new(
        Arc::new(WrongKey {
            inner: rig.store.clone(),
        }),
        rig.store.clone(),
        rig.registry.clone(),
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    let r = block_on(svc.send(send_cmd(1, Severity::Critical, 1))).unwrap();
    match &r.outcome {
        SendOutcome::Failed {
            kind,
            detail,
            retry,
        } => {
            assert_eq!(*kind, ChannelErrorKind::InvalidConfig);
            assert_eq!(detail, "secret_unreadable");
            assert_eq!(*retry, RetryDecision::GiveUp(GiveUp::NotRetryable));
        }
        other => panic!("{other:?}"),
    }
    assert!(r.logged);
    assert!(rig.vault.sent().is_empty());
    assert_eq!(rows(&rig, 1)[0].entry.outcome, "invalid_config");
}

/// A repository whose `open` fails as if the key had changed.
struct WrongKey {
    inner: Arc<InMemoryChannels>,
}

#[async_trait]
impl ChannelRepo for WrongKey {
    fn secrets_storable(&self) -> bool {
        self.inner.secrets_storable()
    }
    async fn list_for_cluster(
        &self,
        c: Uuid,
    ) -> Result<Vec<crate::StoredChannel>, ChannelStoreError> {
        self.inner.list_for_cluster(c).await
    }
    async fn list_for_user(&self, u: Uuid) -> Result<Vec<crate::StoredChannel>, ChannelStoreError> {
        self.inner.list_for_user(u).await
    }
    async fn get(&self, id: Uuid) -> Result<Option<crate::StoredChannel>, ChannelStoreError> {
        self.inner.get(id).await
    }
    async fn open(&self, _id: Uuid) -> Result<Option<crate::OpenChannel>, ChannelStoreError> {
        Err(ChannelStoreError::Secret(crate::SecretError::Unreadable))
    }
    async fn create(
        &self,
        n: crate::NewChannel,
        ip: Option<&str>,
    ) -> Result<crate::ChannelCreateOutcome, ChannelStoreError> {
        self.inner.create(n, ip).await
    }
    async fn update(
        &self,
        id: Uuid,
        u: crate::ChannelUpdate,
        ip: Option<&str>,
    ) -> Result<crate::ChannelUpdateOutcome, ChannelStoreError> {
        self.inner.update(id, u, ip).await
    }
    async fn delete(
        &self,
        c: Uuid,
        id: Uuid,
        a: Uuid,
        ip: Option<&str>,
    ) -> Result<bool, ChannelStoreError> {
        self.inner.delete(c, id, a, ip).await
    }
}

#[test]
fn a_store_failure_is_an_error_not_a_delivery_outcome() {
    let rig = rig();
    made(&rig, 1);
    rig.store
        .fail_with(Some(RepoError::Unavailable("pool".to_string())));
    assert!(matches!(
        block_on(rig.svc.send(send_cmd(1, Severity::Critical, 1))),
        Err(ChannelServiceError::Store(_))
    ));
    rig.store.fail_with(None);
    assert!(
        rows(&rig, 1).is_empty(),
        "no attempt was made, nothing is logged"
    );
}

#[test]
fn a_channel_whose_kind_has_no_adapter_fails_for_good() {
    let rig = rig();
    made(&rig, 1);
    // a service whose registry lacks the kind (an adapter that was removed)
    let empty = Arc::new(ChannelRegistry::new(Vec::new()).unwrap());
    let svc = ChannelService::new(
        rig.store.clone(),
        rig.store.clone(),
        empty,
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    let r = block_on(svc.send(send_cmd(1, Severity::Critical, 1))).unwrap();
    assert!(matches!(
        r.outcome,
        SendOutcome::Failed {
            kind: ChannelErrorKind::InvalidConfig,
            retry: RetryDecision::GiveUp(GiveUp::NotRetryable),
            ..
        }
    ));
    assert_eq!(
        block_on(svc.create(create_cmd(&rig, 2))),
        Err(ChannelServiceError::UnknownKind)
    );
}

/// A delivery log that refuses every write.
struct DownLog;

#[async_trait]
impl DeliveryLog for DownLog {
    async fn append(&self, _e: NewDelivery) -> Result<i64, RepoError> {
        Err(RepoError::ConnectionLost)
    }
    async fn list(
        &self,
        _k: Uuid,
        _c: Uuid,
        _b: Option<i64>,
        _l: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        Err(RepoError::ConnectionLost)
    }
    async fn count_since(
        &self,
        _k: Uuid,
        _c: Uuid,
        _o: DeliveryOrigin,
        _s: Timestamp,
    ) -> Result<u32, RepoError> {
        Ok(0)
    }
    async fn count_cluster_since(
        &self,
        _k: Uuid,
        _o: DeliveryOrigin,
        _s: Timestamp,
    ) -> Result<u32, RepoError> {
        Ok(0)
    }
    async fn prune(&self, _b: Timestamp, _l: u32) -> Result<u64, RepoError> {
        Err(RepoError::ConnectionLost)
    }
    async fn last_per_channel(&self, _k: Uuid) -> Result<Vec<DeliveryRecord>, RepoError> {
        Err(RepoError::ConnectionLost)
    }
    async fn list_cluster(
        &self,
        _k: Uuid,
        _c: Option<Uuid>,
        _cursor: crate::LogCursor,
        _l: u32,
    ) -> Result<Vec<DeliveryRecord>, RepoError> {
        Err(RepoError::ConnectionLost)
    }
}

#[test]
fn a_log_that_fails_does_not_hide_a_send_that_happened() {
    let rig = rig();
    made(&rig, 1);
    let svc = ChannelService::new(
        rig.store.clone(),
        Arc::new(DownLog),
        rig.registry.clone(),
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    let r = block_on(svc.send(send_cmd(1, Severity::Critical, 1))).unwrap();
    assert!(matches!(r.outcome, SendOutcome::Delivered { .. }));
    assert!(!r.logged, "and it says the log row is missing");
    let t = block_on(svc.test_send(test_cmd(&rig, 3))).unwrap();
    assert!(t.delivered && !t.logged);
    assert_eq!(rig.vault.sent().len(), 2);
}

// ---------------------------------------------------------------------------------------------------------------------
// the log
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_delivery_history_of_a_channel_is_newest_first_and_pages() {
    let rig = rig();
    made(&rig, 1);
    for n in 0..3u32 {
        block_on(rig.svc.send(send_cmd(1, Severity::Critical, n + 1))).unwrap();
    }
    let all = block_on(
        rig.svc
            .deliveries(rig.cluster, Uuid::from_u128(1), None, 10),
    )
    .unwrap();
    assert_eq!(
        all.iter().map(|r| r.entry.attempt).collect::<Vec<_>>(),
        [3, 2, 1]
    );
    let page = block_on(
        rig.svc
            .deliveries(rig.cluster, Uuid::from_u128(1), Some(all[1].id), 10),
    )
    .unwrap();
    assert_eq!(page.len(), 1);
    assert_no_secret(&format!("{all:?}"));
}

#[test]
fn the_prune_removes_what_is_older_than_the_retention_and_keeps_the_rest() {
    let rig = rig();
    made(&rig, 1);
    let day = 86_400;
    let now = crate::Clock::now(rig.clock.as_ref());
    let entry = |age_seconds: i64, message: u128| NewDelivery {
        channel_id: Uuid::from_u128(1),
        cluster_id: Some(rig.cluster),
        message_id: Uuid::from_u128(message),
        dedupe_key: "k".to_string(),
        severity: Severity::Warning,
        origin: DeliveryOrigin::Alert,
        actor_id: None,
        attempt: 1,
        outcome: "delivered".to_string(),
        retryable: false,
        retry_after: None,
        http_status_class: None,
        latency_ms: 1,
        error_text: None,
        at: vezha_domain::datetime::minus_seconds(now, age_seconds),
    };
    for (age, message) in [
        (DELIVERY_LOG_RETENTION_DAYS * day + 1, 1),
        (DELIVERY_LOG_RETENTION_DAYS * day, 2),
        (DELIVERY_LOG_RETENTION_DAYS * day - 1, 3),
        (day, 4),
    ] {
        block_on(DeliveryLog::append(rig.store.as_ref(), entry(age, message))).unwrap();
    }
    assert_eq!(
        block_on(rig.svc.prune_delivery_log()),
        Ok(1),
        "only the row older than the retention goes"
    );
    let left: Vec<u128> = rows(&rig, 1)
        .iter()
        .map(|r| r.entry.message_id.as_u128())
        .collect();
    assert_eq!(left, [4, 3, 2], "the row exactly at the retention stays");
    assert_eq!(block_on(rig.svc.prune_delivery_log()), Ok(0));
    // a second later the boundary row goes
    rig.clock.advance_seconds(1);
    assert_eq!(block_on(rig.svc.prune_delivery_log()), Ok(1));
}

#[test]
fn every_error_prints_a_fixed_text_with_no_secret() {
    let rig = rig();
    let errors = [
        ChannelServiceError::UnknownKind,
        ChannelServiceError::NotFound,
        ChannelServiceError::LimitReached,
        ChannelServiceError::VersionConflict { current: 4 },
        ChannelServiceError::RateLimited {
            retry_after: Duration::from_secs(9),
        },
        ChannelServiceError::Invalid(ChannelError::invalid_config("token is required")),
        ChannelServiceError::Store(ChannelStoreError::Secret(crate::SecretError::NotConfigured)),
        ChannelServiceError::Store(ChannelStoreError::UnknownKind),
        ChannelServiceError::Store(RepoError::Timeout.into()),
    ];
    for error in &errors {
        let text = format!("{error}{error:?}");
        assert!(!text.is_empty());
        assert_no_secret(&text);
    }
    assert_eq!(
        ChannelServiceError::VersionConflict { current: 4 }.to_string(),
        "the channel changed (now at version 4)"
    );
    assert_eq!(
        ChannelServiceError::from(ChannelStoreError::UnknownKind),
        ChannelServiceError::UnknownKind
    );
    let _ = rig;
}
