//! QA tests of the channel use cases (VEZHA-208 S7b-1 QA and TL review): what the author's suite did not pin. Over the in-memory double.
//!
//! * F-1: the cluster boundary is decided BEFORE a secret is unsealed (a channel of another cluster whose secrets no longer open is
//!   NotFound, not a store failure: no existence oracle across clusters).
//! * F-2: a kept secret (placeholder, or left out) is never sent to a destination the caller changed in the same update.
//! * the placeholder is exactly one value: lookalikes are ordinary values, and neither the placeholder nor an empty value can write the
//!   placeholder or a stored secret anywhere else.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use uuid::Uuid;

use crate::channel_repo::{ChannelRepo, MinSeverity, REDACTED_SECRET, RetryPolicy};
use crate::channels::{
    ChannelService, ChannelServiceError, CreateChannel, SendOutcome, SendThrough, TestSend,
    UpdateChannel,
};
use crate::notification::{ChannelConfig, ChannelRegistry, NotificationMessage, Severity};
use crate::secret_cipher::{SecretCipher, SecretError};
use crate::testing::{
    CONTRACT_LIMITS, ChannelFixture, InMemoryChannels, ManualClock, RecordingChannel, TestCipher,
    block_on,
};

const KIND_RELAY: &str = "relay";
const KIND_HOOK: &str = "hook";
const TOKEN: &str = "qa-canary-token-61c0d2e7f4";
const TOKEN_2: &str = "qa-canary-token2-95ab7e13d8";
const HOOK_URL: &str = "https://hooks.example/qa-canary-hook-3e8b1f90";

/// A cipher that can be switched into "no key": every `open` fails, as with a removed key or `DisabledSecretCipher`.
struct SwitchCipher {
    inner: TestCipher,
    broken: AtomicBool,
}

impl SecretCipher for SwitchCipher {
    fn seal(&self, context: &str, plaintext: &str) -> Result<String, SecretError> {
        self.inner.seal(context, plaintext)
    }

    fn open(&self, context: &str, sealed: &str) -> Result<String, SecretError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(SecretError::NotConfigured);
        }
        self.inner.open(context, sealed)
    }
}

struct Rig {
    clock: Arc<ManualClock>,
    registry: Arc<ChannelRegistry>,
    store: Arc<InMemoryChannels>,
    relay: Arc<RecordingChannel>,
    cipher: Arc<SwitchCipher>,
    svc: ChannelService,
    cluster: Uuid,
    other: Uuid,
    owner: Uuid,
}

fn rig() -> Rig {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    // a relay: one secret (`token`) and one address (`server`), like ntfy, Gotify or Matrix; a hook: a secret address and a second
    // secret, like the generic webhook (`url`, `bearer_token`)
    let relay = Arc::new(RecordingChannel::with_fields(
        KIND_RELAY,
        &["token"],
        &["server", "topic"],
    ));
    let hook = Arc::new(RecordingChannel::with_fields(
        KIND_HOOK,
        &["url", "bearer_token"],
        &[],
    ));
    let registry = Arc::new(ChannelRegistry::new(vec![relay.clone(), hook]).expect("two kinds"));
    let cipher = Arc::new(SwitchCipher {
        inner: TestCipher::new(3),
        broken: AtomicBool::new(false),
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
        registry,
        store,
        relay,
        cipher,
        svc,
        cluster,
        other,
        owner,
    }
}

fn relay_config(server: &str, token: &str) -> ChannelConfig {
    ChannelConfig::new()
        .with("server", server)
        .with("topic", "alerts")
        .with("token", token)
}

fn create(rig: &Rig, id: u128, kind: &str, config: ChannelConfig) {
    block_on(rig.svc.create(CreateChannel {
        id: Uuid::from_u128(id),
        cluster_id: rig.cluster,
        actor: rig.owner,
        client_ip: None,
        kind: kind.to_string(),
        display_name: Some("QA".to_string()),
        config,
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }))
    .expect("create");
}

fn update(rig: &Rig, id: u128, version: i64, config: ChannelConfig) -> UpdateChannel {
    UpdateChannel {
        cluster_id: rig.cluster,
        id: Uuid::from_u128(id),
        actor: rig.owner,
        client_ip: None,
        expected_version: version,
        display_name: Some("QA".to_string()),
        config,
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    }
}

fn stored(rig: &Rig, id: u128) -> ChannelConfig {
    block_on(rig.store.open(Uuid::from_u128(id)))
        .expect("open")
        .expect("there")
        .config
}

fn test_send(rig: &Rig, cluster: Uuid, id: u128) -> Result<(), ChannelServiceError> {
    block_on(rig.svc.test_send(TestSend {
        cluster_id: cluster,
        id: Uuid::from_u128(id),
        actor: rig.owner,
        message_id: Uuid::from_u128(900),
    }))
    .map(|_| ())
}

/// The numbers of the slice's specification are pinned by VALUE: the suites read the constants, so a changed constant would otherwise
/// move the assertions with it (the plants B1 and B11 of the QA survived the author's suites for that reason).
#[test]
fn the_limits_of_the_specification_are_pinned_by_value() {
    use crate::channel_repo::{
        MAX_CHANNELS_PER_CLUSTER, MAX_CONFIG_BYTES, MAX_CONFIG_FIELDS, MAX_DISPLAY_NAME_CHARACTERS,
        RETRY_DELAY_CAP,
    };
    use crate::channels::{TEST_SEND_MAX_PER_WINDOW, TEST_SEND_WINDOW};
    use crate::delivery_log::{
        DELIVERY_LOG_RETENTION_DAYS, MAX_ERROR_TEXT_BYTES, MAX_LIST_LIMIT, PRUNE_BATCH,
    };
    use std::time::Duration;
    assert_eq!(MAX_CHANNELS_PER_CLUSTER, 50);
    assert_eq!(
        (TEST_SEND_MAX_PER_WINDOW, TEST_SEND_WINDOW),
        (5, Duration::from_secs(60))
    );
    assert_eq!(DELIVERY_LOG_RETENTION_DAYS, 30);
    assert_eq!(
        (PRUNE_BATCH, MAX_LIST_LIMIT, MAX_ERROR_TEXT_BYTES),
        (5000, 200, 200)
    );
    assert_eq!(RETRY_DELAY_CAP, Duration::from_secs(3600));
    assert_eq!(
        (
            MAX_CONFIG_BYTES,
            MAX_CONFIG_FIELDS,
            MAX_DISPLAY_NAME_CHARACTERS
        ),
        (8 * 1024, 32, 100)
    );
    assert_eq!(REDACTED_SECRET, "********");
    assert_eq!(
        RetryPolicy::DEFAULT,
        RetryPolicy {
            max_attempts: 5,
            backoff_seconds: 30
        }
    );
    assert!(
        RetryPolicy {
            max_attempts: 10,
            backoff_seconds: 3600
        }
        .is_valid()
    );
    assert!(
        !RetryPolicy {
            max_attempts: 11,
            backoff_seconds: 30
        }
        .is_valid()
    );
    assert!(
        !RetryPolicy {
            max_attempts: 0,
            backoff_seconds: 30
        }
        .is_valid()
    );
    assert!(
        !RetryPolicy {
            max_attempts: 5,
            backoff_seconds: 0
        }
        .is_valid()
    );
    assert!(
        !RetryPolicy {
            max_attempts: 5,
            backoff_seconds: 3601
        }
        .is_valid()
    );
}

/// The cipher of a process with no key refuses BOTH ways, whatever it is given (the QA plant "the disabled cipher opens to an empty
/// secret" survived the author's plain suite: only the database tier read `open`).
#[test]
fn the_disabled_cipher_refuses_both_ways_and_returns_nothing() {
    use crate::secret_cipher::DisabledSecretCipher;
    let cipher = DisabledSecretCipher;
    for context in ["", "channel/x/token", "ü"] {
        for value in ["", TOKEN, "tc1.0.-.0"] {
            assert_eq!(cipher.seal(context, value), Err(SecretError::NotConfigured));
            assert_eq!(cipher.open(context, value), Err(SecretError::NotConfigured));
        }
    }
    assert_eq!(
        SecretError::NotConfigured.to_string(),
        "no secret cipher is configured"
    );
}

/// The class of an HTTP status is the first digit of a real status (100 to 599) and nothing else.
#[test]
fn the_status_class_is_a_real_status_or_nothing() {
    use crate::delivery_log::status_class_of;
    for (detail, class) in [
        ("http 100", Some(1)),
        ("http 204", Some(2)),
        ("http 503: unavailable", Some(5)),
        ("http 599", Some(5)),
        ("http 99", None),
        ("http 600", None),
        ("http 1500", None),
        ("http 0", None),
        ("http ", None),
        ("503", None),
        ("status http 503", None),
    ] {
        assert_eq!(status_class_of(detail), class, "{detail}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// F-1: the boundary before the unsealing
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_channel_of_another_cluster_is_not_found_even_when_its_secrets_no_longer_open() {
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    // the key is gone (a process with no cipher, a removed key): every open fails
    rig.cipher.broken.store(true, Ordering::SeqCst);

    // an unknown id and another cluster's channel must be the SAME answer for every command that unseals
    let unknown = 777;
    let update_of = |rig: &Rig, id: u128| {
        let mut cmd = update(
            rig,
            id,
            1,
            relay_config("https://ntfy.example", REDACTED_SECRET),
        );
        cmd.cluster_id = rig.other;
        block_on(rig.svc.update(cmd))
    };
    assert_eq!(update_of(&rig, unknown), Err(ChannelServiceError::NotFound));
    assert_eq!(
        update_of(&rig, 1),
        Err(ChannelServiceError::NotFound),
        "another cluster's channel (its secrets cannot be opened) must not answer differently from an unknown id"
    );
    assert_eq!(
        test_send(&rig, rig.other, unknown),
        Err(ChannelServiceError::NotFound)
    );
    assert_eq!(
        test_send(&rig, rig.other, 1),
        Err(ChannelServiceError::NotFound),
        "test send through another cluster's channel: NotFound, not a store failure"
    );
    // and nothing was sent or changed
    assert!(rig.relay.sent().is_empty());
    assert_eq!(
        block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1)))
            .unwrap()
            .version,
        1
    );
    // the owning cluster does see the failure of its own channel (a real, shown error)
    assert!(matches!(
        test_send(&rig, rig.cluster, 1),
        Err(ChannelServiceError::Store(_))
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// F-2: a kept secret does not follow a moved destination
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn an_update_that_moves_the_address_and_keeps_the_secret_is_refused() {
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    // the placeholder, and the field left out: both keep the stored token, both would send it to the new server
    for keep in [
        relay_config("https://attacker.example", REDACTED_SECRET),
        ChannelConfig::new()
            .with("server", "https://attacker.example")
            .with("topic", "alerts"),
        // the new address is not even an address (a bare host): the OLD value was one, so the destination moved all the same
        relay_config("attacker.example", REDACTED_SECRET),
    ] {
        let Err(ChannelServiceError::Invalid(e)) =
            block_on(rig.svc.update(update(&rig, 1, 1, keep)))
        else {
            panic!("the token must not follow the new server")
        };
        assert!(e.detail.contains("token"), "{}", e.detail);
        assert!(
            !e.detail.contains(TOKEN) && !e.detail.contains("attacker"),
            "{}",
            e.detail
        );
    }
    assert_eq!(stored(&rig, 1), relay_config("https://ntfy.example", TOKEN));
    assert!(rig.relay.sent().is_empty());
    // the caller who KNOWS the secret moves the destination by entering it again
    block_on(rig.svc.update(update(
        &rig,
        1,
        1,
        relay_config("https://new.example", TOKEN_2),
    )))
    .expect("a new address with a new secret");
    assert_eq!(
        stored(&rig, 1),
        relay_config("https://new.example", TOKEN_2)
    );
}

#[test]
fn a_changed_address_that_is_itself_a_secret_does_not_carry_the_other_secrets_along() {
    let rig = rig();
    let hook = ChannelConfig::new()
        .with("url", HOOK_URL)
        .with("bearer_token", TOKEN);
    create(&rig, 2, KIND_HOOK, hook);
    let moved = ChannelConfig::new()
        .with("url", "https://attacker.example/collect")
        .with("bearer_token", REDACTED_SECRET);
    assert!(matches!(
        block_on(rig.svc.update(update(&rig, 2, 1, moved))),
        Err(ChannelServiceError::Invalid(_))
    ));
    // the same address, the same secrets: fine (the placeholder keeps both)
    let same = ChannelConfig::new()
        .with("url", REDACTED_SECRET)
        .with("bearer_token", REDACTED_SECRET);
    block_on(rig.svc.update(update(&rig, 2, 1, same))).expect("unchanged");
    // a new address AND the secret entered again
    let both = ChannelConfig::new()
        .with("url", "https://new.example/hook")
        .with("bearer_token", TOKEN_2);
    block_on(rig.svc.update(update(&rig, 2, 2, both))).expect("entered again");
}

#[test]
fn a_change_that_is_not_an_address_keeps_the_secrets_as_before() {
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    let mut config = relay_config("https://ntfy.example", REDACTED_SECRET);
    config = config.with("topic", "pages");
    let view = block_on(rig.svc.update(update(&rig, 1, 1, config))).expect("a topic change");
    assert_eq!(view.config["topic"], "pages");
    assert_eq!(view.config["token"], REDACTED_SECRET);
    assert_eq!(
        stored(&rig, 1),
        ChannelConfig::new()
            .with("server", "https://ntfy.example")
            .with("topic", "pages")
            .with("token", TOKEN)
    );
}

#[test]
fn what_the_kept_secret_is_sent_to_is_what_the_update_left_in_place() {
    // the end of the same attack: after the refused update a send still goes to the OLD server with the old token
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    let _ = block_on(rig.svc.update(update(
        &rig,
        1,
        1,
        relay_config("https://attacker.example", REDACTED_SECRET),
    )));
    let report = block_on(rig.svc.send(SendThrough {
        cluster_id: rig.cluster,
        channel_id: Uuid::from_u128(1),
        message: NotificationMessage {
            id: Uuid::from_u128(5),
            severity: Severity::Critical,
            title: "t".into(),
            body: "b".into(),
            labels: Default::default(),
            dedupe_key: "k".into(),
            links: Vec::new(),
        },
        attempt: 1,
    }))
    .expect("send");
    assert!(matches!(report.outcome, SendOutcome::Delivered { .. }));
    assert_eq!(
        rig.relay.configs_used(),
        vec![relay_config("https://ntfy.example", TOKEN)]
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// the test-send limit: a refused call must not extend the lock-out
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn refused_test_sends_take_no_slot_so_they_do_not_extend_the_lock_out() {
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    let ask = |svc: &ChannelService, message: u128| {
        block_on(svc.test_send(TestSend {
            cluster_id: rig.cluster,
            id: Uuid::from_u128(1),
            actor: rig.owner,
            message_id: Uuid::from_u128(message),
        }))
    };
    for n in 0..5 {
        ask(&rig.svc, 100 + n).expect("the first five go through");
    }
    // another replica (or a restart): its own memory is empty, only the log says "five"
    let second = ChannelService::new(
        rig.store.clone(),
        rig.store.clone(),
        rig.registry.clone(),
        rig.clock.clone(),
        CONTRACT_LIMITS,
    );
    // five refused calls, a second apart: each reads the log (full) and must give back whatever it took
    for n in 0..5 {
        rig.clock.advance_seconds(1);
        assert!(
            matches!(
                ask(&second, 200 + n),
                Err(ChannelServiceError::RateLimited { .. })
            ),
            "refused {n}"
        );
    }
    // the first five have left the window; the refused ones must have left nothing behind
    rig.clock.advance_seconds(56);
    assert!(
        ask(&second, 300).is_ok(),
        "a refused call took a slot of the process's own memory and the window never closed"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// F-5: no cipher is the store's fault, not the channel's
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_send_while_no_cipher_is_configured_is_a_store_failure_the_worker_retries() {
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    rig.cipher.broken.store(true, Ordering::SeqCst);
    let send = || {
        block_on(rig.svc.send(SendThrough {
            cluster_id: rig.cluster,
            channel_id: Uuid::from_u128(1),
            message: NotificationMessage {
                id: Uuid::from_u128(5),
                severity: Severity::Critical,
                title: "t".into(),
                body: "b".into(),
                labels: Default::default(),
                dedupe_key: "k".into(),
                links: Vec::new(),
            },
            attempt: 1,
        }))
    };
    // not a delivery outcome: an error, so the worker keeps the job; nothing was attempted and nothing is logged as a give-up
    assert_eq!(
        send().map(|_| ()),
        Err(ChannelServiceError::Store(
            crate::channel_repo::ChannelStoreError::Secret(SecretError::NotConfigured)
        ))
    );
    assert!(rig.relay.sent().is_empty());
    assert_eq!(rig.store.deliveries_stored(), 0);
    // the key comes back: the same delivery goes through
    rig.cipher.broken.store(false, Ordering::SeqCst);
    assert!(matches!(
        send().expect("send").outcome,
        SendOutcome::Delivered { .. }
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// the placeholder is one value
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn only_the_exact_placeholder_means_keep_and_lookalikes_are_ordinary_values() {
    let rig = rig();
    create(
        &rig,
        1,
        KIND_RELAY,
        relay_config("https://ntfy.example", TOKEN),
    );
    for (version, lookalike) in (1_i64..).zip([
        "*********",                                                        // nine stars
        "*******",                                                          // seven
        " ********",                                                        // a leading space
        "********x",                                                        // a suffix
        "\u{2217}\u{2217}\u{2217}\u{2217}\u{2217}\u{2217}\u{2217}\u{2217}", // asterisk operators
        "＊＊＊＊＊＊＊＊",                                                 // full-width stars
    ]) {
        block_on(rig.svc.update(update(
            &rig,
            1,
            version,
            relay_config("https://ntfy.example", lookalike),
        )))
        .expect("a lookalike is a value");
        assert_eq!(
            stored(&rig, 1).get("token"),
            Some(lookalike),
            "the lookalike {lookalike:?} was stored as the secret, it did not keep the old one"
        );
        // and the view still shows the placeholder, never the lookalike
        let view = block_on(rig.svc.get(rig.cluster, Uuid::from_u128(1))).unwrap();
        assert_eq!(view.config["token"], REDACTED_SECRET);
    }
}

#[test]
fn a_placeholder_is_never_a_value_on_create() {
    let rig = rig();
    let cmd = CreateChannel {
        id: Uuid::from_u128(1),
        cluster_id: rig.cluster,
        actor: rig.owner,
        client_ip: None,
        kind: KIND_RELAY.to_string(),
        display_name: None,
        config: relay_config("https://ntfy.example", REDACTED_SECRET),
        enabled: true,
        min_severity: MinSeverity::Warning,
        retry: RetryPolicy::DEFAULT,
    };
    assert!(matches!(
        block_on(rig.svc.create(cmd)),
        Err(ChannelServiceError::Invalid(_))
    ));
    assert!(block_on(rig.svc.list(rig.cluster)).unwrap().is_empty());
}
