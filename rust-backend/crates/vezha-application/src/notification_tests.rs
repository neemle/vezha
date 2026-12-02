use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::testing::{
    CONTRACT_LIMITS, RecordingChannel, block_on, hostile_messages,
    port_contract_notification_channel, port_contract_notification_channel_delivery,
    port_contract_notification_channel_failure, sample_message, unavailable_error,
};
use crate::{
    ChannelConfig, ChannelError, ChannelErrorKind, ChannelRegistry, Delivery, DuplicateKind,
    NotWired, NotificationChannel, NotificationMessage, SendLimits, Severity,
};

fn valid() -> ChannelConfig {
    ChannelConfig::new()
        .with("url", "hook.example.test/services/T000/B000/SECRETSECRET")
        .with("token", "tok-SECRETTOKEN")
}

fn invalid() -> Vec<ChannelConfig> {
    vec![
        ChannelConfig::new(),
        ChannelConfig::new().with("url", "x"),
        valid().with("token", "  "),
        valid().with("token", "a\nb"),
    ]
}

fn channel() -> RecordingChannel {
    RecordingChannel::new("recording", &["url", "token"])
}

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

#[test]
fn the_double_passes_the_three_contract_suites() {
    let c = channel();
    block_on(port_contract_notification_channel(&c, &valid(), &invalid()));
    block_on(port_contract_notification_channel_delivery(&c, &valid()));
    c.fail_next(unavailable_error());
    block_on(port_contract_notification_channel_failure(
        &c,
        &valid(),
        &["SECRETSECRET", "SECRETTOKEN"],
    ));
}

#[test]
fn the_double_records_what_it_sent_and_the_limits() {
    let c = channel();
    let message = sample_message(Severity::Clear);
    let delivery = block_on(c.send(&valid(), &message, CONTRACT_LIMITS)).expect("sent");
    assert_eq!(delivery.remote_id.as_deref(), Some("recorded-1"));
    assert_eq!(c.sent(), vec![message]);
    assert_eq!(c.limits_used(), vec![CONTRACT_LIMITS]);
    assert_eq!(c.configs_used(), vec![valid()]);
}

#[test]
fn a_send_with_an_invalid_config_sends_nothing_and_a_queued_failure_is_one_shot() {
    let c = channel();
    let err = block_on(c.send(
        &ChannelConfig::new(),
        &sample_message(Severity::Warning),
        CONTRACT_LIMITS,
    ))
    .expect_err("invalid");
    assert_eq!(err.kind, ChannelErrorKind::InvalidConfig);
    assert!(c.sent().is_empty());

    c.fail_next(unavailable_error());
    let m = sample_message(Severity::Warning);
    assert_eq!(
        block_on(c.send(&valid(), &m, CONTRACT_LIMITS))
            .expect_err("scripted")
            .kind,
        ChannelErrorKind::Unavailable
    );
    assert!(
        block_on(c.send(&valid(), &m, CONTRACT_LIMITS)).is_ok(),
        "the failure was one shot"
    );

    // several queued failures come out first in first out (a plant that took the LAST one survived the first version of this test)
    c.fail_next(unavailable_error());
    c.fail_next(ChannelError::new(ChannelErrorKind::Rejected, "second"));
    let kinds: Vec<_> = (0..3)
        .map(|_| {
            block_on(c.send(&valid(), &m, CONTRACT_LIMITS))
                .err()
                .map(|e| e.kind)
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            Some(ChannelErrorKind::Unavailable),
            Some(ChannelErrorKind::Rejected),
            None
        ]
    );
}

#[test]
fn the_error_table_is_one_place() {
    let cases: [(ChannelErrorKind, &str, bool); 11] = [
        (ChannelErrorKind::InvalidConfig, "invalid_config", false),
        (ChannelErrorKind::Blocked, "blocked", false),
        (ChannelErrorKind::Unauthorized, "unauthorized", false),
        (ChannelErrorKind::Rejected, "rejected", false),
        (ChannelErrorKind::Redirected, "redirected", false),
        (
            ChannelErrorKind::ResponseTooLarge,
            "response_too_large",
            false,
        ),
        (
            ChannelErrorKind::RateLimited { retry_after: None },
            "rate_limited",
            true,
        ),
        (ChannelErrorKind::Unavailable, "unavailable", true),
        (ChannelErrorKind::Network, "network", true),
        (ChannelErrorKind::Timeout, "timeout", true),
        (
            ChannelErrorKind::NotWired(NotWired {
                port: "p",
                operation: "o",
            }),
            "not_wired",
            false,
        ),
    ];
    let mut words = std::collections::BTreeSet::new();
    for (kind, word, retry) in cases {
        assert_eq!(kind.as_str(), word);
        assert_eq!(kind.is_retryable(), retry, "{word}");
        assert!(words.insert(word), "{word} is used twice");
    }
}

#[test]
fn rate_limited_carries_the_destinations_advice_and_only_it() {
    let advice = Some(Duration::from_secs(7));
    assert_eq!(
        ChannelErrorKind::RateLimited {
            retry_after: advice
        }
        .retry_after(),
        advice
    );
    assert_eq!(
        ChannelErrorKind::RateLimited { retry_after: None }.retry_after(),
        None
    );
    assert_eq!(ChannelErrorKind::Timeout.retry_after(), None);
}

#[test]
fn a_config_prints_names_and_lengths_never_values() {
    let shown = format!("{:?}{:#?}", valid(), valid());
    for secret in ["SECRETSECRET", "SECRETTOKEN", "hook.example.test", "tok-"] {
        assert!(!shown.contains(secret), "{secret} reached {shown}");
    }
    assert!(shown.contains("url") && shown.contains("token") && shown.contains("bytes"));
    let c = valid();
    assert_eq!((c.len(), c.is_empty()), (2, false));
    assert_eq!(c.names().collect::<Vec<_>>(), vec!["token", "url"]);
    assert!(ChannelConfig::new().is_empty());
}

#[test]
fn an_error_prints_its_kind_word_and_detail_only() {
    let e = ChannelError::new(ChannelErrorKind::Rejected, "http 404");
    assert_eq!(e.to_string(), "notification channel: rejected: http 404");
    assert_eq!(
        ChannelError::invalid_config("url is required").kind,
        ChannelErrorKind::InvalidConfig
    );
}

#[test]
fn the_sample_and_hostile_messages_are_what_the_suites_say() {
    let ids: std::collections::BTreeSet<_> =
        [Severity::Warning, Severity::Critical, Severity::Clear]
            .into_iter()
            .map(|s| sample_message(s).id)
            .collect();
    assert_eq!(ids.len(), 3, "a different id per severity");
    let hostile = hostile_messages();
    assert_eq!(hostile.len(), 4);
    assert!(
        hostile
            .iter()
            .any(|m| m.title.is_empty() && m.dedupe_key.is_empty())
    );
    assert!(hostile.iter().any(|m| m.body.chars().count() > 100_000));
    assert!(
        hostile
            .iter()
            .any(|m| m.title.contains('\r') && m.title.contains('\u{0}'))
    );
    assert!(
        hostile
            .iter()
            .any(|m| m.labels.len() > 100 && m.links.len() >= 30)
    );
    assert_eq!(Severity::Warning.as_str(), "warning");
    assert_eq!(Severity::Critical.as_str(), "critical");
    assert_eq!(Severity::Clear.as_str(), "clear");
}

#[test]
fn the_registry_finds_by_kind_and_refuses_two_of_one_kind() {
    let a: Arc<dyn NotificationChannel> = Arc::new(RecordingChannel::new("alpha", &["x"]));
    let b: Arc<dyn NotificationChannel> = Arc::new(RecordingChannel::new("beta", &["x"]));
    let registry = ChannelRegistry::new(vec![a.clone(), b]).expect("distinct kinds");
    assert_eq!(registry.kinds(), vec!["alpha", "beta"]);
    assert_eq!(registry.get("beta").map(|c| c.kind()), Some("beta"));
    assert!(
        registry.get("Beta").is_none(),
        "an exact match: the spelling is the caller's"
    );
    assert!(registry.get("gamma").is_none());
    assert!(
        registry.get("betax").is_none()
            && registry.get("bet").is_none()
            && registry.get("").is_none(),
        "a kind is matched whole, not by prefix"
    );
    let twin: Arc<dyn NotificationChannel> = Arc::new(RecordingChannel::new("alpha", &["y"]));
    let err = ChannelRegistry::new(vec![a, twin])
        .err()
        .expect("duplicate");
    assert_eq!(err, DuplicateKind("alpha"));
    assert!(err.to_string().contains("alpha"));
    assert!(ChannelRegistry::default().kinds().is_empty());
}

// ---- the suites FAIL against a channel that breaks a line of the contract ----

/// Delegates to a recording channel and breaks one rule.
struct Mutant {
    inner: RecordingChannel,
    flaw: Flaw,
}

#[derive(Clone, Copy)]
enum Flaw {
    /// `send` does not validate the config first.
    SendSkipsValidation,
    /// the failure text echoes the first secret field's value.
    EchoesSecret,
    /// an overlong body is refused.
    RefusesLongBody,
    /// the validation accepts anything.
    AcceptsAnything,
    /// an uppercase kind.
    BadKind,
    /// a reply body in the detail.
    LongDetail,
    /// a send with an invalid config fails with another class than the validation says (the suite must compare them).
    SendFailsDifferently,
}

#[async_trait]
impl NotificationChannel for Mutant {
    fn kind(&self) -> &'static str {
        if matches!(self.flaw, Flaw::BadKind) {
            "Recording"
        } else {
            self.inner.kind()
        }
    }
    fn secret_fields(&self) -> &'static [&'static str] {
        self.inner.secret_fields()
    }
    fn plain_fields(&self) -> &'static [&'static str] {
        self.inner.plain_fields()
    }
    fn validate_config(&self, config: &ChannelConfig) -> Result<(), ChannelError> {
        if matches!(self.flaw, Flaw::AcceptsAnything) {
            return Ok(());
        }
        self.inner.validate_config(config)
    }
    async fn send(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        limits: SendLimits,
    ) -> Result<Delivery, ChannelError> {
        match self.flaw {
            Flaw::SendSkipsValidation => {
                return Ok(Delivery::default());
            }
            Flaw::EchoesSecret => {
                return Err(ChannelError::new(
                    ChannelErrorKind::Network,
                    format!("could not reach {}", config.get("url").unwrap_or("")),
                ));
            }
            Flaw::SendFailsDifferently if self.inner.validate_config(config).is_err() => {
                return Err(ChannelError::new(ChannelErrorKind::Rejected, "x"));
            }
            Flaw::RefusesLongBody if message.body.len() > 100_000 => {
                return Err(ChannelError::new(ChannelErrorKind::Rejected, "too long"));
            }
            Flaw::LongDetail => {
                return Err(ChannelError::new(
                    ChannelErrorKind::Rejected,
                    "x".repeat(500),
                ));
            }
            _ => {}
        }
        self.inner.send(config, message, limits).await
    }
}

fn mutant(flaw: Flaw) -> Mutant {
    Mutant {
        inner: channel(),
        flaw,
    }
}

#[test]
fn the_validation_suite_fails_on_a_channel_that_does_not_validate_or_names_itself_badly() {
    for flaw in [
        Flaw::SendSkipsValidation,
        Flaw::AcceptsAnything,
        Flaw::BadKind,
        Flaw::SendFailsDifferently,
    ] {
        let m = mutant(flaw);
        let said =
            panic_text(|| block_on(port_contract_notification_channel(&m, &valid(), &invalid())));
        assert!(
            said.is_some(),
            "the suite let a channel through that breaks a rule of validation"
        );
    }
}

#[test]
fn the_delivery_suite_fails_on_a_channel_that_refuses_a_long_message() {
    let said = panic_text(|| {
        block_on(port_contract_notification_channel_delivery(
            &mutant(Flaw::RefusesLongBody),
            &valid(),
        ))
    });
    assert!(said.expect("must fail").contains("hostile message"));
}

#[test]
fn the_failure_suite_fails_on_an_error_that_echoes_a_secret_or_a_reply_body() {
    let echo = panic_text(|| {
        block_on(port_contract_notification_channel_failure(
            &mutant(Flaw::EchoesSecret),
            &valid(),
            &["hook.example.test/services/T000/B000/SECRETSECRET"],
        ))
    });
    assert!(echo.expect("must fail").contains("carries a secret"));
    let long = panic_text(|| {
        block_on(port_contract_notification_channel_failure(
            &mutant(Flaw::LongDetail),
            &valid(),
            &["tok-SECRETTOKEN"],
        ))
    });
    assert!(long.expect("must fail").contains("the detail is short"));
}

#[test]
fn the_failure_suite_fails_on_a_send_that_succeeds() {
    let said = panic_text(|| {
        block_on(port_contract_notification_channel_failure(
            &channel(),
            &valid(),
            &["tok-SECRETTOKEN"],
        ))
    });
    assert!(
        said.is_some(),
        "a send that succeeds is not a failure to classify"
    );
}
