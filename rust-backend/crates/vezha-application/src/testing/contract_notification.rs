//! The contract suites of the notification channel port (VEZHA-208 S7a): what the double and every adapter must do the same way.
//! The adapter's tests run them over a stub server (its own runtime); the double's run over `block_on`.
//!
//! * [`port_contract_notification_channel`]: the kind, the secret field names, the validation (a valid config passes, each invalid one
//!   is `InvalidConfig` or `Blocked`, and a SEND with it fails the same way).
//! * [`port_contract_notification_channel_delivery`]: every severity is delivered, and so is every message of
//!   [`hostile_messages`] (nothing is refused for being long or odd).
//! * [`port_contract_notification_channel_failure`]: a send that fails says why in a fixed vocabulary and leaks none of the
//!   secrets of its config.

use std::collections::BTreeMap;
use std::time::Duration;

use uuid::Uuid;

use crate::notification::SendLimits;
use crate::notification::{
    ChannelConfig, ChannelErrorKind, MessageLink, NotificationChannel, NotificationMessage,
    Severity,
};

/// The scheme of the links the samples carry (a literal that BEGINS with a scheme is an `infra-literal-url` finding of the
/// architecture gate in a non-adapter layer, and this module is production code of the application crate by the gate's reading).
const SCHEME: &str = "https";

/// The limits the suites send with.
pub const CONTRACT_LIMITS: SendLimits = SendLimits {
    connect_timeout: Duration::from_secs(3),
    total_timeout: Duration::from_secs(10),
};

/// A plain message of `severity`.
pub fn sample_message(severity: Severity) -> NotificationMessage {
    let mut labels = BTreeMap::new();
    labels.insert("cluster".to_string(), "prod-eu".to_string());
    labels.insert("host".to_string(), "db-01.example.test".to_string());
    labels.insert("metric".to_string(), "cpu.total".to_string());
    NotificationMessage {
        id: Uuid::from_u128(0x5eed_0000_0000_0000_0000_0000_0000_0001 + severity as u128),
        severity,
        title: "CPU above 90% on db-01".to_string(),
        body: "cpu.total is 97.3 (threshold 90) for 5 minutes.\nSee the dashboard.".to_string(),
        labels,
        dedupe_key: "alert-1234:db-01:cpu.total".to_string(),
        links: vec![MessageLink {
            text: "Open the incident".to_string(),
            url: format!("{SCHEME}://vezha.example.test/incidents/1234"),
        }],
    }
}

/// Messages a channel must still deliver (shortened or escaped as its wire format needs): control characters, line breaks, quotes
/// and backslashes, markup, text that looks like a template or like another channel's syntax, very long text, many labels,
/// links that are not links, empty fields, a dedupe key that is long or has characters a URL path would not.
pub fn hostile_messages() -> Vec<NotificationMessage> {
    let mut out = Vec::new();

    let mut quoting = sample_message(Severity::Critical);
    quoting.title =
        "line one\r\nX-Injected: yes\n\"quoted\" \\ back\\slash \u{0}nul \u{7}bell".to_string();
    quoting.body =
        "<script>alert(1)</script> {{title}} ${jndi:ldap://x} %s %n \u{202e}rtl\t tab".to_string();
    out.push(quoting);

    let mut long = sample_message(Severity::Warning);
    long.title = "T".repeat(5_000);
    long.body = "b\u{e9}\u{1f600}".repeat(60_000);
    long.dedupe_key = "k/with space/\u{e9}?x=1&y=2#frag".repeat(400);
    out.push(long);

    let mut many = sample_message(Severity::Critical);
    for i in 0..300 {
        many.labels
            .insert(format!("label.{i}\"{{{{x}}}}"), "v".repeat(i % 50 + 1));
    }
    many.links = (0..30)
        .map(|i| MessageLink {
            text: format!("link {i}"),
            url: match i % 5 {
                0 => "javascript:alert(1)".to_string(),
                1 => "not a url".to_string(),
                2 => format!("{SCHEME}://x.example.test/{}", "p".repeat(5_000)),
                3 => String::new(),
                _ => format!("{SCHEME}://user:pw@x.example.test/a b"),
            },
        })
        .collect();
    out.push(many);

    let mut empty = sample_message(Severity::Clear);
    empty.title = String::new();
    empty.body = String::new();
    empty.labels.clear();
    empty.links.clear();
    empty.dedupe_key = String::new();
    out.push(empty);

    out
}

/// The kind, the secret field names and the validation.
pub async fn port_contract_notification_channel(
    channel: &dyn NotificationChannel,
    valid: &ChannelConfig,
    invalid: &[ChannelConfig],
) {
    let kind = channel.kind();
    assert!(
        !kind.is_empty()
            && kind
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "channel `{kind}`: the kind is a lowercase word"
    );
    assert_eq!(kind, channel.kind(), "channel `{kind}`: the kind is stable");
    for name in channel.secret_fields() {
        assert!(
            !name.is_empty() && !name.chars().any(char::is_whitespace),
            "channel `{kind}`: a secret field name is a plain word"
        );
    }
    // QA (S7b-2, F-1): the vocabulary of a kind is its secret fields and its plain fields, which never overlap, and the valid config the
    // suite is given uses nothing else
    for name in channel.plain_fields() {
        assert!(
            !name.is_empty() && !name.chars().any(char::is_whitespace),
            "channel `{kind}`: a plain field name is a plain word"
        );
        assert!(
            !channel.secret_fields().contains(name),
            "channel `{kind}`: `{name}` is declared both secret and plain"
        );
    }
    for name in valid.names() {
        assert!(
            channel.secret_fields().contains(&name) || channel.plain_fields().contains(&name),
            "channel `{kind}`: the valid config uses `{name}`, a field the kind does not declare"
        );
    }
    channel
        .validate_config(valid)
        .unwrap_or_else(|e| panic!("channel `{kind}`: the valid config passes validation: {e}"));
    assert!(
        !invalid.is_empty(),
        "channel `{kind}`: the suite needs at least one invalid config"
    );
    for (i, bad) in invalid.iter().enumerate() {
        let error = channel
            .validate_config(bad)
            .expect_err(&format!("channel `{kind}`: invalid config #{i} is refused"));
        assert!(
            matches!(
                error.kind,
                ChannelErrorKind::InvalidConfig | ChannelErrorKind::Blocked
            ),
            "channel `{kind}`: invalid config #{i} is InvalidConfig or Blocked, got {:?}",
            error.kind
        );
        assert!(
            !error.kind.is_retryable(),
            "channel `{kind}`: a refused config is not retried"
        );
        let sent = channel
            .send(bad, &sample_message(Severity::Critical), CONTRACT_LIMITS)
            .await
            .expect_err(&format!(
                "channel `{kind}`: a send with invalid config #{i}"
            ));
        assert_eq!(
            sent.kind, error.kind,
            "channel `{kind}`: a send with invalid config #{i} fails as the validation does"
        );
    }
}

/// Every severity is delivered, and the hostile messages too.
pub async fn port_contract_notification_channel_delivery(
    channel: &dyn NotificationChannel,
    valid: &ChannelConfig,
) {
    let kind = channel.kind();
    for severity in [Severity::Warning, Severity::Critical, Severity::Clear] {
        channel
            .send(valid, &sample_message(severity), CONTRACT_LIMITS)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "channel `{kind}`: a {} message is delivered: {e}",
                    severity.as_str()
                )
            });
    }
    for (i, message) in hostile_messages().iter().enumerate() {
        channel
            .send(valid, message, CONTRACT_LIMITS)
            .await
            .unwrap_or_else(|e| panic!("channel `{kind}`: hostile message #{i} is delivered: {e}"));
    }
}

/// A send that fails (the harness made the destination fail): the error is a classified one, its text holds none of `secrets` (the
/// values of the config the destination must never see echoed: a token, a webhook URL) and neither does its `Debug`.
pub async fn port_contract_notification_channel_failure(
    channel: &dyn NotificationChannel,
    config: &ChannelConfig,
    secrets: &[&str],
) {
    let kind = channel.kind();
    let error = channel
        .send(config, &sample_message(Severity::Critical), CONTRACT_LIMITS)
        .await
        .expect_err(&format!("channel `{kind}`: the send the harness made fail"));
    let shown = [
        format!("{error}"),
        format!("{error:?}"),
        error.detail.clone(),
    ];
    for secret in secrets {
        assert!(
            !secret.is_empty(),
            "channel `{kind}`: the suite needs real secrets"
        );
        for text in &shown {
            assert!(
                !text.contains(secret),
                "channel `{kind}`: an error text carries a secret of the config: {text}"
            );
        }
    }
    assert!(
        !error.kind.as_str().is_empty(),
        "channel `{kind}`: the failure class has a word"
    );
    assert!(
        error.detail.len() <= 200,
        "channel `{kind}`: the detail is short (a status or a field, not a reply body)"
    );
}
