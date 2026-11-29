//! The mailers without a socket: `DisabledMailer`, and the failures that happen before any network (an address, the relay setup, a message that
//! cannot be built). The sends that open a socket are in `tests/` (`#[ignore]`d, run by scripts/ci/adapter-smtp-tests.sh).

use std::time::Duration;

use vezha_application::testing::port_contract_mailer_disabled;
use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

use crate::{DisabledMailer, SmtpMailer, SmtpSettings};

const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(1),
    total_timeout: Duration::from_secs(2),
};

fn mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    }
}

/// A mailer whose relay is a closed loopback port: nothing in these tests may reach it (a connection would be refused, not hang).
fn mailer_with(from: &str, host: &str) -> SmtpMailer {
    SmtpMailer::new(SmtpSettings::new(host, 9, "u", "p", from).plaintext_loopback_for_tests())
}

fn parts(error: MailError) -> (MailStage, MailFailureClass, String) {
    match error {
        MailError::Failed {
            stage,
            class,
            detail,
        } => (stage, class, detail),
        other => panic!("a Failed was expected, got {other:?}"),
    }
}

#[tokio::test]
async fn the_disabled_mailer_says_not_configured_to_everything() {
    let m = DisabledMailer;
    for to in [
        "a@example.test",
        "",
        "not an address",
        "a@example.test\r\nBcc: e@example.test",
    ] {
        assert_eq!(
            m.send(&mail(to), LIMITS).await,
            Err(MailError::NotConfigured),
            "{to:?}"
        );
    }
    assert_eq!(
        MailError::NotConfigured.to_string(),
        "no mail relay is configured",
        "the text callers log"
    );
    let as_port: &dyn Mailer = &m;
    assert!(matches!(
        as_port.send(&mail("a@example.test"), LIMITS).await,
        Err(MailError::NotConfigured)
    ));
}

#[tokio::test]
async fn the_disabled_mailer_passes_the_disabled_contract_and_the_smtp_mailer_says_it_is_configured()
 {
    port_contract_mailer_disabled(&DisabledMailer, "someone@example.test").await;
    assert!(!DisabledMailer.is_configured());
    let smtp = SmtpMailer::new(SmtpSettings::new("h", 587, "u", "p", "a@b.test"));
    assert!(
        smtp.is_configured(),
        "a mailer with settings is configured, whether or not the relay is up"
    );
    let as_port: std::sync::Arc<dyn Mailer> = std::sync::Arc::new(DisabledMailer);
    assert!(!as_port.is_configured(), "through the trait object too");
}

#[tokio::test]
async fn the_disabled_mailer_is_not_a_wired_unwired_port() {
    // `NotConfigured` is a decision of the deployment, `NotWired` a missing adapter: callers tell them apart
    let err = DisabledMailer
        .send(&mail("a@example.test"), LIMITS)
        .await
        .unwrap_err();
    assert!(!matches!(err, MailError::NotWired(_)));
}

#[tokio::test]
async fn an_address_that_does_not_parse_is_invalid_to_and_touches_no_network() {
    let m = mailer_with("Vezha <noreply@vezha.test>", "127.0.0.1");
    for to in [
        "",
        "plain",
        "a b@example.test",
        "a@",
        "@example.test",
        "a@example.test, b@example.test",
        "a@example.test\r\nBcc: e@example.test",
    ] {
        let (stage, class, detail) = parts(m.send(&mail(to), LIMITS).await.unwrap_err());
        assert_eq!(
            (stage, class),
            (MailStage::InvalidTo, MailFailureClass::InvalidRequest),
            "{to:?}"
        );
        assert_eq!(
            detail, "invalid to address",
            "{to:?}: the text never echoes the address"
        );
    }
}

#[tokio::test]
async fn a_sender_that_does_not_parse_is_invalid_from_at_send_time_and_comes_before_the_recipient()
{
    let m = mailer_with("not a sender", "127.0.0.1"); // construction succeeds
    let (stage, class, detail) = parts(m.send(&mail("a@example.test"), LIMITS).await.unwrap_err());
    assert_eq!(
        (stage, class),
        (MailStage::InvalidFrom, MailFailureClass::InvalidRequest)
    );
    assert_eq!(detail, "invalid from address");
    let (stage, _, _) = parts(
        m.send(&mail("also not an address"), LIMITS)
            .await
            .unwrap_err(),
    );
    assert_eq!(
        stage,
        MailStage::InvalidFrom,
        "the sender is checked first, as in send_email_classified"
    );
}

#[tokio::test]
async fn a_message_that_cannot_be_built_is_build_message() {
    let m = mailer_with("Vezha <noreply@vezha.test>", "127.0.0.1");
    let long = Mail {
        subject: "s".repeat(4000),
        ..mail("a@example.test")
    };
    let (stage, class, detail) = parts(m.send(&long, LIMITS).await.unwrap_err());
    assert_eq!(
        (stage, class),
        (MailStage::BuildMessage, MailFailureClass::InvalidRequest)
    );
    assert_eq!(detail, "failed to build email");
}

#[tokio::test]
async fn a_plaintext_relay_that_is_not_this_machine_is_a_relay_setup_failure_and_touches_no_network()
 {
    for host in ["example.test", "10.0.0.1", "127.0.0.2", ""] {
        let m = mailer_with("Vezha <noreply@vezha.test>", host);
        let (stage, class, detail) =
            parts(m.send(&mail("a@example.test"), LIMITS).await.unwrap_err());
        assert_eq!(
            (stage, class),
            (MailStage::RelaySetup, MailFailureClass::InvalidRequest),
            "{host:?}"
        );
        assert_eq!(detail, "SMTP relay error");
    }
}

#[tokio::test]
async fn a_root_that_is_not_a_certificate_is_a_relay_setup_failure() {
    let m = SmtpMailer::new(
        SmtpSettings::new("127.0.0.1", 9, "u", "p", "Vezha <noreply@vezha.test>")
            .with_extra_root_der(b"not a certificate".to_vec()),
    );
    let (stage, class, _) = parts(m.send(&mail("a@example.test"), LIMITS).await.unwrap_err());
    assert_eq!(
        (stage, class),
        (MailStage::RelaySetup, MailFailureClass::InvalidRequest)
    );
}

#[test]
fn the_adapters_are_usable_as_the_port() {
    fn takes_port(_: std::sync::Arc<dyn Mailer>) {}
    takes_port(std::sync::Arc::new(DisabledMailer));
    takes_port(std::sync::Arc::new(SmtpMailer::new(SmtpSettings::new(
        "h", 587, "u", "p", "a@b.test",
    ))));
}
