use std::time::Duration;

use crate::testing::{
    RecordingMailer, block_on, port_contract_mailer, port_contract_mailer_delivery,
};
use crate::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

fn mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: "Your code".to_string(),
        body: "123456".to_string(),
    }
}

const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(3),
    total_timeout: Duration::from_secs(9),
};

#[test]
fn the_double_passes_the_mailer_contract() {
    let mailer = RecordingMailer::new();
    block_on(port_contract_mailer(&mailer, "someone@example.test"));
    assert_eq!(
        mailer.sent().len(),
        1,
        "only the valid mail of the contract was delivered"
    );
}

#[test]
fn the_failure_class_words_are_the_ones_the_retry_reads() {
    let words = [
        (MailFailureClass::SmtpTransient, "smtp_transient"),
        (MailFailureClass::SmtpPermanent, "smtp_permanent"),
        (MailFailureClass::SmtpSetup, "smtp_setup"),
        (MailFailureClass::Timeout, "timeout"),
        (MailFailureClass::Network, "network"),
        (MailFailureClass::InvalidRequest, "invalid_request"),
    ];
    for (class, word) in words {
        assert_eq!(class.as_str(), word);
    }
}

#[test]
fn a_sent_mail_is_recorded_with_the_limits_it_was_sent_under() {
    let mailer = RecordingMailer::new();
    block_on(mailer.send(&mail("a@example.test"), LIMITS)).unwrap();
    assert_eq!(mailer.sent(), vec![mail("a@example.test")]);
    assert_eq!(mailer.limits_used(), vec![LIMITS]);
}

#[test]
fn an_address_that_cannot_be_built_fails_before_anything_is_sent() {
    let mailer = RecordingMailer::new();
    for bad in [
        "",
        "plain",
        "@example.test",
        "a@",
        "a@b@c",
        "a b@example.test",
        "a@exa mple.test",
    ] {
        let err = block_on(mailer.send(&mail(bad), LIMITS)).unwrap_err();
        assert!(
            matches!(
                err,
                MailError::Failed {
                    stage: MailStage::InvalidTo,
                    class: MailFailureClass::InvalidRequest,
                    ..
                }
            ),
            "{bad:?}: {err}"
        );
    }
    assert!(mailer.sent().is_empty());
}

#[test]
fn a_scripted_failure_is_returned_once_and_then_mail_flows_again() {
    let mailer = RecordingMailer::new();
    let failure = MailError::Failed {
        stage: MailStage::Send,
        class: MailFailureClass::SmtpTransient,
        detail: "451 try later".to_string(),
    };
    mailer.fail_next(failure.clone());
    assert_eq!(
        block_on(mailer.send(&mail("a@example.test"), LIMITS)),
        Err(failure)
    );
    assert!(mailer.sent().is_empty(), "a failed send delivers nothing");
    block_on(mailer.send(&mail("a@example.test"), LIMITS)).unwrap();
    assert_eq!(mailer.sent().len(), 1);
}

#[test]
fn mail_errors_read_as_text() {
    assert_eq!(
        MailError::NotConfigured.to_string(),
        "no mail relay is configured"
    );
    let failed = MailError::Failed {
        stage: MailStage::TimedOut,
        class: MailFailureClass::Timeout,
        detail: "d".to_string(),
    };
    assert_eq!(failed.to_string(), "mail failed at TimedOut: d");
}

#[test]
fn the_double_passes_the_delivery_contract_and_records_what_it_delivered_once() {
    let mailer = RecordingMailer::new();
    let outbox = || mailer.sent();
    block_on(port_contract_mailer_delivery(
        &mailer,
        "someone@example.test",
        &outbox,
    ));
    assert_eq!(
        mailer.sent().len(),
        2,
        "the two valid mails of the suite, once each"
    );
    // the suite does not assume an empty outbox
    block_on(port_contract_mailer_delivery(
        &mailer,
        "someone@example.test",
        &outbox,
    ));
    assert_eq!(mailer.sent().len(), 4);
}
