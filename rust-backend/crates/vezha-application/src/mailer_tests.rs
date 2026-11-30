use std::time::Duration;

use crate::testing::{
    ManualClock, RecordingMailer, block_on, port_contract_mailer, port_contract_mailer_delivery,
    port_contract_mailer_disabled, port_contract_mailer_hostile_input,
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

/// VEZHA-36 O4b (QA-F6): a mail printed with `{:?}` (a log line, a panic, an assertion) carries lengths only: the recipient is a third
/// party's address and the body of a verification mail is its one-time code.
#[test]
fn a_mail_never_prints_its_recipient_subject_or_body() {
    let mail = Mail {
        to: "victim.person@example.test".to_string(),
        subject: "Vezha Email Verification".to_string(),
        body: "Your Vezha verification code is: 481516".to_string(),
    };
    for shown in [format!("{mail:?}"), format!("{mail:#?}")] {
        for secret in [
            "victim",
            "example.test",
            "Verification",
            "481516",
            "code is",
        ] {
            assert!(!shown.contains(secret), "{secret} reached {shown}");
        }
        assert!(shown.contains("to_len: 26"), "{shown}");
        assert!(shown.contains("body_len: 39"), "{shown}");
    }
    let wrapped = Some(mail.clone());
    assert!(!format!("{wrapped:?}").contains("481516"));
}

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

#[test]
fn the_double_passes_the_hostile_input_contract() {
    let mailer = RecordingMailer::new();
    let outbox = || mailer.sent();
    block_on(port_contract_mailer_hostile_input(
        &mailer,
        "someone@example.test",
        &outbox,
    ));
    assert_eq!(
        mailer.sent().len(),
        1,
        "only the mail with the odd subject was delivered"
    );
    assert_eq!(
        mailer.sent()[0].subject,
        "Alert\r\nBcc: evil@example.test\r\n\r\nInjected: body"
    );
}

/// A mailer that breaks one line of the hostile-input contract (VEZHA-36 O4): every other line is the real double's.
struct HostileBroken {
    inner: RecordingMailer,
    mode: Break,
}

#[derive(Clone, Copy)]
enum Break {
    /// Takes any address as it comes (an address with a line break or a list is delivered).
    NoAddressCheck,
    /// Cuts the subject at its first line break (the rest would be a header of its own).
    CutsTheSubject,
    /// Delivers a mail for each address of a comma list.
    FansOut,
}

#[async_trait::async_trait]
impl Mailer for HostileBroken {
    async fn send(&self, mail: &Mail, limits: MailLimits) -> Result<(), MailError> {
        match self.mode {
            Break::NoAddressCheck => {
                let plain = Mail {
                    to: "someone@example.test".to_string(),
                    ..mail.clone()
                };
                self.inner.send(&plain, limits).await
            }
            Break::CutsTheSubject => {
                let cut = Mail {
                    subject: mail.subject.split("\r\n").next().unwrap_or("").to_string(),
                    ..mail.clone()
                };
                self.inner.send(&cut, limits).await
            }
            Break::FansOut => {
                for one in mail.to.split(", ") {
                    let one_mail = Mail {
                        to: one.to_string(),
                        ..mail.clone()
                    };
                    self.inner.send(&one_mail, limits).await?;
                }
                Ok(())
            }
        }
    }
}

#[test]
fn a_mailer_that_takes_hostile_addresses_or_splits_the_subject_fails_the_hostile_input_contract() {
    for (mode, needle) in [
        (
            Break::NoAddressCheck,
            "could carry a second recipient or a header",
        ),
        (Break::CutsTheSubject, "delivered as the subject"),
        (Break::FansOut, "could carry a second recipient or a header"),
    ] {
        let mailer = HostileBroken {
            inner: RecordingMailer::new(),
            mode,
        };
        let outbox = || mailer.inner.sent();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(port_contract_mailer_hostile_input(
                &mailer,
                "someone@example.test",
                &outbox,
            ));
        }))
        .expect_err("the contract must turn red on this mailer");
        let text = caught
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default();
        assert!(text.contains(needle), "{text}");
    }
}

#[test]
fn the_unconfigured_double_is_the_disabled_mailer_the_contract_describes() {
    let mailer = RecordingMailer::unconfigured();
    assert!(!mailer.is_configured());
    block_on(port_contract_mailer_disabled(
        &mailer,
        "someone@example.test",
    ));
    assert!(
        mailer.sent().is_empty(),
        "nothing is delivered with no relay"
    );
    // the configured double says so, and the contract of a sending mailer asks for it
    assert!(RecordingMailer::new().is_configured());
}

#[test]
fn an_unwired_port_is_configured_so_that_a_missing_wiring_is_loud_not_mail_is_off() {
    let ports = crate::Ports::unwired(std::sync::Arc::new(ManualClock::at_unix(0)));
    assert!(ports.mailer.is_configured());
    let err = block_on(ports.mailer.send(&mail("a@example.test"), LIMITS)).unwrap_err();
    assert!(matches!(err, MailError::NotWired(_)), "{err:?}");
}

/// A mailer that contradicts itself (VEZHA-36 O4): the answer of `is_configured` and the behaviour of `send` disagree.
struct Liar {
    says_configured: bool,
    sends: bool,
}

#[async_trait::async_trait]
impl Mailer for Liar {
    async fn send(&self, _mail: &Mail, _limits: MailLimits) -> Result<(), MailError> {
        if self.sends {
            Ok(())
        } else {
            Err(MailError::NotConfigured)
        }
    }

    fn is_configured(&self) -> bool {
        self.says_configured
    }
}

#[test]
fn a_mailer_whose_configured_flag_and_sends_disagree_fails_the_contracts() {
    // says it is not configured and delivers
    let text = panic_text(|| {
        block_on(port_contract_mailer_disabled(
            &Liar {
                says_configured: false,
                sends: true,
            },
            "a@example.test",
        ))
    });
    assert!(text.contains("NotConfigured"), "{text}");
    // says it is configured and is not
    let text = panic_text(|| {
        block_on(port_contract_mailer_disabled(
            &Liar {
                says_configured: true,
                sends: false,
            },
            "a@example.test",
        ))
    });
    assert!(text.contains("not configured"), "{text}");
    // says it is not configured and is the mailer of the main contract
    let text = panic_text(|| {
        block_on(port_contract_mailer(
            &Liar {
                says_configured: false,
                sends: true,
            },
            "a@example.test",
        ))
    });
    assert!(text.contains("says it is configured"), "{text}");
}

fn panic_text(run: impl FnOnce()) -> String {
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
        .expect_err("the contract must turn red on this mailer");
    caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}
