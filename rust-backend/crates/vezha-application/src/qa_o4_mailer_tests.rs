//! VEZHA-36 O4 QA: what the mutation run of the mailer double found unpinned (two of twelve mutants survived `mailer_tests.rs`): the order of the
//! queued failures, the mail the double records (as sent, byte for byte), what a refused or unconfigured send does to the queue and the outbox.

use std::time::Duration;

use crate::testing::{RecordingMailer, block_on};
use crate::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(3),
    total_timeout: Duration::from_secs(9),
};

fn mail(to: &str, subject: &str, body: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: body.to_string(),
    }
}

fn failure(stage: MailStage, class: MailFailureClass, detail: &str) -> MailError {
    MailError::Failed {
        stage,
        class,
        detail: detail.to_string(),
    }
}

#[test]
fn queued_failures_come_out_in_the_order_they_went_in() {
    let mailer = RecordingMailer::new();
    let first = failure(MailStage::Send, MailFailureClass::SmtpTransient, "first");
    let second = failure(MailStage::TimedOut, MailFailureClass::Timeout, "second");
    mailer.fail_next(first.clone());
    mailer.fail_next(second.clone());
    let m = mail("a@example.test", "s", "b");
    assert_eq!(block_on(mailer.send(&m, LIMITS)), Err(first));
    assert_eq!(block_on(mailer.send(&m, LIMITS)), Err(second));
    assert_eq!(block_on(mailer.send(&m, LIMITS)), Ok(()));
    assert_eq!(mailer.sent(), vec![m], "only the third send was delivered");
}

#[test]
fn the_double_records_the_mail_exactly_as_sent_and_the_limits_it_was_sent_with() {
    let mailer = RecordingMailer::new();
    let odd = [
        mail("a@example.test", "  padded subject  ", "  padded body\n"),
        mail("a@example.test", "", ""),
        mail("a@example.test", "line\r\nBcc: x@example.test", "a\r\n.\r\nb"),
        mail("a@example.test", "\u{43f}\u{440}\u{438}\u{432}\u{456}\u{442} \u{1f514}", "\0 nul \t tab"),
    ];
    let limits = [
        LIMITS,
        MailLimits {
            connect_timeout: Duration::from_millis(1),
            total_timeout: Duration::from_millis(2),
        },
        MailLimits {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(20),
        },
        LIMITS,
    ];
    for (m, l) in odd.iter().zip(limits) {
        block_on(mailer.send(m, l)).expect("a plausible address is delivered");
    }
    assert_eq!(mailer.sent(), odd.to_vec(), "every mail is recorded as it was sent");
    assert_eq!(mailer.limits_used(), limits.to_vec(), "and with the limits it was sent with");
}

#[test]
fn a_refused_address_does_not_use_up_a_queued_failure_and_delivers_nothing() {
    let mailer = RecordingMailer::new();
    let queued = failure(MailStage::Send, MailFailureClass::Network, "queued");
    mailer.fail_next(queued.clone());
    match block_on(mailer.send(&mail("not an address", "s", "b"), LIMITS)) {
        Err(MailError::Failed { stage, class, .. }) => {
            assert_eq!((stage, class), (MailStage::InvalidTo, MailFailureClass::InvalidRequest));
        }
        other => panic!("{other:?}"),
    }
    assert!(mailer.sent().is_empty());
    assert_eq!(
        block_on(mailer.send(&mail("a@example.test", "s", "b"), LIMITS)),
        Err(queued),
        "the failure queued for the next send is still there for the next VALID send"
    );
    assert!(mailer.sent().is_empty(), "a failed send is not recorded");
}

#[test]
fn an_unconfigured_double_neither_delivers_nor_consumes_a_queued_failure() {
    let mailer = RecordingMailer::unconfigured();
    assert!(!mailer.is_configured());
    mailer.fail_next(failure(MailStage::Send, MailFailureClass::Network, "queued"));
    for m in [mail("a@example.test", "s", "b"), mail("not an address", "s", "b")] {
        assert_eq!(block_on(mailer.send(&m, LIMITS)), Err(MailError::NotConfigured));
    }
    assert!(mailer.sent().is_empty() && mailer.limits_used().is_empty());
    assert!(RecordingMailer::new().is_configured());
}
