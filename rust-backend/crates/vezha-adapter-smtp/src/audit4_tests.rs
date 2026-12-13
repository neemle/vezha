//! AUDIT-4 (QA finding N2 of AUDIT-3): a bare IPv6 address as the domain of a sender or a recipient (`a@::1`, `a@2001:db8::1`,
//! `a@::ffff:1.2.3.4`) was refused by lettre 0.11.24 at the parse and BUILT with 0.11.26, because the adapter's literal check saw only `[`.
//! Any domain that holds a `:` is refused now, with the answer of 0.11.24: a recipient `InvalidTo`, a sender `InvalidFrom`, the sender judged
//! first. Plain tier; the wire version is `tests/audit4.rs`, the backend's address check is `alert_eval::tests::qa_audit3` (flipped).

use std::time::Duration;

use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

use crate::message::{BuildFailure, build_checked, build_message};
use crate::{SmtpMailer, SmtpSettings, parse_mailbox};

const FROM: &str = "Vezha <noreply@vezha.test>";

fn mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    }
}

/// Bare IPv6 domains in every spelling the QA found, and the forms they are written in.
const BARE_IPV6: [&str; 14] = [
    "a@::1",
    "a@2001:db8::1",
    "a@fe80::1",
    "a@::ffff:1.2.3.4",
    "a@1::",
    "a@::",
    "a@1:2:3:4:5:6:7:8",
    "a@2001:DB8::1",
    "Name <a@::1>",
    "<a@2001:db8::1>",
    "\"Display, Name\" <ops@::ffff:1.2.3.4>",
    "\"quoted local\"@::1",
    "Vezha Alerts <alerts@fe80::1>",
    "user@example.test:25",
];

#[test]
fn a_bare_ipv6_recipient_is_invalid_to_as_it_was_with_lettre_0_11_24() {
    for to in BARE_IPV6 {
        assert_eq!(
            build_message(FROM, &mail(to)).err(),
            Some(BuildFailure::InvalidTo),
            "{to:?}: build_message"
        );
        assert_eq!(
            build_checked(FROM, &mail(to)).err(),
            Some(BuildFailure::InvalidTo),
            "{to:?}: build_checked"
        );
    }
}

#[test]
fn a_bare_ipv6_sender_is_invalid_from_and_never_builds() {
    for from in BARE_IPV6 {
        assert_eq!(
            build_message(from, &mail("a@example.test")).err(),
            Some(BuildFailure::InvalidFrom),
            "{from:?}: build_message"
        );
        assert_eq!(
            build_checked(from, &mail("a@example.test")).err(),
            Some(BuildFailure::InvalidFrom),
            "{from:?}: build_checked"
        );
    }
}

#[test]
fn the_sender_is_judged_first_for_a_bare_ipv6_domain_too() {
    let bare = "a@::ffff:1.2.3.4";
    for to in [
        "a@example.test",
        "not an address",
        "",
        bare,
        "ops@[1.2.3.4]",
    ] {
        assert_eq!(
            build_message(bare, &mail(to)).err(),
            Some(BuildFailure::InvalidFrom),
            "bare sender, recipient {to:?}"
        );
    }
    assert_eq!(
        build_message("", &mail(bare)).err(),
        Some(BuildFailure::InvalidFrom)
    );
    assert_eq!(
        build_message(FROM, &mail(bare)).err(),
        Some(BuildFailure::InvalidTo)
    );
    // a literal sender with a bare recipient and the other way round: each is refused at its own place
    assert_eq!(
        build_message("ops@[1.2.3.4]", &mail(bare)).err(),
        Some(BuildFailure::InvalidFrom)
    );
    assert_eq!(
        build_message(bare, &mail("ops@[1.2.3.4]")).err(),
        Some(BuildFailure::InvalidFrom)
    );
}

/// The backend reads an address with this parser before it stores it: a text the sender refuses is never stored.
#[test]
fn the_address_parser_the_backend_uses_refuses_a_bare_ipv6_domain() {
    for address in BARE_IPV6 {
        assert_eq!(parse_mailbox(address), None, "{address:?}");
    }
}

/// A full-width or small colon in the domain is refused by the parser itself (lettre 0.11.24 and 0.11.26 alike: the domain must be a host name),
/// not by the check; pinned so that a change of the parser that maps those to `:` is seen.
#[test]
fn a_non_ascii_colon_in_the_domain_is_refused_by_the_parser() {
    for to in [
        "a@\u{ff1a}\u{ff1a}1",
        "a@2001\u{ff1a}db8\u{ff1a}\u{ff1a}1",
        "a@\u{fe55}1",
        "a@example.test\u{ff1a}25",
    ] {
        assert_eq!(
            build_message(FROM, &mail(to)).err(),
            Some(BuildFailure::InvalidTo),
            "{to:?}"
        );
    }
}

/// What only has a colon somewhere else is not refused: a colon in a display name, in a quoted local part, or in the body and the subject.
#[test]
fn a_colon_outside_the_domain_is_not_refused() {
    for (from, to) in [
        ("\"Vezha: Alerts\" <noreply@vezha.test>", "a@example.test"),
        (FROM, "\"Re: x\" <a@example.test>"),
        (FROM, "\"a:b\"@example.test"),
        (FROM, "\"a@::1\" <a@example.test>"),
    ] {
        assert!(
            build_checked(from, &mail(to)).is_ok(),
            "{from:?} -> {to:?} must still build"
        );
        assert!(parse_mailbox(to).is_some(), "{to:?} must still parse");
    }
    let message = Mail {
        to: "a@example.test".to_string(),
        subject: "Alert: ::1 and 2001:db8::1".to_string(),
        body: "see a@::1 and [::1]:8080".to_string(),
    };
    assert!(build_checked(FROM, &message).is_ok());
}

/// A bare IPv4 address as the domain is a host name to the parser, as it was with 0.11.24: still built.
#[test]
fn a_bare_ipv4_domain_still_builds() {
    for to in ["a@1.2.3.4", "a@127.0.0.1"] {
        assert!(build_checked(FROM, &mail(to)).is_ok(), "{to:?}");
    }
}

fn parts(error: MailError) -> (MailStage, MailFailureClass) {
    match error {
        MailError::Failed { stage, class, .. } => (stage, class),
        other => panic!("a Failed was expected, got {other:?}"),
    }
}

/// The answer the PORT gives, through the real `SmtpMailer` (a closed loopback port: a send that got as far as the network would fail with a
/// `Send` stage, never with these).
#[tokio::test]
async fn the_mailer_answers_a_bare_ipv6_sender_with_invalid_from_and_a_bare_ipv6_recipient_with_invalid_to()
 {
    const LIMITS: MailLimits = MailLimits {
        connect_timeout: Duration::from_secs(1),
        total_timeout: Duration::from_secs(2),
    };
    let mailer_with = |from: &str| {
        SmtpMailer::new(
            SmtpSettings::new("127.0.0.1", 9, "u", "p", from).plaintext_loopback_for_tests(),
        )
    };
    for bare in BARE_IPV6 {
        let error = mailer_with(FROM)
            .send(&mail(bare), LIMITS)
            .await
            .expect_err(bare);
        assert_eq!(
            parts(error),
            (MailStage::InvalidTo, MailFailureClass::InvalidRequest),
            "recipient {bare:?}"
        );
        let error = mailer_with(bare)
            .send(&mail("a@example.test"), LIMITS)
            .await
            .expect_err(bare);
        assert_eq!(
            parts(error),
            (MailStage::InvalidFrom, MailFailureClass::InvalidRequest),
            "sender {bare:?}"
        );
    }
}
