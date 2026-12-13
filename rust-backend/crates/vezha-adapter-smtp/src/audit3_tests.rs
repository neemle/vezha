//! AUDIT-3 (the QA findings F2 and F4 of AUDIT-2): the answer for an address literal is the one lettre 0.11.24 gave (`InvalidTo` for a
//! recipient, `InvalidFrom` for a sender, the sender judged first), and `verify` pins the VALUE of `MIME-Version` to `1.0`. Plain tier, no socket
//! (the wire versions are `tests/audit3.rs`).

use std::time::Duration;

use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

use crate::message::{BuildFailure, build_checked, build_message, verify};
use crate::{SmtpMailer, SmtpSettings};

const FROM: &str = "Vezha <noreply@vezha.test>";

fn mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// F2: the error codes of an address literal
// ---------------------------------------------------------------------------------------------------------------------------------------

/// Shapes lettre 0.11.26 reads (and so would send to or from) that 0.11.24 refused at the parse: the explicit refusal is what keeps them out.
const LITERALS: [&str; 12] = [
    "ops@[1.2.3.4]",
    "a@[IPv6:::1]",
    "user@[127.0.0.1]",
    "user@[ipv6:::1]",
    "user@[::1]",
    "user@[2001:db8::1]",
    "user@[169.254.169.254]",
    "Name <user@[127.0.0.1]>",
    "<user@[127.0.0.1]>",
    "\"Display, Name\" <user@[IPv6:2001:db8::1]>",
    "\"quoted local\"@[127.0.0.1]",
    "Vezha Alerts <alerts@[10.0.0.7]>",
];

#[test]
fn an_address_literal_recipient_is_invalid_to_as_it_was_with_lettre_0_11_24() {
    for to in LITERALS {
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
fn an_address_literal_sender_is_invalid_from_and_never_builds() {
    // it was refused with 0.11.24 (its parse of the sender); with 0.11.26 and no check it BUILDS, and the envelope sender becomes the literal
    for from in LITERALS {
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
fn the_sender_is_judged_before_the_recipient_for_literals_as_for_every_other_refusal() {
    let literal = "ops@[1.2.3.4]";
    // a literal sender with a recipient that is fine, with one that does not parse, with one that is a literal too: always the sender
    for to in ["a@example.test", "not an address", "", literal] {
        assert_eq!(
            build_message(literal, &mail(to)).err(),
            Some(BuildFailure::InvalidFrom),
            "literal sender, recipient {to:?}"
        );
    }
    // a sender that does not parse, with a literal recipient: the sender
    assert_eq!(
        build_message("", &mail(literal)).err(),
        Some(BuildFailure::InvalidFrom)
    );
    // and a good sender with a literal recipient: the recipient
    assert_eq!(
        build_message(FROM, &mail(literal)).err(),
        Some(BuildFailure::InvalidTo)
    );
}

#[test]
fn what_only_looks_like_a_literal_is_not_refused_as_one() {
    // a bare IP as a domain is a host name to the parser, a literal inside a display name is a display name, `[` in the local part is a local part
    for (from, to) in [
        ("Vezha <noreply@127.0.0.1>", "a@example.test"),
        ("\"x@[127.0.0.1]\" <noreply@vezha.test>", "a@example.test"),
        (FROM, "user@127.0.0.1"),
        (FROM, "\"x@[127.0.0.1]\" <a@example.test>"),
    ] {
        assert!(
            build_checked(from, &mail(to)).is_ok(),
            "{from:?} -> {to:?} must still build"
        );
    }
}

fn parts(error: MailError) -> (MailStage, MailFailureClass) {
    match error {
        MailError::Failed { stage, class, .. } => (stage, class),
        other => panic!("a Failed was expected, got {other:?}"),
    }
}

/// The answer the PORT gives, through the real `SmtpMailer` (a closed loopback port: a send that got as far as the network would fail with
/// a `Send` stage, never with these).
#[tokio::test]
async fn the_mailer_answers_a_literal_sender_with_invalid_from_and_a_literal_recipient_with_invalid_to()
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
    for literal in LITERALS {
        let error = mailer_with(FROM)
            .send(&mail(literal), LIMITS)
            .await
            .expect_err(literal);
        assert_eq!(
            parts(error),
            (MailStage::InvalidTo, MailFailureClass::InvalidRequest),
            "recipient {literal:?}"
        );
        let error = mailer_with(literal)
            .send(&mail("a@example.test"), LIMITS)
            .await
            .expect_err(literal);
        assert_eq!(
            parts(error),
            (MailStage::InvalidFrom, MailFailureClass::InvalidRequest),
            "sender {literal:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// F4: the value of `MIME-Version`
// ---------------------------------------------------------------------------------------------------------------------------------------

/// The head of a good message, one header per line, in lettre's order, with `{MIME}` where the `MIME-Version` line stands.
const HEAD: [&str; 7] = [
    "From: a@vezha.test",
    "To: b@vezha.test",
    "Subject: s",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: 7bit",
    "MIME-Version: 1.0",
    "Date: Sun, 29 Nov 2026 13:30:23 +0000",
];

fn envelope() -> lettre::address::Envelope {
    lettre::address::Envelope::new(
        Some("a@vezha.test".parse().unwrap()),
        vec!["b@vezha.test".parse().unwrap()],
    )
    .unwrap()
}

/// The finished message whose sixth head line (the `MIME-Version` one) is `line` (it may hold CRLFs of its own: a fold or a second header).
fn with_mime_line(line: &str) -> Vec<u8> {
    let mut lines: Vec<&str> = HEAD.to_vec();
    lines[5] = line;
    format!("{}\r\n\r\nb", lines.join("\r\n")).into_bytes()
}

#[test]
fn verify_takes_the_one_good_mime_version_line_whatever_the_case_of_the_name() {
    for line in [
        "MIME-Version: 1.0",
        "mime-version: 1.0",
        "MIME-VERSION: 1.0",
    ] {
        assert_eq!(verify(&with_mime_line(line), &envelope()), Ok(()), "{line}");
    }
    // the pin is on the MIME-Version line only: a folded subject (a long one is folded by lettre) is still a head `verify` takes
    let mut lines: Vec<&str> = HEAD.to_vec();
    lines[2] = "Subject: a\r\n b";
    let folded = format!("{}\r\n\r\nb", lines.join("\r\n")).into_bytes();
    assert_eq!(verify(&folded, &envelope()), Ok(()), "a folded Subject");
}

/// One test per value that is not `1.0` (F4: before, only the NAME of the header was read, so `MIME-Version: 9.9` passed `verify`).
macro_rules! verify_refuses_the_mime_line {
    ($($test:ident: $line:expr,)+) => {$(
        #[test]
        fn $test() {
            assert_eq!(
                verify(&with_mime_line($line), &envelope()),
                Err(BuildFailure::BuildMessage),
                "{:?}",
                $line
            );
        }
    )+};
}

verify_refuses_the_mime_line! {
    verify_refuses_mime_version_1_1: "MIME-Version: 1.1",
    verify_refuses_mime_version_2_0: "MIME-Version: 2.0",
    verify_refuses_mime_version_9_9_in_lower_case: "mime-version: 9.9",
    verify_refuses_mime_version_1_without_the_zero: "MIME-Version: 1",
    verify_refuses_mime_version_1_0_0: "MIME-Version: 1.0.0",
    verify_refuses_mime_version_01_0: "MIME-Version: 01.0",
    verify_refuses_mime_version_with_a_comma: "MIME-Version: 1,0",
    verify_refuses_mime_version_in_full_width_digits: "MIME-Version: \u{ff11}.\u{ff10}",
    verify_refuses_an_empty_mime_version: "MIME-Version:",
    verify_refuses_a_mime_version_of_one_space: "MIME-Version: ",
    verify_refuses_a_mime_version_without_the_space_after_the_colon: "MIME-Version:1.0",
    verify_refuses_a_mime_version_with_two_spaces: "MIME-Version:  1.0",
    verify_refuses_a_mime_version_after_a_tab: "MIME-Version:\t1.0",
    verify_refuses_a_mime_version_with_a_trailing_space: "MIME-Version: 1.0 ",
    verify_refuses_a_mime_version_with_a_trailing_tab: "MIME-Version: 1.0\t",
    verify_refuses_a_mime_version_with_a_comment: "MIME-Version: 1.0 (Generated by someone)",
    verify_refuses_a_mime_version_folded_onto_a_second_line: "MIME-Version: 1.0\r\n 2.0",
    verify_refuses_a_mime_version_folded_with_a_tab: "MIME-Version: 1.0\r\n\t",
    verify_refuses_a_mime_version_whose_value_starts_on_the_next_line: "MIME-Version:\r\n 1.0",
}

#[test]
fn verify_refuses_a_repeated_mime_version_with_the_good_value() {
    // seven lines, so the count does not catch it: the second `MIME-Version: 1.0` stands where the Date was
    let mut lines: Vec<&str> = HEAD.to_vec();
    lines[6] = "MIME-Version: 1.0";
    let repeated = format!("{}\r\n\r\nb", lines.join("\r\n")).into_bytes();
    assert_eq!(
        verify(&repeated, &envelope()),
        Err(BuildFailure::BuildMessage),
        "seven lines, MIME-Version twice, no Date"
    );
    // and eight: the good head and one more
    let eight = format!("{}\r\nMIME-Version: 1.0\r\n\r\nb", HEAD.join("\r\n")).into_bytes();
    assert_eq!(
        verify(&eight, &envelope()),
        Err(BuildFailure::BuildMessage),
        "eight lines"
    );
    // a repeat whose first is good and second is wrong, and the other way round
    for (first, second) in [
        ("MIME-Version: 1.0", "MIME-Version: 1.1"),
        ("MIME-Version: 1.1", "MIME-Version: 1.0"),
    ] {
        let mut lines: Vec<&str> = HEAD.to_vec();
        lines[5] = first;
        lines[6] = second;
        let both = format!("{}\r\n\r\nb", lines.join("\r\n")).into_bytes();
        assert_eq!(
            verify(&both, &envelope()),
            Err(BuildFailure::BuildMessage),
            "{first} then {second}"
        );
    }
}

#[test]
fn every_message_the_builder_makes_carries_the_pinned_value() {
    // the other side of the pin: what lettre really writes passes it (a pin that refused the builder's own line would be a total outage of mail)
    for body in ["", "b", "line\nline\n", "é\r\n"] {
        let (_, bytes) = build_checked(
            FROM,
            &Mail {
                to: "Eve <eve@example.test>".to_string(),
                subject: "a subject".to_string(),
                body: body.to_string(),
            },
        )
        .unwrap_or_else(|e| panic!("{body:?}: {e:?}"));
        let text = String::from_utf8(bytes).expect("ASCII head");
        assert!(
            text.split("\r\n").any(|line| line == "MIME-Version: 1.0"),
            "{body:?}"
        );
    }
}
