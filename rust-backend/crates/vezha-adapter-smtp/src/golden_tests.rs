//! The message of one mail, byte for byte (golden), the header-injection defences and the finished-bytes check (`message::verify`).
//! The expected text is what today's `send_email_classified` produces: the same lettre builder, the same calls in the same order.

use lettre::address::Envelope;
use vezha_application::Mail;

use crate::message::{BuildFailure, build_checked, build_message, verify};

/// RFC 5322 section 2.1.1, restated here (not read from the code under test): 998 octets a line, CRLF excluded.
const MAX_LINE: usize = 998;

const FROM: &str = "Vezha <noreply@vezha.test>";

fn mail(to: &str, subject: &str, body: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: body.to_string(),
    }
}

/// The formatted message with its `Date:` header replaced by a marker (after checking its shape).
fn golden(from: &str, mail: &Mail) -> String {
    let bytes = build_message(from, mail).expect("a message").formatted();
    let text = String::from_utf8(bytes).expect("UTF-8");
    text.split("\r\n")
        .map(|line| match line.strip_prefix("Date: ") {
            Some(date) => {
                assert!(
                    date.ends_with(" +0000") && date.len() == 31,
                    "RFC 5322 date: {date:?}"
                );
                "Date: <DATE>".to_string()
            }
            None => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn envelope() -> Envelope {
    Envelope::new(
        Some("a@vezha.test".parse().unwrap()),
        vec!["b@vezha.test".parse().unwrap()],
    )
    .unwrap()
}

#[test]
fn a_sender_with_stray_white_space_is_tolerated_and_every_other_odd_shape_is_invalid() {
    // a CRLF env file leaves a CR (or LF) behind the value: the parser trims it, the header is the clean one
    for from in [
        "Vezha <noreply@vezha.test>\r",
        "Vezha <noreply@vezha.test>\n",
        " Vezha <noreply@vezha.test> ",
    ] {
        let text = golden(from, &mail("a@example.test", "s", "b"));
        assert!(
            text.starts_with("From: Vezha <noreply@vezha.test>\r\nTo:"),
            "{from:?}: {text:?}"
        );
    }
    for from in [
        "\"Vezha <noreply@vezha.test>\"",
        "noreply@vezha.test\r\nBcc: e@example.test",
        "Vezha\r\n <noreply@vezha.test>",
        "Vezha <noreply@vezha.test>, b@x.test",
    ] {
        assert_eq!(
            build_message(from, &mail("a@example.test", "s", "b")).err(),
            Some(BuildFailure::InvalidFrom),
            "{from:?}"
        );
    }
}

#[test]
fn the_message_of_a_verification_mail_is_todays_bytes() {
    assert_eq!(
        golden(
            FROM,
            &mail(
                "a@example.test",
                "Vezha Email Verification",
                "Your Vezha verification code is: 123456\n\nThis code expires in 10 minutes."
            )
        ),
        "From: Vezha <noreply@vezha.test>\r\nTo: a@example.test\r\nSubject: Vezha Email Verification\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\nMIME-Version: 1.0\r\nDate: <DATE>\r\n\r\nYour Vezha verification code is: 123456\r\n\r\nThis code expires in 10 minutes."
    );
}

#[test]
fn the_message_of_an_alert_with_a_non_ascii_subject_is_todays_bytes() {
    assert_eq!(
        golden(
            FROM,
            &mail(
                "a@example.test",
                "Zażółć gęślą jaźń — тест",
                "Zażółć\n.\nline"
            )
        ),
        "From: Vezha <noreply@vezha.test>\r\nTo: a@example.test\r\nSubject: =?utf-8?b?WmHFvMOzxYLEhyBnxJnFm2zEhSBqYcW6xYQg4oCUINGC0LXRgdGC?=\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\nMIME-Version: 1.0\r\nDate: <DATE>\r\n\r\nWmHFvMOzxYLEhw0KLg0KbGluZQ=="
    );
}

#[test]
fn a_display_name_is_quoted_and_a_non_ascii_one_is_an_encoded_word() {
    assert_eq!(
        golden(FROM, &mail("Eve Example <eve@example.test>", "s", "b"))
            .lines()
            .nth(1),
        Some("To: \"Eve Example\" <eve@example.test>")
    );
    assert_eq!(
        golden(FROM, &mail("Zoë <zoe@example.test>", "s", "b"))
            .lines()
            .nth(1),
        Some("To: =?utf-8?b?Wm/Dqw==?= <zoe@example.test>")
    );
}

#[test]
fn an_empty_body_is_an_empty_seven_bit_body() {
    let text = golden(FROM, &mail("a@example.test", "s", ""));
    assert!(
        text.ends_with(
            "Content-Transfer-Encoding: 7bit\r\nMIME-Version: 1.0\r\nDate: <DATE>\r\n\r\n"
        ),
        "{text:?}"
    );
}

#[test]
fn the_envelope_is_the_sender_and_the_one_recipient() {
    let (env, _) = build_checked(FROM, &mail("Eve <eve@example.test>", "s", "b")).unwrap();
    assert_eq!(env.from().unwrap().to_string(), "noreply@vezha.test");
    assert_eq!(
        env.to().iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["eve@example.test"]
    );
}

#[test]
fn an_internationalised_recipient_makes_a_non_ascii_envelope() {
    // pinned: lettre does not punycode a domain; the header and the envelope carry the UTF-8, so the relay must say SMTPUTF8
    let (env, bytes) = build_checked(FROM, &mail("用户@例子.测试", "s", "b")).unwrap();
    assert!(
        !env.to()[0].to_string().is_ascii(),
        "the envelope recipient is UTF-8"
    );
    assert!(String::from_utf8_lossy(&bytes).contains("To: 用户@例子.测试\r\n"));
}

#[test]
fn a_subject_with_line_breaks_or_a_nul_never_starts_a_header() {
    for subject in [
        "Subj\r\nBcc: evil@example.test",
        "Subj\nBcc: evil@example.test",
        "Subj\rBcc: evil@example.test",
        "Subj\r\n x",
        "Subj\r\n\r\nbody injection",
        "Subj\0Bcc: evil@example.test",
        "\r\nBcc: evil@example.test",
        "Subj\u{2028}Bcc: evil@example.test",
        "Subj\u{0085}Bcc: evil@example.test",
    ] {
        let (env, bytes) = build_checked(FROM, &mail("a@example.test", subject, "b"))
            .unwrap_or_else(|e| panic!("{subject:?}: {e:?}"));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let head = text.split("\r\n\r\n").next().unwrap();
        assert_eq!(head.matches("Bcc").count(), 0, "{subject:?}: {head:?}");
        assert!(!head.contains("body injection"), "{subject:?}: {head:?}");
        assert_eq!(
            text.matches("\r\n\r\n").count(),
            1,
            "{subject:?}: the header block ends once"
        );
        assert_eq!(env.to().len(), 1);
        assert!(head.lines().count() <= 8, "{subject:?}: {head:?}");
    }
}

#[test]
fn a_recipient_that_could_carry_a_second_recipient_or_a_header_is_refused() {
    for to in [
        "a@example.test\r\nBcc: evil@example.test",
        "a@example.test\nBcc: evil@example.test",
        "a@example.test\rBcc: evil@example.test",
        "a\r\nBcc: e@example.test",
        "\"Eve\r\nBcc: e@example.test\" <a@example.test>",
        "Eve\nBcc: e@example.test <a@example.test>",
        "a@example.test, evil@example.test",
        "a@example.test; evil@example.test",
        "a@example.test,evil@example.test",
        "<a@example.test>, <b@example.test>",
        "Eve <a@example.test>, b@example.test",
        "a@example.test\0",
        "a\0@example.test",
        "a@exam\0ple.test",
        "a@b@c",
        "",
        " ",
        "a@",
        "@example.test",
        "plain",
    ] {
        assert_eq!(
            build_message(FROM, &mail(to, "s", "b")).err(),
            Some(BuildFailure::InvalidTo),
            "{to:?}"
        );
    }
}

#[test]
fn a_thousand_recipients_are_not_a_recipient() {
    let to = (0..1000)
        .map(|i| format!("u{i}@example.test"))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        build_message(FROM, &mail(&to, "s", "b")).err(),
        Some(BuildFailure::InvalidTo)
    );
}

#[test]
fn a_sender_that_does_not_parse_is_reported_before_a_recipient_that_does_not() {
    assert_eq!(
        build_message("", &mail("a@example.test", "s", "b")).err(),
        Some(BuildFailure::InvalidFrom)
    );
    assert_eq!(
        build_message(
            "\"\"Vezha <noreply@vezha.test>\"\"",
            &mail("a@example.test", "s", "b")
        )
        .err(),
        Some(BuildFailure::InvalidFrom)
    );
    assert_eq!(
        build_message("not an address", &mail("also not", "s", "b")).err(),
        Some(BuildFailure::InvalidFrom)
    );
    assert_eq!(
        build_message(
            "a@vezha.test\r\nBcc: e@example.test",
            &mail("a@example.test", "s", "b")
        )
        .err(),
        Some(BuildFailure::InvalidFrom)
    );
}

#[test]
fn a_header_line_beyond_the_rfc_limit_is_refused_and_the_limit_itself_is_allowed() {
    // "Subject: " is 9 octets: a subject of 989 fills the line to 998
    let ok = build_checked(
        FROM,
        &mail("a@example.test", &"s".repeat(MAX_LINE - 9), "b"),
    );
    assert!(ok.is_ok(), "998 octets are allowed");
    for n in [MAX_LINE - 9 + 1, 1500, 100_000] {
        assert_eq!(
            build_checked(FROM, &mail("a@example.test", &"s".repeat(n), "b")).err(),
            Some(BuildFailure::BuildMessage),
            "a subject of {n}"
        );
    }
    assert!(
        build_checked(
            FROM,
            &mail(&format!("{} <a@example.test>", "N".repeat(1200)), "s", "b")
        )
        .is_err(),
        "a long display name"
    );
    // a long non-ASCII subject is folded into encoded words by the builder and is fine
    assert!(build_checked(FROM, &mail("a@example.test", &"é".repeat(2000), "b")).is_ok());
}

#[test]
fn a_huge_or_long_lined_body_is_wrapped_by_the_encoding_and_passes() {
    for body in [
        "x".repeat(10_000),
        "word ".repeat(100_000),
        "é".repeat(100_000),
        format!("{}\n{}", "a".repeat(3000), "b".repeat(3000)),
        "\r".repeat(5000),
    ] {
        assert!(build_checked(FROM, &mail("a@example.test", "s", &body)).is_ok());
    }
}

#[test]
fn verify_accepts_what_the_builder_makes() {
    let (env, bytes) = build_checked(FROM, &mail("a@example.test", "s", "b")).unwrap();
    assert_eq!(verify(&bytes, &env), Ok(()));
}

fn crafted(head: &str, body: &str) -> Vec<u8> {
    format!("{head}\r\n\r\n{body}").into_bytes()
}

const GOOD_HEAD: &str = "From: a@vezha.test\r\nTo: b@vezha.test\r\nSubject: s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\nMIME-Version: 1.0\r\nDate: Sun, 29 Nov 2026 13:30:23 +0000";

#[test]
fn verify_refuses_a_message_a_header_library_could_have_got_wrong() {
    let env = envelope();
    assert_eq!(
        verify(&crafted(GOOD_HEAD, "b"), &env),
        Ok(()),
        "the control message is fine"
    );
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "an extra Bcc header",
            crafted(&format!("{GOOD_HEAD}\r\nBcc: evil@example.test"), "b"),
        ),
        (
            "an extra Cc header",
            crafted(&format!("{GOOD_HEAD}\r\nCc: evil@example.test"), "b"),
        ),
        (
            "an extra Reply-To",
            crafted(&format!("{GOOD_HEAD}\r\nReply-To: evil@example.test"), "b"),
        ),
        (
            "a second Subject",
            crafted(&format!("{GOOD_HEAD}\r\nSubject: again"), "b"),
        ),
        (
            "a second To",
            crafted(&format!("{GOOD_HEAD}\r\nTo: evil@example.test"), "b"),
        ),
        (
            "a missing Date",
            crafted(
                &GOOD_HEAD.replace("\r\nDate: Sun, 29 Nov 2026 13:30:23 +0000", ""),
                "b",
            ),
        ),
        (
            "a missing MIME-Version",
            crafted(&GOOD_HEAD.replace("\r\nMIME-Version: 1.0", ""), "b"),
        ),
        (
            "a second MIME-Version",
            crafted(&format!("{GOOD_HEAD}\r\nMIME-Version: 1.0"), "b"),
        ),
        (
            "a header without a colon",
            crafted(&format!("{GOOD_HEAD}\r\nBcc evil"), "b"),
        ),
        (
            "a bare LF in the header block",
            crafted(
                &GOOD_HEAD.replace("Subject: s", "Subject: s\nBcc: e@example.test"),
                "b",
            ),
        ),
        (
            "a bare CR in the header block",
            crafted(
                &GOOD_HEAD.replace("Subject: s", "Subject: s\rBcc: e@example.test"),
                "b",
            ),
        ),
        (
            "a NUL in the header block",
            crafted(&GOOD_HEAD.replace("Subject: s", "Subject: s\0"), "b"),
        ),
        (
            "an upper-case BCC",
            crafted(&format!("{GOOD_HEAD}\r\nBCC: evil@example.test"), "b"),
        ),
        (
            "a line of 999 octets in the body",
            crafted(GOOD_HEAD, &"x".repeat(MAX_LINE + 1)),
        ),
        (
            "a line of 999 octets in a header",
            crafted(
                &GOOD_HEAD.replace(
                    "Subject: s",
                    &format!("Subject: {}", "s".repeat(MAX_LINE - 8)),
                ),
                "b",
            ),
        ),
    ];
    for (what, bytes) in cases {
        assert_eq!(
            verify(&bytes, &env),
            Err(BuildFailure::BuildMessage),
            "{what}"
        );
    }
    // a folded header is one header
    let folded = crafted(
        &GOOD_HEAD.replace(
            "Subject: s",
            "Subject: =?utf-8?b?YQ==?=\r\n =?utf-8?b?Yg==?=",
        ),
        "b",
    );
    assert_eq!(verify(&folded, &env), Ok(()));
    // a line of exactly 998 is fine
    assert_eq!(
        verify(&crafted(GOOD_HEAD, &"x".repeat(MAX_LINE)), &env),
        Ok(())
    );
}

#[test]
fn verify_refuses_an_envelope_that_is_not_one_sender_and_one_recipient() {
    let bytes = crafted(GOOD_HEAD, "b");
    let two = Envelope::new(
        Some("a@vezha.test".parse().unwrap()),
        vec![
            "b@vezha.test".parse().unwrap(),
            "evil@example.test".parse().unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        verify(&bytes, &two),
        Err(BuildFailure::BuildMessage),
        "two recipients"
    );
    let none = Envelope::new(None, vec!["b@vezha.test".parse().unwrap()]).unwrap();
    assert_eq!(
        verify(&bytes, &none),
        Err(BuildFailure::BuildMessage),
        "the null sender"
    );
}
