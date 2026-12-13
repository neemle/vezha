//! AUDIT-2 QA (lettre 0.11.26, the `MIME-Version` header in the allow-list of `message::verify`, the explicit refusal of an address literal).
//!
//! The expectations below are written from the RFCs and from the threat (header injection, a second recipient, an address literal as a
//! recipient), not from what the code prints; the dev's tests pin the exact bytes, these attack the SHAPES: every control character in
//! every place a caller's text goes (subject, display name, body), every shape of an address literal, the headers `verify` is handed
//! directly. Plain tier: no socket (the wire versions are `tests/qa_audit2.rs`).

use vezha_application::Mail;

use crate::message::{BuildFailure, build_checked, build_message, verify};
use crate::parse_mailbox;

const FROM: &str = "Vezha <noreply@vezha.test>";

/// The headers the builder writes (lower case), restated here and not read from the code under test.
const SEVEN: [&str; 7] = [
    "from",
    "to",
    "subject",
    "content-type",
    "content-transfer-encoding",
    "mime-version",
    "date",
];

fn mail(to: &str, subject: &str, body: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: body.to_string(),
    }
}

/// `(head, body)` of a finished message: the head is everything before the first blank line.
fn split(bytes: &[u8]) -> (&[u8], &[u8]) {
    let at = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a blank line between the head and the body");
    (&bytes[..at], &bytes[at + 4..])
}

/// The names of the header lines of `head` (a folded continuation is no header), lower case.
fn names(head: &[u8]) -> Vec<String> {
    head.split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !matches!(line.first(), Some(b' ' | b'\t')))
        .map(|line| {
            let colon = line.iter().position(|b| *b == b':').expect("a colon");
            String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase()
        })
        .collect()
}

/// What must hold for EVERY message the adapter lets through, whatever text went in: the seven headers once each in lettre's order, one
/// `MIME-Version: 1.0` line byte for byte, the head made of printable ASCII, CRLF and the tab of a fold only, one recipient.
fn assert_sane(label: &str, env: &lettre::address::Envelope, bytes: &[u8]) {
    let (head, _body) = split(bytes);
    assert_eq!(names(head), SEVEN, "{label}: the seven headers, once each");
    assert_eq!(env.to().len(), 1, "{label}: one recipient");
    assert!(env.from().is_some(), "{label}: a sender");
    let text =
        std::str::from_utf8(head).unwrap_or_else(|_| panic!("{label}: the head is not UTF-8"));
    assert_eq!(
        text.split("\r\n")
            .filter(|line| *line == "MIME-Version: 1.0")
            .count(),
        1,
        "{label}: exactly one `MIME-Version: 1.0` line, byte for byte"
    );
    assert_eq!(
        text.to_ascii_lowercase().matches("mime-version").count(),
        1,
        "{label}: no other mention of the header name in the head"
    );
    for (i, b) in head.iter().enumerate() {
        let ok = matches!(b, b'\t' | 0x20..=0x7e)
            || (*b == b'\r' && head.get(i + 1) == Some(&b'\n'))
            || (*b == b'\n' && i > 0 && head[i - 1] == b'\r');
        assert!(
            ok,
            "{label}: byte {b:#04x} at {i} of the head is not allowed"
        );
    }
    assert!(
        !text.to_ascii_lowercase().contains("\r\nbcc:")
            && !text.to_ascii_lowercase().starts_with("bcc:"),
        "{label}: no Bcc header"
    );
}

/// Every character that some software takes for a line break or that is a control character, and some that only look odd.
fn hostile_chars() -> Vec<char> {
    let mut v: Vec<char> = (0u8..=0x1f).map(char::from).collect();
    v.push('\u{7f}');
    v.extend('\u{80}'..='\u{9f}');
    v.extend([
        '\u{a0}', '\u{ad}', '\u{200b}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202a}',
        '\u{202e}', '\u{2066}', '\u{2069}', '\u{3000}', '\u{feff}', '\u{fffe}', '\u{e000}',
    ]);
    v
}

#[test]
fn every_address_literal_shape_is_no_recipient_and_no_mailbox() {
    for to in [
        "user@[127.0.0.1]",
        "user@[IPv6:::1]",
        "user@[ipv6:::1]",
        "user@[IPV6:::1]",
        "user@[::1]",
        "user@[::ffff:127.0.0.1]",
        "user@[2001:db8::1]",
        "user@[169.254.169.254]",
        "Name <user@[127.0.0.1]>",
        "\"Display, Name\" <user@[IPv6:2001:db8::1]>",
        "\"quoted local\"@[127.0.0.1]",
        "\"quoted..local\"@[127.0.0.1]",
        "<user@[127.0.0.1]>",
        "user@[127.0.0.1] ",
        " user@[127.0.0.1]",
        "user@[127.0.0.1]\r",
        "user@[127.0.0.1](comment)",
        "(comment)user@[127.0.0.1]",
        "user@[ 127.0.0.1]",
        "user@[127.0.0.1",
        "user@127.0.0.1]",
        "user@[example.com]",
        "user@[]",
        "user@[0x7f.1]",
        "user@[2130706433]",
        "user@[127.1]",
        "user@\u{ff3b}127.0.0.1\u{ff3d}",
        "user@\u{ff3b}::1\u{ff3d}",
        "Evil <a@example.test> <user@[127.0.0.1]>",
        "a@example.test, user@[127.0.0.1]",
    ] {
        // the sender's answer, however it is reached: never a built message, and the backend's parser (which stores or refuses a channel
        // address) agrees with the sender
        assert!(
            build_checked(FROM, &mail(to, "s", "b")).is_err(),
            "{to:?}: a message was built for an address literal"
        );
        assert_eq!(parse_mailbox(to), None, "{to:?}");
    }
}

#[test]
fn a_hostile_character_in_a_subject_a_display_name_or_a_body_never_changes_the_head() {
    for ch in hostile_chars() {
        let subjects = [
            format!("a{ch}Bcc: evil@example.test"),
            format!("{ch}"),
            format!("{ch}{ch}{ch}Subject: second"),
            format!("a{ch}\r\n{ch}MIME-Version: 2.0"),
            format!("a\r\n {ch}Bcc: evil@example.test"),
        ];
        for subject in &subjects {
            let label = format!("subject {subject:?}");
            match build_checked(FROM, &mail("a@example.test", subject, "body")) {
                Ok((env, bytes)) => assert_sane(&label, &env, &bytes),
                // a refusal is a safe outcome; the invariant is that nothing unsafe goes out
                Err(BuildFailure::BuildMessage) => {}
                Err(other) => panic!("{label}: {other:?}"),
            }
        }
        for to in [
            format!("Eve{ch}Bcc: evil@example.test <eve@example.test>"),
            format!("\"Eve{ch}\" <eve@example.test>"),
            format!("\"Eve\r\n{ch}MIME-Version: 2.0\" <eve@example.test>"),
        ] {
            let label = format!("recipient {to:?}");
            // a refusal is a safe outcome; what passes must be sane
            if let Ok((env, bytes)) = build_checked(FROM, &mail(&to, "s", "body")) {
                assert_sane(&label, &env, &bytes);
            }
        }
        // the body is the body: whatever it holds, the head is the same seven headers
        for body in [
            format!("{ch}"),
            format!("x{ch}\r\nBcc: evil@example.test\r\n\r\n.\r\nQUIT\r\n"),
            format!("\r\n\r\nMIME-Version: 2.0{ch}\r\n"),
        ] {
            let label = format!("body {body:?}");
            let (env, bytes) = build_checked(FROM, &mail("a@example.test", "s", &body))
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_sane(&label, &env, &bytes);
        }
    }
}

#[test]
fn every_message_that_passes_carries_one_mime_version_one_dot_zero_between_the_encoding_and_the_date()
 {
    let long = "a very long subject ".repeat(40);
    let hostile = [
        "s",
        "",
        "Zażółć gęślą jaźń — тест",
        long.as_str(),
        "\u{202e}rtl",
        "=?utf-8?b?QmNjOiBldmls?=",
    ];
    for subject in hostile {
        for body in ["", "b", "line\nline\n", "é\r\n", &"x".repeat(5000)] {
            let (env, bytes) = build_checked(FROM, &mail("Eve <eve@example.test>", subject, body))
                .unwrap_or_else(|e| panic!("{subject:?} / {body:?}: {e:?}"));
            assert_sane(&format!("{subject:?} / {body:?}"), &env, &bytes);
            let (head, _) = split(&bytes);
            let order = names(head);
            let at = |n: &str| order.iter().position(|x| x == n).unwrap();
            assert!(
                at("content-transfer-encoding") < at("mime-version")
                    && at("mime-version") < at("date"),
                "{subject:?}: lettre writes MIME-Version after the headers set before `body` and before the Date"
            );
        }
    }
}

#[test]
fn verify_refuses_a_mime_version_in_any_other_shape_than_once() {
    const HEAD: &str = "From: a@vezha.test\r\nTo: b@vezha.test\r\nSubject: s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\nMIME-Version: 1.0\r\nDate: Sun, 29 Nov 2026 13:30:23 +0000";
    let envelope = lettre::address::Envelope::new(
        Some("a@vezha.test".parse().unwrap()),
        vec!["b@vezha.test".parse().unwrap()],
    )
    .unwrap();
    let message = |head: &str| format!("{head}\r\n\r\nb").into_bytes();
    assert_eq!(verify(&message(HEAD), &envelope), Ok(()), "the good head");
    // the name is compared without case: both spellings of a second header count as the second one
    for (what, head) in [
        ("lower case twice", format!("{HEAD}\r\nmime-version: 1.0")),
        ("upper case twice", format!("{HEAD}\r\nMIME-VERSION: 1.0")),
        (
            "a different value as a second header",
            format!("{HEAD}\r\nMIME-Version: 2.0"),
        ),
        ("an empty second header", format!("{HEAD}\r\nMIME-Version:")),
        // a header name is not "mime-version" with a stray space or a tab: the line is some other header, which is not in the list
        (
            "a space before the colon",
            HEAD.replace("MIME-Version: 1.0", "MIME-Version : 1.0"),
        ),
        (
            "a tab before the colon",
            HEAD.replace("MIME-Version: 1.0", "MIME-Version\t: 1.0"),
        ),
        (
            "a name that only starts alike",
            HEAD.replace("MIME-Version: 1.0", "MIME-Versions: 1.0"),
        ),
        (
            "a name with a prefix",
            HEAD.replace("MIME-Version: 1.0", "X-MIME-Version: 1.0"),
        ),
        // the header gone, replaced by a fold of the line above (an indented line is a continuation, not a header)
        (
            "the header folded into the line above",
            HEAD.replace("\r\nMIME-Version: 1.0", "\r\n MIME-Version: 1.0"),
        ),
        // bare line breaks hide a second header from a reader that splits on CRLF only, and show it to one that splits on LF
        (
            "a bare LF before a second one",
            format!("{HEAD}\nMIME-Version: 1.0"),
        ),
        (
            "a bare CR before a second one",
            format!("{HEAD}\rMIME-Version: 1.0"),
        ),
        ("a NUL in the value", HEAD.replace("1.0", "1\u{0}0")),
    ] {
        assert_eq!(
            verify(&message(&head), &envelope),
            Err(BuildFailure::BuildMessage),
            "{what}"
        );
    }
    // the case of the name of the one header is free
    assert_eq!(
        verify(
            &message(&HEAD.replace("MIME-Version", "mime-version")),
            &envelope
        ),
        Ok(())
    );
}

#[test]
fn verify_refuses_every_head_that_has_seven_header_lines_but_not_the_seven_headers() {
    // The count of header lines alone is not the rule: a head that drops one of the seven and repeats (or invents) another has seven lines
    // too. AUDIT-2 plant: with the "once each" test taken out of `verify` the dev's tests stay green, because a second MIME-Version makes
    // EIGHT lines and the count refuses it; only a head of seven lines with a repeat in it tells the two rules apart.
    const LINES: [(&str, &str); 7] = [
        ("from", "From: a@vezha.test"),
        ("to", "To: b@vezha.test"),
        ("subject", "Subject: s"),
        ("content-type", "Content-Type: text/plain; charset=utf-8"),
        (
            "content-transfer-encoding",
            "Content-Transfer-Encoding: 7bit",
        ),
        ("mime-version", "MIME-Version: 1.0"),
        ("date", "Date: Sun, 29 Nov 2026 13:30:23 +0000"),
    ];
    let envelope = lettre::address::Envelope::new(
        Some("a@vezha.test".parse().unwrap()),
        vec!["b@vezha.test".parse().unwrap()],
    )
    .unwrap();
    let message = |lines: &[&str]| format!("{}\r\n\r\nb", lines.join("\r\n")).into_bytes();
    let all: Vec<&str> = LINES.iter().map(|(_, line)| *line).collect();
    assert_eq!(
        verify(&message(&all), &envelope),
        Ok(()),
        "the seven headers"
    );
    for (dropped, _) in LINES {
        for (repeated, repeated_line) in LINES {
            if dropped == repeated {
                continue;
            }
            let mut lines: Vec<&str> = LINES
                .iter()
                .filter(|(name, _)| *name != dropped)
                .map(|(_, line)| *line)
                .collect();
            lines.push(repeated_line);
            assert_eq!(lines.len(), 7);
            assert_eq!(
                verify(&message(&lines), &envelope),
                Err(BuildFailure::BuildMessage),
                "`{dropped}` dropped and `{repeated}` repeated"
            );
        }
        // and one dropped for a header that is not one of the seven
        for stranger in [
            "Bcc: e@x.test",
            "X-Mailer: x",
            "Message-ID: <1@x.test>",
            "Sender: e@x.test",
            "Reply-To: e@x.test",
        ] {
            let mut lines: Vec<&str> = LINES
                .iter()
                .filter(|(name, _)| *name != dropped)
                .map(|(_, line)| *line)
                .collect();
            lines.push(stranger);
            assert_eq!(
                verify(&message(&lines), &envelope),
                Err(BuildFailure::BuildMessage),
                "`{dropped}` dropped for `{stranger}`"
            );
        }
    }
}

#[test]
fn a_recipient_list_a_group_or_a_second_mailbox_is_never_a_second_envelope_recipient() {
    for to in [
        "a@example.test, b@example.test",
        "a@example.test,b@example.test",
        "a@example.test; b@example.test",
        "a@example.test b@example.test",
        "<a@example.test><b@example.test>",
        "Group: a@example.test, b@example.test;",
        "Name <a@example.test>, Other <b@example.test>",
        "a@example.test\r\nTo: b@example.test",
        "a@example.test\nBcc: b@example.test",
        "a@example.test\u{0}b@example.test",
    ] {
        match build_checked(FROM, &mail(to, "s", "b")) {
            Ok((env, bytes)) => assert_sane(to, &env, &bytes),
            Err(e) => assert!(
                matches!(e, BuildFailure::InvalidTo | BuildFailure::BuildMessage),
                "{to:?}: {e:?}"
            ),
        }
        assert_eq!(
            parse_mailbox(to).is_some(),
            build_checked(FROM, &mail(to, "s", "b")).is_ok(),
            "{to:?}"
        );
    }
}

#[test]
fn a_body_of_many_line_feeds_becomes_crlf_exactly_and_never_reaches_the_head() {
    // RUSTSEC-2026-0666: lettre <= 0.11.24 needed seconds of one core for a body like this one (quadratic); the assertion here is the
    // RESULT (every LF a CRLF, nothing else touched, the head unchanged), not a time (no wall-clock threshold in the suite)
    let n = 200_000;
    let body = format!("{}end", "\n".repeat(n));
    let (env, bytes) = build_checked(FROM, &mail("a@example.test", "s", &body)).expect("a message");
    assert_sane("many line feeds", &env, &bytes);
    let (_, got) = split(&bytes);
    // the body part: the 7bit encoding keeps the text, every LF a CRLF (`split` took the first CRLF CRLF, the one that ends the head)
    let expected = format!("{}end", "\r\n".repeat(n));
    assert!(
        got == expected.as_bytes(),
        "the converted body differs ({} octets, expected {})",
        got.len(),
        expected.len()
    );
    assert!(
        !got.windows(2).any(|w| w[0] != b'\r' && w[1] == b'\n'),
        "no bare LF is left"
    );
    // mixed endings: LF and CRLF both end up as one CRLF, never two (a body with a lone CR is sent base64 by lettre, not compared here)
    let mixed = "a\nb\r\nc\n\nd\r\n\r\ne\n";
    let (_, bytes) = build_checked(FROM, &mail("a@example.test", "s", mixed)).expect("a message");
    let (_, got) = split(&bytes);
    assert_eq!(got, b"a\r\nb\r\nc\r\n\r\nd\r\n\r\ne\r\n");
}

#[test]
fn a_plain_ip_domain_and_a_literal_inside_a_display_name_are_not_address_literals() {
    // AUDIT-3: renamed (it said "by the recipient only"; the sender's literal is refused too since F2, `audit3_tests.rs`); the assertions are
    // unchanged. What 0.11.24 said and 0.11.26 says alike (probe on both trees): a bare IP as a domain is a host name to the parser, not a literal
    assert!(build_checked(FROM, &mail("user@127.0.0.1", "s", "b")).is_ok());
    // a literal inside a display name is a display name
    assert!(build_message(FROM, &mail("\"x@[127.0.0.1]\" <a@example.test>", "s", "b")).is_ok());
}
