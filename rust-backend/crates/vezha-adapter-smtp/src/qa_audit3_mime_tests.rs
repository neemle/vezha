//! AUDIT-3 QA (VEZHA-208), finding F4: `verify` takes one shape of the `MIME-Version` line (` 1.0` after the colon, on one line) and no other.
//! Further shapes than the dev's 19, and a byte-level fuzz of the line. Plain tier, no socket.

use lettre::address::Envelope;
use vezha_application::Mail;

use crate::message::{BuildFailure, build_checked, verify};

const FROM: &str = "Vezha <noreply@vezha.test>";
const TO: &str = "a@example.test";
const GOOD_LINE: &[u8] = b"MIME-Version: 1.0";

fn mail(body: &str) -> Mail {
    Mail {
        to: TO.to_string(),
        subject: "s".to_string(),
        body: body.to_string(),
    }
}

/// What the builder really writes for an ordinary mail: the envelope and the bytes.
fn real_message() -> (Envelope, Vec<u8>) {
    build_checked(FROM, &mail("b")).expect("an ordinary mail builds")
}

/// `bytes` with the one `MIME-Version: 1.0` of the real head replaced by `line` (which may hold CR, LF, NUL, tabs: it is put in as it is).
fn with_line(bytes: &[u8], line: &[u8]) -> Vec<u8> {
    let at = bytes
        .windows(GOOD_LINE.len())
        .position(|w| w == GOOD_LINE)
        .expect("the builder writes the line");
    let mut out = bytes[..at].to_vec();
    out.extend_from_slice(line);
    out.extend_from_slice(&bytes[at + GOOD_LINE.len()..]);
    out
}

#[test]
fn the_real_message_has_the_line_once_in_the_head_and_verify_takes_it() {
    let (envelope, bytes) = real_message();
    assert_eq!(verify(&bytes, &envelope), Ok(()));
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(text.matches("MIME-Version: 1.0\r\n").count(), 1);
}

#[test]
fn verify_refuses_twenty_eight_further_shapes_of_the_mime_version_line() {
    let (envelope, bytes) = real_message();
    let shapes: &[(&str, &[u8])] = &[
        ("1.00", b"MIME-Version: 1.00"),
        (
            "trailing no-break space",
            "MIME-Version: 1.0\u{a0}".as_bytes(),
        ),
        (
            "no-break space for the space",
            "MIME-Version:\u{a0}1.0".as_bytes(),
        ),
        (
            "zero-width space after",
            "MIME-Version: 1.0\u{200b}".as_bytes(),
        ),
        (
            "ideographic space for the space",
            "MIME-Version:\u{3000}1.0".as_bytes(),
        ),
        ("comment before", b"MIME-Version: (c) 1.0"),
        ("comment after", b"MIME-Version: 1.0 (c)"),
        ("space before the colon", b"MIME-Version : 1.0"),
        (
            "leading space: a continuation of the header above",
            b" MIME-Version: 1.0",
        ),
        ("leading tab: a continuation", b"\tMIME-Version: 1.0"),
        ("three spaces", b"MIME-Version:   1.0"),
        ("one tab for the space, lower case", b"mime-version:\t1.0"),
        ("a fold after the value", b"MIME-Version: 1.0\r\n X-Y: z"),
        ("the value split by a fold", b"MIME-Version: 1\r\n .0"),
        ("the name split by a fold", b"MIME-\r\n Version: 1.0"),
        (
            "the header twice",
            b"MIME-Version: 1.0\r\nMIME-Version: 1.0",
        ),
        (
            "the header twice, the second bad",
            b"MIME-Version: 1.0\r\nMIME-Version: 2.0",
        ),
        ("a bare LF after the value", b"MIME-Version: 1.0\n"),
        ("a bare CR after the value", b"MIME-Version: 1.0\r"),
        ("a NUL after the value", b"MIME-Version: 1.0\0"),
        ("semicolon", b"MIME-Version: 1.0;"),
        ("dot", b"MIME-Version: 1.0."),
        ("sign", b"MIME-Version: +1.0"),
        ("exponent", b"MIME-Version: 1.0e0"),
        ("hex", b"MIME-Version: 0x1.0"),
        ("quoted", b"MIME-Version: \"1.0\""),
        (
            "a different header with the good value",
            b"X-MIME-Version: 1.0",
        ),
        ("the good value under another allowed name", b"Subject: 1.0"),
    ];
    assert_eq!(shapes.len(), 28);
    for (why, line) in shapes {
        let bad = with_line(&bytes, line);
        assert_eq!(
            verify(&bad, &envelope),
            Err(BuildFailure::BuildMessage),
            "{why}: {:?}",
            String::from_utf8_lossy(line)
        );
    }
}

#[test]
fn verify_takes_the_name_in_any_case_and_nothing_else_about_it() {
    let (envelope, bytes) = real_message();
    for name in [
        "MIME-Version",
        "mime-version",
        "MIME-VERSION",
        "Mime-Version",
        "mImE-vErSiOn",
    ] {
        let line = format!("{name}: 1.0");
        assert_eq!(
            verify(&with_line(&bytes, line.as_bytes()), &envelope),
            Ok(()),
            "{line}"
        );
    }
}

#[test]
fn a_mime_version_header_in_the_body_is_body_text_and_one_after_the_blank_line_is_no_head() {
    let (envelope, bytes) = real_message();
    // (a) a body that looks like headers: the head is judged, the body is not, and no header was made out of it
    let (env, with_body) = build_checked(
        FROM,
        &mail("MIME-Version: 2.0\r\nBcc: x@y.test\r\n\r\nMIME-Version: 9.9"),
    )
    .expect("a body that looks like headers is only a body");
    let text = String::from_utf8(with_body.clone()).unwrap();
    let split = text.find("\r\n\r\n").unwrap();
    assert_eq!(
        text[..split].matches("MIME-Version").count(),
        1,
        "one real header"
    );
    assert!(
        !text[..split].contains("Bcc"),
        "no header was made out of the body"
    );
    assert_eq!(verify(&with_body, &env), Ok(()));
    // (b) the line moved from the head into the body: the head has six headers, refused
    let moved = String::from_utf8(bytes.clone())
        .unwrap()
        .replacen("MIME-Version: 1.0\r\n", "", 1)
        .replacen("\r\n\r\n", "\r\n\r\nMIME-Version: 1.0\r\n", 1);
    assert_eq!(
        verify(moved.as_bytes(), &envelope),
        Err(BuildFailure::BuildMessage),
        "the line moved into the body does not count"
    );
    // (c) a blank line inside the head cuts it there: the headers below it are body, the head that is left is short
    let early = String::from_utf8(bytes)
        .unwrap()
        .replacen("Subject:", "\r\nSubject:", 1);
    assert_eq!(
        verify(early.as_bytes(), &envelope),
        Err(BuildFailure::BuildMessage),
        "a blank line inside the head"
    );
}

#[test]
fn verify_refuses_a_head_with_line_feed_only_line_ends() {
    let (envelope, bytes) = real_message();
    let text = String::from_utf8(bytes).unwrap();
    let split = text.find("\r\n\r\n").unwrap();
    let lf_head = format!(
        "{}\n\n{}",
        text[..split].replace("\r\n", "\n"),
        &text[split + 4..]
    );
    assert_eq!(
        verify(lf_head.as_bytes(), &envelope),
        Err(BuildFailure::BuildMessage),
        "LF only"
    );
    let mixed = text.replacen("MIME-Version: 1.0\r\n", "MIME-Version: 1.0\n", 1);
    assert_eq!(
        verify(mixed.as_bytes(), &envelope),
        Err(BuildFailure::BuildMessage),
        "one LF"
    );
}

/// The fuzz of the one line: every byte value put in place of each byte of the line, inserted before each byte and after the last, and each
/// byte deleted. The result is accepted if and only if it is the good line up to the ASCII case of the name.
#[test]
fn every_single_byte_change_of_the_mime_version_line_is_refused_unless_it_only_changes_the_case_of_the_name()
 {
    let (envelope, bytes) = real_message();
    let mut cases = 0usize;
    let mut accepted = 0usize;
    let mut check = |line: Vec<u8>, what: &str| {
        let verdict = verify(&with_line(&bytes, &line), &envelope);
        cases += 1;
        if verdict.is_ok() {
            accepted += 1;
        }
        assert_eq!(
            verdict.is_ok(),
            line.eq_ignore_ascii_case(GOOD_LINE),
            "{what}: {:?} -> {:?}",
            String::from_utf8_lossy(&line),
            verdict
        );
    };
    for at in 0..GOOD_LINE.len() {
        for b in 0..=255u8 {
            let mut line = GOOD_LINE.to_vec();
            line[at] = b;
            check(line, "substitute");
            let mut line = GOOD_LINE.to_vec();
            line.insert(at, b);
            check(line, "insert");
        }
        let mut line = GOOD_LINE.to_vec();
        line.remove(at);
        check(line, "delete");
    }
    for b in 0..=255u8 {
        let mut line = GOOD_LINE.to_vec();
        line.push(b);
        check(line, "append");
    }
    eprintln!(
        "{cases} single-byte variants of the line, {accepted} accepted (the identity and the case changes of the name)"
    );
    assert!(cases > 6000);
    // the name has 12 letters, each in two cases: the substitutions that keep the line (identity included) are accepted, nothing else
    assert!(accepted > 0 && accepted < 100);
}
