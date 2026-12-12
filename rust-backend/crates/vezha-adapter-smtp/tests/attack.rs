//! Attacks on the adapter through what the callers can influence (the subject and the body of an alert come from rule and server names; the
//! recipient is typed by a member; the sender and the credentials come from the environment): header and command injection, a recipient list,
//! Bcc leakage, odd bytes in the body, odd credentials. Each is judged on the WIRE the recording server saw.

mod support;

use support::mime;
use support::{FROM, LIMITS, PASS, Script, Server, USER, mail, mailer, plain_settings};
use vezha_adapter_smtp::SmtpSettings;
use vezha_application::{MailError, MailStage, Mailer};

/// The headers the builder writes and no others.
const SEVEN: [&str; 7] = [
    "from",
    "to",
    "subject",
    "content-type",
    "content-transfer-encoding",
    "mime-version",
    "date",
];

async fn deliver(subject: &str, to: &str, body: &str) -> (Server, Result<(), MailError>) {
    let server = Server::start(Script::open()).await;
    let r = mailer(plain_settings(&server))
        .send(&mail(to, subject, body), LIMITS)
        .await;
    (server, r)
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_subject_cannot_add_a_header_a_recipient_or_a_body_on_the_wire() {
    for subject in [
        "Subj\r\nBcc: evil@example.test",
        "Subj\nBcc: evil@example.test",
        "Subj\rBcc: evil@example.test",
        "Subj\r\n\r\nInjected body",
        "Subj\r\nContent-Type: text/html\r\n\r\n<script>",
        "Subj\0\r\nBcc: evil@example.test",
        "\r\n.\r\nMAIL FROM:<evil@example.test>\r\nRCPT TO:<evil@example.test>\r\nDATA\r\n",
        "=?utf-8?b?QmNjOiBldmls?= already encoded",
        "Subj \u{2028}Bcc: evil@example.test",
    ] {
        let (server, r) = deliver(subject, "a@example.test", "the body").await;
        r.unwrap_or_else(|e| panic!("{subject:?}: {e}"));
        let conn = &server.connections()[0];
        assert_eq!(
            conn.verbs(),
            ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"],
            "{subject:?}: no extra command"
        );
        let got = &conn.received[0];
        assert_eq!(
            got.rcpts,
            ["RCPT TO:<a@example.test>"],
            "{subject:?}: one recipient"
        );
        let parsed = mime::parse(&got.data);
        assert_eq!(
            parsed.names(),
            SEVEN,
            "{subject:?}: the seven headers and no others"
        );
        assert_eq!(
            parsed.body_text(),
            "the body\r\n",
            "{subject:?}: the body is the body"
        );
        assert_eq!(parsed.count("Bcc"), 0);
        if subject.starts_with("=?") {
            // ASCII text that merely LOOKS like an encoded word goes out as it is (lettre encodes only what needs it): a mail client shows
            // the decoded words, a display matter and no header
            assert_eq!(parsed.header("Subject"), Some(subject), "{subject:?}");
        } else {
            assert_eq!(
                parsed.subject(),
                subject,
                "{subject:?}: the subject comes back as sent"
            );
        }
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_display_name_cannot_add_a_header_or_a_recipient() {
    for to in [
        "Eve <eve@example.test>",
        "\"Eve, Bcc: evil@example.test\" <eve@example.test>",
        "Eve \\\"quoted\\\" <eve@example.test>",
        "\"Eve; <evil@example.test>\" <eve@example.test>",
        "Zoë \u{202e}Evil <eve@example.test>",
    ] {
        let (server, r) = deliver("s", to, "b").await;
        match r {
            Ok(()) => {
                let got = &server.connections()[0].received[0];
                assert_eq!(
                    got.rcpts,
                    ["RCPT TO:<eve@example.test>"],
                    "{to:?}: the envelope is the address only"
                );
                let parsed = mime::parse(&got.data);
                assert_eq!(parsed.names(), SEVEN, "{to:?}");
                assert_eq!(parsed.count("Bcc"), 0, "{to:?}");
            }
            Err(MailError::Failed { stage, .. }) => {
                assert_eq!(stage, MailStage::InvalidTo, "{to:?}");
                assert!(
                    server.connections().is_empty(),
                    "{to:?}: refused before the network"
                );
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_list_of_recipients_or_a_line_break_in_the_address_is_refused_and_nothing_is_sent() {
    for to in [
        "a@example.test, b@example.test",
        "a@example.test,b@example.test",
        "a@example.test; b@example.test",
        "a@example.test\r\nRCPT TO:<evil@example.test>",
        "a@example.test>\r\nRCPT TO:<evil@example.test",
        "<a@example.test> <b@example.test>",
        "a@example.test\u{0}b@example.test",
    ] {
        let (server, r) = deliver("s", to, "b").await;
        let err = r.expect_err(to);
        assert!(
            matches!(
                err,
                MailError::Failed {
                    stage: MailStage::InvalidTo,
                    ..
                }
            ),
            "{to:?}: {err:?}"
        );
        assert!(server.connections().is_empty(), "{to:?}");
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_body_with_odd_bytes_arrives_as_it_was_written() {
    for body in [
        "a\0b",
        "a\rb",
        "a\x1b[31mred\x1b[0m",
        "tab\there",
        "\u{feff}bom first",
        "\n\n\n",
        "",
        "ends with a dot.\n.",
        "\r\n.\r\n",
        "NUL\0 and \u{85} and \u{2028} and \u{202e}",
        &"\u{1F4A5}".repeat(2000),
    ] {
        let (server, r) = deliver("s", "a@example.test", body).await;
        r.unwrap_or_else(|e| panic!("{body:?}: {e}"));
        let parsed = mime::parse(&server.received()[0].data);
        let got = parsed.body;
        // the transport: bare LF and bare CR of the body come back as CRLF (QP / 7bit rules); compare modulo line ends
        let norm = |b: &[u8]| {
            String::from_utf8_lossy(b)
                .replace("\r\n", "\n")
                .replace('\r', "\n")
        };
        let want = body.replace("\r\n", "\n").replace('\r', "\n");
        let got = norm(&got);
        let got = got.strip_suffix('\n').map_or(got.clone(), str::to_string);
        // a trailing newline of the body and the transport's own final CRLF are the same single line end
        assert!(
            got == want || format!("{got}\n") == want || got == format!("{want}\n"),
            "{body:?} -> {got:?}"
        );
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn credentials_with_odd_characters_reach_the_relay_exactly() {
    for (user, pass) in [
        ("user@example.test", "p:a:s:s"),
        ("us er", "pa ss"),
        ("üser", "pässwörd-日本語"),
        ("u", &"p".repeat(2000)),
        ("=user=", "==pass=="),
        ("", ""),
    ] {
        let server = Server::start(Script::open()).await;
        let settings = SmtpSettings::new("127.0.0.1", server.port(), user, pass, FROM)
            .plaintext_loopback_for_tests();
        match mailer(settings)
            .send(&mail("a@example.test", "s", "b"), LIMITS)
            .await
        {
            Ok(()) => assert_eq!(
                server.connections()[0].auth,
                Some((user.to_string(), pass.to_string())),
                "{user:?}"
            ),
            Err(e) => {
                // empty credentials against a relay that offers AUTH: the mechanism is chosen and the empty login is sent; the double accepts it
                panic!("{user:?}: {e}")
            }
        }
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_sender_comes_from_the_configuration_and_a_mail_cannot_change_it() {
    let server = Server::start(Script::open()).await;
    let m = mailer(plain_settings(&server));
    // a recipient written like a sender line, a subject that says From: -- the From header and the MAIL FROM stay the configured ones
    m.send(
        &mail(
            "Boss <boss@example.test>",
            "From: ceo@example.test",
            "From: ceo@example.test\n\nSender: x@example.test",
        ),
        LIMITS,
    )
    .await
    .unwrap();
    let got = &server.received()[0];
    assert_eq!(got.mail_from, "MAIL FROM:<noreply@vezha.test>");
    let parsed = mime::parse(&got.data);
    assert_eq!(parsed.header("From"), Some(FROM));
    assert_eq!(parsed.count("From"), 1);
    assert_eq!(parsed.count("Sender"), 0);
    assert_eq!(parsed.count("Reply-To"), 0);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_sender_with_stray_line_ends_or_quotes_is_a_failed_send_not_a_broken_message() {
    // SMTP_FROM from a Docker env file can carry quotes (the settings reader strips them) and, from a CRLF file, a trailing CR
    let server = Server::start(Script::open()).await;
    for from in [
        "Vezha <noreply@vezha.test>\r",
        "Vezha <noreply@vezha.test>\n",
        "\"Vezha <noreply@vezha.test>\"",
        "noreply@vezha.test\r\nBcc: e@example.test",
        "Vezha\r\n <noreply@vezha.test>",
    ] {
        let settings = SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, from)
            .plaintext_loopback_for_tests();
        match mailer(settings)
            .send(&mail("a@example.test", "s", "b"), LIMITS)
            .await
        {
            Ok(()) => {
                let parsed = mime::parse(&server.received().last().unwrap().data);
                assert_eq!(parsed.names(), SEVEN, "{from:?}");
                assert_eq!(parsed.count("Bcc"), 0, "{from:?}");
            }
            Err(MailError::Failed { stage, .. }) => {
                assert_eq!(stage, MailStage::InvalidFrom, "{from:?}")
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}
