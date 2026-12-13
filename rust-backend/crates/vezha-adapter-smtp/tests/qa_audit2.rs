//! AUDIT-2 QA on the WIRE (lettre 0.11.26): what the recording relay receives for hostile text in every place a caller's text goes, for an
//! address literal as the recipient, and for a body made of many line feeds (RUSTSEC-2026-0666). The unit versions of the shape checks
//! are `src/qa_audit2_tests.rs`; these judge the bytes the relay stored and the dialogue it saw.

mod support;

use support::mime;
use support::{LIMITS, Script, Server, mail, mailer, plain_settings};
use vezha_application::{MailError, MailStage, Mailer};

const SEVEN: [&str; 7] = [
    "from",
    "to",
    "subject",
    "content-type",
    "content-transfer-encoding",
    "mime-version",
    "date",
];

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn every_control_character_in_a_subject_leaves_the_dialogue_and_the_head_intact() {
    // C0 controls (the tab is legal in a header and goes as it is), DEL, C1 controls, the Unicode line and paragraph separators
    let mut chars: Vec<char> = (1u8..=0x1f).map(char::from).collect();
    chars.push('\u{7f}');
    chars.extend(['\u{85}', '\u{2028}', '\u{2029}', '\u{202e}']);
    let server = Server::start(Script::open()).await;
    let mailer = mailer(plain_settings(&server));
    for ch in &chars {
        let subject = format!("x{ch}Bcc: evil@example.test{ch}\r\n{ch}MIME-Version: 2.0");
        mailer
            .send(&mail("a@example.test", &subject, "the body"), LIMITS)
            .await
            .unwrap_or_else(|e| panic!("{ch:?}: {e}"));
    }
    let received = server.received();
    assert_eq!(received.len(), chars.len(), "one message per character");
    for (ch, got) in chars.iter().zip(&received) {
        assert_eq!(got.rcpts, ["RCPT TO:<a@example.test>"], "{ch:?}");
        let parsed = mime::parse(&got.data);
        assert_eq!(
            parsed.names(),
            SEVEN,
            "{ch:?}: the seven headers and no others"
        );
        assert_eq!(parsed.header("MIME-Version"), Some("1.0"), "{ch:?}");
        assert_eq!(parsed.count("Bcc"), 0, "{ch:?}");
        assert_eq!(parsed.body_text(), "the body\r\n", "{ch:?}");
        // the subject comes back as sent (the encoded words decode to the original text)
        assert_eq!(
            parsed.subject(),
            format!("x{ch}Bcc: evil@example.test{ch}\r\n{ch}MIME-Version: 2.0"),
            "{ch:?}"
        );
    }
    for conn in server.connections() {
        assert!(
            conn.verbs().iter().all(|v| matches!(
                v.as_str(),
                "EHLO" | "AUTH" | "MAIL" | "RCPT" | "DATA" | "QUIT"
            )),
            "no command the adapter did not mean to send: {:?}",
            conn.verbs()
        );
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn an_address_literal_recipient_never_reaches_the_network() {
    for to in [
        "user@[127.0.0.1]",
        "user@[IPv6:::1]",
        "Name <user@[169.254.169.254]>",
        "\"quoted local\"@[127.0.0.1]",
        "a@example.test, user@[127.0.0.1]",
    ] {
        let server = Server::start(Script::open()).await;
        let err = mailer(plain_settings(&server))
            .send(&mail(to, "s", "b"), LIMITS)
            .await
            .expect_err(to);
        match err {
            MailError::Failed { stage, .. } => assert!(
                matches!(stage, MailStage::InvalidTo | MailStage::BuildMessage),
                "{to:?}: {stage:?}"
            ),
            other => panic!("{to:?}: {other:?}"),
        }
        assert!(
            server.connections().is_empty(),
            "{to:?}: nothing was connected to"
        );
    }
}

/// The deterministic form of the former `timeouts::sends_aborted_at_random_points_leave_no_state_behind`, which AUDIT-3 retired in its favour
/// (a recorded 701.1 change, rust-backend/TESTING.md `## AUDIT-3`, with the mapping of every assertion of the old test to this one)
/// (AUDIT-2 QA: that test compares the relay's
/// message COUNT right after the aborts, and a message whose data the relay had already read when its client was aborted is stored a moment
/// later, so the count is one too high in about 1 run in 20 on lettre 0.11.26; the test's race, not the adapter's). Here nothing depends on
/// when a straggler is stored: every message the relay holds is a WHOLE one (the relay stores a message only at its end-of-data), the
/// message sent afterwards arrived exactly once, and nothing else was sent.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn sends_aborted_at_random_points_leave_only_whole_messages_and_a_usable_mailer() {
    let server = std::sync::Arc::new(Server::start(Script::open()).await);
    let m = std::sync::Arc::new(mailer(plain_settings(&server)));
    let body = "x".repeat(200_000);
    let mut handles = Vec::new();
    for i in 0..60u64 {
        let m = m.clone();
        let body = body.clone();
        let h = tokio::spawn(async move {
            m.send(
                &mail("a@example.test", &format!("aborted-{i}"), &body),
                LIMITS,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(i % 13)).await;
        h.abort();
        handles.push(h);
    }
    for h in handles {
        let _ = h.await; // cancelled or finished: neither panics
    }
    m.send(&mail("a@example.test", "after", "b"), LIMITS)
        .await
        .unwrap();
    // the relay may still be storing a message of an aborted send: wait until the stored ones are all there is to wait for (every
    // connection of an aborted send has ended), then judge the SET, not a count taken at one moment
    let settled = server
        .wait_for(std::time::Duration::from_secs(10), |conns| {
            conns.iter().all(|c| c.closed || c.quit)
        })
        .await;
    assert!(settled, "every connection of the relay ended");
    let all = support::delivered(&server);
    assert_eq!(
        all.iter().filter(|x| x.subject == "after").count(),
        1,
        "the message sent after the aborts arrived exactly once"
    );
    for stored in &all {
        if stored.subject != "after" {
            assert!(
                stored.subject.starts_with("aborted-"),
                "{:?}",
                stored.subject
            );
            assert_eq!(
                stored.body, body,
                "a stored message is a whole one: {:?}",
                stored.subject
            );
        }
        assert_eq!(stored.to, "a@example.test");
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_body_of_many_line_feeds_is_delivered_whole_with_crlf_line_ends() {
    // the size of RUSTSEC-2026-0666 (13 s of one core per 1 MB of line feeds before 0.11.26) at 200 000 lines; judged by the RESULT only
    let n = 200_000;
    let body = format!("first\n{}last", "\n".repeat(n));
    let server = Server::start(Script::open()).await;
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "many lines", &body), LIMITS)
        .await
        .unwrap();
    let got = &server.received()[0];
    let parsed = mime::parse(&got.data);
    assert_eq!(parsed.names(), SEVEN);
    let text = parsed.body_text();
    assert!(text.starts_with("first\r\n\r\n"), "the first lines");
    assert!(
        text.ends_with("\r\nlast\r\n"),
        "the last line (the sender adds the final CRLF)"
    );
    assert_eq!(
        text.matches("\r\n").count(),
        n + 2,
        "every line feed became one CRLF (and the sender's final one)"
    );
    assert!(!text.replace("\r\n", "").contains('\n'), "no bare LF");
}
