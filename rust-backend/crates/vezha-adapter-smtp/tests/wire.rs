//! What `SmtpMailer` puts on the wire, pinned against the recording server: the dialogue (the commands, their order, the EHLO name), the
//! credentials, the envelope, and the DATA section byte for byte (golden, modulo the `Date` the builder stamps). These are TODAY's bytes: the
//! expected text below was produced by the code `send_email_classified` runs (the same lettre builder) before the adapter existed.

mod support;

use support::mime;
use support::{
    FROM, LIMITS, PASS, Script, Server, USER, delivered, mail, mailer, plain_settings, tls_server,
    tls_settings,
};
use vezha_application::Mailer;

/// The data with its `Date:` header replaced by a marker, after checking the header has the RFC 5322 shape the builder stamps
/// (`Sun, 29 Nov 2026 13:30:23 +0000`).
fn normalised(data: &[u8]) -> String {
    let text = String::from_utf8(data.to_vec()).expect("the data of these tests is UTF-8");
    let mut out = Vec::new();
    for line in text.split("\r\n") {
        if let Some(date) = line.strip_prefix("Date: ") {
            assert!(
                is_rfc5322_date(date),
                "a Date header of the RFC 5322 shape, got {date:?}"
            );
            out.push("Date: <DATE>".to_string());
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\r\n")
}

fn is_rfc5322_date(date: &str) -> bool {
    let parts: Vec<&str> = date.split(' ').collect();
    let days = ["Mon,", "Tue,", "Wed,", "Thu,", "Fri,", "Sat,", "Sun,"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let clock: Vec<&str> = parts
        .get(4)
        .map(|t| t.split(':').collect())
        .unwrap_or_default();
    parts.len() == 6
        && days.contains(&parts[0])
        && parts[1].len() == 2
        && parts[1].bytes().all(|b| b.is_ascii_digit())
        && months.contains(&parts[2])
        && parts[3].len() == 4
        && clock.len() == 3
        && clock
            .iter()
            .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_digit()))
        && parts[5] == "+0000"
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_data_section_is_todays_bytes() {
    let server = Server::start(Script::open()).await;
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "Your code", "123456"), LIMITS)
        .await
        .unwrap();
    let got = server.received();
    assert_eq!(got.len(), 1);
    assert_eq!(
        normalised(&got[0].data),
        "From: Vezha <noreply@vezha.test>\r\nTo: a@example.test\r\nSubject: Your code\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\nMIME-Version: 1.0\r\nDate: <DATE>\r\n\r\n123456\r\n"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_verification_mail_has_no_message_id_and_the_one_mime_version_of_lettre_0_11_26() {
    // the relay assigns the Message-ID today; the adapter does not invent one (and the message is not MIME multipart). AUDIT-2 (701.1 change):
    // this test said "no MIME-Version" for lettre 0.11.24; lettre >= 0.11.25 writes `MIME-Version: 1.0` for every message built with `body`.
    let server = Server::start(Script::open()).await;
    mailer(plain_settings(&server))
        .send(
            &mail(
                "a@example.test",
                "Vezha Email Verification",
                "Your Vezha verification code is: 123456\n\nThis code expires in 10 minutes.",
            ),
            LIMITS,
        )
        .await
        .unwrap();
    let parsed = mime::parse(&server.received()[0].data);
    assert_eq!(
        parsed.names(),
        [
            "from",
            "to",
            "subject",
            "content-type",
            "content-transfer-encoding",
            "mime-version",
            "date"
        ]
    );
    assert_eq!(parsed.count("Message-ID"), 0);
    assert_eq!(parsed.count("MIME-Version"), 1);
    assert_eq!(
        parsed.body_text(),
        "Your Vezha verification code is: 123456\r\n\r\nThis code expires in 10 minutes.\r\n",
        "bare line feeds of the body leave as CRLF (and the transport adds the final CRLF)"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_dialogue_is_ehlo_auth_mail_rcpt_data_quit() {
    let server = Server::start(Script::open()).await;
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    let conns = server.connections();
    assert_eq!(conns.len(), 1, "one send, one connection");
    let lines = conns[0].client_lines();
    assert_eq!(
        lines[0], "EHLO [127.0.0.1]",
        "the EHLO identity is the address literal of the local end of the socket (lettre 0.11.24 without `hostname`)"
    );
    assert_eq!(
        conns[0].verbs(),
        ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"]
    );
    assert_eq!(lines[2], "MAIL FROM:<noreply@vezha.test>");
    assert_eq!(lines[3], "RCPT TO:<a@example.test>");
    assert!(conns[0].quit, "the connection ends with QUIT");
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_credentials_are_the_configured_ones_over_plain_and_over_login() {
    let server = Server::start(Script::open()).await;
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    assert_eq!(
        server.connections()[0].auth,
        Some((USER.to_string(), PASS.to_string())),
        "AUTH PLAIN"
    );
    assert!(
        server.connections()[0].client_lines()[1].starts_with("AUTH PLAIN "),
        "PLAIN is preferred"
    );

    let login_only = Server::start(Script {
        caps_plain: vec!["AUTH LOGIN".to_string()],
        ..Script::open()
    })
    .await;
    mailer(plain_settings(&login_only))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    assert_eq!(
        login_only.connections()[0].auth,
        Some((USER.to_string(), PASS.to_string())),
        "AUTH LOGIN"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn through_starttls_the_commands_are_in_the_order_of_a_submission_server() {
    let (server, ca) = tls_server(|_| {}).await;
    mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    let conn = &server.connections()[0];
    assert_eq!(
        conn.verbs(),
        [
            "EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"
        ]
    );
    assert!(!conn.auth_in_clear(), "no AUTH before the TLS upgrade");
    assert!(!conn.mail_in_clear(), "no mail before the TLS upgrade");
    assert_eq!(conn.auth, Some((USER.to_string(), PASS.to_string())));
    assert!(server.received()[0].tls);
    assert!(conn.events.contains(&support::server::Ev::TlsUp));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_envelope_is_the_two_bare_addresses_and_nothing_else() {
    let server = Server::start(Script::open()).await;
    mailer(plain_settings(&server))
        .send(&mail("Eve Example <eve@example.test>", "s", "b"), LIMITS)
        .await
        .unwrap();
    let got = &server.received()[0];
    assert_eq!(got.mail_from, "MAIL FROM:<noreply@vezha.test>");
    assert_eq!(
        got.rcpts,
        ["RCPT TO:<eve@example.test>"],
        "the display name is a header, not the envelope"
    );
    let parsed = mime::parse(&got.data);
    assert_eq!(
        parsed.header("To"),
        Some("\"Eve Example\" <eve@example.test>")
    );
    assert_eq!(parsed.header("From"), Some(FROM));
    assert_eq!(parsed.count("Bcc"), 0);
    assert_eq!(parsed.count("Cc"), 0);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn dot_lines_are_stuffed_on_the_wire_and_come_back_whole() {
    let server = Server::start(Script::open()).await;
    let body = "first\n.\n.starts with a dot\n..two dots\nlast";
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "dots", body), LIMITS)
        .await
        .unwrap();
    let conn = &server.connections()[0];
    let stuffed = conn
        .events
        .iter()
        .find_map(|e| match e {
            support::server::Ev::Data { stuffed, .. } => {
                Some(String::from_utf8_lossy(stuffed).into_owned())
            }
            _ => None,
        })
        .expect("a data section");
    assert!(
        stuffed.contains("\r\n..\r\n"),
        "the lone dot line is doubled on the wire: {stuffed:?}"
    );
    assert!(
        stuffed.contains("\r\n..starts with a dot\r\n"),
        "{stuffed:?}"
    );
    assert!(stuffed.contains("\r\n...two dots\r\n"), "{stuffed:?}");
    let parsed = mime::parse(&server.received()[0].data);
    assert_eq!(
        parsed.body_text(),
        "first\r\n.\r\n.starts with a dot\r\n..two dots\r\nlast\r\n",
        "what the relay stores is what was sent"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_body_that_looks_like_the_end_of_the_data_and_new_commands_smuggles_nothing() {
    let server = Server::start(Script::open()).await;
    let body = "hello\r\n.\r\nMAIL FROM:<evil@example.test>\r\nRCPT TO:<victim@example.test>\r\nDATA\r\nsmuggled\r\n.\r\nQUIT\r\n";
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "smuggle", body), LIMITS)
        .await
        .unwrap();
    let conn = &server.connections()[0];
    assert_eq!(conn.received.len(), 1, "one message");
    assert_eq!(
        conn.verbs(),
        ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"],
        "no command was smuggled out of the body"
    );
    assert_eq!(conn.received[0].rcpts.len(), 1);
    let parsed = mime::parse(&conn.received[0].data);
    assert!(
        parsed.body_text().contains("MAIL FROM:<evil@example.test>"),
        "the text is in the body, as text"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn utf8_in_the_subject_the_body_and_the_display_name_survives_and_the_wire_stays_ascii() {
    let server = Server::start(Script::open()).await;
    let subject = "Zażółć gęślą jaźń — тест 🔔";
    let body = "Zażółć\n.\nline ✅";
    mailer(plain_settings(&server))
        .send(
            &mail("Zoë Ünïcode <zoe@example.test>", subject, body),
            LIMITS,
        )
        .await
        .unwrap();
    let got = &server.received()[0];
    assert!(
        got.data.is_ascii(),
        "subject and display name are RFC 2047 words, the body is base64: 7-bit clean"
    );
    let parsed = mime::parse(&got.data);
    assert_eq!(parsed.subject(), subject);
    assert_eq!(parsed.body_text(), "Zażółć\r\n.\r\nline ✅");
    assert_eq!(
        mime::decode_words(parsed.header("To").unwrap()),
        "Zoë Ünïcode <zoe@example.test>"
    );
    assert_eq!(parsed.header("Content-Transfer-Encoding"), Some("base64"));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_long_body_is_wrapped_and_every_line_of_the_wire_is_within_the_rfc_limit() {
    let server = Server::start(Script::open()).await;
    let body = "word ".repeat(4000) + &"x".repeat(5000);
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "long", &body), LIMITS)
        .await
        .unwrap();
    let got = &server.received()[0];
    let longest = got
        .data
        .split(|b| *b == b'\n')
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    assert!(longest <= 998, "longest line {longest}");
    let parsed = mime::parse(&got.data);
    assert_eq!(parsed.body_text().strip_suffix("\r\n").unwrap(), body);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_huge_body_goes_through_intact() {
    let server = Server::start(Script::open()).await;
    let body = "0123456789abcdef".repeat(300_000); // 4.8 MB, one line
    let started = std::time::Instant::now();
    mailer(plain_settings(&server))
        .send(&mail("a@example.test", "huge", &body), LIMITS)
        .await
        .unwrap();
    let got = &server.received()[0];
    let longest = got
        .data
        .split(|b| *b == b'\n')
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    assert!(longest <= 998, "longest line {longest}");
    assert_eq!(
        mime::parse(&got.data).body.len(),
        body.len() + 2,
        "every byte arrived (+ the final CRLF)"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_message_with_non_ascii_header_bytes_needs_a_relay_that_says_8bitmime() {
    // an internationalised recipient is written as UTF-8 in the header and the envelope: SMTPUTF8 and 8BITMIME are both needed
    let with = Server::start(Script::open()).await;
    mailer(plain_settings(&with))
        .send(&mail("用户@例子.测试", "s", "b"), LIMITS)
        .await
        .unwrap();
    let conn = &with.connections()[0];
    assert!(
        conn.client_lines()
            .iter()
            .any(|l| l.starts_with("MAIL FROM:<noreply@vezha.test>") && l.contains("SMTPUTF8")),
        "{:?}",
        conn.client_lines()
    );
    assert!(
        conn.client_lines()
            .iter()
            .any(|l| l.contains("BODY=8BITMIME"))
    );
    assert_eq!(with.received().len(), 1);

    let without = Server::start(Script {
        caps_plain: vec!["AUTH PLAIN".to_string()],
        ..Script::open()
    })
    .await;
    let err = mailer(plain_settings(&without))
        .send(&mail("用户@例子.测试", "s", "b"), LIMITS)
        .await
        .unwrap_err();
    match err {
        vezha_application::MailError::Failed {
            stage,
            class,
            detail,
        } => {
            assert_eq!(stage, vezha_application::MailStage::Send);
            assert_eq!(
                class,
                vezha_application::MailFailureClass::SmtpSetup,
                "a client refusal does not retry"
            );
            assert!(!detail.contains("例子"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert!(without.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn each_send_is_its_own_connection_and_the_mailer_is_reusable() {
    let server = Server::start(Script::open()).await;
    let m = mailer(plain_settings(&server));
    for i in 0..3 {
        m.send(&mail("a@example.test", &format!("n{i}"), "b"), LIMITS)
            .await
            .unwrap();
    }
    assert_eq!(
        server.connections().len(),
        3,
        "no pool: a connection per send"
    );
    assert!(server.connections().iter().all(|c| c.quit));
    let subjects: Vec<String> = delivered(&server).into_iter().map(|m| m.subject).collect();
    assert_eq!(subjects, ["n0", "n1", "n2"]);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn many_sends_at_once_each_arrive_once_with_their_own_content() {
    let server = std::sync::Arc::new(Server::start(Script::open()).await);
    let m = std::sync::Arc::new(mailer(plain_settings(&server)));
    let mut tasks = Vec::new();
    for i in 0..40 {
        let m = m.clone();
        tasks.push(tokio::spawn(async move {
            m.send(
                &mail(
                    &format!("user{i}@example.test"),
                    &format!("subject {i}"),
                    &format!("body {i}"),
                ),
                LIMITS,
            )
            .await
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    let got = server.received();
    assert_eq!(got.len(), 40);
    for r in &got {
        let parsed = mime::parse(&r.data);
        let to = parsed.header("To").unwrap().to_string();
        let n = to
            .trim_start_matches("user")
            .trim_end_matches("@example.test")
            .to_string();
        assert_eq!(
            parsed.subject(),
            format!("subject {n}"),
            "a message carries its own subject"
        );
        assert_eq!(parsed.body_text(), format!("body {n}\r\n"));
        assert_eq!(r.rcpts, [format!("RCPT TO:<{to}>")]);
    }
}
