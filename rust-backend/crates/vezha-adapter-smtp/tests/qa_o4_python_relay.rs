//! VEZHA-36 O4 QA: the adapter against an INDEPENDENT relay (`tests/fixtures/qa_relay.py`: python's standard library, its own SMTP code, OpenSSL for
//! TLS, python's `email` package to read what arrived). The recording server of the adapter's own tests is written by the same team against the same
//! lettre; this one shares neither the SMTP code nor the TLS stack with the adapter. Needs `python3` (3.8+) on PATH (`QA_PYTHON` names another).
//! `#[ignore]`d like the other socket tests; `scripts/ci/adapter-smtp-tests.sh` runs it.

mod qa_support;

use qa_support::{FROM, LIMITS, PASS, Relay, USER, lf, mail};
use vezha_adapter_smtp::{SmtpMailer, SmtpSettings};
use vezha_application::{MailError, Mailer};

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn the_adapter_delivers_to_an_independent_starttls_relay_and_python_reads_what_it_sent() {
    let relay = Relay::start("ok", &[]);
    let mailer = SmtpMailer::new(relay.settings("127.0.0.1"));
    let cases: Vec<(&str, String, String)> = vec![
        ("Vezha Email Verification", "Your Vezha verification code is: 123456\n\nThis code expires in 10 minutes.".to_string(), "a@example.test".into()),
        ("\u{41f}\u{440}\u{438}\u{432}\u{456}\u{442} \u{1f514}", "\u{442}\u{435}\u{441}\u{442}\n\u{1f534} line two\n".to_string(), "Pavel <p@example.test>".into()),
        ("dots", ".\n..\n...\r\n.\r\nend. \n.".to_string(), "a@example.test".into()),
        ("smuggle", "x\r\n.\r\nMAIL FROM:<evil@example.test>\r\nRCPT TO:<evil@example.test>\r\nDATA\r\nQUIT\r\n".to_string(), "a@example.test".into()),
        ("long line", "x".repeat(5000), "a@example.test".into()),
        ("200 KB", "caf\u{e9} ".repeat(30_000), "a@example.test".into()),
        ("A\r\nBcc: evil@example.test", "body".to_string(), "a@example.test".into()),
    ];
    for (i, (subject, body, to)) in cases.iter().enumerate() {
        mailer
            .send(&mail(to, subject, body), LIMITS)
            .await
            .unwrap_or_else(|e| panic!("case {i} {subject:?}: {e:?}"));
        let n = i + 1;
        let meta = relay.meta(n);
        let headers = String::from_utf8(relay.read(n, "headers")).unwrap();
        let headers: Vec<&str> = headers.lines().collect();
        assert_eq!(
            headers,
            [
                "From",
                "To",
                "Subject",
                "Content-Type",
                "Content-Transfer-Encoding",
                "MIME-Version",
                "Date"
            ],
            "case {i}: the header set (python's reading)"
        );
        assert_eq!(
            meta["defects"], "0",
            "case {i}: python found a defect in the message"
        );
        assert!(
            meta["tls"].starts_with("TLSv1."),
            "case {i}: the dialogue was not in TLS: {meta:?}"
        );
        assert_eq!(meta["auth_user"], USER, "case {i}");
        assert_eq!(meta["auth_pass"], PASS, "case {i}");
        assert!(
            ["PLAIN", "LOGIN"].contains(&meta["auth_mech"].as_str()),
            "case {i}: {}",
            meta["auth_mech"]
        );
        assert_eq!(meta["mail_from"], "noreply@vezha.test", "case {i}");
        assert_eq!(
            meta["rcpt"].matches('|').count(),
            0,
            "case {i}: one recipient only: {}",
            meta["rcpt"]
        );
        let rcpt_addr = to.rsplit('<').next().unwrap().trim_end_matches('>');
        assert_eq!(meta["rcpt"], rcpt_addr, "case {i}");
        // the subject python decodes is the subject sent, except that a line break is not a header: python sees it as the encoded word's text
        let got_subject = String::from_utf8(relay.read(n, "subject")).unwrap();
        if subject.contains('\r') || subject.contains('\n') {
            assert!(!got_subject.is_empty());
        } else {
            assert_eq!(&got_subject, subject, "case {i}: the subject");
        }
        let mut want = lf(body.as_bytes());
        if !want.ends_with('\n') {
            want.push('\n'); // the DATA section always ends with a line end: the codec adds it (as today)
        }
        assert_eq!(
            lf(&relay.read(n, "body")),
            want,
            "case {i}: the body (line ends compared as LF)"
        );
    }
    assert_eq!(relay.stored(), cases.len());
    // the order of the dialogue as the relay saw it: STARTTLS first, the handshake, AUTH only after it, one connection per send
    let lines = relay.client_lines();
    let tls_at = lines
        .iter()
        .position(|l| l.starts_with("TLS "))
        .expect("a handshake was seen");
    let auth_at = lines
        .iter()
        .position(|l| l.starts_with("AUTH"))
        .expect("an AUTH was seen");
    let starttls_at = lines
        .iter()
        .position(|l| l == "STARTTLS")
        .expect("STARTTLS was seen");
    assert!(starttls_at < tls_at && tls_at < auth_at, "{lines:?}");
    assert!(
        !lines.iter().take(tls_at).any(|l| l.starts_with("AUTH")
            || l.starts_with("MAIL")
            || l.starts_with("RCPT")
            || l == "DATA"),
        "{lines:?}"
    );
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("STARTTLS")).count(),
        cases.len(),
        "one connection per send"
    );
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn tls_version_limits_of_the_relay_are_met_by_the_adapter() {
    for (extra, want) in [
        (["--tls-min", "1.3"], "TLSv1.3"),
        (["--tls-max", "1.2"], "TLSv1.2"),
    ] {
        let relay = Relay::start("ok", &extra);
        let mailer = SmtpMailer::new(relay.settings("127.0.0.1"));
        mailer
            .send(&mail("a@example.test", "Your code", "123456"), LIMITS)
            .await
            .unwrap_or_else(|e| panic!("{extra:?}: {e:?}"));
        assert_eq!(relay.meta(1)["tls"], want, "{extra:?}");
    }
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn the_server_name_is_sent_for_a_host_name_and_not_for_an_address() {
    let relay = Relay::start("ok", &[]);
    SmtpMailer::new(relay.settings("localhost"))
        .send(&mail("a@example.test", "Your code", "123456"), LIMITS)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(relay.meta(1)["sni"], "localhost");
    SmtpMailer::new(relay.settings("127.0.0.1"))
        .send(&mail("a@example.test", "Your code", "123456"), LIMITS)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        relay.meta(2)["sni"],
        "",
        "an IP address is no server name (RFC 6066)"
    );
}

async fn refused(relay: &Relay, settings: SmtpSettings) {
    let r = SmtpMailer::new(settings)
        .send(&mail("a@example.test", "Your code", "123456"), LIMITS)
        .await;
    assert!(matches!(r, Err(MailError::Failed { .. })), "{r:?}");
    assert_eq!(relay.stored(), 0, "a message was accepted");
    let lines = relay.client_lines();
    assert!(
        !lines.iter().any(|l| l.starts_with("AUTH")
            || l.starts_with("MAIL")
            || l.starts_with("RCPT")
            || l == "DATA"),
        "the client went on after the refusal: {lines:?}"
    );
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_forged_reply_behind_the_220_of_starttls_is_refused() {
    let relay = Relay::start("inject", &[]);
    refused(&relay, relay.settings("127.0.0.1")).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_relay_that_strips_starttls_gets_neither_the_credentials_nor_the_mail() {
    let relay = Relay::start("no-starttls", &[]);
    refused(&relay, relay.settings("127.0.0.1")).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_relay_that_refuses_starttls_gets_neither_the_credentials_nor_the_mail() {
    let relay = Relay::start("refuse-starttls", &[]);
    refused(&relay, relay.settings("127.0.0.1")).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_certificate_nobody_trusts_is_refused_before_the_credentials() {
    let relay = Relay::start("ok", &[]);
    // no extra root: the bundled webpki roots do not know the test CA
    refused(
        &relay,
        SmtpSettings::new("127.0.0.1", relay.port, USER, PASS, FROM),
    )
    .await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_certificate_for_another_name_is_refused_before_the_credentials() {
    // the certificate names the address 127.0.0.1 only; the settings ask for the name `localhost`, which resolves to this machine and which the
    // certificate does not carry
    let relay = Relay::start_with("ok", &[], &[]);
    refused(&relay, relay.settings("localhost")).await;
}
