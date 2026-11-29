//! How a send fails: the stage and the class (the retry of the notification worker reads the class) for a relay that refuses, defers, goes
//! silent, hangs up or talks garbage at each step of the dialogue, and the TEXT of the failure, which comes from a fixed vocabulary and never
//! repeats what the relay, the address or the configuration said.

mod support;

use std::time::{Duration, Instant};

use support::{Act, FROM, LIMITS, PASS, Script, Server, USER, mail, mailer, plain_settings};
use vezha_application::{MailError, MailFailureClass, MailLimits, MailStage, Mailer};

/// What a hostile or chatty relay puts in its replies: none of it may come back in an error.
const BAIT: [&str; 6] = [
    "victim@secret.test",
    "secret.test",
    "BANNER-SECRET",
    PASS,
    USER,
    "noreply@vezha.test",
];

const ECHO_550: &str =
    "550 5.1.1 <victim@secret.test> BANNER-SECRET relay-pass-S3cret relay-user noreply@vezha.test";
const ECHO_451: &str = "451 4.3.0 victim@secret.test BANNER-SECRET try later";

fn parts(error: MailError) -> (MailStage, MailFailureClass, String) {
    match error {
        MailError::Failed {
            stage,
            class,
            detail,
        } => (stage, class, detail),
        other => panic!("a Failed was expected, got {other:?}"),
    }
}

/// The vocabulary of the texts, restated here independently of the crate: a fixed phrase, a three-digit code at most.
fn in_vocabulary(detail: &str) -> bool {
    const PHRASES: [&str; 5] = [
        "failed to send email: the relay refused the mail for good",
        "failed to send email: the relay could not be used as configured (TLS, authentication or an extension)",
        "failed to send email: the relay asked to try again later",
        "failed to send email: the connection to the relay timed out",
        "failed to send email: the connection to the relay failed or was dropped",
    ];
    if let Some(ms) = detail
        .strip_prefix("failed to send email: timed out after ")
        .and_then(|r| r.strip_suffix(" ms"))
    {
        return !ms.is_empty() && ms.bytes().all(|b| b.is_ascii_digit());
    }
    PHRASES.iter().any(|p| {
        detail == *p
            || detail
                .strip_prefix(p)
                .and_then(|r| r.strip_prefix(" ("))
                .and_then(|r| r.strip_suffix(')'))
                .is_some_and(|code| code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn clean(error: &MailError) {
    let (_, _, detail) = parts(error.clone());
    assert!(in_vocabulary(&detail), "not in the vocabulary: {detail:?}");
    for text in [detail, error.to_string(), format!("{error:?}")] {
        for bait in BAIT {
            assert!(!text.contains(bait), "{bait:?} came back in {text:?}");
        }
    }
}

async fn attempt(script: Script, to: &str) -> (Result<(), MailError>, Server) {
    let server = Server::start(script).await;
    let limits = MailLimits {
        connect_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_millis(1500),
    };
    let result = mailer(plain_settings(&server))
        .send(&mail(to, "s", "b"), limits)
        .await;
    (result, server)
}

fn at(stage: &str, act: Act) -> Script {
    let mut s = Script::open();
    match stage {
        "greeting" => s.greeting = act,
        "ehlo" => s.ehlo = act,
        "auth" => s.auth = act,
        "mail" => s.mail = act,
        "rcpt" => s.rcpt = act,
        "data" => s.data = act,
        "body" => s.body = act,
        other => panic!("{other}"),
    }
    s
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_5xx_reply_at_any_step_is_permanent_and_never_retried_and_a_4xx_is_transient() {
    for stage in ["greeting", "ehlo", "auth", "mail", "rcpt", "data", "body"] {
        let (r, server) = attempt(at(stage, Act::reply(ECHO_550)), "victim@secret.test").await;
        let err = r.unwrap_err();
        let (st, class, detail) = parts(err.clone());
        assert_eq!(
            (st, class),
            (MailStage::Send, MailFailureClass::SmtpPermanent),
            "{stage}: {err:?}"
        );
        assert!(detail.ends_with(" (550)"), "{stage}: {detail}");
        clean(&err);
        assert!(
            server.received().is_empty(),
            "{stage}: nothing was delivered"
        );

        let (r, _) = attempt(at(stage, Act::reply(ECHO_451)), "victim@secret.test").await;
        let err = r.unwrap_err();
        let (st, class, detail) = parts(err.clone());
        assert_eq!(
            (st, class),
            (MailStage::Send, MailFailureClass::SmtpTransient),
            "{stage}: {err:?}"
        );
        assert!(detail.ends_with(" (451)"), "{stage}: {detail}");
        clean(&err);
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_multi_line_refusal_is_one_permanent_failure_with_its_code_only() {
    let multi =
        b"550-first line victim@secret.test\r\n550-BANNER-SECRET\r\n550 last line\r\n".to_vec();
    let (r, _) = attempt(at("rcpt", Act::Reply(multi)), "victim@secret.test").await;
    let err = r.unwrap_err();
    let (_, class, detail) = parts(err.clone());
    assert_eq!(class, MailFailureClass::SmtpPermanent);
    assert!(detail.ends_with(" (550)"));
    clean(&err);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_refused_login_is_permanent_and_does_not_say_who_or_with_what() {
    let server = Server::start(Script {
        accept_creds: Some(("someone-else".to_string(), "other-pass".to_string())),
        ..Script::open()
    })
    .await;
    let err = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap_err();
    let (_, class, detail) = parts(err.clone());
    assert_eq!(
        class,
        MailFailureClass::SmtpPermanent,
        "a 535 will not pass by waiting"
    );
    assert!(detail.ends_with(" (535)"), "{detail}");
    clean(&err);
    assert!(server.received().is_empty());
    assert_eq!(
        server.connections().len(),
        1,
        "one attempt: the adapter does not retry"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_hangs_up_or_talks_garbage_is_a_network_failure_that_can_pass() {
    let junk =
        Act::Reply(b"\x00\xff\xfe not an smtp reply BANNER-SECRET victim@secret.test\r\n".to_vec());
    for stage in ["greeting", "ehlo", "auth", "mail", "rcpt", "data", "body"] {
        for act in [Act::Drop, junk.clone()] {
            let (r, server) = attempt(at(stage, act), "victim@secret.test").await;
            let err = r.unwrap_err();
            let (st, class, _) = parts(err.clone());
            assert_eq!(
                (st, class),
                (MailStage::Send, MailFailureClass::Network),
                "{stage}: {err:?}"
            );
            clean(&err);
            assert!(server.received().is_empty(), "{stage}");
        }
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_dies_in_the_middle_of_the_data_is_a_network_failure_and_delivers_nothing() {
    // a 3 MB message, the relay hangs up after the first 100 KB: the send fails at once, nothing is delivered, the next send is fine
    let server = Server::start(Script {
        drop_after_data_bytes: Some(100_000),
        ..Script::open()
    })
    .await;
    let body = "0123456789abcdef".repeat(200_000);
    let started = Instant::now();
    let err = mailer(plain_settings(&server))
        .send(&mail("victim@secret.test", "s", &body), LIMITS)
        .await
        .unwrap_err();
    let (stage, class, _) = parts(err.clone());
    assert_eq!((stage, class), (MailStage::Send, MailFailureClass::Network));
    clean(&err);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(
        server.received().is_empty(),
        "a message cut in the middle is not a message"
    );
    let ok = Server::start(Script::open()).await;
    mailer(plain_settings(&ok))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    assert_eq!(ok.received().len(), 1);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_reply_of_the_wrong_class_at_data_is_an_error_not_a_delivery() {
    // a relay that answers DATA with 250 instead of 354: lettre refuses to send the message into the void
    let (r, server) = attempt(at("data", Act::reply("250 ok")), "a@example.test").await;
    let (_, class, _) = parts(r.unwrap_err());
    assert_eq!(class, MailFailureClass::Network);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_without_auth_cannot_be_used_with_the_empty_credentials_of_an_unset_smtp_user() {
    // TODAY'S behaviour, pinned: the credentials are set even when SMTP_USER / SMTP_PASS are empty, so a relay that offers no AUTH fails every send as
    // a setup problem (O4b: the facade keeps it, or the owner decides to skip AUTH when the user is empty).
    let server = Server::start(Script {
        caps_plain: vec!["8BITMIME".to_string()],
        ..Script::open()
    })
    .await;
    let settings = vezha_adapter_smtp::SmtpSettings::new("127.0.0.1", server.port(), "", "", FROM)
        .plaintext_loopback_for_tests();
    let err = mailer(settings)
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap_err();
    let (_, class, _) = parts(err.clone());
    assert_eq!(class, MailFailureClass::SmtpSetup);
    assert!(server.received().is_empty());
    assert!(
        !server.connections()[0]
            .verbs()
            .contains(&"MAIL".to_string())
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_offers_a_mechanism_the_adapter_does_not_speak_fails_as_a_setup_problem() {
    let server = Server::start(Script {
        caps_plain: vec!["AUTH XOAUTH2 CRAM-MD5".to_string()],
        ..Script::open()
    })
    .await;
    let err = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap_err();
    let (_, class, _) = parts(err);
    assert_eq!(class, MailFailureClass::SmtpSetup);
    assert!(
        !server.connections()[0]
            .client_lines()
            .iter()
            .any(|l| l.contains(PASS)),
        "no password on the wire"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_reply_beyond_the_size_lettre_reads_is_refused_at_once() {
    for reply in [
        vec![b'x'; 300_000],
        [b"250-".to_vec(), vec![b'x'; 300_000], b"\r\n".to_vec()].concat(),
        [b"554 ".to_vec(), vec![b'y'; 300_000], b"\r\n".to_vec()].concat(),
    ] {
        let started = Instant::now();
        let (r, _) = attempt(at("greeting", Act::Reply(reply)), "a@example.test").await;
        let (_, class, detail) = parts(r.unwrap_err());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "refused at once, not at the bound"
        );
        assert_eq!(class, MailFailureClass::Network, "{detail}");
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn an_address_that_does_not_parse_fails_before_any_connection() {
    let server = Server::start(Script::open()).await;
    for to in [
        "",
        "plain",
        "a b@example.test",
        "a@example.test\r\nBcc: e@example.test",
        "a@example.test, b@example.test",
    ] {
        let (stage, class, detail) = parts(
            mailer(plain_settings(&server))
                .send(&mail(to, "s", "b"), LIMITS)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            (stage, class),
            (MailStage::InvalidTo, MailFailureClass::InvalidRequest),
            "{to:?}"
        );
        assert_eq!(detail, "invalid to address", "no echo of the address");
    }
    // a sender that does not parse is a failure of the SEND, not of the construction, and comes first
    for from in ["", "not an address", "\"\"Vezha <a@b.test>\"\""] {
        let settings =
            vezha_adapter_smtp::SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, from)
                .plaintext_loopback_for_tests();
        let (stage, class, detail) = parts(
            mailer(settings)
                .send(&mail("not an address", "s", "b"), LIMITS)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            (stage, class),
            (MailStage::InvalidFrom, MailFailureClass::InvalidRequest),
            "{from:?}"
        );
        assert_eq!(detail, "invalid from address");
    }
    assert!(
        server.connections().is_empty(),
        "no connection was made for any of them"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_message_that_cannot_be_built_fails_before_any_connection() {
    let server = Server::start(Script::open()).await;
    let err = mailer(plain_settings(&server))
        .send(&mail("a@example.test", &"s".repeat(5000), "b"), LIMITS)
        .await
        .unwrap_err();
    let (stage, class, detail) = parts(err);
    assert_eq!(
        (stage, class),
        (MailStage::BuildMessage, MailFailureClass::InvalidRequest)
    );
    assert_eq!(detail, "failed to build email");
    assert!(server.connections().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_plaintext_adapter_refuses_a_host_that_is_not_this_machine() {
    let server = Server::start(Script::open()).await;
    for host in [
        "example.test",
        "10.0.0.1",
        "127.0.0.2",
        "localhost.example.test",
        "0.0.0.0",
        "",
    ] {
        let settings = vezha_adapter_smtp::SmtpSettings::new(host, server.port(), USER, PASS, FROM)
            .plaintext_loopback_for_tests();
        let (stage, class, detail) = parts(
            mailer(settings)
                .send(&mail("a@example.test", "s", "b"), LIMITS)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            (stage, class),
            (MailStage::RelaySetup, MailFailureClass::InvalidRequest),
            "{host:?}"
        );
        assert_eq!(detail, "SMTP relay error");
    }
    assert!(server.connections().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_host_that_is_not_a_name_fails_the_send_and_is_never_echoed() {
    // lettre does not check the TLS server name when it builds the parameters (`starttls_relay` succeeds): the name is refused when it is
    // resolved / handed to rustls at connect, so today the failure is a `Send` one (a refused name is a network failure, retried); an
    // empty host is the same. Either stage is a failure of the send; what is pinned is that nothing is delivered and nothing is echoed.
    for host in ["", " ", "bad host", "a..b", "exa\r\nmple.test", "\0"] {
        let settings = vezha_adapter_smtp::SmtpSettings::new(host, 587, USER, PASS, FROM);
        let r = mailer(settings)
            .send(
                &mail("a@example.test", "s", "b"),
                MailLimits {
                    connect_timeout: Duration::from_millis(300),
                    total_timeout: Duration::from_secs(2),
                },
            )
            .await;
        let (stage, _, detail) = parts(r.unwrap_err());
        assert!(
            matches!(stage, MailStage::RelaySetup | MailStage::Send),
            "{host:?}: {stage:?}"
        );
        assert!(
            !detail.contains("bad host") && !detail.contains('\0'),
            "{detail:?}"
        );
    }
}
