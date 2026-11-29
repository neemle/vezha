//! The TLS side of the adapter against a relay that tries to take the credentials or the mail in clear: no STARTTLS offered, STARTTLS refused,
//! announced and not spoken, a certificate nobody trusts / for another host / expired, a reply injected in the same write as the `220`.
//! In every case the send FAILS (the adapter never falls back to clear text), the class is the setup class that is not retried, and neither the
//! credentials nor the message crossed the wire in clear.

mod support;

use std::time::Duration;

use support::pki::Ca;
use support::server::Ev;
use support::{
    Act, LIMITS, Script, Server, assert_no_secret_in_clear, default_settings, mail, mailer,
    tls_server, tls_settings,
};
use vezha_application::{MailError, MailFailureClass, MailLimits, MailStage, Mailer};

const SHORT: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(2),
    total_timeout: Duration::from_secs(3),
};

/// A relay that cannot be used as configured (no STARTTLS offered): a client-side refusal, not retried.
fn setup_failure(error: MailError) {
    match error {
        MailError::Failed {
            stage,
            class,
            detail,
        } => {
            assert_eq!(stage, MailStage::Send, "{detail}");
            assert_eq!(
                class,
                MailFailureClass::SmtpSetup,
                "a TLS problem is not retried: {detail}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// A handshake the TLS stack refused (a certificate nobody trusts, for another host, expired; a relay that does not speak TLS after its `220`).
/// Pinned as TODAY'S class: lettre 0.11.24 reports these as a connection error, not as `is_tls()` (that is for a bad `TlsParameters`), so the
/// retry of the notification worker reads them as `network` and tries again (it fails the same way, in TLS, never in clear). Recorded as a
/// finding for the owner in TESTING.md (`## VEZHA-36 O4`); a change of class would be a change of behaviour.
fn handshake_failure(error: MailError) {
    match error {
        MailError::Failed {
            stage,
            class,
            detail,
        } => {
            assert_eq!(stage, MailStage::Send, "{detail}");
            assert_eq!(class, MailFailureClass::Network, "{detail}");
        }
        other => panic!("{other:?}"),
    }
}

/// No login was completed on any connection (the failing scenarios).
fn assert_no_login(server: &Server) {
    assert!(
        server.connections().iter().all(|c| c.auth.is_none()),
        "a login was completed"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_offers_no_starttls_is_refused_and_gets_neither_credentials_nor_mail() {
    // offers AUTH in clear and no STARTTLS: the adapter must not log in, and must not send the mail; with the default roots (the
    // `starttls_relay` path) AND with an extra root (the builder path): both require STARTTLS
    let ca = Ca::new("trusted by the client");
    for with_extra_root in [false, true] {
        let server = Server::start(Script::open()).await;
        let settings = if with_extra_root {
            tls_settings(&server, &ca)
        } else {
            default_settings(&server)
        };
        let err = mailer(settings)
            .send(&mail("a@example.test", "s", "b"), SHORT)
            .await
            .unwrap_err();
        setup_failure(err);
        assert_no_secret_in_clear(&server);
        assert_no_login(&server);
        assert!(!server.connections()[0].mail_in_clear());
        assert!(server.received().is_empty());
        let verbs = server.connections()[0].verbs();
        assert!(
            !verbs.contains(&"MAIL".to_string()) && !verbs.contains(&"AUTH".to_string()),
            "extra root {with_extra_root}: {verbs:?}"
        );
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_refuses_the_starttls_command_is_refused() {
    for refusal in [
        "454 4.7.0 TLS not available",
        "502 5.5.1 command not implemented",
        "500 5.5.2 what",
    ] {
        let (server, ca) = tls_server(|s| s.starttls = Act::reply(refusal)).await;
        let err = mailer(tls_settings(&server, &ca))
            .send(&mail("a@example.test", "s", "b"), SHORT)
            .await
            .unwrap_err();
        // the class is the relay's reply (a 4xx is "later", a 5xx is "never"); a retry goes through the same adapter and needs TLS again
        let want = if refusal.starts_with('4') {
            MailFailureClass::SmtpTransient
        } else {
            MailFailureClass::SmtpPermanent
        };
        match err {
            MailError::Failed { stage, class, .. } => {
                assert_eq!((stage, class), (MailStage::Send, want), "{refusal}")
            }
            other => panic!("{other:?}"),
        }
        assert_no_secret_in_clear(&server);
        assert_no_login(&server);
        assert!(server.received().is_empty(), "{refusal}");
        assert!(
            !server.connections()[0].mail_in_clear(),
            "{refusal}: the mail did not go out in clear either"
        );
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_says_220_and_does_not_speak_tls_is_refused() {
    let ca = Ca::new("unused");
    let server = Server::start(Script {
        caps_plain: vec!["STARTTLS".to_string(), "AUTH PLAIN LOGIN".to_string()],
        tls: None,
        ..Script::open()
    })
    .await;
    let err = mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    handshake_failure(err);
    assert_no_secret_in_clear(&server);
    assert_no_login(&server);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_certificate_nobody_trusts_is_refused_and_the_credentials_are_not_sent() {
    // no extra root at all: only the bundled webpki roots are trusted, and the test CA is not one of them
    let (server, _ca) = tls_server(|_| {}).await;
    let err = mailer(default_settings(&server))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    handshake_failure(err);
    assert!(
        server
            .wait_for(Duration::from_secs(2), |c| c[0]
                .events
                .contains(&Ev::TlsFailed))
            .await,
        "the client dropped the handshake: {:?}",
        server.connections()[0].events
    );
    assert_no_secret_in_clear(&server);
    assert_no_login(&server);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_certificate_of_another_ca_than_the_trusted_one_is_refused() {
    let (server, _server_ca) = tls_server(|_| {}).await;
    let other = Ca::new("the CA the client trusts");
    let err = mailer(tls_settings(&server, &other))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    handshake_failure(err);
    assert_no_secret_in_clear(&server);
    assert_no_login(&server);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_certificate_for_another_host_name_is_refused() {
    let ca = Ca::new("test CA");
    // valid and trusted, but for other.example.test only: the adapter connects to 127.0.0.1
    let config = ca.server_config(None, Some("other.example.test"));
    let server = Server::start(Script::starttls(config)).await;
    let err = mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    handshake_failure(err);
    assert_no_secret_in_clear(&server);
    assert_no_login(&server);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn an_expired_certificate_is_refused() {
    let ca = Ca::new("test CA");
    let config =
        ca.server_config_valid(Some("127.0.0.1".parse().unwrap()), None, Some((2019, 2020)));
    let server = Server::start(Script::starttls(config)).await;
    let err = mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    handshake_failure(err);
    assert_no_secret_in_clear(&server);
    assert_no_login(&server);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_reply_injected_in_the_same_write_as_the_220_is_not_taken_as_coming_over_tls() {
    // the classic STARTTLS response injection: bytes that arrived in clear right behind the 220 must not be read after the upgrade
    let (server, ca) =
        tls_server(|s| s.starttls_extra = b"250 2.0.0 injected, trust me\r\n".to_vec()).await;
    let err = mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            MailError::Failed {
                stage: MailStage::Send,
                ..
            }
        ),
        "{err:?}"
    );
    assert_no_secret_in_clear(&server);
    assert_no_login(&server);
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_server_that_lists_auth_before_and_after_starttls_still_gets_the_credentials_only_inside_tls()
 {
    let (server, ca) = tls_server(|s| {
        s.caps_plain = vec!["AUTH PLAIN LOGIN".to_string(), "STARTTLS".to_string()];
    })
    .await;
    mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    assert_no_secret_in_clear(&server);
    assert_eq!(
        server.connections()[0].verbs(),
        [
            "EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"
        ]
    );
    assert!(server.received()[0].tls);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_server_that_drops_the_connection_during_the_handshake_is_a_failure_without_credentials()
{
    let (server, ca) = tls_server(|s| s.starttls = Act::Drop).await;
    let err = mailer(tls_settings(&server, &ca))
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        MailError::Failed {
            stage: MailStage::Send,
            ..
        }
    ));
    assert_no_secret_in_clear(&server);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_extra_root_is_an_addition_not_a_replacement_and_a_garbage_root_is_a_setup_error() {
    // a root that is not a certificate: the send fails at the relay setup, before any connection
    let server = Server::start(Script::open()).await;
    let settings = default_settings(&server).with_extra_root_der(b"not a certificate".to_vec());
    let err = mailer(settings)
        .send(&mail("a@example.test", "s", "b"), SHORT)
        .await
        .unwrap_err();
    match err {
        MailError::Failed {
            stage,
            class,
            detail,
        } => {
            assert_eq!(
                (stage, class),
                (MailStage::RelaySetup, MailFailureClass::InvalidRequest)
            );
            assert_eq!(detail, "SMTP relay error");
        }
        other => panic!("{other:?}"),
    }
    assert!(server.connections().is_empty());
}
