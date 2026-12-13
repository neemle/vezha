//! AUDIT-4 on the WIRE (QA finding N2 of AUDIT-3): a bare IPv6 address as the domain of a sender or a recipient is refused as lettre 0.11.24
//! refused it (a recipient `MailStage::InvalidTo`, `0x00FF0009`; a sender `MailStage::InvalidFrom`, `0x00FF0008`), and no connection is opened
//! for it. With lettre 0.11.26 and a literal check that saw only `[`, the mail built and `RCPT TO:<a@::ffff:1.2.3.4>` went to the relay.
//! The unit versions are `src/audit4_tests.rs`.

mod support;

use support::{LIMITS, PASS, Script, Server, USER, mail, mailer, plain_settings};
use vezha_adapter_smtp::SmtpSettings;
use vezha_application::{MailError, MailFailureClass, MailStage, Mailer};

const BARE_IPV6: [&str; 6] = [
    "a@::1",
    "a@2001:db8::1",
    "a@::ffff:1.2.3.4",
    "Name <a@fe80::1>",
    "\"quoted local\"@::1",
    "<ops@1:2:3:4:5:6:7:8>",
];

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_bare_ipv6_recipient_is_invalid_to_and_nothing_is_connected() {
    for to in BARE_IPV6 {
        let server = Server::start(Script::open()).await;
        let err = mailer(plain_settings(&server))
            .send(&mail(to, "s", "b"), LIMITS)
            .await
            .expect_err(to);
        match err {
            MailError::Failed { stage, class, .. } => {
                assert_eq!(stage, MailStage::InvalidTo, "{to:?}");
                assert_eq!(class, MailFailureClass::InvalidRequest, "{to:?}");
            }
            other => panic!("{to:?}: {other:?}"),
        }
        assert!(server.connections().is_empty(), "{to:?}: connected");
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_bare_ipv6_sender_is_invalid_from_and_nothing_is_connected() {
    for from in BARE_IPV6 {
        let server = Server::start(Script::open()).await;
        let settings = SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, from)
            .plaintext_loopback_for_tests();
        let err = mailer(settings)
            .send(&mail("a@example.test", "s", "b"), LIMITS)
            .await
            .expect_err(from);
        match err {
            MailError::Failed { stage, class, .. } => {
                assert_eq!(stage, MailStage::InvalidFrom, "{from:?}");
                assert_eq!(class, MailFailureClass::InvalidRequest, "{from:?}");
            }
            other => panic!("{from:?}: {other:?}"),
        }
        assert!(server.connections().is_empty(), "{from:?}: connected");
    }
}

/// The control: the same relay, a plain host name and a bare IPv4 domain are sent, so the tests above fail on the refusal and not on the relay.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_same_relay_takes_a_host_name_and_a_bare_ipv4_domain() {
    for to in ["a@example.test", "a@1.2.3.4"] {
        let server = Server::start(Script::open()).await;
        mailer(plain_settings(&server))
            .send(&mail(to, "s", "b"), LIMITS)
            .await
            .unwrap_or_else(|e| panic!("{to:?}: {e:?}"));
        assert_eq!(server.connections().len(), 1, "{to:?}");
    }
}
