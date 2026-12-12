//! AUDIT-3 on the WIRE: the answer for an address literal is the one of lettre 0.11.24, and no connection is opened for it. A literal recipient
//! is `MailStage::InvalidTo` (`0x00FF0009`; the QA test of AUDIT-2 accepted `InvalidTo` or `BuildMessage`), a literal sender is
//! `MailStage::InvalidFrom` (`0x00FF0008`; with lettre 0.11.26 and no check it builds and the mail leaves with a literal envelope sender).
//! The unit versions are `src/audit3_tests.rs`.

mod support;

use support::{LIMITS, PASS, Script, Server, USER, mail, mailer, plain_settings};
use vezha_adapter_smtp::SmtpSettings;
use vezha_application::{MailError, MailFailureClass, MailStage, Mailer};

const LITERALS: [&str; 5] = [
    "user@[127.0.0.1]",
    "user@[IPv6:::1]",
    "Name <user@[169.254.169.254]>",
    "\"quoted local\"@[127.0.0.1]",
    "<ops@[10.0.0.7]>",
];

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn an_address_literal_recipient_is_invalid_to_and_nothing_is_connected() {
    for to in LITERALS {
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
async fn an_address_literal_sender_is_invalid_from_and_nothing_is_connected() {
    for from in LITERALS {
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
