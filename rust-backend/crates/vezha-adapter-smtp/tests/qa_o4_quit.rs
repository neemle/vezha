//! VEZHA-36 O4 QA: what the adapter reports when the relay has ACCEPTED the message (the `250` after the data) and then misbehaves at the `QUIT`.
//! A failure reported for a delivered mail is a retry, that is a second mail (the notification worker retries `timeout` and `network`).
//!
//! FINDING (QA-F1, today's behaviour kept, not a regression): lettre 0.11.24's `send_raw` waits for the reply to `QUIT` and returns its error, so a
//! relay that accepts the message and never answers the `QUIT` turns a DELIVERED mail into `TimedOut` / `timeout` at the total bound. The backend's
//! `send_email_classified` does the same through `mailer.send(..)`. A hang-up and an error reply at the `QUIT` are harmless (the send is `Ok`). The
//! test that never answers pins the behaviour (a lettre change or a fix in the adapter turns it red, and then it must be turned round).

mod support;

use std::time::Duration;

use support::{Act, Script, Server, mail, mailer, plain_settings};
use vezha_application::{MailError, MailFailureClass, MailLimits, MailStage, Mailer};

const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(2),
    total_timeout: Duration::from_secs(3),
};

async fn after_the_data(quit: Act) -> Result<(), MailError> {
    let server = Server::start(Script {
        quit,
        ..Script::open()
    })
    .await;
    let result = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await;
    assert_eq!(server.received().len(), 1, "the relay accepted the message");
    result
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_never_answers_the_quit_makes_a_delivered_mail_a_timeout_as_today() {
    match after_the_data(Act::Stall).await {
        Err(MailError::Failed {
            stage: MailStage::TimedOut,
            class: MailFailureClass::Timeout,
            ..
        }) => {}
        other => panic!(
            "QA-F1 pinned: a delivered mail whose QUIT is never answered is a timeout today, got {other:?}"
        ),
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_hangs_up_at_the_quit_has_still_delivered_the_mail() {
    assert_eq!(after_the_data(Act::Drop).await, Ok(()));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_answers_the_quit_with_an_error_has_still_delivered_the_mail() {
    assert_eq!(
        after_the_data(Act::reply("421 4.4.2 closing channel, too busy")).await,
        Ok(())
    );
}
