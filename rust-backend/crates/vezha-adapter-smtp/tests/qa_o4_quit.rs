//! VEZHA-36 O4 QA: what the adapter reports when the relay has ACCEPTED the message (the `250` after the data) and then misbehaves at the `QUIT`.
//! A failure reported for a delivered mail is a retry, that is a second mail (the notification worker retries `timeout` and `network`).
//!
//! FINDING (QA-F1; FIXED in O4b by decision (a) of the orchestrator): lettre 0.11.24's `send_raw` waits for the reply to `QUIT` and returns its
//! error, so a relay that accepts the message and never answers the `QUIT` turned a DELIVERED mail into `TimedOut` / `timeout` at the total bound
//! (a retry, a duplicate alert mail). The adapter now drives lettre's connection itself (`AsyncSmtpConnection`), knows when the `250` to the end of
//! the data came, gives the `QUIT` a grace of its own and answers `Ok` once the message is accepted. A hang-up and an error reply at the `QUIT` were
//! always harmless (the send is `Ok`). What is NOT a delivery and stays a failure: no `250` to the end of the data, or a refusal there.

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

/// VEZHA-36 O4b, decision (a) (the test of O4 QA, `..a_delivered_mail_a_timeout_as_today`, is TURNED ROUND, as its header said it must be): a relay
/// that takes the message and never answers the `QUIT` has DELIVERED it, so the send is `Ok` (no retry, no duplicate alert mail, `send-otp` answers
/// success for a code that was mailed), and it is `Ok` after the grace the `QUIT` has of its own, not after the whole total bound.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_never_answers_the_quit_has_still_delivered_the_mail() {
    let started = std::time::Instant::now();
    assert_eq!(after_the_data(Act::Stall).await, Ok(()));
    let took = started.elapsed();
    assert!(
        took < LIMITS.total_timeout,
        "the wait for the QUIT is bounded by its own grace, not by the total bound: {took:?}"
    );
}

/// The OTHER half of the rule: a relay that took the whole message and never says so (no `250` to the end of the data) may have queued it and the
/// client cannot know. That stays a failure at the total bound (`timeout`: the worker retries it, at-least-once), and is not turned into success.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_never_answers_the_end_of_the_data_is_still_a_timeout() {
    let server = Server::start(Script {
        body: Act::Stall,
        ..Script::open()
    })
    .await;
    let result = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await;
    // (the recording server keeps a message only when it answers the end of the data: it was read, nothing is recorded)
    assert_eq!(server.received().len(), 0);
    match result {
        Err(MailError::Failed {
            stage: MailStage::TimedOut,
            class: MailFailureClass::Timeout,
            ..
        }) => {}
        other => panic!("no 250 to the end of the data is not a delivery, got {other:?}"),
    }
}

/// A refusal at the end of the data (`554`, `451`) is a failure of its class: only the `QUIT` is a courtesy.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_refusal_at_the_end_of_the_data_is_still_a_failure_of_its_class() {
    for (reply, class) in [
        (
            "554 5.3.0 transaction failed",
            MailFailureClass::SmtpPermanent,
        ),
        ("451 4.3.0 try later", MailFailureClass::SmtpTransient),
    ] {
        let server = Server::start(Script {
            body: Act::reply(reply),
            ..Script::open()
        })
        .await;
        let result = mailer(plain_settings(&server))
            .send(&mail("a@example.test", "s", "b"), LIMITS)
            .await;
        match result {
            Err(MailError::Failed {
                stage: MailStage::Send,
                class: got,
                ..
            }) => assert_eq!(got, class, "{reply}"),
            other => panic!("{reply}: a failure was expected, got {other:?}"),
        }
    }
}

/// The outer bound that ends the send WHILE the `QUIT` is on its way (the grace is longer than what is left of the total bound) is a success too.
#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_total_bound_that_ends_the_quit_is_a_success_as_well() {
    let server = Server::start(Script {
        quit: Act::Stall,
        ..Script::open()
    })
    .await;
    let short = MailLimits {
        connect_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_millis(900),
    };
    let started = std::time::Instant::now();
    let result = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), short)
        .await;
    assert_eq!(server.received().len(), 1);
    assert_eq!(result, Ok(()));
    assert!(started.elapsed() < Duration::from_millis(2500));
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
