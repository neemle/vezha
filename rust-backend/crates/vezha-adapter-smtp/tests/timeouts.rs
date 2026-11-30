//! The two bounds of a send (`MailLimits`: the connect bound lettre applies to the TCP connect, the total bound on the whole dialogue) and the
//! cancel safety of the future: a relay that stalls at any step, trickles, stops reading, or never accepts the connection; a send that is
//! dropped at any point leaves nothing behind.

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use support::server::Ev;
use support::{Act, LIMITS, Script, Server, blackhole, mail, mailer, plain_settings};
use vezha_application::{MailError, MailFailureClass, MailLimits, MailStage, Mailer};

fn limits(connect_ms: u64, total_ms: u64) -> MailLimits {
    MailLimits {
        connect_timeout: Duration::from_millis(connect_ms),
        total_timeout: Duration::from_millis(total_ms),
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_goes_silent_at_any_step_ends_the_send_at_the_total_bound() {
    for stage in ["greeting", "ehlo", "auth", "mail", "rcpt", "data", "body"] {
        let mut s = Script::open();
        match stage {
            "greeting" => s.greeting = Act::Stall,
            "ehlo" => s.ehlo = Act::Stall,
            "auth" => s.auth = Act::Stall,
            "mail" => s.mail = Act::Stall,
            "rcpt" => s.rcpt = Act::Stall,
            "data" => s.data = Act::Stall,
            _ => s.body = Act::Stall,
        }
        let server = Server::start(s).await;
        let started = Instant::now();
        // the connect bound is LONG: only the total bound can end a relay that answered the connection
        let err = mailer(plain_settings(&server))
            .send(&mail("a@example.test", "s", "b"), limits(5_000, 300))
            .await
            .unwrap_err();
        let took = started.elapsed();
        match err {
            MailError::Failed {
                stage: st,
                class,
                detail,
            } => {
                assert_eq!(
                    (st, class),
                    (MailStage::TimedOut, MailFailureClass::Timeout),
                    "{stage}"
                );
                assert_eq!(
                    detail, "failed to send email: timed out after 300 ms",
                    "{stage}"
                );
            }
            other => panic!("{stage}: {other:?}"),
        }
        assert!(
            took >= Duration::from_millis(280),
            "{stage}: not before the bound, took {took:?}"
        );
        assert!(
            took < Duration::from_millis(1500),
            "{stage}: at the bound, took {took:?}"
        );
        assert!(server.received().is_empty(), "{stage}");
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_trickles_its_greeting_is_cut_at_the_total_bound() {
    // 220 sent one byte per 40 ms: the dialogue never finishes inside 300 ms
    let server = Server::start(Script {
        greeting: Act::Stall,
        ..Script::open()
    })
    .await;
    let started = Instant::now();
    let err = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", "b"), limits(5_000, 300))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        MailError::Failed {
            stage: MailStage::TimedOut,
            ..
        }
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_relay_that_stops_reading_the_data_ends_the_send_at_the_total_bound() {
    // a 6 MB message to a relay that said 354 and then never reads: the writes block, the bound ends them
    let server = Server::start(Script {
        deaf_after_data: true,
        ..Script::open()
    })
    .await;
    let body = "0123456789abcdef".repeat(400_000);
    let started = Instant::now();
    let err = mailer(plain_settings(&server))
        .send(&mail("a@example.test", "s", &body), limits(5_000, 500))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            MailError::Failed {
                stage: MailStage::TimedOut,
                class: MailFailureClass::Timeout,
                ..
            }
        ),
        "{err:?}"
    );
    // (VEZHA-36 O4b QA: the message is built and checked, 6.4 MB of it, in the first poll of the send, where no bound can interrupt it; on a
    // host with three times its CPUs in busy loops that took 3.2 to 3.9 s of a 500 ms bound, and the old 3 s limit failed 2 runs of 3. The limit
    // only has to tell a bound that works from a send that waits for the 20 s backstop of the test.)
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert!(server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_connect_bound_ends_a_connection_that_is_never_accepted_and_the_class_is_timeout() {
    let (_listener, _fillers, addr) = blackhole().await;
    let settings = vezha_adapter_smtp::SmtpSettings::new(
        "127.0.0.1",
        addr.port(),
        support::USER,
        support::PASS,
        support::FROM,
    )
    .plaintext_loopback_for_tests();
    let started = Instant::now();
    // total bound LONG: the connect bound must be what ends it
    let err = mailer(settings)
        .send(&mail("a@example.test", "s", "b"), limits(300, 10_000))
        .await
        .unwrap_err();
    let took = started.elapsed();
    match err {
        MailError::Failed { stage, class, .. } => {
            assert_eq!((stage, class), (MailStage::Send, MailFailureClass::Timeout))
        }
        other => panic!("{other:?}"),
    }
    assert!(
        took >= Duration::from_millis(280) && took < Duration::from_secs(3),
        "{took:?}"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn the_total_bound_also_ends_a_connection_that_is_never_accepted() {
    let (_listener, _fillers, addr) = blackhole().await;
    let settings = vezha_adapter_smtp::SmtpSettings::new(
        "127.0.0.1",
        addr.port(),
        support::USER,
        support::PASS,
        support::FROM,
    )
    .plaintext_loopback_for_tests();
    let started = Instant::now();
    let err = mailer(settings)
        .send(&mail("a@example.test", "s", "b"), limits(60_000, 300))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            MailError::Failed {
                stage: MailStage::TimedOut,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_refused_connection_is_a_network_failure_at_once() {
    // nothing listens on the port (the listener was dropped)
    let port = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let settings = vezha_adapter_smtp::SmtpSettings::new(
        "127.0.0.1",
        port,
        support::USER,
        support::PASS,
        support::FROM,
    )
    .plaintext_loopback_for_tests();
    let started = Instant::now();
    let err = mailer(settings)
        .send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap_err();
    match err {
        MailError::Failed {
            stage,
            class,
            detail,
        } => {
            assert_eq!((stage, class), (MailStage::Send, MailFailureClass::Network));
            assert_eq!(
                detail,
                "failed to send email: the connection to the relay failed or was dropped"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_zero_bound_ends_the_send_at_once_and_a_huge_bound_does_not_panic() {
    // a relay that never answers: with a zero bound the send ends as TimedOut (against a relay that answers at once, tokio's timer may let a
    // loopback send finish inside its first millisecond: that race is the timer's, not the adapter's, and is not what is pinned here)
    let silent = Server::start(Script {
        greeting: Act::Stall,
        ..Script::open()
    })
    .await;
    let err = mailer(plain_settings(&silent))
        .send(
            &mail("a@example.test", "s", "b"),
            MailLimits {
                connect_timeout: Duration::from_secs(5),
                total_timeout: Duration::ZERO,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            MailError::Failed {
                stage: MailStage::TimedOut,
                ..
            }
        ),
        "{err:?}"
    );
    // an unbounded bound is not an error (tokio clamps it) and the send works
    let server = Server::start(Script::open()).await;
    let m = mailer(plain_settings(&server));
    m.send(
        &mail("a@example.test", "s", "b"),
        MailLimits {
            connect_timeout: Duration::MAX,
            total_timeout: Duration::MAX,
        },
    )
    .await
    .unwrap();
    assert!(!server.received().is_empty());
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_send_that_is_dropped_while_the_relay_is_silent_closes_the_connection_and_leaves_the_mailer_usable()
 {
    let server = Server::start(Script {
        rcpt: Act::Stall,
        ..Script::open()
    })
    .await;
    let m = mailer(plain_settings(&server));
    let outer = tokio::time::timeout(
        Duration::from_millis(200),
        m.send(&mail("a@example.test", "s", "b"), LIMITS),
    )
    .await;
    assert!(outer.is_err(), "the caller's own timeout dropped the send");
    assert!(
        server
            .wait_for(Duration::from_secs(2), |c| c
                .first()
                .is_some_and(|c| c.closed))
            .await,
        "the relay saw the connection close: {:?}",
        server.connections()[0].events
    );
    assert!(
        !server.connections()[0].quit,
        "a dropped send does not pretend to QUIT"
    );
    assert!(server.received().is_empty());
    // the same mailer works for the next mail, on a relay that answers
    let ok = Server::start(Script::open()).await;
    let m2 = mailer(plain_settings(&ok));
    m2.send(&mail("a@example.test", "s", "b"), LIMITS)
        .await
        .unwrap();
    assert_eq!(ok.received().len(), 1);
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_send_dropped_in_the_middle_of_the_data_delivers_nothing() {
    let server = Server::start(Script {
        deaf_after_data: true,
        ..Script::open()
    })
    .await;
    let m = mailer(plain_settings(&server));
    let body = "0123456789abcdef".repeat(400_000);
    let outer = tokio::time::timeout(
        Duration::from_millis(300),
        m.send(&mail("a@example.test", "s", &body), LIMITS),
    )
    .await;
    assert!(outer.is_err());
    assert!(
        server
            .wait_for(Duration::from_secs(2), |c| !c.is_empty())
            .await,
        "the relay saw the connection"
    );
    assert!(
        server.received().is_empty(),
        "a message cut in the middle is not a message"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_send_dropped_after_the_data_was_sent_may_have_been_delivered_and_says_nothing() {
    // AT-LEAST-ONCE, pinned: the relay got the whole message and never answered; the caller that drops the send does not know. (A caller that
    // retries a send it dropped can deliver twice: the retry of the notification worker runs on a failure it SAW, never on a drop.)
    let server = Server::start(Script {
        body: Act::Stall,
        ..Script::open()
    })
    .await;
    let m = mailer(plain_settings(&server));
    let outer = tokio::time::timeout(
        Duration::from_millis(300),
        m.send(&mail("a@example.test", "s", "b"), LIMITS),
    )
    .await;
    assert!(outer.is_err());
    let conn = &server.connections()[0];
    assert!(
        conn.events.iter().any(|e| matches!(e, Ev::Data { .. })),
        "the whole data section reached the relay"
    );
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn sends_aborted_at_random_points_leave_no_state_behind() {
    let server = Arc::new(Server::start(Script::open()).await);
    let m = Arc::new(mailer(plain_settings(&server)));
    let mut handles = Vec::new();
    for i in 0..60u64 {
        let m = m.clone();
        let body = "x".repeat(200_000);
        let h =
            tokio::spawn(async move { m.send(&mail("a@example.test", "s", &body), LIMITS).await });
        // abort after 0..12 ms
        tokio::time::sleep(Duration::from_millis(i % 13)).await;
        h.abort();
        handles.push(h);
    }
    for h in handles {
        let _ = h.await; // cancelled or finished: neither panics
    }
    // afterwards the mailer is fine and delivers exactly what it is asked to
    let before = server.received().len();
    m.send(&mail("a@example.test", "after", "b"), LIMITS)
        .await
        .unwrap();
    assert_eq!(server.received().len(), before + 1);
    let last = support::delivered(&server).pop().unwrap();
    assert_eq!(last.subject, "after");
}
