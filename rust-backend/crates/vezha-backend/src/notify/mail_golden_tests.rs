//! VEZHA-36 O4b GOLDEN: the observable behaviour of the two mail send paths, frozen on the code BEFORE the migration to the
//! `vezha-adapter-smtp` adapter and run again after it.
//!
//! The two paths: the verification mail of `send-otp` (`send_verification_email`: the caller sees a code and a fixed text) and the
//! alert mail of the notification worker (`dispatch_email_within` then the retry policy: the caller sees a failure class). Both
//! talk to the in-process relay (`mail_stub`). Every expected value below was RECORDED from the old code (`send_email_classified`
//! over `SmtpConfig`) and is a literal, not computed from the code under test.
//!
//! The ONLY part the migration edits is the seam at the top (what a "configuration" is and how the three entry points are
//! called). The rows marked `CHANGED` are the deliberate differences of the migration (decisions (a)..(f) of the orchestrator, see
//! `rust-backend/TESTING.md`, section `VEZHA-36 O4b`): after the migration they carry the new value in the same row, and the old
//! value is kept in a comment next to it, so the before/after of every difference is readable in `git diff`.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use super::retry::{FailureClass, RetryPolicy, Sleeper};
use super::*;
use crate::ApiError;
use crate::alert_pipeline::wait_until;
use crate::mail_stub::{MailMessage, MailMode, SmtpStub};
use crate::nats_stub::NatsStub;

// ---------------------------------------------------------------------------
// THE SEAM (edited by the migration, nothing else is)
// ---------------------------------------------------------------------------

/// What the composition root hands to the two paths: the relay a stub stands for (before the migration `crate::SmtpConfig`, the settings
/// the paths sent with; since O4b the test description of the same five values, turned into the real adapter by `mailer()`).
type Config = crate::mail_stub::SmtpConfig;

fn config(stub: &SmtpStub, from: &str) -> Config {
    Config {
        host: stub.host().to_string(),
        port: stub.port(),
        user: "golden-user".to_string(),
        pass: "golden-pass".to_string(),
        from: from.to_string(),
    }
}

fn config_at_host(stub: &SmtpStub, host: &str) -> Config {
    Config {
        host: host.to_string(),
        ..config(stub, FROM)
    }
}

/// The verification mail: `send_verification_email`.
async fn otp(config: &Config, to: &str, subject: &str, body: &str) -> Result<(), ApiError> {
    crate::send_verification_email(config.mailer().as_ref(), to, subject, body).await
}

/// One alert mail attempt (no retry, no outer bound): `dispatch_email_within`.
async fn alert(
    config: &Config,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), retry::AttemptFailure> {
    dispatch_email_within(
        config.mailer().as_ref(),
        to,
        Uuid::nil(),
        subject,
        body,
        vezha_application::MailLimits {
            connect_timeout: Duration::from_millis(500),
            total_timeout: Duration::from_secs(5),
        },
    )
    .await
    .map_err(|failed| failed.failure)
}

/// The worker over the relay: `run_with_deps` with the mail setting the config stands for.
async fn start_worker_with(
    limits: DeliveryLimits,
    stats: Arc<DeliveryStats>,
    sleeper: Sleeper,
    client: async_nats::Client,
    config: Option<Config>,
) {
    run_with_deps(
        limits,
        stats,
        sleeper,
        None,
        crate::nats_stub::bus_of(&client),
        crate::mail_stub::mailer_of(config),
        None,
    )
    .await;
}

// ---------------------------------------------------------------------------
// The rows
// ---------------------------------------------------------------------------

const FROM: &str = "Vezha <alerts@vezha.test>";
const TO: &str = "ops@vezha.test";
const SUBJECT: &str = "vezha.notification.request";
const FIXED: &str = "failed to send the verification email, try again later";

fn masked(message: &MailMessage) -> String {
    message
        .data
        .split("\r\n")
        .map(|line| {
            if line.starts_with("Date: ") {
                "Date: <date>".to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn show_otp(result: Result<(), ApiError>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("{:#010X} / {}", e.code, e.message),
    }
}

fn show_alert(result: Result<(), retry::AttemptFailure>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(f) => f.class.as_str().to_string(),
    }
}

/// One verification mail against a relay in `mode`, with a bound short enough to wait for: the outcome the caller sees, the
/// connections the relay saw and the messages it kept.
async fn otp_row(mode: MailMode, from: &str, to: &str) -> String {
    let stub = SmtpStub::start().await;
    stub.set_mode(mode);
    let config = config(&stub, from);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        crate::TEST_SMTP_DIALOGUE_TIMEOUT.scope(
            Duration::from_millis(600),
            otp(&config, to, "Vezha Email Verification", "code 123456"),
        ),
    )
    .await
    .expect("bounded");
    wait_until("the connection to end", || stub.open_connections() == 0).await;
    format!(
        "{} | connections {} | messages {}",
        show_otp(result),
        stub.connections().len(),
        stub.messages().len()
    )
}

/// One alert mail attempt against a relay in `mode` (a mode that answers, so no outer bound is needed).
async fn alert_row(mode: MailMode, from: &str, to: &str) -> String {
    let stub = SmtpStub::start().await;
    stub.set_mode(mode);
    let config = config(&stub, from);
    let result = alert(
        &config,
        to,
        "Alert: cpu.total Critical",
        "Server web-01: cpu avg=97",
    )
    .await;
    format!(
        "{} | connections {} | messages {}",
        show_alert(result),
        stub.connections().len(),
        stub.messages().len()
    )
}

// ---------------------------------------------------------------------------
// send-otp: what the caller of `send_verification_email` sees
// ---------------------------------------------------------------------------

#[tokio::test]
async fn golden_otp_every_failure_mode_is_one_code_and_the_fixed_text() {
    let mut rows = Vec::new();
    for (name, mode) in [
        ("accept", MailMode::Accept),
        ("refuse-recipient 550", MailMode::RefuseRecipient),
        ("refuse-recipient quoting", MailMode::RefuseRecipientQuoting),
        ("refuse-message 554", MailMode::RefuseMessage),
        ("try-later 451", MailMode::TryLater),
        ("refuse-login 535", MailMode::RefuseLogin),
        ("drop at the greeting", MailMode::Drop),
        ("hang (no greeting)", MailMode::Hang),
        ("silent after the data", MailMode::SilentAfterData),
        ("stall at the QUIT", MailMode::StallAtQuit),
    ] {
        rows.push(format!("{name}: {}", otp_row(mode, FROM, TO).await));
    }
    rows.push(format!(
        "unparsable sender: {}",
        otp_row(MailMode::Accept, "not an address", TO).await
    ));
    rows.push(format!(
        "unparsable recipient: {}",
        otp_row(MailMode::Accept, FROM, "not an address").await
    ));
    rows.push(format!(
        "sender in quotes (an env file keeps them): {}",
        otp_row(MailMode::Accept, "\"Vezha <alerts@vezha.test>\"", TO).await
    ));
    let got = rows.join("\n");
    let want = [
        &"accept: ok | connections 1 | messages 1".to_string(),
        &format!("refuse-recipient 550: 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("refuse-recipient quoting: 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("refuse-message 554: 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("try-later 451: 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("refuse-login 535: 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("drop at the greeting: 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("hang (no greeting): 0x00FF000C / {FIXED} | connections 1 | messages 0"),
        &format!("silent after the data: 0x00FF000C / {FIXED} | connections 1 | messages 1"),
        // CHANGED (a): before the migration `0x00FF000C / {FIXED}` (a 500 for a mail that arrived); the relay took the message, so it is sent
        &"stall at the QUIT: ok | connections 1 | messages 1".to_string(),
        &format!("unparsable sender: 0x00FF0008 / {FIXED} | connections 0 | messages 0"),
        &format!("unparsable recipient: 0x00FF0009 / {FIXED} | connections 0 | messages 0"),
        &format!("sender in quotes (an env file keeps them): 0x00FF0008 / {FIXED} | connections 0 | messages 0"),
    ]
    .iter()
    .map(|s| s.as_str())
    .collect::<Vec<_>>()
    .join("\n");
    assert_eq!(got, want, "the verification mail's outcomes changed");
}

// ---------------------------------------------------------------------------
// the alert mail: the class the retry policy reads
// ---------------------------------------------------------------------------

#[tokio::test]
async fn golden_alert_every_answering_failure_mode_is_one_class() {
    let mut rows = Vec::new();
    for (name, mode) in [
        ("accept", MailMode::Accept),
        ("refuse-recipient 550", MailMode::RefuseRecipient),
        ("refuse-recipient quoting", MailMode::RefuseRecipientQuoting),
        ("refuse-message 554", MailMode::RefuseMessage),
        ("try-later 451", MailMode::TryLater),
        ("refuse-login 535", MailMode::RefuseLogin),
        ("drop at the greeting", MailMode::Drop),
    ] {
        rows.push(format!("{name}: {}", alert_row(mode, FROM, TO).await));
    }
    rows.push(format!(
        "unparsable sender: {}",
        alert_row(MailMode::Accept, "not an address", TO).await
    ));
    rows.push(format!(
        "unparsable recipient: {}",
        alert_row(MailMode::Accept, FROM, "not an address").await
    ));
    // the worker's own reader of SMTP_FROM did not trim the quotes of an env file (finding F4); the settings of this seam are
    // what that reader built
    rows.push(format!(
        "sender in quotes: {}",
        alert_row(MailMode::Accept, "\"Vezha <alerts@vezha.test>\"", TO).await
    ));
    let got = rows.join("\n");
    let want = "accept: ok | connections 1 | messages 1\n\
refuse-recipient 550: smtp_permanent | connections 1 | messages 0\n\
refuse-recipient quoting: smtp_permanent | connections 1 | messages 0\n\
refuse-message 554: smtp_permanent | connections 1 | messages 0\n\
try-later 451: smtp_transient | connections 1 | messages 0\n\
refuse-login 535: smtp_permanent | connections 1 | messages 0\n\
drop at the greeting: network | connections 1 | messages 0\n\
unparsable sender: invalid_request | connections 0 | messages 0\n\
unparsable recipient: invalid_request | connections 0 | messages 0\n\
sender in quotes: invalid_request | connections 0 | messages 0";
    assert_eq!(got, want, "the alert mail's failure classes changed");
}

/// A non-loopback host in a test build is refused before any connection (`0x00FF000B`, the relay setup): the seam of the test
/// builds, which the migration keeps (`RelaySetup` of a plaintext adapter on another host).
#[tokio::test]
async fn golden_a_relay_that_is_not_loopback_is_refused_before_any_connection() {
    let stub = SmtpStub::start().await;
    let config = config_at_host(&stub, "smtp.example.com");
    assert_eq!(
        show_otp(otp(&config, TO, "s", "b").await),
        format!("0x00FF000B / {FIXED}")
    );
    assert_eq!(
        show_alert(alert(&config, TO, "s", "b").await),
        "invalid_request"
    );
    assert_eq!(stub.connections().len(), 0);
}

// ---------------------------------------------------------------------------
// what the relay is sent
// ---------------------------------------------------------------------------

#[tokio::test]
async fn golden_the_bytes_of_the_verification_mail() {
    let stub = SmtpStub::start().await;
    let config = config(&stub, FROM);
    otp(
        &config,
        TO,
        "Vezha Email Verification",
        "Your Vezha verification code is: 123456\n\nThis code expires in 10 minutes.",
    )
    .await
    .expect("delivered");
    let messages = stub.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].mail_from, "alerts@vezha.test");
    assert_eq!(messages[0].rcpt_to, ["ops@vezha.test"]);
    assert_eq!(
        masked(&messages[0]),
        "From: Vezha <alerts@vezha.test>\r\n\
To: ops@vezha.test\r\n\
Subject: Vezha Email Verification\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: 7bit\r\n\
MIME-Version: 1.0\r\n\
Date: <date>\r\n\
\r\n\
Your Vezha verification code is: 123456\r\n\
\r\n\
This code expires in 10 minutes."
    );
    assert_eq!(
        stub.connections()[0].login,
        Some(("golden-user".to_string(), "golden-pass".to_string()))
    );
    assert_eq!(
        stub.connections()[0].verbs,
        ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"]
    );
}

#[tokio::test]
async fn golden_the_bytes_of_an_alert_mail_with_a_non_ascii_subject() {
    let stub = SmtpStub::start().await;
    let config = config(&stub, FROM);
    alert(
        &config,
        "Ops <ops@vezha.test>",
        "Alert Group: Сервери \u{2014} прод",
        "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 1\n.\nleading dot",
    )
    .await
    .expect("delivered");
    let messages = stub.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].rcpt_to, ["ops@vezha.test"]);
    assert_eq!(
        masked(&messages[0]),
        "From: Vezha <alerts@vezha.test>\r\n\
To: Ops <ops@vezha.test>\r\n\
Subject: Alert Group: =?utf-8?b?0KHQtdGA0LLQtdGA0Lgg4oCUINC/0YDQvtC0?=\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: 7bit\r\n\
MIME-Version: 1.0\r\n\
Date: <date>\r\n\
\r\n\
Server web-01: cpu.total avg=97.25, threshold=95\r\n\
Incident ID: 1\r\n\
.\r\n\
leading dot"
    );
}

/// An alert subject is member text (the group name is unbounded TEXT): today a 3000-octet ASCII subject goes out on ONE header
/// line (finding F5). CHANGED by the migration (decision (d)): the subject is cut at 989 octets.
#[tokio::test]
async fn golden_a_very_long_ascii_subject_today() {
    let stub = SmtpStub::start().await;
    let config = config(&stub, FROM);
    let subject = format!("Alert Group: {}", "g".repeat(2987));
    assert_eq!(subject.len(), 3000);
    let result = alert(&config, TO, &subject, "body").await;
    let messages = stub.messages();
    // lettre folds at the space after `Group:` and cannot fold the 2987-octet word: that line is the whole word
    let line = messages
        .first()
        .map(|m| {
            m.data
                .split("\r\n\r\n")
                .next()
                .unwrap_or("")
                .split("\r\n")
                .map(str::len)
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    assert_eq!(
        format!(
            "{} | messages {} | longest header line {line} octets",
            show_alert(result),
            messages.len()
        ),
        // CHANGED (d): BEFORE the migration (recorded on the old code) `ok | messages 1 | longest header line 2988 octets`; now the subject is
        // cut to 989 octets, lettre folds after `Group:` and the longest line is the 976 `g` and the folding space
        "ok | messages 1 | longest header line 977 octets"
    );
}

// ---------------------------------------------------------------------------
// the notification worker: retry and dead-letter decisions per failure class
// ---------------------------------------------------------------------------

fn run_limits() -> DeliveryLimits {
    DeliveryLimits {
        http_connect: Duration::from_millis(500),
        http_total: Duration::from_millis(500),
        smtp_connect: Duration::from_millis(500),
        delivery: Duration::from_millis(700),
        max_in_flight: 4,
        retry: RetryPolicy {
            max_attempts: 3,
            backoff_base: Duration::from_secs(1),
            retry_after_cap: Duration::from_secs(30),
            max_retrying: 4,
        },
    }
}

fn email_request(subject: &str) -> Vec<u8> {
    serde_json::json!({
        "user_id": Uuid::new_v4(),
        "channel_type": "Email",
        "config_json": r#"{"email":"ops@vezha.test"}"#,
        "subject": subject,
        "body": "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 1",
    })
    .to_string()
    .into_bytes()
}

/// One alert request through the whole worker (the real retry policy, a sleeper that returns at once): `(delivered, failed,
/// retried, timed out)` counters, the waits asked for, the connections the relay saw and the messages it kept.
async fn worker_row(mode: MailMode) -> String {
    let stub = SmtpStub::start().await;
    stub.set_mode(mode);
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url()).await.expect("NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let waits = Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
    let log = waits.clone();
    let sleeper = Sleeper::new(move |wait| {
        log.lock().unwrap().push(wait);
        Box::pin(tokio::task::yield_now())
    });
    let task = tokio::spawn(start_worker_with(
        run_limits(),
        stats.clone(),
        sleeper,
        client,
        Some(config(&stub, FROM)),
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    nats.inject(
        SUBJECT,
        &email_request("Alert: cpu.total Critical threshold"),
    );
    wait_until("the delivery to end", || {
        let c = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
        c(&stats.delivered) + c(&stats.failed) >= 1
    })
    .await;
    wait_until("the connections to end", || stub.open_connections() == 0).await;
    let c = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    let row = format!(
        "delivered {} failed {} retried {} timed_out {} | waits {:?} | connections {} | messages {}",
        c(&stats.delivered),
        c(&stats.failed),
        c(&stats.retried),
        c(&stats.timed_out),
        waits
            .lock()
            .unwrap()
            .iter()
            .map(Duration::as_secs)
            .collect::<Vec<_>>(),
        stub.connections().len(),
        stub.messages().len(),
    );
    task.abort();
    row
}

macro_rules! worker_golden {
    ($name:ident, $mode:expr, $want:expr) => {
        #[tokio::test]
        async fn $name() {
            assert_eq!(worker_row($mode).await, $want);
        }
    };
}

worker_golden!(
    golden_worker_accept_is_one_delivery,
    MailMode::Accept,
    "delivered 1 failed 0 retried 0 timed_out 0 | waits [] | connections 1 | messages 1"
);
worker_golden!(
    golden_worker_a_550_is_not_retried,
    MailMode::RefuseRecipient,
    "delivered 0 failed 1 retried 0 timed_out 0 | waits [] | connections 1 | messages 0"
);
worker_golden!(
    golden_worker_a_554_is_not_retried,
    MailMode::RefuseMessage,
    "delivered 0 failed 1 retried 0 timed_out 0 | waits [] | connections 1 | messages 0"
);
worker_golden!(
    golden_worker_a_refused_login_is_not_retried,
    MailMode::RefuseLogin,
    "delivered 0 failed 1 retried 0 timed_out 0 | waits [] | connections 1 | messages 0"
);
worker_golden!(
    golden_worker_a_451_is_retried_twice,
    MailMode::TryLater,
    "delivered 0 failed 1 retried 2 timed_out 0 | waits [1, 4] | connections 3 | messages 0"
);
worker_golden!(
    golden_worker_a_dropped_connection_is_retried_twice,
    MailMode::Drop,
    "delivered 0 failed 1 retried 2 timed_out 0 | waits [1, 4] | connections 3 | messages 0"
);
worker_golden!(
    golden_worker_a_silent_relay_is_cut_and_retried_twice,
    MailMode::Hang,
    "delivered 0 failed 1 retried 2 timed_out 3 | waits [1, 4] | connections 3 | messages 0"
);
// CHANGED by the migration (decision (a)): a relay that took the message and never answers the QUIT. BEFORE (this row, recorded on the old
// code, test `golden_worker_a_relay_that_stalls_at_the_quit_today`): "delivered 0 failed 1 retried 2 timed_out 3 | waits [1, 4] |
// connections 3 | messages 3", i.e. the delivered mail was a timeout and was sent THREE times (a duplicate alert mail). AFTER: one
// delivery, no retry, nothing timed out.
worker_golden!(
    golden_worker_a_relay_that_stalls_at_the_quit_is_one_delivery,
    MailMode::StallAtQuit,
    "delivered 1 failed 0 retried 0 timed_out 0 | waits [] | connections 1 | messages 1"
);
// KEPT (at-least-once): the relay took the message and never said that it did; the client cannot know, so it is a failure and
// is retried, three copies at most.
worker_golden!(
    golden_worker_a_relay_silent_after_the_data_is_retried_as_before,
    MailMode::SilentAfterData,
    "delivered 0 failed 1 retried 2 timed_out 3 | waits [1, 4] | connections 3 | messages 3"
);

/// No mail relay configured: an Email request is dropped before anything is built, nothing is counted, no connection is made.
#[tokio::test]
async fn golden_worker_without_a_relay_drops_the_email_silently() {
    let stub = SmtpStub::start().await;
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url()).await.expect("NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let task = tokio::spawn(start_worker_with(
        run_limits(),
        stats.clone(),
        Sleeper::tokio(),
        client,
        None,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    nats.inject(
        SUBJECT,
        &email_request("Alert: cpu.total Critical threshold"),
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let c = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        (
            c(&stats.delivered),
            c(&stats.failed),
            c(&stats.retried),
            stub.connections().len()
        ),
        (0, 0, 0, 0)
    );
    task.abort();
}

/// The classes the retry reads are the six words, and which of them are retried (the pure mapping, today's).
#[test]
fn golden_the_class_words_and_which_are_retried() {
    let rows: Vec<String> = [
        "smtp_permanent",
        "smtp_setup",
        "smtp_transient",
        "timeout",
        "invalid_request",
        "network",
    ]
    .iter()
    .map(|w| {
        let class = FailureClass::from_mail(w);
        format!("{w} -> {} retried {}", class.as_str(), class.is_transient())
    })
    .collect();
    assert_eq!(
        rows.join("\n"),
        "smtp_permanent -> smtp_permanent retried false\n\
smtp_setup -> smtp_setup retried false\n\
smtp_transient -> smtp_transient retried true\n\
timeout -> timeout retried true\n\
invalid_request -> invalid_request retried false\n\
network -> network retried true"
    );
}
