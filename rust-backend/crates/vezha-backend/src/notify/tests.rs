//! Characterization of the notification worker and the Telegram poller
//! (VEZHA-47): the outbound side of alerting.
//!
//! The mail goes through the production `send_email` to the in-process SMTP
//! server (`mail_stub`), the Telegram calls to the in-process Bot API
//! (`telegram_stub`, reached through the `#[cfg(test)]` seam
//! `telegram_api_base`), and the NATS requests the worker consumes are
//! published by a NATS stub (`nats_stub`). Nothing leaves the process. Tests
//! that need a database (`PgPool`, the link tokens) run under `--ignored`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::*;
use crate::alert_pipeline::wait_until;
use crate::connect_postgres;
use crate::mail_stub::SmtpConfig;
use crate::mail_stub::{MailMode, SmtpStub};
use crate::nats_stub::NatsStub;
use crate::pg_test_harness::TestDb;
use crate::sraw12_test_store_tests::{StoreClient, adapters};
use crate::telegram_stub::{TelegramMode, TelegramStub};
use vezha_application::PersonalChannels;

// ---------------------------------------------------------------------------
// Pure logic
// ---------------------------------------------------------------------------

#[test]
fn the_icon_follows_the_subject() {
    let icon = |subject: &str| format_telegram_html(subject, "").chars().next().unwrap();
    assert_eq!(icon("Resolved: cpu.total"), '✅');
    assert_eq!(icon("Alert: cpu.total Critical threshold"), '🔴');
    assert_eq!(icon("Alert: cpu.total Warning threshold"), '🟡');
    assert_eq!(
        icon("Alert Group: cpu and memory"),
        '🔔',
        "a group alert has neither word"
    );
    // precedence: Resolved (prefix) first, then Critical, then Warning
    assert_eq!(icon("Resolved: a Critical thing"), '✅');
    assert_eq!(icon("Warning and Critical"), '🔴');
    // case-sensitive and not a prefix test for the two severity words
    assert_eq!(icon("critical"), '🔔');
    assert_eq!(icon("Re-Resolved: x"), '🔔');
}

#[test]
fn an_alert_body_becomes_server_metric_values_and_incident_lines() {
    let html = format_telegram_html(
        "Alert: cpu.total Critical threshold",
        "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 7f2c\n\nView incident: https://app.vezha.io/x",
    );
    assert_eq!(
        html,
        "🔴 <b>Alert: cpu.total Critical threshold</b>\n\
         ━━━━━━━━━━━━━━━━━━\n\
         🖥 <b>Server:</b> <code>web-01</code>\n\
         📊 <b>Metric:</b> <code>cpu.total</code>\n\
         📈 <b>Values:</b> avg=97.25, threshold=95\n\
         🔗 <b>Incident:</b> <code>7f2c</code>\n\
         View incident: https://app.vezha.io/x\n\
         \n\
         <i>— Vezha Monitoring</i>"
    );
}

#[test]
fn a_resolution_body_is_shown_as_a_plain_server_line_not_as_a_returned_to_normal_line() {
    // the `Server ` branch wins over the `returned to normal` branch, and the
    // details have no `avg=`, so they are printed under a chart icon
    let html = format_telegram_html(
        "Resolved: cpu.total",
        "Server web-01: cpu.total returned to normal range\nIncident ID: abc",
    );
    assert!(html.starts_with("✅ <b>Resolved: cpu.total</b>\n"));
    assert!(
        html.contains(
            "🖥 <b>Server:</b> <code>web-01</code>\n📊 cpu.total returned to normal range\n"
        )
    );
    // a body line of that sentence that is NOT a server line gets the chart icon
    let direct = format_telegram_html("Resolved: x", "cpu returned to normal range");
    assert!(direct.contains("📊 cpu returned to normal range\n"));
    // a server line without a colon-space is printed whole; other lines are copied
    let odd = format_telegram_html("S", "Server web-01 is down\nsomething else");
    assert!(odd.contains("🖥 Server web-01 is down\nsomething else\n"));
}

#[test]
fn html_special_characters_are_escaped_in_the_subject_and_every_line_but_quotes_are_not() {
    let html = format_telegram_html(
        "a <b> & \"c\"",
        "Server <x>: m avg=1, threshold=<2>\n<i>raw</i>",
    );
    assert!(
        html.starts_with("🔔 <b>a &lt;b&gt; &amp; \"c\"</b>\n"),
        "{html}"
    );
    assert!(html.contains("<code>&lt;x&gt;</code>"));
    assert!(html.contains("📈 <b>Values:</b> avg=1, threshold=&lt;2&gt;\n"));
    assert!(html.contains("&lt;i&gt;raw&lt;/i&gt;\n"));
}

#[test]
fn an_email_address_and_a_chat_id_are_read_from_the_channel_config() {
    assert_eq!(
        resolve_email(r#"{"email":"a@b.test"}"#).as_deref(),
        Some("a@b.test")
    );
    assert_eq!(resolve_email(r#"{"mail":"a@b.test"}"#), None);
    assert_eq!(resolve_email(r#"{"email":5}"#), None);
    assert_eq!(resolve_email("not json"), None);
    assert_eq!(resolve_email(""), None);
    assert_eq!(
        resolve_telegram_chat_id(r#"{"chat_id":424242}"#),
        Some(424242)
    );
    assert_eq!(
        resolve_telegram_chat_id(r#"{"chat_id":-100123}"#),
        Some(-100123),
        "group chats are negative"
    );
    assert_eq!(
        resolve_telegram_chat_id(r#"{"chat_id":"424242"}"#),
        None,
        "a string is not a number"
    );
    assert_eq!(resolve_telegram_chat_id(r#"{"chat_id":1.5}"#), None);
    assert_eq!(resolve_telegram_chat_id("{}"), None);
}

// ---------------------------------------------------------------------------
// send_telegram against the Bot API stub
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_telegram_message_is_one_post_with_chat_id_text_and_html_parse_mode() {
    let stub = TelegramStub::start().await;
    let http = reqwest::Client::new();
    send_telegram(&http, &stub.token, 424242, "<b>hi</b>")
        .await
        .expect("sent");
    let calls = stub.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "POST");
    assert_eq!(calls[0].path, format!("/bot{}/sendMessage", stub.token));
    assert_eq!(calls[0].query, "");
    assert_eq!(
        calls[0].json(),
        serde_json::json!({"chat_id": 424242, "text": "<b>hi</b>", "parse_mode": "HTML"})
    );
}

#[tokio::test]
async fn a_telegram_error_status_becomes_an_error_that_carries_the_response_body() {
    let stub = TelegramStub::start().await;
    let http = reqwest::Client::new();
    for (status, body) in [
        (
            401,
            r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#,
        ),
        (
            400,
            r#"{"ok":false,"error_code":400,"description":"chat not found"}"#,
        ),
        (
            429,
            r#"{"ok":false,"error_code":429,"parameters":{"retry_after":3}}"#,
        ),
        (500, "upstream broke"),
    ] {
        stub.set_mode(TelegramMode::Fixed(status, body.to_string()));
        let error = send_telegram(&http, &stub.token, 1, "x").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("Telegram API error: {body}"),
            "{status}"
        );
    }
    // a 200 whose body says ok:false is NOT an error: only the status is checked
    stub.set_mode(TelegramMode::Fixed(
        200,
        r#"{"ok":false,"description":"nope"}"#.to_string(),
    ));
    send_telegram(&http, &stub.token, 1, "x")
        .await
        .expect("any 2xx counts as sent");
}

#[tokio::test]
async fn a_telegram_connection_that_drops_is_a_transport_error_and_an_unknown_bot_never_leaves() {
    let stub = TelegramStub::start().await;
    let http = reqwest::Client::new();
    stub.set_mode(TelegramMode::Drop);
    assert!(send_telegram(&http, &stub.token, 1, "x").await.is_err());
    // a token no stub is registered for goes to a closed loopback port
    assert!(
        send_telegram(&http, "999999:UNREGISTERED", 1, "x")
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// The dispatcher (`run`) and the poller (`telegram_poll`)
// ---------------------------------------------------------------------------

/// The database of a test and the personal-channel port over it (S-RAW-12: the worker records its dead letters and redeems the link
/// tokens through the port; it used to take the in-tree pool).
async fn pool() -> (TestDb, Arc<dyn PersonalChannels>) {
    let db = TestDb::create().await.expect("create the database");
    let store: Arc<dyn PersonalChannels> = adapters(db.url(), 2).0;
    (db, store)
}

fn smtp_config(stub: &SmtpStub) -> SmtpConfig {
    SmtpConfig {
        host: stub.host().to_string(),
        port: stub.port(),
        user: "worker-user".to_string(),
        pass: "worker-pass".to_string(),
        from: "Vezha <alerts@vezha.test>".to_string(),
    }
}

fn request(channel_type: &str, config_json: &str, subject: &str, body: &str) -> Vec<u8> {
    serde_json::json!({
        "user_id": Uuid::new_v4(),
        "channel_type": channel_type,
        "config_json": config_json,
        "subject": subject,
        "body": body,
    })
    .to_string()
    .into_bytes()
}

const SUBJECT: &str = "vezha.notification.request";

struct Worker {
    nats: NatsStub,
    task: tokio::task::JoinHandle<()>,
    _db: TestDb,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_worker(smtp: Option<SmtpConfig>, bot_token: Option<String>) -> Worker {
    let (db, pool) = pool().await;
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url())
        .await
        .expect("connect to the NATS stub");
    let task = tokio::spawn(run(
        pool,
        crate::nats_stub::bus_of(&client),
        crate::mail_stub::mailer_of(smtp),
        bot_token,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    Worker {
        nats,
        task,
        _db: db,
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dispatcher_mails_an_email_request_to_the_address_in_its_config() {
    let mail = SmtpStub::start().await;
    let worker = start_worker(Some(smtp_config(&mail)), None).await;
    worker.nats.inject(
        SUBJECT,
        &request(
            "Email",
            r#"{"email":"ops@vezha.test"}"#,
            "Alert: cpu.total Critical threshold",
            "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 1",
        ),
    );
    wait_until("the mail", || !mail.messages().is_empty()).await;
    let messages = mail.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].mail_from, "alerts@vezha.test");
    assert_eq!(messages[0].rcpt_to, ["ops@vezha.test"]);
    assert_eq!(
        messages[0].header("subject").as_deref(),
        Some("Alert: cpu.total Critical threshold")
    );
    assert_eq!(
        messages[0].body(),
        "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 1",
        "the email body is the request body as it is (the Telegram formatting is not applied)"
    );
    let login = mail.connections().iter().find_map(|c| c.login.clone());
    assert_eq!(
        login,
        Some(("worker-user".to_string(), "worker-pass".to_string()))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dispatcher_sends_a_telegram_request_formatted_as_html_to_the_chat() {
    let bot = TelegramStub::start().await;
    let worker = start_worker(None, Some(bot.token.clone())).await;
    worker.nats.inject(
        SUBJECT,
        &request(
            "Telegram",
            r#"{"chat_id":424242}"#,
            "Resolved: cpu.total",
            "Server web-01: cpu.total returned to normal range\nIncident ID: 9",
        ),
    );
    wait_until("the Telegram call", || {
        !bot.calls_of("sendMessage").is_empty()
    })
    .await;
    let calls = bot.calls_of("sendMessage");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "POST");
    let body = calls[0].json();
    assert_eq!(body["chat_id"], 424242);
    assert_eq!(body["parse_mode"], "HTML");
    assert_eq!(
        body["text"],
        format_telegram_html(
            "Resolved: cpu.total",
            "Server web-01: cpu.total returned to normal range\nIncident ID: 9"
        )
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn requests_the_worker_cannot_use_are_skipped_and_the_loop_goes_on() {
    let mail = SmtpStub::start().await;
    let bot = TelegramStub::start().await;
    let worker = start_worker(Some(smtp_config(&mail)), Some(bot.token.clone())).await;
    for bad in [
        b"this is not json".to_vec(),
        br#"{"user_id":"not-a-uuid"}"#.to_vec(),
        request("Webhook", r#"{"url":"http://x"}"#, "s", "b"),
        request("Email", r#"{"mail":"typo@vezha.test"}"#, "s", "b"),
        request("Email", "not json", "s", "b"),
        request("Telegram", r#"{"chat_id":"424242"}"#, "s", "b"),
        request("Telegram", "{}", "s", "b"),
        request("email", r#"{"email":"lower@vezha.test"}"#, "s", "b"),
    ] {
        worker.nats.inject(SUBJECT, &bad);
    }
    // a good request after all of them proves the loop survived and that none
    // of the bad ones produced a side effect before it
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"last@vezha.test"}"#, "sentinel", "b"),
    );
    wait_until("the sentinel mail", || !mail.messages().is_empty()).await;
    assert_eq!(mail.messages().len(), 1);
    assert_eq!(mail.messages()[0].rcpt_to, ["last@vezha.test"]);
    assert!(bot.calls().is_empty(), "no Telegram call for a bad config");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_smtp_or_a_bot_token_the_matching_requests_are_dropped_silently() {
    let bot = TelegramStub::start().await;
    // no SMTP config, but a bot: the email is dropped, the Telegram message goes
    let worker = start_worker(None, Some(bot.token.clone())).await;
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"a@vezha.test"}"#, "s", "b"),
    );
    worker
        .nats
        .inject(SUBJECT, &request("Telegram", r#"{"chat_id":7}"#, "s", "b"));
    wait_until("the Telegram call", || {
        !bot.calls_of("sendMessage").is_empty()
    })
    .await;
    assert_eq!(bot.calls_of("sendMessage").len(), 1);
    drop(worker);

    // SMTP but no bot token: the reverse
    let mail = SmtpStub::start().await;
    let worker = start_worker(Some(smtp_config(&mail)), None).await;
    worker
        .nats
        .inject(SUBJECT, &request("Telegram", r#"{"chat_id":7}"#, "s", "b"));
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"b@vezha.test"}"#, "s", "b"),
    );
    wait_until("the mail", || !mail.messages().is_empty()).await;
    assert_eq!(mail.messages().len(), 1);
    assert_eq!(mail.messages()[0].rcpt_to, ["b@vezha.test"]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_retry_switched_off_a_failed_delivery_is_one_attempt_and_the_worker_goes_on() {
    // VEZHA-116 (this test pinned the defect: the worker had no retry and no dead letter, so a
    // refused mail or a Telegram 500 lost the notification). The worker now retries a transient
    // failure and dead-letters a delivery that ended failed (`retry_tests`); `run` in a test
    // process has `RetryPolicy::NONE` (see `RUN_LIMITS`), which is what this test uses: one
    // attempt, the failure logged, and the worker alive for the next request.
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::RefuseRecipient);
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Fixed(500, "boom".to_string()));
    let worker = start_worker(Some(smtp_config(&mail)), Some(bot.token.clone())).await;
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"a@vezha.test"}"#, "s", "b"),
    );
    worker
        .nats
        .inject(SUBJECT, &request("Telegram", r#"{"chat_id":7}"#, "s", "b"));
    wait_until("both attempts", || {
        !bot.calls_of("sendMessage").is_empty() && !mail.connections().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        bot.calls_of("sendMessage").len(),
        1,
        "one attempt, no retry"
    );
    assert_eq!(mail.connections().len(), 1, "one attempt, no retry");
    assert!(mail.messages().is_empty());
    // and the worker is still alive: the next request is served
    mail.set_mode(MailMode::Accept);
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"next@vezha.test"}"#, "s", "b"),
    );
    wait_until("the next mail", || !mail.messages().is_empty()).await;
    assert_eq!(mail.messages()[0].rcpt_to, ["next@vezha.test"]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_peer_that_never_answers_does_not_stall_the_notifications_behind_it() {
    // VEZHA-134 (before: the dispatcher handled one request at a time and its HTTP client had
    // no timeout, so a Telegram request that was never answered held up every notification
    // behind it, mail included: this test pinned that). `run` here has the test bounds (300 s,
    // never reached), so what is proven is the concurrency; the bounds are the subject of the
    // database-free tests below.
    let mail = SmtpStub::start().await;
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Hang);
    let worker = start_worker(Some(smtp_config(&mail)), Some(bot.token.clone())).await;
    worker
        .nats
        .inject(SUBJECT, &request("Telegram", r#"{"chat_id":7}"#, "s", "b"));
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"behind@vezha.test"}"#, "s", "b"),
    );
    wait_until("the stuck Telegram call", || {
        !bot.calls_of("sendMessage").is_empty()
    })
    .await;
    wait_until("the mail behind the stuck call", || {
        !mail.messages().is_empty()
    })
    .await;
    assert_eq!(mail.messages()[0].rcpt_to, ["behind@vezha.test"]);
    assert_eq!(bot.calls_of("sendMessage").len(), 1);
}

/// VEZHA-239: what the worker logs when an alert mail cannot be delivered names the recipient's
/// DOMAIN, the user and the error, and never the address (before: `to = %email`, the channel
/// owner's verified mailbox). The failing path is the production `send_email` against the SMTP
/// stub refusing the recipient; the line is read from the process-wide capture (VEZHA-165 tests)
/// by a user id and a domain no other test uses. Needs no database.
#[tokio::test]
async fn a_failed_alert_mail_is_logged_by_domain_not_by_address() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::RefuseRecipient);
    let domain = format!("alertlog-{}.example", Uuid::new_v4().simple());
    let user = Uuid::new_v4();
    dispatch_email(
        smtp_config(&mail).mailer().as_ref(),
        &format!("SecretOwner.Name@{domain}"),
        user,
        "Alert: cpu.total Critical threshold",
        "Server web-01: cpu.total avg=97.25, threshold=95",
    )
    .await;
    assert!(mail.messages().is_empty(), "premise: the mail was refused");
    let text = logs.text();
    let ours: Vec<&str> = text
        .lines()
        .filter(|line| line.contains(&user.to_string()))
        .collect();
    assert_eq!(ours.len(), 1, "one failure, one line: {ours:?}");
    let line = ours[0];
    assert!(line.contains("ERROR"), "{line}");
    assert!(
        line.contains("0x00060002"),
        "the error code is kept: {line}"
    );
    assert!(
        line.contains(&format!("recipient_domain={domain}")),
        "the domain is kept: {line}"
    );
    assert!(line.contains("550"), "the error class is kept: {line}");
    assert!(
        text.lines()
            .all(|l| !l.to_lowercase().contains("secretowner")),
        "the address reached the log: {text}"
    );
}

/// VEZHA-239 (QA), REWRITTEN by VEZHA-36 O4b (the failure text is the adapter's fixed vocabulary now): a relay that really QUOTES the
/// recipient (three lines: the address as sent, in capitals, and without its `+tag` under another domain, the last with an escape
/// sequence, a bell and a bidirectional override) is not echoed. BEFORE the migration the text was lettre's with the address scrubbed
/// out (`redact_mail_address`) and the relay's reason kept ("recipient address rejected", "user unknown"); NOW nothing the relay said
/// is repeated at all: neither the answer of `send-otp` nor the worker's log line carries the local part, the alias, the relay's words
/// or a log-unsafe character, and the text keeps what is useful: the status code and the class. The property that replaces the
/// scrubber's tests is this one, in the adapter (`tests/failures.rs::clean`) and here at the two facades.
#[tokio::test]
async fn a_refusal_that_quotes_the_address_is_not_echoed_in_the_log_or_the_client_message() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::RefuseRecipientQuoting);
    let local = format!("quoter{}", Uuid::new_v4().simple());
    let address = format!("{local}+Tag@Quoting.Example");
    let config = smtp_config(&mail);

    let refused =
        crate::send_verification_email(config.mailer().as_ref(), &address, "Alert", "body")
            .await
            .expect_err("the relay refuses the recipient");
    assert_eq!(refused.code, 0x00FF000C);
    let shown = refused.message.to_lowercase();
    assert_eq!(
        refused.message, "failed to send the verification email, try again later",
        "the caller sees the fixed text"
    );
    assert!(!shown.contains(&local), "{shown}");
    assert!(!shown.contains("alias.example"), "{shown}");
    assert!(
        !refused.message.chars().any(|c| c.is_control()),
        "no control character reaches the client: {:?}",
        refused.message
    );

    let user = Uuid::new_v4();
    dispatch_email(config.mailer().as_ref(), &address, user, "Alert", "body").await;
    let text = logs.text();
    let ours: Vec<&str> = text
        .lines()
        .filter(|line| line.contains(&user.to_string()))
        .collect();
    assert_eq!(ours.len(), 1, "one failure, one line: {ours:?}");
    let line = ours[0];
    assert!(line.contains("recipient_domain=quoting.example"), "{line}");
    assert!(
        line.contains("(550)") && line.contains("the relay refused the mail for good"),
        "the status and the class are kept: {line}"
    );
    for relay_word in [
        "Recipient address rejected",
        "User unknown",
        "alias.example",
    ] {
        assert!(
            !text.contains(relay_word),
            "the relay's words reached the log ({relay_word}): {text}"
        );
    }
    assert!(
        !line.to_lowercase().contains(&local),
        "the address reached the log: {line}"
    );
    assert!(
        text.lines().all(|l| !l.to_lowercase().contains(&local)),
        "the address reached the log: {text}"
    );
    assert!(
        !text.contains(['\u{1b}', '\u{7}', '\u{202e}']),
        "a log-unsafe character reached the log: {text:?}"
    );
}

// ---------------------------------------------------------------------------
// Bounded, concurrent delivery (VEZHA-134). No database: `run_with` takes its
// bounds and its counters, the worker ignores the pool anyway.
// ---------------------------------------------------------------------------

struct Bounded {
    nats: NatsStub,
    stats: Arc<DeliveryStats>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Bounded {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Bounds of a test: the HTTP total (and connect) bound, the outer delivery bound and the
/// number of deliveries in flight; the SMTP connect bound follows the delivery bound.
fn short_limits(http_total_ms: u64, delivery_ms: u64, max_in_flight: usize) -> DeliveryLimits {
    DeliveryLimits {
        http_connect: Duration::from_millis(http_total_ms),
        http_total: Duration::from_millis(http_total_ms),
        smtp_connect: Duration::from_millis(delivery_ms),
        delivery: Duration::from_millis(delivery_ms),
        max_in_flight,
        // the bounds are the subject of these tests, one attempt each (VEZHA-116: the retry is
        // tested in `retry_tests`)
        retry: crate::notify::retry::RetryPolicy::NONE,
    }
}

async fn start_bounded(
    limits: DeliveryLimits,
    smtp: Option<SmtpConfig>,
    bot_token: Option<String>,
) -> Bounded {
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url())
        .await
        .expect("connect to the NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let task = tokio::spawn(run_with(
        limits,
        stats.clone(),
        crate::nats_stub::bus_of(&client),
        crate::mail_stub::mailer_of(smtp),
        bot_token,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    Bounded { nats, stats, task }
}

fn count(counter: &std::sync::atomic::AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

fn telegram_request(chat_id: i64) -> Vec<u8> {
    request(
        "Telegram",
        &format!(r#"{{"chat_id":{chat_id}}}"#),
        "Alert",
        "b",
    )
}

fn email_request(address: &str, subject: &str) -> Vec<u8> {
    request(
        "Email",
        &format!(r#"{{"email":"{address}"}}"#),
        subject,
        "b",
    )
}

#[test]
fn the_production_bounds_are_the_chosen_ones() {
    let limits = DeliveryLimits::PRODUCTION;
    assert_eq!(limits.http_connect, Duration::from_secs(5));
    assert_eq!(limits.http_total, Duration::from_secs(15));
    assert_eq!(limits.smtp_connect, Duration::from_secs(5));
    assert_eq!(limits.delivery, Duration::from_secs(20));
    assert_eq!(limits.max_in_flight, 8);
    assert!(
        limits.delivery > limits.http_total,
        "the outer guard must not pre-empt the HTTP bound, whose error names the cause"
    );
}

#[tokio::test]
async fn a_hung_telegram_request_fails_at_its_bound_and_the_mail_behind_it_goes_at_once() {
    let mail = SmtpStub::start().await;
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Hang);
    let bound = Duration::from_millis(1000);
    let worker = start_bounded(
        short_limits(1000, 3000, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    let started = Instant::now();
    worker.nats.inject(SUBJECT, &telegram_request(7));
    worker
        .nats
        .inject(SUBJECT, &email_request("behind@vezha.test", "second"));

    wait_until("the mail behind the hung call", || {
        !mail.messages().is_empty()
    })
    .await;
    let mail_after = started.elapsed();
    assert!(
        mail_after < bound,
        "the mail waited for the hung Telegram call: {mail_after:?}"
    );
    assert_eq!(
        count(&worker.stats.timed_out),
        0,
        "the Telegram bound had not fired yet when the mail was sent"
    );
    assert_eq!(mail.messages()[0].rcpt_to, ["behind@vezha.test"]);

    wait_until("the Telegram call to time out", || {
        count(&worker.stats.timed_out) == 1
    })
    .await;
    assert!(
        started.elapsed() >= bound,
        "the first delivery failed before its bound: {:?}",
        started.elapsed()
    );
    assert_eq!(count(&worker.stats.failed), 1);
    assert_eq!(count(&worker.stats.delivered), 1);
    assert_eq!(bot.calls_of("sendMessage").len(), 1, "no retry");
    wait_until("the cut request to be released", || bot.in_flight() == 0).await;
}

#[tokio::test]
async fn a_relay_that_accepts_and_never_answers_is_cut_at_the_outer_bound_and_the_next_delivery_goes()
 {
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::Hang);
    let bot = TelegramStub::start().await;
    let bound = Duration::from_millis(1000);
    let worker = start_bounded(
        short_limits(5000, 1000, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    let started = Instant::now();
    worker
        .nats
        .inject(SUBJECT, &email_request("hung@vezha.test", "first"));
    worker.nats.inject(SUBJECT, &telegram_request(8));

    wait_until("the Telegram call behind the hung relay", || {
        !bot.calls_of("sendMessage").is_empty()
    })
    .await;
    assert!(
        started.elapsed() < bound,
        "the Telegram message waited for the hung relay: {:?}",
        started.elapsed()
    );
    assert_eq!(count(&worker.stats.timed_out), 0);
    assert_eq!(
        mail.connections().len(),
        1,
        "premise: the relay was reached"
    );

    wait_until("the mail to time out", || {
        count(&worker.stats.timed_out) == 1
    })
    .await;
    assert!(
        started.elapsed() >= bound,
        "the mail failed before its bound: {:?}",
        started.elapsed()
    );
    assert!(mail.messages().is_empty());
    assert_eq!(count(&worker.stats.failed), 1);
    wait_until("the cut connection to close", || {
        mail.open_connections() == 0
    })
    .await;
    assert_eq!(mail.connections().len(), 1, "no retry");
}

#[tokio::test]
async fn telegram_deliveries_in_flight_never_exceed_the_limit() {
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Hang);
    let worker = start_bounded(short_limits(400, 2000, 3), None, Some(bot.token.clone())).await;
    for chat in 1..=7 {
        worker.nats.inject(SUBJECT, &telegram_request(chat));
    }
    wait_until("three calls", || bot.calls_of("sendMessage").len() == 3).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        bot.calls_of("sendMessage").len(),
        3,
        "a fourth delivery started while three were hung"
    );
    // every call hangs until its bound: three waves, 3 + 3 + 1
    wait_until("all seven to time out", || {
        count(&worker.stats.timed_out) == 7
    })
    .await;
    assert_eq!(bot.calls_of("sendMessage").len(), 7);
    assert_eq!(
        bot.peak_in_flight(),
        3,
        "more than 3 requests were in flight at once (or fewer than 3 ever were)"
    );
    assert_eq!(count(&worker.stats.delivered), 0);
}

#[tokio::test]
async fn smtp_connections_open_at_once_never_exceed_the_limit() {
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::Hang);
    let worker = start_bounded(short_limits(5000, 400, 2), Some(smtp_config(&mail)), None).await;
    for n in 0..5 {
        worker
            .nats
            .inject(SUBJECT, &email_request(&format!("hung{n}@vezha.test"), "s"));
    }
    wait_until("two connections", || mail.connections().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        mail.connections().len(),
        2,
        "a third delivery started while two were hung"
    );
    wait_until("all five to time out", || {
        count(&worker.stats.timed_out) == 5
    })
    .await;
    assert_eq!(mail.connections().len(), 5);
    assert_eq!(
        mail.peak_open_connections(),
        2,
        "more than 2 connections were open at once (or fewer than 2 ever were)"
    );
}

#[tokio::test]
async fn the_log_of_a_timed_out_delivery_has_the_chat_id_and_the_domain_never_the_token_or_the_local_part()
 {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::Hang);
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Hang);
    let worker = start_bounded(
        short_limits(300, 600, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    let chat_id = 9_000_000_000_000 + (Uuid::new_v4().as_u128() % 1_000_000_000) as i64;
    let domain = format!("timeoutlog-{}.example", Uuid::new_v4().simple());
    let local = format!("TimeoutOwner{}", Uuid::new_v4().simple());
    worker.nats.inject(SUBJECT, &telegram_request(chat_id));
    worker
        .nats
        .inject(SUBJECT, &email_request(&format!("{local}@{domain}"), "s"));
    wait_until("both deliveries to time out", || {
        count(&worker.stats.timed_out) == 2
    })
    .await;

    let text = logs.text();
    let telegram: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(&chat_id.to_string()))
        .collect();
    assert_eq!(telegram.len(), 1, "one failure, one line: {telegram:?}");
    assert!(telegram[0].contains("ERROR"), "{}", telegram[0]);
    assert!(telegram[0].contains("0x00060003"), "{}", telegram[0]);
    assert!(telegram[0].contains("timed_out=true"), "{}", telegram[0]);

    let mail_lines: Vec<&str> = text.lines().filter(|l| l.contains(&domain)).collect();
    assert_eq!(mail_lines.len(), 1, "one failure, one line: {mail_lines:?}");
    assert!(mail_lines[0].contains("ERROR"), "{}", mail_lines[0]);
    assert!(mail_lines[0].contains("0x00060002"), "{}", mail_lines[0]);
    assert!(mail_lines[0].contains("timed out"), "{}", mail_lines[0]);
    assert!(
        mail_lines[0].contains(&format!("recipient_domain={domain}")),
        "{}",
        mail_lines[0]
    );

    let secret = bot.token.split(':').nth(1).expect("a token has two parts");
    assert!(
        !text.contains(&bot.token) && !text.contains(secret),
        "the bot token reached the log: {text}"
    );
    assert!(
        !text.contains("/sendMessage"),
        "the request URL (which carries the token) reached the log: {text}"
    );
    assert!(
        !text.to_lowercase().contains(&local.to_lowercase()),
        "the local part of the address reached the log: {text}"
    );
}

#[tokio::test]
async fn a_refused_delivery_is_a_failure_and_not_a_timeout_and_is_never_retried() {
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::RefuseRecipient);
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Fixed(500, "boom".to_string()));
    let worker = start_bounded(
        short_limits(1000, 2000, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(SUBJECT, &telegram_request(9));
    worker
        .nats
        .inject(SUBJECT, &email_request("refused@vezha.test", "s"));
    wait_until("both failures", || count(&worker.stats.failed) == 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&worker.stats.timed_out), 0);
    assert_eq!(count(&worker.stats.delivered), 0);
    assert_eq!(bot.calls_of("sendMessage").len(), 1, "no retry");
    assert_eq!(mail.connections().len(), 1, "no retry");
}

#[tokio::test]
async fn deliveries_that_work_are_delivered_as_before_and_counted() {
    let mail = SmtpStub::start().await;
    let bot = TelegramStub::start().await;
    let worker = start_bounded(
        short_limits(1000, 2000, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(
        SUBJECT,
        &email_request("ops@vezha.test", "Alert: cpu.total"),
    );
    worker.nats.inject(
        SUBJECT,
        &request(
            "Telegram",
            r#"{"chat_id":424242}"#,
            "Resolved: cpu.total",
            "Incident ID: 9",
        ),
    );
    wait_until("both deliveries", || count(&worker.stats.delivered) == 2).await;
    assert_eq!(mail.messages().len(), 1);
    assert_eq!(mail.messages()[0].rcpt_to, ["ops@vezha.test"]);
    assert_eq!(
        mail.messages()[0].header("subject").as_deref(),
        Some("Alert: cpu.total")
    );
    let calls = bot.calls_of("sendMessage");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].json(),
        serde_json::json!({
            "chat_id": 424242,
            "text": format_telegram_html("Resolved: cpu.total", "Incident ID: 9"),
            "parse_mode": "HTML",
        })
    );
    assert_eq!(count(&worker.stats.failed), 0);
    assert_eq!(count(&worker.stats.timed_out), 0);
}

#[tokio::test]
async fn with_one_permit_the_deliveries_start_in_the_order_the_requests_came() {
    // ORDER (documented in the module comment): with more permits the deliveries run
    // concurrently and nothing is promised about the order they finish in; the permits are
    // handed out first in, first out, so with ONE they are the old serial worker, in order.
    let mail = SmtpStub::start().await;
    let worker = start_bounded(short_limits(1000, 2000, 1), Some(smtp_config(&mail)), None).await;
    for n in 0..4 {
        worker.nats.inject(
            SUBJECT,
            &email_request("order@vezha.test", &format!("s{n}")),
        );
    }
    wait_until("four mails", || mail.messages().len() == 4).await;
    let subjects: Vec<String> = mail
        .messages()
        .iter()
        .map(|m| m.header("subject").unwrap_or_default())
        .collect();
    assert_eq!(subjects, ["s0", "s1", "s2", "s3"]);
}

// ---- the link flow --------------------------------------------------------

async fn link_world() -> (TestDb, StoreClient, Uuid) {
    let db = TestDb::create().await.expect("create the database");
    // (S-RAW-12: a client that is also the port, over the real adapter)
    let client = StoreClient::connect(db.url(), "notify-link-tests").await;
    let user = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO app_users (id, email, password, name) VALUES ($1, 'link@vezha.test', 'x', 'Link')",
            &[&user],
        )
        .await
        .unwrap();
    (db, client, user)
}

/// A token as the mint route stores it: the SHA-256 of the text the user is handed.
async fn insert_token(client: &tokio_postgres::Client, user: Uuid, token: &str, minutes: i32) {
    insert_token_row(client, user, &link_token_hash(token), minutes).await;
}

/// A row of `telegram_link_tokens` with exactly this `token` column value.
async fn insert_token_row(client: &tokio_postgres::Client, user: Uuid, stored: &str, minutes: i32) {
    client
        .execute(
            "INSERT INTO telegram_link_tokens (id, user_id, token, expires_at)
             VALUES (gen_random_uuid(), $1, $2, NOW() + make_interval(mins => $3))",
            &[&user, &stored, &minutes],
        )
        .await
        .unwrap();
}

fn link_update(text: &str, chat_id: i64) -> serde_json::Value {
    serde_json::json!({"update_id": 1, "message": {"text": text, "chat": {"id": chat_id}}})
}

async fn channels(client: &tokio_postgres::Client) -> Vec<(String, String, bool)> {
    client
        .query(
            "SELECT type, config_json, verified FROM notification_channels ORDER BY created_at",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_link_command_with_a_valid_token_creates_a_verified_telegram_channel_once() {
    let (_db, client, user) = link_world().await;
    insert_token(&client, user, "tok-valid", 15).await;

    handle_telegram_update(&client, &link_update("/link tok-valid", 424242))
        .await
        .unwrap();
    assert_eq!(
        channels(&client).await,
        [(
            "Telegram".to_string(),
            r#"{"chat_id":424242}"#.to_string(),
            true
        )]
    );
    let owner: Uuid = client
        .query_one("SELECT user_id FROM notification_channels", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        owner, user,
        "the channel belongs to the user who made the token"
    );
    let used: i64 = client
        .query_one(
            "SELECT count(*) FROM telegram_link_tokens WHERE used_at IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(used, 1);

    // the token is single use
    handle_telegram_update(&client, &link_update("/link tok-valid", 999))
        .await
        .unwrap();
    assert_eq!(channels(&client).await.len(), 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_link_command_that_names_no_usable_token_does_nothing_and_is_not_an_error() {
    let (_db, client, user) = link_world().await;
    insert_token(&client, user, "tok-expired", -1).await;
    insert_token(&client, user, "tok-ok", 15).await;
    for text in [
        "/link tok-expired", // expired
        "/link unknown",     // no such token
        "/link ",            // empty token
        "/link    ",         // blanks only
        "hello",             // not a command
        "/linktok-ok",       // no space after the command
        "/LINK tok-ok",      // commands are case-sensitive
        "/start",            // another command
    ] {
        handle_telegram_update(&client, &link_update(text, 1))
            .await
            .unwrap_or_else(|e| panic!("{text}: {e}"));
    }
    assert!(channels(&client).await.is_empty());
    // the token is trimmed, and extra text after it makes it a different token
    handle_telegram_update(&client, &link_update("/link   tok-ok  ", 5))
        .await
        .unwrap();
    assert_eq!(channels(&client).await.len(), 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_update_without_a_message_text_or_chat_is_an_error() {
    let (_db, client, _user) = link_world().await;
    let error = |update: serde_json::Value| {
        let client = &client;
        async move {
            handle_telegram_update(client, &update)
                .await
                .unwrap_err()
                .to_string()
        }
    };
    assert_eq!(
        error(serde_json::json!({"update_id": 1})).await,
        "no message"
    );
    assert_eq!(
        error(serde_json::json!({"message": {"chat": {"id": 1}}})).await,
        "no text"
    );
    assert_eq!(
        error(serde_json::json!({"message": {"text": "/link x"}})).await,
        "no chat id"
    );
    assert_eq!(
        error(serde_json::json!({"message": {"text": "/link x", "chat": {"id": "1"}}})).await,
        "no chat id",
        "a string chat id is not an integer"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_poller_clears_the_webhook_then_long_polls_and_links_the_chat_it_hears_from() {
    let (db, client, user) = link_world().await;
    insert_token(&client, user, "tok-poll", 15).await;
    let bot = TelegramStub::start().await;
    bot.push_update(serde_json::json!({
        "update_id": 41,
        "message": {"text": "/link tok-poll", "chat": {"id": 777}}
    }));
    let pool: Arc<dyn PersonalChannels> = adapters(db.url(), 2).0;
    let task = tokio::spawn(telegram_poll(pool, Some(bot.token.clone())));

    // the second getUpdates is only sent after the first update was handled
    wait_until("the second long poll", || {
        bot.calls_of("getUpdates").len() >= 2
    })
    .await;
    let linked = channels(&client).await;
    task.abort();

    assert_eq!(
        linked,
        [(
            "Telegram".to_string(),
            r#"{"chat_id":777}"#.to_string(),
            true
        )]
    );
    let calls = bot.calls();
    let shapes: Vec<(String, String, String)> = calls
        .iter()
        .map(|c| {
            (
                c.method.clone(),
                c.path.replace(&bot.token, "<token>"),
                c.query.clone(),
            )
        })
        .collect();
    assert_eq!(
        shapes,
        [
            (
                "GET".to_string(),
                "/bot<token>/deleteWebhook".to_string(),
                String::new()
            ),
            (
                "GET".to_string(),
                "/bot<token>/getUpdates".to_string(),
                "timeout=30&offset=0".to_string()
            ),
            (
                "GET".to_string(),
                "/bot<token>/getUpdates".to_string(),
                "timeout=30&offset=42".to_string()
            ),
        ],
        "deleteWebhook once, then getUpdates; the offset moves to update_id + 1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_poller_returns_at_once_without_a_token_or_with_an_empty_one() {
    let (db, _client, _user) = link_world().await;
    for token in [None, Some(String::new())] {
        let pool: Arc<dyn PersonalChannels> = adapters(db.url(), 2).0;
        tokio::time::timeout(Duration::from_secs(5), telegram_poll(pool, token))
            .await
            .expect("returns without polling");
    }
}

// ---------------------------------------------------------------------------
// VEZHA-134 (QA): the poller's bounds and its token, the send-otp mail bound, every failure
// class in the log, and a flood. No database except the poller's own, which needs a `PgPool`.
// ---------------------------------------------------------------------------

#[test]
fn the_production_poll_bounds_leave_room_for_the_long_poll() {
    let limits = PollLimits::PRODUCTION;
    assert_eq!(limits.connect, Duration::from_secs(5));
    assert_eq!(limits.retry_pause, Duration::from_secs(5));
    assert!(
        limits.total > Duration::from_secs(TELEGRAM_LONG_POLL_SECS),
        "a getUpdates held for the whole long poll must not be cut by the client: {:?}",
        limits.total
    );
    assert!(
        limits.total <= Duration::from_secs(60),
        "a silent peer must be cut within a minute: {:?}",
        limits.total
    );
}

/// The text a poller log line gets for each kind of failure of a Telegram request: a refused
/// connection, a request cut by the client's timeout, a connection closed without a response.
/// reqwest prints the request URL (`/bot<token>/getUpdates`) in the error; the text of the log
/// must keep the cause and lose the URL and the token.
#[tokio::test]
async fn the_error_text_of_a_failed_poll_has_the_cause_and_never_the_url_or_the_token() {
    let dropping = TelegramStub::start().await;
    dropping.set_mode(TelegramMode::Drop);
    let hanging = TelegramStub::start().await;
    hanging.set_mode(TelegramMode::Hang);
    let unregistered = format!("123456:UNREGISTERED{}", Uuid::new_v4().simple());
    let http = reqwest::Client::builder()
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    // a TLS failure: the plain-HTTP stub addressed as https, so the handshake cannot succeed
    // (production always speaks TLS to api.telegram.org; a test cannot reach a real certificate)
    let plain = TelegramStub::start().await;
    for (class, token, tls) in [
        ("refused", unregistered, false),
        ("dropped", dropping.token.clone(), false),
        ("timed out", hanging.token.clone(), false),
        ("tls handshake", plain.token.clone(), true),
    ] {
        let base = telegram_api_base(&token);
        let base = if tls {
            base.replacen("http://", "https://", 1)
        } else {
            base
        };
        let url = format!("{base}/bot{token}/getUpdates?timeout=30&offset=0");
        let e = http.get(&url).send().await.expect_err(class);
        // premise: the raw error DOES carry the token, so the helper has something to remove
        assert!(
            e.to_string().contains(&token),
            "{class}: the raw reqwest error no longer names the URL, the test proves nothing: {e}"
        );
        let text = telegram_error_text(e, &token);
        let secret = token.split(':').nth(1).unwrap();
        assert!(
            !text.contains(&token) && !text.contains(secret) && !text.contains("/bot"),
            "{class}: {text}"
        );
        assert!(text.len() > 10, "{class}: the cause is kept: {text}");
    }
    assert_eq!(
        scrub_secret("a SECRET b SECRET", "SECRET"),
        "a <redacted> b <redacted>"
    );
    assert_eq!(scrub_secret("unchanged", ""), "unchanged");
}

/// VEZHA-134 (QA): the log of a failed send-otp mail. A relay that accepts the connection and
/// says nothing used to hang the HTTP request for ever (lettre's timeout bounds only the TCP
/// connect): it is cut at the outer bound, the caller gets the same 500 / `0x00FF000C` as for any
/// failed mail, the connection is closed, and the log names the domain, never the local part.
#[tokio::test]
async fn a_relay_that_goes_silent_during_send_otp_is_cut_at_the_dialogue_bound() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::Hang);
    let config = smtp_config(&mail);
    let domain = format!("otphang-{}.example", Uuid::new_v4().simple());
    let local = format!("OtpOwner{}", Uuid::new_v4().simple());
    let address = format!("{local}@{domain}");
    let bound = Duration::from_millis(400);
    let started = Instant::now();
    // through the facade of `send-otp` itself, with the bound a test gives that call
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        crate::TEST_SMTP_DIALOGUE_TIMEOUT.scope(
            bound,
            crate::send_verification_email(
                config.mailer().as_ref(),
                &address,
                "Vezha Email Verification",
                "code 123456",
            ),
        ),
    )
    .await
    .expect("the mail must return by itself: the dialogue is bounded");
    let elapsed = started.elapsed();
    let e = result.expect_err("a silent relay is a failed send");
    assert!(elapsed >= bound, "cut before its bound: {elapsed:?}");
    assert!(elapsed < bound * 5, "cut far after its bound: {elapsed:?}");
    assert_eq!(e.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(e.code, 0x00FF000C);
    // (before O4b `send_email` returned the failure's own text here, "timed out after .. ms"; the caller of `send-otp` only ever saw the
    // fixed text, and the facade now is the thing under test: the cause is in the LOG line asserted below)
    assert_eq!(e.message, crate::MAIL_FAILURE_TEXT);
    assert!(
        !e.message.to_lowercase().contains(&local.to_lowercase()),
        "{}",
        e.message
    );
    wait_until("the cut connection to close", || {
        mail.open_connections() == 0
    })
    .await;
    assert_eq!(mail.connections().len(), 1, "no retry");

    let text = logs.text();
    let ours: Vec<&str> = text.lines().filter(|l| l.contains(&domain)).collect();
    assert_eq!(ours.len(), 1, "one failure, one line: {ours:?}");
    assert!(
        ours[0].contains("ERROR") && ours[0].contains("timed out"),
        "{}",
        ours[0]
    );
    assert!(
        !text.to_lowercase().contains(&local.to_lowercase()),
        "the local part reached the log: {text}"
    );
}

#[tokio::test]
async fn a_verification_mail_through_a_working_relay_is_unchanged_by_the_dialogue_bound() {
    let mail = SmtpStub::start().await;
    let config = smtp_config(&mail);
    crate::TEST_SMTP_DIALOGUE_TIMEOUT
        .scope(
            Duration::from_millis(5000),
            crate::send_verification_email(
                config.mailer().as_ref(),
                "ok@vezha.test",
                "Vezha Email Verification",
                "code",
            ),
        )
        .await
        .expect("a working relay delivers");
    assert_eq!(mail.messages().len(), 1);
    assert_eq!(mail.messages()[0].rcpt_to, ["ok@vezha.test"]);
}

/// Every failure class of a Telegram delivery, through the worker: the log line names the chat
/// and the class, never the bot token (not the URL, not a response body that quotes it).
#[tokio::test]
async fn no_telegram_failure_class_puts_the_bot_token_in_the_log() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let dropping = TelegramStub::start().await;
    dropping.set_mode(TelegramMode::Drop);
    let hanging = TelegramStub::start().await;
    hanging.set_mode(TelegramMode::Hang);
    let quoting = TelegramStub::start().await;
    // a peer (or a proxy in front of it) that echoes the request URL in its error body
    quoting.set_mode(TelegramMode::Fixed(
        401,
        format!(
            r#"{{"ok":false,"description":"Unauthorized: bot{} rejected"}}"#,
            quoting.token
        ),
    ));
    let refused = format!("777777:REFUSED{}", Uuid::new_v4().simple());
    let tokens = vec![
        dropping.token.clone(),
        hanging.token.clone(),
        quoting.token.clone(),
        refused,
    ];
    for (n, token) in tokens.into_iter().enumerate() {
        let worker = start_bounded(short_limits(300, 600, 8), None, Some(token.clone())).await;
        let chat_id =
            8_100_000_000_000 + n as i64 * 1_000_000 + (Uuid::new_v4().as_u128() % 999_999) as i64;
        worker.nats.inject(SUBJECT, &telegram_request(chat_id));
        wait_until("the failure", || count(&worker.stats.failed) == 1).await;
        let text = logs.text();
        let ours: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(&chat_id.to_string()))
            .collect();
        assert_eq!(ours.len(), 1, "class {n}: one failure, one line: {ours:?}");
        let secret = token.split(':').nth(1).unwrap();
        assert!(
            !text.contains(&token) && !text.contains(secret),
            "class {n}: the bot token reached the log: {}",
            ours[0]
        );
        assert_eq!(count(&worker.stats.delivered), 0);
    }
}

/// Every failure class of a mail delivery, through the worker: the line names the recipient's
/// domain and never the local part, and a failed delivery is a failure (a refused or dropped
/// connection, a refused login, an unparsable address), a silent relay a timeout.
#[tokio::test]
async fn no_mail_failure_class_puts_the_local_part_in_the_log() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let classes: [(&str, Option<MailMode>); 7] = [
        ("drop", Some(MailMode::Drop)),
        ("refuse-login", Some(MailMode::RefuseLogin)),
        ("refuse-message", Some(MailMode::RefuseMessage)),
        ("refuse-recipient", Some(MailMode::RefuseRecipientQuoting)),
        ("hang", Some(MailMode::Hang)),
        ("connection-refused", None),
        ("unparsable", Some(MailMode::Accept)),
    ];
    for (name, mode) in classes {
        let mail = SmtpStub::start().await;
        let mut config = smtp_config(&mail);
        match mode {
            Some(mode) => mail.set_mode(mode),
            None => {
                // nothing listens on this loopback port once the listener is gone
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                config.port = listener.local_addr().unwrap().port();
                drop(listener);
            }
        }
        let worker = start_bounded(short_limits(300, 500, 8), Some(config), None).await;
        let domain = format!("class-{}.example", Uuid::new_v4().simple());
        let local = format!("Owner{}", Uuid::new_v4().simple());
        let address = if name == "unparsable" {
            // not a mailbox: the parser refuses it, and the text must not echo it
            format!("{local} @@ {domain}")
        } else {
            format!("{local}@{domain}")
        };
        worker.nats.inject(SUBJECT, &email_request(&address, "s"));
        wait_until("the failure", || count(&worker.stats.failed) == 1).await;
        assert!(mail.messages().is_empty(), "{name}: nothing was delivered");
        let text = logs.text();
        let ours: Vec<&str> = text.lines().filter(|l| l.contains(&domain)).collect();
        // `send_email` logs the failure and the worker logs it again: at least one line
        assert!(!ours.is_empty(), "{name}: the failure is logged");
        assert!(
            !text.to_lowercase().contains(&local.to_lowercase()),
            "{name}: the local part reached the log: {}",
            ours[0]
        );
        assert_eq!(
            count(&worker.stats.timed_out),
            u64::from(name == "hang"),
            "{name}"
        );
    }
}

/// A flood: the NATS client holds a bounded number of messages for a subscription (here 8; the
/// default is 65 536) and drops the rest, so what the worker has not read is not in its memory;
/// what it has read is bounded by the permits (one delivery in flight, the loop waits for the
/// permit and does not spawn). Black box: 300 requests, a relay that never answers.
#[tokio::test]
async fn a_flood_behind_a_hung_relay_is_held_in_a_bounded_buffer_not_in_spawned_tasks() {
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::Hang);
    let nats = NatsStub::start().await;
    let client = async_nats::ConnectOptions::new()
        .subscription_capacity(8)
        .connect(nats.url())
        .await
        .expect("connect to the NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let task = tokio::spawn(run_with(
        short_limits(5000, 300, 1),
        stats.clone(),
        crate::nats_stub::bus_of(&client),
        crate::mail_stub::mailer_of(Some(smtp_config(&mail))),
        None,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    for n in 0..300 {
        nats.inject(
            SUBJECT,
            &email_request("flood@vezha.test", &format!("s{n}")),
        );
    }
    tokio::time::sleep(Duration::from_millis(2000)).await;
    let handled = count(&stats.timed_out);
    let peak = mail.peak_open_connections();
    task.abort();
    assert_eq!(peak, 1, "one permit: one connection at a time");
    assert!(
        (1..=60).contains(&handled),
        "the client buffer (8) plus what raced in bounds what was ever read; handled {handled} of 300"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_poller_whose_peer_never_answers_is_cut_by_its_client_and_polls_again() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let (db, _client, _user) = link_world().await;
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Hang);
    let pool: Arc<dyn PersonalChannels> = adapters(db.url(), 2).0;
    let limits = PollLimits {
        connect: Duration::from_millis(300),
        total: Duration::from_millis(300),
        retry_pause: Duration::from_millis(50),
    };
    let task = tokio::spawn(telegram_poll_with(limits, pool, Some(bot.token.clone())));
    // without a client timeout the second getUpdates is never sent: the first is held for an hour
    wait_until("the third long poll", || {
        bot.calls_of("getUpdates").len() >= 3
    })
    .await;
    assert!(!task.is_finished(), "the poller keeps running");
    task.abort();

    let text = logs.text();
    let secret = bot.token.split(':').nth(1).unwrap();
    assert!(
        !text.contains(&bot.token) && !text.contains(secret),
        "the bot token reached the log: {text}"
    );
    let errors: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("Telegram polling error"))
        .collect();
    assert!(!errors.is_empty(), "the failed poll is logged");
    assert!(
        errors
            .iter()
            .all(|l| !l.contains("/bot") && !l.contains("getUpdates")),
        "the request URL reached the log: {errors:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_poller_that_cannot_connect_logs_without_the_token_and_keeps_polling() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let (db, _client, _user) = link_world().await;
    // no stub is registered for this token: the request goes to a closed loopback port
    let token = format!("555555:POLLREFUSED{}", Uuid::new_v4().simple());
    let pool: Arc<dyn PersonalChannels> = adapters(db.url(), 2).0;
    let limits = PollLimits {
        connect: Duration::from_millis(300),
        total: Duration::from_millis(300),
        retry_pause: Duration::from_millis(50),
    };
    let task = tokio::spawn(telegram_poll_with(limits, pool, Some(token.clone())));
    wait_until("two logged failures", || {
        logs.text().matches("Telegram polling error").count() >= 2
    })
    .await;
    assert!(!task.is_finished());
    task.abort();
    let text = logs.text();
    let secret = token.split(':').nth(1).unwrap();
    assert!(
        !text.contains(&token) && !text.contains(secret),
        "the bot token reached the log: {text}"
    );
}

/// Shutdown: when the NATS subscription ends (here the client is drained) the worker waits for
/// the deliveries in flight, but for one delivery bound at most, then returns; a delivery that
/// is still hung is cut and counted, never waited for beyond that.
#[tokio::test]
async fn when_the_subscription_ends_the_worker_waits_one_delivery_bound_at_most() {
    let mail = SmtpStub::start().await;
    mail.set_mode(MailMode::Hang);
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url())
        .await
        .expect("connect to the NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let bound = Duration::from_millis(800);
    let task = tokio::spawn(run_with(
        short_limits(5000, 800, 8),
        stats.clone(),
        crate::nats_stub::bus_of(&client),
        crate::mail_stub::mailer_of(Some(smtp_config(&mail))),
        None,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    nats.inject(SUBJECT, &email_request("hung@vezha.test", "s"));
    wait_until("the relay to be reached", || mail.connections().len() == 1).await;
    let started = Instant::now();
    client.drain().await.expect("drain the client");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the worker returns when its subscription has ended")
        .expect("the worker did not panic");
    let waited = started.elapsed();
    assert!(
        waited < bound * 2,
        "the worker waited longer than one delivery bound: {waited:?}"
    );
    assert_eq!(
        count(&stats.timed_out),
        1,
        "the hung delivery hit its own bound while the worker drained"
    );
    wait_until("the connection to close", || mail.open_connections() == 0).await;
}

/// A slow but working peer: its delivery is neither cut (it answers inside the bound) nor counted
/// as a timeout, and the mail behind it does not wait for it.
#[tokio::test]
async fn a_slow_but_working_telegram_peer_is_delivered_and_does_not_hold_the_mail_behind_it() {
    let mail = SmtpStub::start().await;
    let bot = TelegramStub::start().await;
    bot.set_mode(TelegramMode::Slow(Duration::from_millis(700)));
    let worker = start_bounded(
        short_limits(2000, 4000, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    let started = Instant::now();
    worker.nats.inject(SUBJECT, &telegram_request(31));
    worker
        .nats
        .inject(SUBJECT, &email_request("fast@vezha.test", "second"));
    wait_until("the mail", || !mail.messages().is_empty()).await;
    assert!(
        started.elapsed() < Duration::from_millis(700),
        "the mail waited for the slow Telegram call: {:?}",
        started.elapsed()
    );
    wait_until("both delivered", || count(&worker.stats.delivered) == 2).await;
    assert!(started.elapsed() >= Duration::from_millis(700));
    assert_eq!(count(&worker.stats.failed), 0);
    assert_eq!(count(&worker.stats.timed_out), 0);
}

/// A panic inside one delivery task is reaped by the worker (it keeps running, the permit is freed
/// by the unwind) and counted as a failed delivery, not only logged; a task that ended normally
/// adds nothing here (`deliver` counted its own outcome).
#[tokio::test]
async fn a_delivery_task_that_panics_is_counted_as_failed() {
    let stats = DeliveryStats::default();
    let mut tasks: JoinSet<()> = JoinSet::new();
    tasks.spawn(async {});
    tasks.spawn(async { panic!("planted panic in a delivery") });
    let mut seen = 0;
    while let Some(done) = tasks.join_next().await {
        count_task_end(&stats, done);
        seen += 1;
    }
    assert_eq!(seen, 2);
    assert_eq!(
        count(&stats.failed),
        1,
        "only the panicked task is a failure"
    );
    assert_eq!(count(&stats.delivered), 0);
    assert_eq!(count(&stats.timed_out), 0);
}

// ---------------------------------------------------------------------------
// Channels stored before the VEZHA-127 validation (QA)
// ---------------------------------------------------------------------------

/// Rows written before the channel validation (a type in another letter case, a config the
/// validation would refuse today) reach the worker as they always did: the ones no consumer can
/// read are dropped without a panic and without a delivery (the worker compares the type with
/// `Email` / `Telegram` letter for letter, so a lower-case legacy type is "unsupported"), one the
/// sender cannot mail is a counted failure, and the request behind them is delivered.
#[tokio::test]
async fn legacy_channel_rows_are_dropped_or_failed_without_a_panic_and_the_next_mail_goes() {
    let mail = SmtpStub::start().await;
    let bot = TelegramStub::start().await;
    let worker = start_bounded(
        short_limits(1000, 3000, 8),
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    for (channel_type, config) in [
        ("email", r#"{"email":"legacy@vezha.test"}"#),
        ("EMAIL", r#"{"email":"legacy@vezha.test"}"#),
        ("telegram", r#"{"chat_id":7}"#),
        ("TELEGRAM", r#"{"chat_id":7}"#),
        ("Webhook", "{}"),
        ("", ""),
        ("Telegram", "{}"),
        ("Telegram", r#"{"chat_id":"7"}"#),
        ("Telegram", r#"{"chat_id":1e3}"#),
        ("Telegram", r#"{"chat_id":0.5}"#),
        ("Telegram", "not json"),
        ("Telegram", ""),
        ("Email", r#"{"email":"#),
        ("Email", ""),
        ("Email", "[]"),
        ("Email", r#"{"email":5}"#),
        ("Email", r#"{"email":null}"#),
    ] {
        worker
            .nats
            .inject(SUBJECT, &request(channel_type, config, "legacy", "b"));
    }
    // an address the sender cannot parse is a delivery that fails (counted), not a panic
    worker.nats.inject(
        SUBJECT,
        &request("Email", r#"{"email":"not an address"}"#, "legacy", "b"),
    );
    worker
        .nats
        .inject(SUBJECT, &email_request("after@vezha.test", "after"));

    wait_until("the mail behind the legacy rows", || {
        !mail.messages().is_empty()
    })
    .await;
    wait_until("the unmailable address to be counted", || {
        count(&worker.stats.failed) == 1
    })
    .await;
    assert_eq!(
        mail.messages().len(),
        1,
        "only the valid request was mailed"
    );
    assert_eq!(mail.messages()[0].rcpt_to, ["after@vezha.test"]);
    assert!(
        bot.calls_of("sendMessage").is_empty(),
        "no legacy Telegram row reached the Bot API: {:?}",
        bot.calls()
    );
    assert_eq!(count(&worker.stats.failed), 1);
    assert_eq!(count(&worker.stats.timed_out), 0);
    assert!(
        !worker.task.is_finished(),
        "the worker is still running after the legacy rows"
    );
}

/// What the create route accepts is what the worker reads, both ways, for Telegram: a config is
/// accepted by `channel_config` exactly when `resolve_telegram_chat_id` yields a non-zero chat id
/// (a group id is negative, the i64 limits count, an exponent or a fraction is not an integer to
/// either side). For Email, an accepted raw config always yields the address `send_email` is
/// given, and the type the route stores is the spelling `prepare` dispatches on.
#[test]
fn what_the_create_route_accepts_is_what_the_worker_reads() {
    use crate::channel_config::validate_new_channel;
    for config in [
        r#"{"chat_id":-1001234567890}"#,
        r#"{"chat_id":1}"#,
        r#"{"chat_id":-1}"#,
        r#"{"chat_id":9223372036854775807}"#,
        r#"{"chat_id":-9223372036854775808}"#,
        r#"{"chat_id":0}"#,
        r#"{"chat_id":-0}"#,
        r#"{"chat_id":1e3}"#,
        r#"{"chat_id":5.0}"#,
        r#"{"chat_id":1.5}"#,
        r#"{"chat_id":9223372036854775808}"#,
        r#"{"chat_id":-9223372036854775809}"#,
        r#"{"chat_id":18446744073709551615}"#,
        r#"{"chat_id":"7"}"#,
        r#"{"chat_id":null}"#,
        r#"{"chat_id":[7]}"#,
        r#"{"chatId":7}"#,
        r#"{}"#,
        r#"[]"#,
        r#"[{"chat_id":7}]"#,
        r#"7"#,
        r#"not json"#,
        "",
    ] {
        let accepted = validate_new_channel("telegram", None, config).is_ok();
        let read = resolve_telegram_chat_id(config).is_some_and(|id| id != 0);
        assert_eq!(accepted, read, "{config:?}");
    }
    for config in [
        r#"{"email":"ops@vezha.test"}"#,
        r#"{ "email" : "Name <ops@vezha.test>", "x": 1 }"#,
        r#"{"email":"ops@vezha.test","email":"b@vezha.test"}"#,
    ] {
        let valid = validate_new_channel("EMAIL", None, config).expect(config);
        // the type the route stores is the one `prepare` dispatches on
        assert_eq!(valid.channel_type, "Email");
        let request = NotificationRequest {
            user_id: Uuid::new_v4(),
            channel_type: valid.channel_type.to_string(),
            config_json: valid.config_json.clone(),
            subject: "s".into(),
            body: "b".into(),
        };
        let smtp = SmtpConfig {
            host: "localhost".into(),
            port: 25,
            user: "u".into(),
            pass: "p".into(),
            from: "Vezha <alerts@vezha.test>".into(),
        };
        let delivery = prepare(&smtp.mailer(), None, request).expect("a delivery");
        let Delivery::Email { to, .. } = delivery else {
            panic!("an email delivery");
        };
        assert_eq!(Some(to.clone()), resolve_email(config), "{config}");
        assert!(crate::channel_config::is_mailable_address(&to), "{to}");
    }
}

/// QA of VEZHA-33 D1 (the VEZHA-131 token), finding 3, FIXED (it was a pinned defect: the bot read
/// the unused token, marked it used with no `used_at IS NULL` guard, then inserted the channel, so two
/// overlapping redemptions of one token created two channels). The redemption is one statement now.
/// Two redemptions of ONE token that overlap (two `/link` messages, or two notification processes
/// polling the same update) are certain to both be waiting on the token row (a third session holds
/// its lock) when it is released: exactly one channel results, and the loser is not an error.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_overlapping_redemptions_of_one_token_create_exactly_one_channel() {
    let (db, client, user) = link_world().await;
    insert_token(&client, user, "tok-race", 15).await;
    let second = StoreClient::connect(db.url(), "notify-link-race-second").await;
    let holder = connect_postgres(db.url(), "notify-link-race-holder")
        .await
        .unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .query(
            "SELECT id FROM telegram_link_tokens WHERE token = $1 FOR UPDATE",
            &[&link_token_hash("tok-race")],
        )
        .await
        .unwrap();
    let (first_update, second_update) = (
        link_update("/link tok-race", 1),
        link_update("/link tok-race", 2),
    );
    let (a, b, _) = tokio::join!(
        handle_telegram_update(&client, &first_update),
        handle_telegram_update(&second, &second_update),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            holder.batch_execute("COMMIT").await.unwrap();
        }
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(
        channels(&client).await.len(),
        1,
        "one token links exactly one chat, however the redemptions overlap"
    );
}

/// Twenty rounds of eight redemptions of one fresh token each, through eight connections and no
/// holder: never more than one channel per token, and the token is used.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_parallel_redemptions_of_one_token_link_one_chat_in_every_round() {
    let (db, client, user) = link_world().await;
    let mut connections = Vec::new();
    for n in 0..8 {
        connections
            .push(StoreClient::connect(db.url(), &format!("notify-link-parallel-{n}")).await);
    }
    for round in 0..20 {
        let token = format!("tok-parallel-{round}");
        insert_token(&client, user, &token, 15).await;
        let updates: Vec<_> = (0..8)
            .map(|n| link_update(&format!("/link {token}"), 1000 * round + n))
            .collect();
        let results = futures_util::future::join_all(
            connections
                .iter()
                .zip(&updates)
                .map(|(connection, update)| handle_telegram_update(connection, update)),
        )
        .await;
        for result in results {
            result.unwrap();
        }
        assert_eq!(
            channels(&client).await.len(),
            (round + 1) as usize,
            "round {round}: exactly one more channel"
        );
    }
}

/// The redemption is all-or-nothing: when the channel cannot be inserted the token stays unused (a
/// planted trigger refuses the insert), and the retry after the trigger is gone links the chat.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_redemption_whose_channel_cannot_be_inserted_leaves_the_token_unused() {
    let (_db, client, user) = link_world().await;
    insert_token(&client, user, "tok-atomic", 15).await;
    client
        .batch_execute(
            "CREATE FUNCTION qa_refuse_channel() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
             CREATE TRIGGER qa_refuse_channel BEFORE INSERT ON notification_channels \
             FOR EACH ROW EXECUTE FUNCTION qa_refuse_channel()",
        )
        .await
        .unwrap();
    handle_telegram_update(&client, &link_update("/link tok-atomic", 7))
        .await
        .unwrap_err();
    let unused: i64 = client
        .query_one(
            "SELECT count(*) FROM telegram_link_tokens WHERE used_at IS NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        unused, 1,
        "a failed channel insert does not consume the token"
    );
    assert!(channels(&client).await.is_empty());

    client
        .batch_execute("DROP TRIGGER qa_refuse_channel ON notification_channels")
        .await
        .unwrap();
    handle_telegram_update(&client, &link_update("/link tok-atomic", 7))
        .await
        .unwrap();
    assert_eq!(channels(&client).await.len(), 1);
}

/// The stored value is a hash and cannot be redeemed by sending it; a row of the previous release
/// (the token itself, 32 characters) is still redeemed once; neither spelling works twice.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_stored_hash_is_not_a_token_and_a_previous_release_row_is_redeemed_once() {
    let (_db, client, user) = link_world().await;
    insert_token(&client, user, "tok-hashed", 15).await;
    let stored: String = client
        .query_one("SELECT token FROM telegram_link_tokens", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, link_token_hash("tok-hashed"));
    assert_eq!(stored.len(), 64);
    handle_telegram_update(&client, &link_update(&format!("/link {stored}"), 1))
        .await
        .unwrap();
    assert!(
        channels(&client).await.is_empty(),
        "what a read of the table shows is not redeemable"
    );

    let legacy = "0123456789abcdef0123456789abcdef";
    insert_token_row(&client, user, legacy, 15).await;
    handle_telegram_update(&client, &link_update(&format!("/link {legacy}"), 2))
        .await
        .unwrap();
    handle_telegram_update(&client, &link_update(&format!("/link {legacy}"), 3))
        .await
        .unwrap();
    assert_eq!(
        channels(&client).await,
        [("Telegram".to_string(), r#"{"chat_id":2}"#.to_string(), true)]
    );
}
