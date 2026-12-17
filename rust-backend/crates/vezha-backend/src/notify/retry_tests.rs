//! VEZHA-116: bounded retry of a transient delivery failure, no retry of a permanent one, the dead
//! letter of a delivery that ended failed, and the host of the incident link.
//!
//! No test sleeps: the worker waits through an injected [`Sleeper`] that records the wait (and may
//! flip a stub's mode, which is how "the relay is down for the first attempt" is staged) and
//! returns at once. The stubs are the ones of VEZHA-47 (`mail_stub`, `telegram_stub`). The tests of
//! the dead letter need a database (`--ignored`); the rest do not.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uuid::Uuid;

use super::incident_link::{self, DEFAULT_INCIDENT_LINK_BASE, incident_url_on};
use super::retry::{self, DeadLetter, FailureClass, RetryPolicy, Sleeper};
use super::{DeliveryLimits, DeliveryStats, run_with_deps};
use crate::alert_pipeline::wait_until;
use crate::mail_stub::SmtpConfig;
use crate::mail_stub::{MailMode, SmtpStub};
use crate::nats_stub::NatsStub;
use crate::pg_test_harness::TestDb;
use crate::telegram_stub::{TelegramMode, TelegramStub};
use vezha_application::PersonalChannels;

const SUBJECT: &str = "vezha.notification.request";

fn smtp_config(stub: &SmtpStub) -> SmtpConfig {
    SmtpConfig {
        host: stub.host().to_string(),
        port: stub.port(),
        user: "worker-user".to_string(),
        pass: "worker-pass".to_string(),
        from: "Vezha <alerts@vezha.test>".to_string(),
    }
}

fn limits(retry: RetryPolicy, max_in_flight: usize, bound_ms: u64) -> DeliveryLimits {
    DeliveryLimits {
        http_connect: Duration::from_millis(bound_ms),
        http_total: Duration::from_millis(bound_ms),
        smtp_connect: Duration::from_millis(bound_ms),
        delivery: Duration::from_millis(bound_ms * 2),
        max_in_flight,
        retry,
    }
}

/// A sleeper that records every wait and calls `on_sleep(n)` (n counts from 1) before returning
/// at once.
fn recording_sleeper(
    on_sleep: impl Fn(usize) + Send + Sync + 'static,
) -> (Sleeper, Arc<Mutex<Vec<Duration>>>) {
    let waits = Arc::new(Mutex::new(Vec::new()));
    let log = waits.clone();
    let sleeper = Sleeper::new(move |wait| {
        let n = {
            let mut waits = log.lock().unwrap();
            waits.push(wait);
            waits.len()
        };
        on_sleep(n);
        Box::pin(tokio::task::yield_now())
    });
    (sleeper, waits)
}

fn waits_of(waits: &Arc<Mutex<Vec<Duration>>>) -> Vec<Duration> {
    waits.lock().unwrap().clone()
}

struct Run {
    nats: NatsStub,
    stats: Arc<DeliveryStats>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start(
    limits: DeliveryLimits,
    sleeper: Sleeper,
    dead_letters: Option<Arc<dyn PersonalChannels>>,
    smtp: Option<SmtpConfig>,
    bot_token: Option<String>,
) -> Run {
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url())
        .await
        .expect("connect to the NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let task = tokio::spawn(run_with_deps(
        limits,
        stats.clone(),
        sleeper,
        dead_letters,
        crate::nats_stub::bus_of(&client),
        crate::mail_stub::mailer_of(smtp),
        bot_token,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == SUBJECT)
    })
    .await;
    Run { nats, stats, task }
}

fn count(counter: &std::sync::atomic::AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

/// The body the evaluator writes (the `Incident ID:` line is what the dead letter reads).
fn alert_body(incident: Uuid) -> String {
    format!("Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: {incident}")
}

fn request(
    user: Uuid,
    channel_type: &str,
    config_json: &str,
    subject: &str,
    body: &str,
) -> Vec<u8> {
    serde_json::json!({
        "user_id": user,
        "channel_type": channel_type,
        "config_json": config_json,
        "subject": subject,
        "body": body,
    })
    .to_string()
    .into_bytes()
}

fn telegram(chat_id: i64) -> Vec<u8> {
    request(
        Uuid::new_v4(),
        "Telegram",
        &format!(r#"{{"chat_id":{chat_id}}}"#),
        "Alert: cpu.total Critical threshold",
        &alert_body(Uuid::new_v4()),
    )
}

fn email(address: &str) -> Vec<u8> {
    request(
        Uuid::new_v4(),
        "Email",
        &format!(r#"{{"email":"{address}"}}"#),
        "Alert: cpu.total Critical threshold",
        &alert_body(Uuid::new_v4()),
    )
}

const SERVER_ERROR: &str = "boom-upstream";

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

#[test]
fn the_production_retry_policy_is_three_attempts_waiting_one_then_four_seconds() {
    let policy = RetryPolicy::PRODUCTION;
    assert_eq!(policy.max_attempts, 3);
    assert_eq!(policy.backoff_base, Duration::from_secs(1));
    assert_eq!(policy.retry_after_cap, Duration::from_secs(30));
    assert_eq!(policy.max_retrying, 32);
    assert_eq!(retry::DEAD_LETTER_MAX_ROWS, 1000);
    // the series: 1 s, 4 s (the third step would be 16 s)
    assert_eq!(policy.wait_after(1, None), Duration::from_secs(1));
    assert_eq!(policy.wait_after(2, None), Duration::from_secs(4));
    assert_eq!(policy.wait_after(3, None), Duration::from_secs(16));
    // a 429 waits the longer of the series and what it asked, never more than the cap
    assert_eq!(
        policy.wait_after(1, Some(Duration::from_secs(7))),
        Duration::from_secs(7)
    );
    assert_eq!(
        policy.wait_after(2, Some(Duration::from_secs(2))),
        Duration::from_secs(4)
    );
    assert_eq!(
        policy.wait_after(1, Some(Duration::from_secs(3600))),
        Duration::from_secs(30)
    );
    // what the worker really runs with in production is that policy
    assert_eq!(DeliveryLimits::PRODUCTION.retry.max_attempts, 3);
    assert_eq!(
        DeliveryLimits::PRODUCTION.retry.backoff_base,
        Duration::from_secs(1)
    );
    // and one attempt is the old behaviour
    assert_eq!(RetryPolicy::NONE.max_attempts, 1);
}

#[test]
fn network_timeout_5xx_429_and_4xx_smtp_are_transient_and_the_rest_is_permanent() {
    for status in [500u16, 502, 503, 504, 429] {
        assert!(
            FailureClass::from_telegram_status(status).is_transient(),
            "{status}"
        );
    }
    for status in [400u16, 401, 403, 404, 409, 302] {
        assert!(
            !FailureClass::from_telegram_status(status).is_transient(),
            "{status}"
        );
    }
    assert_eq!(
        FailureClass::from_telegram_status(429),
        FailureClass::RateLimited
    );
    for class in ["smtp_transient", "timeout", "network", "something new"] {
        assert!(FailureClass::from_mail(class).is_transient(), "{class}");
    }
    for class in ["smtp_permanent", "smtp_setup", "invalid_request"] {
        assert!(!FailureClass::from_mail(class).is_transient(), "{class}");
    }
    // the words of the `error_class` column
    let words: Vec<&str> = [
        FailureClass::Timeout,
        FailureClass::Network,
        FailureClass::ServerError,
        FailureClass::RateLimited,
        FailureClass::SmtpTransient,
        FailureClass::ClientError,
        FailureClass::SmtpPermanent,
        FailureClass::SmtpSetup,
        FailureClass::InvalidRequest,
    ]
    .iter()
    .map(|c| c.as_str())
    .collect();
    assert_eq!(
        words,
        [
            "timeout",
            "network",
            "server_error",
            "rate_limited",
            "smtp_transient",
            "client_error",
            "smtp_permanent",
            "smtp_setup",
            "invalid_request"
        ]
    );
}

#[test]
fn a_retry_after_is_read_from_the_body_then_the_header_and_ignored_when_not_a_whole_number() {
    let body = r#"{"ok":false,"error_code":429,"parameters":{"retry_after":3}}"#;
    assert_eq!(
        retry::retry_after_of(body, None),
        Some(Duration::from_secs(3))
    );
    // the body wins over the header
    assert_eq!(
        retry::retry_after_of(body, Some("9")),
        Some(Duration::from_secs(3))
    );
    assert_eq!(
        retry::retry_after_of("not json", Some(" 5 ")),
        Some(Duration::from_secs(5))
    );
    assert_eq!(retry::retry_after_of("not json", Some("Wed, 21 Oct")), None);
    assert_eq!(retry::retry_after_of("{}", Some("-1")), None);
    assert_eq!(retry::retry_after_of("{}", None), None);
}

#[test]
fn the_incident_and_the_kind_of_a_dead_letter_come_from_the_request() {
    let id = Uuid::new_v4();
    assert_eq!(retry::incident_id_of(&alert_body(id)), Some(id));
    assert_eq!(
        retry::incident_id_of(&format!(
            "Server x: y returned to normal range\nIncident ID: {id}\n\nView incident: u"
        )),
        Some(id)
    );
    assert_eq!(retry::incident_id_of("Incident ID: not-a-uuid"), None);
    assert_eq!(retry::incident_id_of("no such line"), None);
    assert_eq!(
        retry::kind_of("Alert: cpu.total Warning threshold"),
        "alert"
    );
    assert_eq!(retry::kind_of("Alert Group: web"), "group_alert");
    assert_eq!(retry::kind_of("Resolved: cpu.total"), "resolved");
    assert_eq!(retry::kind_of("hello"), "other");
}

// ---------------------------------------------------------------------------
// The worker
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_telegram_500_then_success_is_delivered_exactly_once_after_a_one_second_wait() {
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Fixed(500, SERVER_ERROR.to_string()));
    let flip = bot.clone();
    let (sleeper, waits) = recording_sleeper(move |_| flip.set_mode(TelegramMode::Ok));
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        None,
        None,
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(SUBJECT, &telegram(7));
    wait_until("the delivery", || count(&worker.stats.delivered) == 1).await;
    // nothing more happens: the success ended the delivery
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        bot.calls_of("sendMessage").len(),
        2,
        "one failed attempt, one that worked"
    );
    assert_eq!(waits_of(&waits), [Duration::from_secs(1)]);
    assert_eq!(count(&worker.stats.delivered), 1);
    assert_eq!(count(&worker.stats.retried), 1);
    assert_eq!(count(&worker.stats.failed), 0);
    assert_eq!(count(&worker.stats.dead_lettered), 0);
}

#[tokio::test]
async fn a_mail_whose_connection_drops_is_retried_and_mailed_exactly_once() {
    let mail = Arc::new(SmtpStub::start().await);
    mail.set_mode(MailMode::Drop);
    let flip = mail.clone();
    let (sleeper, waits) = recording_sleeper(move |_| flip.set_mode(MailMode::Accept));
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        None,
        Some(smtp_config(&mail)),
        None,
    )
    .await;
    worker.nats.inject(SUBJECT, &email("ops@vezha.test"));
    wait_until("the delivery", || count(&worker.stats.delivered) == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mail.messages().len(), 1, "exactly one mail");
    assert_eq!(mail.messages()[0].rcpt_to, ["ops@vezha.test"]);
    assert_eq!(
        mail.connections().len(),
        2,
        "the dropped attempt and the one that worked"
    );
    assert_eq!(waits_of(&waits), [Duration::from_secs(1)]);
    assert_eq!(count(&worker.stats.failed), 0);
}

#[tokio::test]
async fn a_delivery_that_keeps_failing_is_attempted_three_times_waits_one_and_four_seconds_and_fails_once()
 {
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Fixed(503, SERVER_ERROR.to_string()));
    let (sleeper, waits) = recording_sleeper(|_| {});
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        None,
        None,
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(SUBJECT, &telegram(7));
    wait_until("the failure", || count(&worker.stats.failed) == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        bot.calls_of("sendMessage").len(),
        3,
        "three attempts, no more"
    );
    assert_eq!(
        waits_of(&waits),
        [Duration::from_secs(1), Duration::from_secs(4)]
    );
    assert_eq!(count(&worker.stats.failed), 1, "one delivery, one failure");
    assert_eq!(count(&worker.stats.retried), 2);
    assert_eq!(count(&worker.stats.delivered), 0);
}

#[tokio::test]
async fn a_permanent_failure_is_not_retried_for_telegram_or_for_mail() {
    let bot = Arc::new(TelegramStub::start().await);
    let mail = Arc::new(SmtpStub::start().await);
    let (sleeper, waits) = recording_sleeper(|_| {});
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        None,
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    // Telegram: a chat that does not exist, a blocked bot, a bad token: 4xx other than 429
    for (n, status) in [400u16, 401, 403, 404].into_iter().enumerate() {
        bot.set_mode(TelegramMode::Fixed(status, r#"{"ok":false}"#.to_string()));
        let before = bot.calls_of("sendMessage").len();
        worker.nats.inject(SUBJECT, &telegram(7));
        let failed = n as u64 + 1;
        wait_until("the failure", || count(&worker.stats.failed) == failed).await;
        assert_eq!(
            bot.calls_of("sendMessage").len(),
            before + 1,
            "{status}: one attempt"
        );
    }
    // mail: an unknown mailbox (550), a refused login (535), a refused message (554)
    for (n, mode) in [
        MailMode::RefuseRecipient,
        MailMode::RefuseLogin,
        MailMode::RefuseMessage,
    ]
    .into_iter()
    .enumerate()
    {
        mail.set_mode(mode);
        let before = mail.connections().len();
        worker.nats.inject(SUBJECT, &email("gone@vezha.test"));
        let failed = 4 + n as u64 + 1;
        wait_until("the failure", || count(&worker.stats.failed) == failed).await;
        assert_eq!(mail.connections().len(), before + 1, "one attempt");
    }
    assert!(waits_of(&waits).is_empty(), "no wait, so no retry");
    assert_eq!(count(&worker.stats.retried), 0);
    assert!(mail.messages().is_empty());
}

#[tokio::test]
async fn a_telegram_429_waits_what_it_asks_inside_the_cap() {
    let bot = Arc::new(TelegramStub::start().await);
    let (sleeper, waits) = {
        let flip = bot.clone();
        recording_sleeper(move |_| flip.set_mode(TelegramMode::Ok))
    };
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        None,
        None,
        Some(bot.token.clone()),
    )
    .await;
    for (n, (asked, waited)) in [(Some(7u64), 7u64), (Some(3600), 30), (None, 1)]
        .into_iter()
        .enumerate()
    {
        let body = match asked {
            Some(s) => {
                format!(r#"{{"ok":false,"error_code":429,"parameters":{{"retry_after":{s}}}}}"#)
            }
            None => r#"{"ok":false,"error_code":429}"#.to_string(),
        };
        bot.set_mode(TelegramMode::Fixed(429, body));
        worker.nats.inject(SUBJECT, &telegram(7));
        let delivered = n as u64 + 1;
        wait_until("the delivery", || {
            count(&worker.stats.delivered) == delivered
        })
        .await;
        assert_eq!(
            waits_of(&waits).last().copied(),
            Some(Duration::from_secs(waited)),
            "asked {asked:?}"
        );
    }
    assert_eq!(count(&worker.stats.failed), 0);
}

#[tokio::test]
async fn a_timeout_is_transient_and_every_attempt_that_hits_the_bound_is_counted() {
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Hang);
    let (sleeper, waits) = recording_sleeper(|_| {});
    // the bound is the only real time here: 3 attempts of 150 ms
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 150),
        sleeper,
        None,
        None,
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(SUBJECT, &telegram(7));
    wait_until("the failure", || count(&worker.stats.failed) == 1).await;
    assert_eq!(bot.calls_of("sendMessage").len(), 3);
    assert_eq!(count(&worker.stats.timed_out), 3);
    assert_eq!(waits_of(&waits).len(), 2);
}

/// A sleeper whose waits end only when the test says so (`open`), for the tests of the slots.
fn gated_sleeper() -> (Sleeper, Arc<tokio::sync::Semaphore>, Arc<Mutex<usize>>) {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(Mutex::new(0usize));
    let (g, e) = (gate.clone(), entered.clone());
    let sleeper = Sleeper::new(move |_| {
        *e.lock().unwrap() += 1;
        let g = g.clone();
        Box::pin(async move {
            let _ = g.acquire().await.map(|p| p.forget());
        })
    });
    (sleeper, gate, entered)
}

#[tokio::test]
async fn a_delivery_that_waits_for_a_retry_does_not_hold_its_slot() {
    // ONE slot in all: the Telegram message fails and waits, and the mail behind it still goes
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Fixed(500, SERVER_ERROR.to_string()));
    let mail = Arc::new(SmtpStub::start().await);
    let (sleeper, gate, entered) = gated_sleeper();
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 1, 1000),
        sleeper,
        None,
        Some(smtp_config(&mail)),
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(SUBJECT, &telegram(7));
    wait_until("the first wait", || *entered.lock().unwrap() == 1).await;
    worker.nats.inject(SUBJECT, &email("behind@vezha.test"));
    wait_until("the mail behind the waiting delivery", || {
        count(&worker.stats.delivered) == 1
    })
    .await;
    assert_eq!(mail.messages().len(), 1);
    assert_eq!(
        bot.calls_of("sendMessage").len(),
        1,
        "the Telegram message is still waiting"
    );
    // the wait ends, the retry goes (and works)
    bot.set_mode(TelegramMode::Ok);
    gate.add_permits(10);
    wait_until("the retried delivery", || {
        count(&worker.stats.delivered) == 2
    })
    .await;
    assert_eq!(bot.calls_of("sendMessage").len(), 2);
    assert_eq!(count(&worker.stats.failed), 0);
}

#[tokio::test]
async fn deliveries_waiting_for_a_retry_are_bounded_and_the_one_over_the_bound_fails_at_once() {
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Fixed(500, SERVER_ERROR.to_string()));
    let (sleeper, gate, entered) = gated_sleeper();
    let policy = RetryPolicy {
        max_retrying: 1,
        ..RetryPolicy::PRODUCTION
    };
    let worker = start(
        limits(policy, 8, 1000),
        sleeper,
        None,
        None,
        Some(bot.token.clone()),
    )
    .await;
    worker.nats.inject(SUBJECT, &telegram(7));
    wait_until("the first delivery to wait", || {
        *entered.lock().unwrap() == 1
    })
    .await;
    worker.nats.inject(SUBJECT, &telegram(8));
    // the second has no place to wait in: it is over after its first attempt
    wait_until("the second delivery to fail", || {
        count(&worker.stats.failed) == 1
    })
    .await;
    assert_eq!(
        bot.calls_of("sendMessage").len(),
        2,
        "one attempt each so far"
    );
    assert_eq!(*entered.lock().unwrap(), 1, "only one delivery waits");
    gate.add_permits(10);
}

#[test]
fn a_retry_is_not_a_new_send_for_the_caps_and_the_mail_guards() {
    // the guards of VEZHA-103/201/235 are called by the `send-otp` route before it mails; the
    // worker's code (the attempts and the retries) never names them
    let code = |source: &str| -> String {
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let worker = include_str!("../notify.rs").replace("\r\n", "\n");
    let worker = &worker[..worker
        .find("#[cfg(test)]\nmod tests;")
        .expect("the test module marker")];
    let retry = include_str!("retry.rs").replace("\r\n", "\n");
    for (name, source) in [("notify.rs", worker), ("retry.rs", retry.as_str())] {
        let source = code(source);
        for forbidden in [
            "verification_mail",
            "VerificationMail",
            "email_verification_sends",
            "send_verification_email",
        ] {
            assert!(!source.contains(forbidden), "{name} names {forbidden}");
        }
    }
}

// ---------------------------------------------------------------------------
// The host of the incident link
// ---------------------------------------------------------------------------

#[test]
fn the_default_host_of_the_incident_link_is_byte_for_byte_the_one_the_messages_always_had() {
    assert_eq!(DEFAULT_INCIDENT_LINK_BASE, "https://app.vezha.io");
    let (cluster, incident) = (Uuid::new_v4(), Uuid::new_v4());
    // what the evaluator wrote before VEZHA-116
    let before = format!("https://app.vezha.io/clusters/{cluster}/incidents/{incident}");
    assert_eq!(incident_link::incident_url(cluster, incident), before);
    for lookup in [None, Some(""), Some("   ")] {
        let base = incident_link::base_from_lookup(&|_| lookup.map(str::to_string)).unwrap();
        assert_eq!(base, "https://app.vezha.io", "{lookup:?}");
        assert_eq!(incident_url_on(&base, cluster, incident), before);
    }
}

#[test]
fn a_configured_host_is_used_with_one_slash_whatever_the_spelling() {
    let (cluster, incident) = (Uuid::new_v4(), Uuid::new_v4());
    for (value, base) in [
        ("https://alerts.example.org", "https://alerts.example.org"),
        ("https://alerts.example.org/", "https://alerts.example.org"),
        (
            "  https://alerts.example.org/  ",
            "https://alerts.example.org",
        ),
        ("http://vezha.internal:8080", "http://vezha.internal:8080"),
        ("HTTPS://Alerts.Example.ORG", "https://alerts.example.org"),
    ] {
        let read = incident_link::base_from_lookup(&|key| {
            (key == "INCIDENT_LINK_BASE_URL").then(|| value.to_string())
        })
        .unwrap_or_else(|why| panic!("{value:?}: {why}"));
        assert_eq!(read, base, "{value:?}");
        let url = incident_url_on(&read, cluster, incident);
        assert_eq!(
            url,
            format!("{base}/clusters/{cluster}/incidents/{incident}")
        );
        assert!(!url["https://".len()..].contains("//"), "{url}");
    }
    // a base that carries a slash itself never doubles it
    assert_eq!(
        incident_url_on("https://a.example/", cluster, incident),
        format!("https://a.example/clusters/{cluster}/incidents/{incident}")
    );
}

#[test]
fn a_value_that_is_not_an_http_base_url_stops_the_start_naming_the_variable() {
    for bad in [
        "app.vezha.io",
        "ftp://app.vezha.io",
        "https://",
        "https://app.vezha.io/some/path",
        "https://app.vezha.io?x=1",
        "https://user:secret@app.vezha.io",
        "https://app vezha.io",
        "javascript:alert(1)",
    ] {
        let error = incident_link::base_from_lookup(&|key| {
            (key == "INCIDENT_LINK_BASE_URL").then(|| bad.to_string())
        })
        .expect_err(bad);
        assert!(error.contains("INCIDENT_LINK_BASE_URL"), "{bad}: {error}");
        assert!(
            !error.contains("secret"),
            "the user info is not echoed: {error}"
        );
    }
}

#[tokio::test]
async fn the_configured_host_reaches_the_link_the_evaluator_writes() {
    let (cluster, incident) = (Uuid::new_v4(), Uuid::new_v4());
    let default = incident_link::incident_url(cluster, incident);
    assert!(default.starts_with("https://app.vezha.io/clusters/"));
    let configured = incident_link::TEST_BASE
        .scope("https://alerts.example.org".to_string(), async {
            incident_link::incident_url(cluster, incident)
        })
        .await;
    assert_eq!(
        configured,
        format!("https://alerts.example.org/clusters/{cluster}/incidents/{incident}")
    );
}

#[test]
fn the_evaluator_builds_no_link_of_its_own() {
    // the host is written in one place; the evaluator only calls it
    let source = include_str!("../alert_eval.rs").replace("\r\n", "\n");
    let source = &source[..source.find("#[cfg(test)]").unwrap_or(source.len())];
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("vezha.io"),
        "a host is written in the evaluator again"
    );
    // (VEZHA-208 E-INC: the link is built by ONE function of the evaluator, `notice_body`, which every message of the
    // evaluator takes its tail from: the alert, the group alert, the resolved notice, their repeats and the offline agent's)
    assert_eq!(
        code.matches("incident_link::incident_url(").count(),
        1,
        "one call of the link builder"
    );
    assert!(
        code.matches("notice_body(").count() >= 7,
        "the messages (alert, group alert, resolved notice, two repeats, the two of the offline agent) take the link from the one place"
    );
}

// ---------------------------------------------------------------------------
// The dead letter (database)
// ---------------------------------------------------------------------------

struct World {
    _db: TestDb,
    pool: Arc<dyn PersonalChannels>,
    client: tokio_postgres::Client,
    user: Uuid,
}

async fn world() -> World {
    let db = TestDb::create().await.expect("create the database");
    // (S-RAW-12: the dead letters go through the port over the real adapter)
    let pool: Arc<dyn PersonalChannels> = crate::sraw12_test_store_tests::adapters(db.url(), 2).0;
    let client = crate::connect_postgres(db.url(), "notify-retry-tests-reader")
        .await
        .expect("reader");
    let user = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO app_users (id, email, password, name) VALUES ($1, 'dead@vezha.test', 'x', 'Dead')",
            &[&user],
        )
        .await
        .unwrap();
    World {
        _db: db,
        pool,
        client,
        user,
    }
}

impl World {
    async fn channel(&self, kind: &str, config_json: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.client
            .execute(
                "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES ($1, $2, $3, $4, true)",
                &[&id, &self.user, &kind, &config_json],
            )
            .await
            .unwrap();
        id
    }

    /// Every dead letter as one text line per row (all the columns), oldest first.
    async fn letters(&self) -> Vec<String> {
        self.client
            .query(
                "SELECT coalesce(channel_id::text, '') || '|' || coalesce(incident_id::text, '') || '|' || \
                 kind || '|' || channel_type || '|' || attempts::text || '|' || error_class || '|' || \
                 (created_at IS NOT NULL)::text FROM notification_dead_letters ORDER BY id",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    /// The rows exactly as the database prints them: for the check that no secret is in them.
    async fn dump(&self) -> String {
        self.client
            .query(
                "SELECT t::text FROM notification_dead_letters t ORDER BY id",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_exhausted_delivery_writes_exactly_one_dead_letter_without_a_secret() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let w = world().await;
    let chat_id: i64 = 770_011_223;
    let channel = w
        .channel("Telegram", &format!(r#"{{"chat_id":{chat_id}}}"#))
        .await;
    let bot = Arc::new(TelegramStub::start().await);
    bot.set_mode(TelegramMode::Fixed(502, SERVER_ERROR.to_string()));
    let (sleeper, waits) = recording_sleeper(|_| {});
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        Some(w.pool.clone()),
        None,
        Some(bot.token.clone()),
    )
    .await;
    let incident = Uuid::new_v4();
    let secret_text = format!("SECRET-BODY-{}", Uuid::new_v4().simple());
    worker.nats.inject(
        SUBJECT,
        &request(
            w.user,
            "Telegram",
            &format!(r#"{{"chat_id":{chat_id}}}"#),
            "Alert: cpu.total Critical threshold",
            &format!("{secret_text}\nIncident ID: {incident}"),
        ),
    );
    wait_until("the dead letter", || {
        count(&worker.stats.dead_lettered) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(bot.calls_of("sendMessage").len(), 3);
    assert_eq!(waits_of(&waits).len(), 2);
    assert_eq!(
        w.letters().await,
        [format!(
            "{channel}|{incident}|alert|Telegram|3|server_error|true"
        )],
        "exactly one row, with the channel, the incident, the kind, the attempts and the class"
    );
    // no message text, chat id, bot token, error text or address anywhere in the row or the log
    let dump = w.dump().await;
    for secret in [
        secret_text.as_str(),
        "770011223",
        bot.token.as_str(),
        SERVER_ERROR,
        "dead@vezha.test",
    ] {
        assert!(
            !dump.contains(secret),
            "{secret} is in the dead letter: {dump}"
        );
    }
    let text = logs.text();
    let ours: Vec<&str> = text
        .lines()
        .filter(|line| line.contains(&incident.to_string()))
        .collect();
    assert_eq!(ours.len(), 1, "one warn line for the dead letter: {ours:?}");
    assert!(
        ours[0].contains("WARN") && ours[0].contains("error_class=\"server_error\""),
        "{}",
        ours[0]
    );
    assert!(
        ours[0].contains("attempts=3") && ours[0].contains(&channel.to_string()),
        "{}",
        ours[0]
    );
    for secret in [secret_text.as_str(), "770011223", bot.token.as_str()] {
        assert!(
            !ours[0].contains(secret),
            "{secret} is in the log line: {}",
            ours[0]
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_permanent_failure_is_one_attempt_and_one_dead_letter_and_the_address_is_not_in_it() {
    let w = world().await;
    let channel = w
        .channel("Email", r#"{"email":"Gone.Person@vezha.test"}"#)
        .await;
    let mail = Arc::new(SmtpStub::start().await);
    mail.set_mode(MailMode::RefuseRecipient);
    let (sleeper, waits) = recording_sleeper(|_| {});
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        Some(w.pool.clone()),
        Some(smtp_config(&mail)),
        None,
    )
    .await;
    let incident = Uuid::new_v4();
    worker.nats.inject(
        SUBJECT,
        &request(
            w.user,
            "Email",
            r#"{"email":"Gone.Person@vezha.test"}"#,
            "Resolved: cpu.total",
            &alert_body(incident),
        ),
    );
    wait_until("the dead letter", || {
        count(&worker.stats.dead_lettered) == 1
    })
    .await;
    assert_eq!(mail.connections().len(), 1, "one attempt");
    assert!(waits_of(&waits).is_empty());
    assert_eq!(
        w.letters().await,
        [format!(
            "{channel}|{incident}|resolved|Email|1|smtp_permanent|true"
        )]
    );
    let dump = w.dump().await.to_lowercase();
    assert!(
        !dump.contains("gone.person") && !dump.contains("vezha.test"),
        "{dump}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delivery_that_works_after_a_retry_writes_no_dead_letter() {
    let w = world().await;
    let mail = Arc::new(SmtpStub::start().await);
    mail.set_mode(MailMode::Drop);
    let flip = mail.clone();
    let (sleeper, _) = recording_sleeper(move |_| flip.set_mode(MailMode::Accept));
    let worker = start(
        limits(RetryPolicy::PRODUCTION, 8, 1000),
        sleeper,
        Some(w.pool.clone()),
        Some(smtp_config(&mail)),
        None,
    )
    .await;
    worker.nats.inject(SUBJECT, &email("ok@vezha.test"));
    wait_until("the delivery", || count(&worker.stats.delivered) == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(w.letters().await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_channel_that_is_gone_leaves_a_dead_letter_with_no_channel_id() {
    let w = world().await;
    let letter = DeadLetter {
        incident_id: None,
        kind: "other",
        channel_type: "Telegram",
        attempts: 3,
        error_class: "timeout",
    };
    retry::record_dead_letter(w.pool.as_ref(), w.user, r#"{"chat_id":1}"#, &letter)
        .await
        .unwrap();
    assert_eq!(w.letters().await, ["||other|Telegram|3|timeout|true"]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_table_keeps_the_newest_thousand_dead_letters() {
    let w = world().await;
    w.client
        .execute(
            "INSERT INTO notification_dead_letters (kind, channel_type, attempts, error_class) \
             SELECT 'old-' || g, 'Telegram', 3, 'timeout' FROM generate_series(1, 1200) g",
            &[],
        )
        .await
        .unwrap();
    let letter = DeadLetter {
        incident_id: None,
        kind: "alert",
        channel_type: "Email",
        attempts: 1,
        error_class: "smtp_permanent",
    };
    retry::record_dead_letter(w.pool.as_ref(), w.user, "{}", &letter)
        .await
        .unwrap();
    let rows = w.letters().await;
    assert_eq!(rows.len(), 1000, "pruned to the newest 1000");
    assert!(
        rows.last()
            .unwrap()
            .contains("|alert|Email|1|smtp_permanent|"),
        "the new one is kept"
    );
    assert!(
        rows.first().unwrap().contains("old-202|"),
        "the oldest 201 went: {}",
        rows.first().unwrap()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dead_letter_table_is_created_by_the_idempotent_schema_script() {
    let w = world().await;
    // applying the whole business schema again changes nothing and fails nowhere
    w.client
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .expect("the schema script is idempotent");
    let columns: Vec<String> = w
        .client
        .query(
            "SELECT column_name::text FROM information_schema.columns \
             WHERE table_name = 'notification_dead_letters' ORDER BY ordinal_position",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        columns,
        [
            "id",
            "channel_id",
            "incident_id",
            "kind",
            "channel_type",
            "attempts",
            "error_class",
            "created_at"
        ],
        "no column for a message, an address, a chat id or an error text"
    );
}

#[cfg(test)]
mod qa;
