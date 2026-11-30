//! VEZHA-36 O4b: what the migration of the notification worker's mail path ADDED to the golden (`mail_golden_tests.rs`): a subject cut to
//! what a header line carries, a port that was never wired, what is (not) logged, and the facade's log calls read as source.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;
use vezha_application::{MailError, MailLimits, Mailer};

use super::retry::{RetryPolicy, Sleeper};
use super::*;
use crate::alert_pipeline::wait_until;
use crate::mail_stub::{MailMode, SmtpConfig, SmtpStub};
use crate::nats_stub::NatsStub;

fn config(stub: &SmtpStub) -> SmtpConfig {
    SmtpConfig {
        host: stub.host().to_string(),
        port: stub.port(),
        user: "u".into(),
        pass: "p".into(),
        from: "Vezha <alerts@vezha.test>".into(),
    }
}

const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(2),
    total_timeout: Duration::from_secs(5),
};

/// Decision (d), end to end through the worker's own function: the mail a member's group name makes goes out. A 3000-character name in the
/// subject is delivered with a CUT subject, not refused by the adapter as `BuildMessage` and dead-lettered (the case that was open before:
/// QA-F4); no header line passes 998 octets, for ASCII with and without a space to fold at and for a non-ASCII name.
#[tokio::test]
async fn an_alert_for_a_group_with_a_3000_character_name_is_delivered_with_a_cut_subject() {
    let stub = SmtpStub::start().await;
    let mailer = config(&stub).mailer();
    let subjects = [
        ("ascii", format!("Alert Group: {}", "G".repeat(3000))),
        (
            "cyrillic",
            format!("Alert Group: {}", "\u{413}".repeat(3000)),
        ),
        ("no space", "x".repeat(3000)),
    ];
    for (label, subject) in &subjects {
        dispatch_email_within(
            mailer.as_ref(),
            "ops@vezha.test",
            Uuid::nil(),
            subject,
            "body",
            LIMITS,
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: refused ({:?})", e.failure));
    }
    let messages = stub.messages();
    assert_eq!(messages.len(), 3);
    for ((label, _), message) in subjects.iter().zip(&messages) {
        let longest = message
            .data
            .split("\r\n\r\n")
            .next()
            .unwrap()
            .split("\r\n")
            .map(str::len)
            .max()
            .unwrap();
        assert!(longest <= 998, "{label}: a header line of {longest} octets");
        // the subject is cut, not gone: a non-ASCII one is folded into encoded words, so judge the whole header block
        let header_octets = message.data.split("\r\n\r\n").next().unwrap().len();
        assert!(
            header_octets > 900,
            "{label}: the subject is gone ({header_octets})"
        );
    }
}

/// `NotWired` (a composition error: `Ports::unwired` says it is configured, so `prepare` lets the delivery through) is a PERMANENT class:
/// one attempt, no retry, a dead letter of class `invalid_request`, a loud log line. It is never mistaken for "mail is off" (which would
/// drop the delivery silently) or for a network blip (which would retry it three times).
#[tokio::test]
async fn a_port_that_was_never_wired_is_one_loud_permanent_failure_and_is_not_retried() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url()).await.expect("NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let waits = Arc::new(std::sync::Mutex::new(0usize));
    let counted = waits.clone();
    let sleeper = Sleeper::new(move |_| {
        *counted.lock().unwrap() += 1;
        Box::pin(tokio::task::yield_now())
    });
    let unwired = crate::unwired_ports().mailer.clone();
    assert!(
        unwired.is_configured(),
        "premise: the placeholder says configured"
    );
    let task = tokio::spawn(run_with_deps(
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
        },
        stats.clone(),
        sleeper,
        None,
        crate::nats_stub::bus_of(&client),
        unwired,
        None,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions()
            .iter()
            .any(|s| s == "vezha.notification.request")
    })
    .await;
    let user = Uuid::new_v4();
    nats.inject(
        "vezha.notification.request",
        serde_json::json!({
            "user_id": user,
            "channel_type": "Email",
            "config_json": r#"{"email":"ops@notwired.example"}"#,
            "subject": "Alert: cpu",
            "body": "Server web-01: cpu avg=97\nIncident ID: 1",
        })
        .to_string()
        .as_bytes(),
    );
    wait_until("the delivery to fail", || {
        stats.failed.load(std::sync::atomic::Ordering::Relaxed) == 1
    })
    .await;
    task.abort();
    let c = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        (c(&stats.delivered), c(&stats.failed), c(&stats.retried)),
        (0, 1, 0)
    );
    assert_eq!(*waits.lock().unwrap(), 0, "no retry was waited for");
    let text = logs.text();
    let ours: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(&user.to_string()))
        .collect();
    assert!(
        ours.iter()
            .any(|l| l.contains("ERROR") && l.contains("not wired")),
        "a loud line: {ours:?}"
    );
}

/// What `prepare` does with the three kinds of mailer: the disabled one drops an Email delivery (the same warning as `smtp_config: None`),
/// a configured one and the unwired placeholder let it through (the latter fails loud at the send).
#[test]
fn prepare_drops_an_email_only_for_a_mailer_that_says_it_is_not_configured() {
    let request = || NotificationRequest {
        user_id: Uuid::new_v4(),
        channel_type: "Email".to_string(),
        config_json: r#"{"email":"ops@vezha.test"}"#.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    };
    let disabled: Arc<dyn Mailer> = Arc::new(vezha_adapter_smtp::DisabledMailer);
    assert!(prepare(&disabled, None, request()).is_none());
    let unwired = crate::unwired_ports().mailer.clone();
    assert!(prepare(&unwired, None, request()).is_some());
    let smtp: Arc<dyn Mailer> = Arc::new(vezha_adapter_smtp::SmtpMailer::new(
        vezha_adapter_smtp::SmtpSettings::new("mail.test", 587, "u", "p", "v@vezha.test"),
    ));
    assert!(prepare(&smtp, None, request()).is_some());
    // a Telegram request does not care about the mailer
    let telegram = NotificationRequest {
        channel_type: "Telegram".to_string(),
        config_json: r#"{"chat_id":7}"#.to_string(),
        ..request()
    };
    assert!(prepare(&disabled, Some("token"), telegram).is_some());
}

/// A disabled mailer that reaches the send anyway (it cannot through `prepare`) is a permanent failure too, not a retry.
#[tokio::test]
async fn a_disabled_mailer_at_the_send_is_a_permanent_failure() {
    let disabled = vezha_adapter_smtp::DisabledMailer;
    let failed = dispatch_email_within(&disabled, "a@b.test", Uuid::nil(), "s", "b", LIMITS)
        .await
        .expect_err("NotConfigured");
    assert_eq!(failed.failure.class, FailureClass::InvalidRequest);
    assert!(!failed.failure.class.is_transient());
    assert!(!failed.bound_hit);
    assert!(matches!(
        disabled
            .send(
                &vezha_application::Mail {
                    to: "a@b.test".into(),
                    subject: "s".into(),
                    body: "b".into(),
                },
                LIMITS
            )
            .await,
        Err(MailError::NotConfigured)
    ));
}

/// Decision (f) (and QA-F6): nothing of the mail but the recipient's domain reaches a log line. Every failure class of both facades is run
/// with a subject, a body and a local part that carry unique markers; none of them is in what was logged at warn or above.
#[tokio::test]
async fn no_failure_of_either_facade_logs_the_subject_the_body_or_the_address() {
    let logs = crate::enrolment_otp_tests::capture_warnings();
    for (n, mode) in [
        MailMode::RefuseRecipient,
        MailMode::RefuseMessage,
        MailMode::RefuseLogin,
        MailMode::TryLater,
        MailMode::Drop,
        MailMode::Hang,
    ]
    .into_iter()
    .enumerate()
    {
        let stub = SmtpStub::start().await;
        stub.set_mode(mode);
        let token = Uuid::new_v4().simple().to_string();
        let subject = format!("Alert: SUBJ{token} on \u{1b}[31mred\nERROR forged");
        let body = format!("BODY{token} code is: 481516");
        let address = format!("LOCAL{token}@marker{token}.example");
        let mailer = config(&stub).mailer();
        let short = MailLimits {
            connect_timeout: Duration::from_millis(300),
            total_timeout: Duration::from_millis(500),
        };
        let _ = dispatch_email_within(
            mailer.as_ref(),
            &address,
            Uuid::nil(),
            &subject,
            &body,
            short,
        )
        .await;
        let _ = crate::TEST_SMTP_DIALOGUE_TIMEOUT
            .scope(
                Duration::from_millis(500),
                crate::send_verification_email(mailer.as_ref(), &address, &subject, &body),
            )
            .await;
        let text = logs.text();
        let ours: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(&format!("marker{token}")))
            .collect();
        assert!(
            !ours.is_empty(),
            "{mode:?} #{n}: the failure is logged by domain: {ours:?}"
        );
        for secret in [
            format!("SUBJ{token}"),
            format!("BODY{token}"),
            format!("LOCAL{token}"),
            "481516".to_string(),
        ] {
            assert!(
                !text.to_lowercase().contains(&secret.to_lowercase()),
                "{mode:?} #{n}: {secret} reached the log: {ours:?}"
            );
        }
        assert!(
            !text.contains('\u{1b}'),
            "{mode:?}: an escape sequence reached the log"
        );
    }
}

/// The log calls of the two mail facades, read as SOURCE (a scoped capture loses events to tracing's callsite cache, and the success line
/// is at info): no `error!` / `warn!` / `info!` / `debug!` call of `integration/mail.rs` or `notify.rs` names the subject, the body or the
/// address except through `mail_log_recipient`.
#[test]
fn no_log_call_of_the_mail_paths_names_the_subject_the_body_or_the_address() {
    for (file, text) in [
        (
            "integration/mail.rs",
            include_str!("../integration/mail.rs"),
        ),
        ("notify.rs", include_str!("../notify.rs")),
    ] {
        // (the whole file: both have `#[cfg(test)]` items early on, and no test code in them logs)
        let production = text;
        let mut calls = 0;
        for call in production
            .match_indices(['e', 'w', 'i', 'd'])
            .filter_map(|(at, _)| {
                ["error!(", "warn!(", "info!(", "debug!("]
                    .iter()
                    .find(|m| production[at..].starts_with(**m))
                    .map(|m| (at, m.len()))
            })
        {
            let (at, len) = call;
            let mut depth = 1;
            let mut end = at + len;
            for (i, ch) in production[at + len..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    end = at + len + i;
                    break;
                }
            }
            let args = &production[at + len..end];
            // blank the string literals (the fixed message may say anything), then the only allowed use of the address
            let mut blanked = String::new();
            let mut in_string = false;
            let mut previous = ' ';
            for ch in args.chars() {
                if ch == '"' && previous != '\\' {
                    in_string = !in_string;
                    blanked.push(' ');
                } else if !in_string {
                    blanked.push(ch);
                }
                previous = ch;
            }
            let blanked = blanked
                .replace("crate::mail_log_recipient(to)", "")
                .replace("mail_log_recipient(to)", "")
                .replace("crate::mail_log_recipient(email)", "")
                .replace("mail_log_recipient(email)", "");
            for word in ["subject", "body", "to", "email", "mail", "address"] {
                let found = blanked
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|token| token == word);
                assert!(!found, "{file}: a log call names `{word}`: {args}");
            }
            calls += 1;
        }
        assert!(
            calls > 0,
            "{file}: the scan found no log call (the reader is broken)"
        );
    }
}
