//! VEZHA-36 O4b QA: three things the dev's tests leave to a reading.
//!
//! 1. What the mail paths LOG at TRACE with planted secrets, in a process of its own (the child of `qa_trace_logs_carry_no_planted_secret`: a global
//!    subscriber at TRACE, which the other tests of this binary cannot have, see `capture_warnings`: a scoped or late subscriber loses events to the
//!    callsite cache). The dev's capture sees warnings only; an `info!` or `debug!` that names a subject, a body or an address would pass it.
//! 2. The worker's bound for an e-mail attempt: the mailer is given `limits.delivery` and the attempt's own bound outlasts it, so that no tie can turn
//!    a delivered mail into a retry. Even a runtime that is blocked past BOTH bounds answers with the mailer's verdict (a delivery), not the attempt's.
//! 3. The source of that rule (the backstop is a real margin, not zero).

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use super::retry::{RetryPolicy, Sleeper};
use super::*;
use crate::alert_pipeline::wait_until;
use crate::mail_stub::{MailMode, SmtpConfig, SmtpStub};
use crate::nats_stub::NatsStub;

const SUBJ: &str = "QAmarkSUBJ77";
const BODY: &str = "QAmarkBODY88 code 424242";
const LOCAL: &str = "qamarklocal99";
const NAME: &str = "QAmarkNAME55";
const USER: &str = "qamarkUSER11";
const PASS: &str = "qamarkPASS22";
const SENDER_LOCAL: &str = "qamarkfrom33";
const CHILD: &str = "QA_O4B_TRACE_CHILD";

fn config(stub: &SmtpStub) -> SmtpConfig {
    SmtpConfig {
        host: stub.host().to_string(),
        port: stub.port(),
        user: USER.to_string(),
        pass: PASS.to_string(),
        from: format!("Vezha <{SENDER_LOCAL}@vezha.test>"),
    }
}

/// The child: every send path of the mail code against ten relay behaviours, with the planted markers in the subject, the body, the recipient's
/// local part and display name, and the credentials, under a global subscriber at TRACE that writes to stderr.
#[test]
fn qa_trace_child() {
    if std::env::var(CHILD).is_err() {
        return; // not the child: the parent test below starts this test in a process of its own
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let to = format!("{NAME} <{LOCAL}@vezha.test>");
        for mode in [
            MailMode::Accept,
            MailMode::RefuseRecipient,
            MailMode::RefuseRecipientQuoting,
            MailMode::RefuseMessage,
            MailMode::TryLater,
            MailMode::RefuseLogin,
            MailMode::Drop,
            MailMode::Hang,
            MailMode::SilentAfterData,
            MailMode::StallAtQuit,
        ] {
            let stub = SmtpStub::start().await;
            stub.set_mode(mode);
            let cfg = config(&stub);
            let _ = crate::TEST_SMTP_DIALOGUE_TIMEOUT
                .scope(
                    Duration::from_millis(500),
                    crate::send_verification_email(cfg.mailer().as_ref(), &to, SUBJ, BODY),
                )
                .await;
            let _ = dispatch_email_within(
                cfg.mailer().as_ref(),
                &to,
                Uuid::nil(),
                SUBJ,
                BODY,
                vezha_application::MailLimits {
                    connect_timeout: Duration::from_millis(300),
                    total_timeout: Duration::from_millis(500),
                },
            )
            .await;
        }
        // a recipient the sender refuses before any connection (a line break in the local part), a sender that does not parse
        let stub = SmtpStub::start().await;
        let cfg = config(&stub);
        let bad_to = format!("{NAME}\r\n <{LOCAL}\r\nBcc: x@y.z@vezha.test>");
        let _ = crate::send_verification_email(cfg.mailer().as_ref(), &bad_to, SUBJ, BODY).await;
        let bad_from = SmtpConfig {
            from: format!("{SENDER_LOCAL}\r\nBcc: x@y.z"),
            ..config(&stub)
        };
        let _ = crate::send_verification_email(bad_from.mailer().as_ref(), &to, SUBJ, BODY).await;
        // the composition: credentials go in, only the host and the sender may come out
        let _ =
            crate::bootstrap::mail::compose_mailer(vezha_adapter_smtp::SmtpSettings::from_values(
                Some("127.0.0.1".to_string()),
                Some(format!("Vezha <{SENDER_LOCAL}@vezha.test>")),
                Some("2525".to_string()),
                Some(USER.to_string()),
                Some(PASS.to_string()),
            ));
        // the worker end to end (a refusal: logged once; a delivery)
        for mode in [MailMode::RefuseRecipientQuoting, MailMode::Accept] {
            let stub = SmtpStub::start().await;
            stub.set_mode(mode);
            let nats = NatsStub::start().await;
            let client = async_nats::connect(nats.url()).await.expect("NATS stub");
            let stats = Arc::new(DeliveryStats::default());
            let task = tokio::spawn(run_with_deps(
                worker_limits(),
                stats.clone(),
                Sleeper::new(|_| Box::pin(tokio::task::yield_now())),
                None,
                crate::nats_stub::bus_of(&client),
                config(&stub).mailer(),
                None,
            ));
            wait_until("the worker to subscribe", || {
                nats.subscriptions()
                    .iter()
                    .any(|s| s == "vezha.notification.request")
            })
            .await;
            nats.inject(
                "vezha.notification.request",
                serde_json::json!({
                    "user_id": Uuid::new_v4(),
                    "channel_type": "Email",
                    "config_json": serde_json::json!({ "email": to }).to_string(),
                    "subject": SUBJ,
                    "body": BODY,
                })
                .to_string()
                .as_bytes(),
            );
            wait_until("the delivery to end", || {
                let c =
                    |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
                c(&stats.delivered) + c(&stats.failed) >= 1
            })
            .await;
            task.abort();
        }
        eprintln!("QA-TRACE-CHILD-DONE");
    });
}

fn worker_limits() -> DeliveryLimits {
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

/// No marker (subject, body, one-time code, local part, display name, user, password) reaches any log line of any mail path at TRACE; the sender
/// is logged ONLY by the start line `SMTP configured` (host and sender, as before), never by a send.
#[test]
fn qa_trace_logs_carry_no_planted_secret() {
    if std::env::var(CHILD).is_ok() {
        return; // the child runs `qa_trace_child`, not this
    }
    let exe = std::env::current_exe().expect("the test binary");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "notify::qa_o4b_tests::qa_trace_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, "1")
        .output()
        .expect("the child process");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        log.contains("QA-TRACE-CHILD-DONE") && out.status.success(),
        "the child did not finish: {}",
        &log[log.len().saturating_sub(2000)..]
    );
    // Only the lines of OUR crates are judged. The NATS client logs the payload of every message it reads at TRACE (`async_nats::connection:
    // read operation completed op=Message {..payload..}`), which for this worker is the alert's subject, body and the recipient's address: a
    // finding of this review (INFO, not caused by O4b: `RUST_LOG=trace` on the notification worker prints every alert mail's text), not a mail path.
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| {
            l.split_whitespace()
                .nth(1)
                .is_some_and(|target| target.starts_with("vezha_"))
        })
        .collect();
    // the capture is real: the debug lines of the adapter and the facade lines are in it
    assert!(
        lines.iter().any(|l| l.contains("mail relay: sent")),
        "no adapter debug line: the TRACE capture did not work"
    );
    assert!(
        lines.iter().any(|l| l.contains("failed to send email")),
        "no failure line"
    );
    assert!(
        lines.iter().any(|l| l.contains("SMTP configured")),
        "no composition line"
    );
    for marker in [
        SUBJ,
        BODY,
        "424242",
        "QAmarkBODY88",
        LOCAL,
        NAME,
        USER,
        PASS,
        "qamarkSUBJ",
    ] {
        let leaks: Vec<&&str> = lines.iter().filter(|l| l.contains(marker)).collect();
        assert!(leaks.is_empty(), "{marker:?} is logged: {leaks:?}");
    }
    for line in lines.iter().filter(|l| l.contains(SENDER_LOCAL)) {
        assert!(
            line.contains("SMTP configured"),
            "the sender is logged by something other than the start line: {line}"
        );
    }
    // nor the relay's own words (the refusal text quotes the address, the escape sequence and the bidirectional override)
    for line in &lines {
        assert!(
            !line.contains('\u{1b}') && !line.contains('\u{202e}'),
            "{line:?}"
        );
    }
}

/// A runtime that is blocked past BOTH bounds (the mailer's at `delivery`, the attempt's at `delivery` + the backstop) while the relay has taken the
/// message and never answers the `QUIT`: when it wakes, both timers have expired, and the verdict is the mailer's (a delivery), because the
/// attempt's `timeout` polls the mailer's future before its own timer. One message, one delivery, no retry, nothing counted as timed out.
#[tokio::test(flavor = "current_thread")]
async fn a_runtime_blocked_past_both_bounds_still_reports_the_delivery() {
    let stub = SmtpStub::start().await;
    stub.set_mode(MailMode::StallAtQuit);
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url()).await.expect("NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let retries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = retries.clone();
    let sleeper = Sleeper::new(move |_| {
        counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Box::pin(tokio::task::yield_now())
    });
    let task = tokio::spawn(run_with_deps(
        worker_limits(),
        stats.clone(),
        sleeper,
        None,
        crate::nats_stub::bus_of(&client),
        config(&stub).mailer(),
        None,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions()
            .iter()
            .any(|s| s == "vezha.notification.request")
    })
    .await;
    nats.inject(
        "vezha.notification.request",
        serde_json::json!({
            "user_id": Uuid::new_v4(),
            "channel_type": "Email",
            "config_json": r#"{"email":"ops@vezha.test"}"#,
            "subject": "Alert: cpu.total Critical threshold",
            "body": "Server web-01: cpu avg=97",
        })
        .to_string()
        .as_bytes(),
    );
    wait_until("the relay to take the message", || {
        !stub.messages().is_empty()
    })
    .await;
    // block the only thread of the runtime well past the attempt's bound (700 ms + 1 s backstop)
    std::thread::sleep(Duration::from_millis(2300));
    wait_until("the delivery to end", || {
        let c = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
        c(&stats.delivered) + c(&stats.failed) >= 1
    })
    .await;
    let c = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        (
            c(&stats.delivered),
            c(&stats.failed),
            c(&stats.retried),
            c(&stats.timed_out)
        ),
        (1, 0, 0, 0),
        "a blocked runtime turned a delivered mail into a failure"
    );
    assert_eq!(stub.messages().len(), 1, "one message, never a duplicate");
    assert_eq!(retries.load(std::sync::atomic::Ordering::Relaxed), 0);
    task.abort();
}

/// The margin between the two bounds is in the source: the attempt's bound for an e-mail delivery is `limits.delivery` plus a backstop of at least
/// half a second, and the mailer is given `limits.delivery` (not the attempt's bound). A tie between two timers a millisecond tick apart is what
/// the margin is for; the behaviour cannot show it (the attempt's `timeout` polls the mailer first in a tie), so the text is read.
#[test]
fn the_attempt_bound_for_a_mail_outlasts_the_mailers_by_a_margin() {
    assert!(
        super::MAIL_ATTEMPT_BACKSTOP >= Duration::from_millis(500),
        "{:?}",
        super::MAIL_ATTEMPT_BACKSTOP
    );
    let source = include_str!("../notify.rs");
    assert!(
        source.contains(
            "Delivery::Email { .. } => limits.delivery.saturating_add(MAIL_ATTEMPT_BACKSTOP),"
        ),
        "the e-mail attempt's outer bound is the mailer's plus the backstop"
    );
    assert!(
        source.contains("total_timeout: limits.delivery,"),
        "the mailer is given `limits.delivery` as ITS bound"
    );
}

/// Where `needle` is written in the non-comment lines of the production sources (test modules, the stubs and the harnesses are not scanned).
fn production_count(needle: &str) -> Vec<(String, usize)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, usize)>, needle: &str) {
        for entry in std::fs::read_dir(dir).expect("read src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out, needle);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let shown = path.to_string_lossy().replace('\\', "/");
            let is_test = name.ends_with("_tests.rs")
                || name == "tests.rs"
                || name == "mail_stub.rs"
                || name == "characterization.rs"
                || shown.contains("/tests/");
            if name.ends_with(".rs") && !is_test {
                let n = std::fs::read_to_string(&path)
                    .expect("read")
                    .lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .map(|l| l.matches(needle).count())
                    .sum::<usize>();
                if n > 0 {
                    out.push((shown, n));
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut out,
        needle,
    );
    out
}

/// "Other modes build none": the dev's scan counts `compose_mailer(`, which the `notifications` mode does not call by name (it goes through
/// `notification_mailer`), so a mailer built in another mode's arm (`let _ = notification_mailer(..)` in the alert evaluator: it would build an
/// `SmtpMailer` and log `SMTP configured` in a process that never sends) passed every test (mutant B24 of this review). `notification_mailer(` is
/// written exactly twice in production code: its definition and its ONE call, inside the `Notifications` arm of `spawn_aux_workers`.
#[test]
fn only_the_notifications_arm_calls_notification_mailer() {
    let found = production_count("notification_mailer(");
    let total: usize = found.iter().map(|(_, n)| *n).sum();
    assert_eq!(total, 2, "the definition and one call: {found:?}");
    assert!(
        found
            .iter()
            .any(|(p, n)| p.ends_with("bootstrap/mail.rs") && *n == 1),
        "{found:?}"
    );
    let modes = include_str!("../bootstrap/modes.rs");
    let (before, arm) = modes
        .split_once("ServiceMode::Notifications => {")
        .expect("the Notifications arm of spawn_aux_workers");
    // (the arm ends where the next `ServiceMode::` arm of the match begins, or at the wildcard)
    let arm_end = arm.find("ServiceMode::").unwrap_or(arm.len());
    assert!(
        arm[..arm_end].contains("notification_mailer("),
        "the call is in that arm"
    );
    // no other arm of the match (the arms before this one) builds a mailer either
    assert!(
        !before.contains("notification_mailer(") && !before.contains("compose_mailer("),
        "a mode before the Notifications arm builds a mailer"
    );
}

/// The two keys the per-address and per-domain caps of `send-otp` use read the stored text TRIMMED (Unicode white space included: a no-break
/// space is trimmed by `str::trim` and refused by the sender's own untrimmed parse, which is why the keys trim first). Mutants B21 and B23 of
/// this review (the key parses the untrimmed text) survived every test: a padded text read as "not a mailbox", so a padded copy of an address
/// had a key of its own and the cap was open to it. The cases carry a `+tag`, where the parsed key and the fallback key (the lower-cased text) differ; a display name would not do (lettre ignores white space after the `>`).
#[test]
fn the_cap_keys_trim_unicode_white_space_round_a_stored_address() {
    let plain = crate::http::notifications::email_verify_address_key("Ops+tag@Vezha.Test");
    for pad in ["\u{a0}", "\u{2003}", "\u{3000}", " ", "\u{a0} \u{2003}"] {
        let padded = format!("{pad}Ops+tag@Vezha.Test{pad}");
        assert_eq!(
            crate::verification_mail_guard::recipient_domain_key(&padded).as_deref(),
            Some("vezha.test"),
            "domain key of {padded:?}"
        );
        assert_eq!(
            crate::http::notifications::email_verify_address_key(&padded),
            plain,
            "verify key of {padded:?}"
        );
    }
}
