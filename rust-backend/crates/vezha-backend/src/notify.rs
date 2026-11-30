//! Notification dispatch worker + Telegram bot poller.
//!
//! - Subscribes to `vezha.notification.request` on NATS and dispatches
//!   emails via SMTP or Telegram messages via the Bot API.
//! - Long-polls the Telegram Bot API for `/link <token>` commands to
//!   complete channel linking.
//!
//! Delivery is concurrent and bounded (VEZHA-134). The worker loop only reads and validates a
//! request; the delivery runs in its own task, at most [`NOTIFY_MAX_IN_FLIGHT`] at a time (a
//! semaphore permit is taken BEFORE the task is spawned, so a flood is held in the NATS client's
//! buffer, not in memory here), and every delivery is bounded: one HTTP client built once with a
//! connect and a total timeout, the SMTP connect timeout, and an outer `tokio::time::timeout`
//! around the whole delivery (lettre's async transport does not bound a relay that accepts the
//! connection and goes silent). A delivery that hangs therefore holds a permit for at most
//! [`NOTIFY_DELIVERY_TIMEOUT`] and the requests behind it are served meanwhile.
//!
//! ORDER: nothing in the worker or in the request depends on order (a request carries no incident
//! id or sequence, the worker keeps no state between requests), so order is NOT preserved: the
//! deliveries START in the order the requests were received (the semaphore is first in, first
//! out) but run concurrently, so a slow delivery can be overtaken by a later one, for example a
//! "Resolved" notice by-passing the "Alert" of the same incident when the Alert's relay is slow.
//! A delivery that fails is retried when the failure is transient and is recorded as a dead letter
//! when it ends failed (VEZHA-116, the rules and the bounds are in [`retry`]); it is never delivered
//! twice: the attempts of one delivery are sequential and end at the first success. A retrying
//! delivery gives its slot back while it waits, so the ORDER remark above holds for retries too.
//! The request is still a core-NATS publish: one published while the worker is down is lost (no
//! persistence, code reading only).
//!
//! LOG CODES: the `[0x0006xxxx]` codes in this file are for log lines only. They share the
//! module prefix with the codes of the alert and channel routes and REUSE some of them
//! (`0x00060001`..`0x00060004`, as the worker did from the start): there is no registry or
//! uniqueness check for log codes in the repo, and a log line is found by its text and fields,
//! not by the code alone.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_postgres::Client as PgClient;
use tracing::{error, info, warn};
use uuid::Uuid;

use vezha_application::{MailError, MailLimits, Mailer};

use crate::PgPool;

pub(crate) mod incident_link;
pub(crate) mod retry;

use retry::{AttemptFailure, DeadLetter, FailureClass, RetryPolicy, Sleeper};

/// The bound on opening a connection to the Telegram Bot API.
pub(crate) const NOTIFY_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The bound on one whole Telegram request (connect, send, the response).
pub(crate) const NOTIFY_HTTP_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
/// The bound on connecting to the SMTP relay (`send_email_within`).
pub(crate) const NOTIFY_SMTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The outer bound on one delivery, mail included (the whole SMTP dialogue is only bounded here).
pub(crate) const NOTIFY_DELIVERY_TIMEOUT: Duration = Duration::from_secs(20);
/// How many deliveries run at the same time.
pub(crate) const NOTIFY_MAX_IN_FLIGHT: usize = 8;

/// The bounds one worker runs with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeliveryLimits {
    pub(crate) http_connect: Duration,
    pub(crate) http_total: Duration,
    pub(crate) smtp_connect: Duration,
    /// The bound on one ATTEMPT (a delivery with retries can take several of them).
    pub(crate) delivery: Duration,
    pub(crate) max_in_flight: usize,
    pub(crate) retry: RetryPolicy,
}

impl DeliveryLimits {
    pub(crate) const PRODUCTION: DeliveryLimits = DeliveryLimits {
        http_connect: NOTIFY_HTTP_CONNECT_TIMEOUT,
        http_total: NOTIFY_HTTP_TOTAL_TIMEOUT,
        smtp_connect: NOTIFY_SMTP_CONNECT_TIMEOUT,
        delivery: NOTIFY_DELIVERY_TIMEOUT,
        max_in_flight: NOTIFY_MAX_IN_FLIGHT,
        retry: RetryPolicy::PRODUCTION,
    };
}

/// What `run` uses.
#[cfg(not(test))]
const RUN_LIMITS: DeliveryLimits = DeliveryLimits::PRODUCTION;
/// The same in a test process, with timeouts long enough never to fire by themselves (the reason
/// of `OIDC_HTTP_TIMEOUT`: the suites share a few threads, a loopback round trip can wait for the
/// CPU for longer than a production bound). The bounds are tested through `run_with` with short
/// limits of their own.
#[cfg(test)]
const RUN_LIMITS: DeliveryLimits = DeliveryLimits {
    http_connect: Duration::from_secs(300),
    http_total: Duration::from_secs(300),
    smtp_connect: Duration::from_secs(300),
    delivery: Duration::from_secs(300),
    max_in_flight: NOTIFY_MAX_IN_FLIGHT,
    // no retry here: the suites of the worker that go through `run` (with a database) were written
    // for one attempt; the retry is tested through `run_with_deps` with its own policy and sleeper
    retry: RetryPolicy::NONE,
};

/// What the worker did with the deliveries, for the log lines and for the tests.
#[derive(Debug, Default)]
pub(crate) struct DeliveryStats {
    pub(crate) delivered: AtomicU64,
    /// Every delivery that ended failed (the last attempt, or a permanent failure), the
    /// timed-out ones included.
    pub(crate) failed: AtomicU64,
    /// The ATTEMPTS that hit a bound (HTTP timeout or the outer guard).
    pub(crate) timed_out: AtomicU64,
    /// The attempts made after a first one failed transiently (retries, not deliveries).
    pub(crate) retried: AtomicU64,
    /// The dead letters written.
    pub(crate) dead_lettered: AtomicU64,
}

#[derive(Deserialize)]
struct NotificationRequest {
    user_id: Uuid,
    channel_type: String,
    config_json: String,
    subject: String,
    body: String,
}

/// One validated request, ready to deliver.
enum Delivery {
    Email {
        /// The process's mailer (VEZHA-36 O4b): composed once by the `notifications` mode, shared by every delivery.
        mailer: Arc<dyn Mailer>,
        to: String,
        user_id: Uuid,
        subject: String,
        body: String,
    },
    Telegram {
        token: String,
        chat_id: i64,
        text: String,
    },
}

/// A validated request and what a dead letter needs to know about it.
struct Job {
    delivery: Delivery,
    /// The owner of the channel and the channel's configuration: used to find the channel's id
    /// when a dead letter is written, never stored or logged.
    user_id: Uuid,
    config_json: String,
    channel_type: &'static str,
    incident_id: Option<Uuid>,
    kind: &'static str,
}

/// What every delivery task shares.
struct Shared {
    http: reqwest::Client,
    limits: DeliveryLimits,
    stats: Arc<DeliveryStats>,
    sleeper: Sleeper,
    /// Where the dead letters go; `None` writes the log line only.
    dead_letters: Option<PgPool>,
    /// The attempts running at the same time; a waiting delivery does not hold one.
    permits: Arc<Semaphore>,
    /// The deliveries waiting for their next attempt at the same time.
    retrying: Arc<Semaphore>,
}

/// Main notification dispatcher — runs forever.
pub async fn run(
    business_pool: PgPool,
    nats: crate::nats_calls::SharedBus,
    mailer: Arc<dyn Mailer>,
    telegram_bot_token: Option<String>,
) {
    run_with_deps(
        RUN_LIMITS,
        Arc::new(DeliveryStats::default()),
        Sleeper::tokio(),
        Some(business_pool),
        nats,
        mailer,
        telegram_bot_token,
    )
    .await;
}

/// [`run`] with explicit bounds and counters (the tests use short bounds), no database for the
/// dead letters (they are logged only) and the real clock. Test builds only: the worker of a
/// real process is `run`.
#[cfg(test)]
pub(crate) async fn run_with(
    limits: DeliveryLimits,
    stats: Arc<DeliveryStats>,
    nats: crate::nats_calls::SharedBus,
    mailer: Arc<dyn Mailer>,
    telegram_bot_token: Option<String>,
) {
    run_with_deps(
        limits,
        stats,
        Sleeper::tokio(),
        None,
        nats,
        mailer,
        telegram_bot_token,
    )
    .await;
}

/// [`run_with`] with the clock the retries wait with and the database of the dead letters.
pub(crate) async fn run_with_deps(
    limits: DeliveryLimits,
    stats: Arc<DeliveryStats>,
    sleeper: Sleeper,
    dead_letters: Option<PgPool>,
    nats: crate::nats_calls::SharedBus,
    mailer: Arc<dyn Mailer>,
    telegram_bot_token: Option<String>,
) {
    info!("Notification dispatcher starting");

    let sub = match crate::nats_calls::subscribe_notification_request(&*nats).await {
        Ok(s) => s,
        Err(e) => {
            error!(%e, "[0x00060001] failed to subscribe to notification requests");
            return;
        }
    };

    let mut sub = sub;
    // ONE client for the life of the worker: connection pool, bounded connect and total time.
    let http = match reqwest::Client::builder()
        .connect_timeout(limits.http_connect)
        .timeout(limits.http_total)
        .build()
    {
        Ok(http) => http,
        Err(e) => {
            error!(%e, "[0x00060001] failed to build the notification HTTP client");
            return;
        }
    };
    let permits = Arc::new(Semaphore::new(limits.max_in_flight.max(1)));
    let shared = Arc::new(Shared {
        http,
        limits,
        stats,
        sleeper,
        dead_letters,
        permits: permits.clone(),
        retrying: Arc::new(Semaphore::new(limits.retry.max_retrying)),
    });
    // Owns the delivery tasks: dropping the worker aborts them, and a finished one is reaped.
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        // A task that ended (a panic is the only way it can fail) is reaped as soon as it ends,
        // not at the next request: the panic is logged and counted when it happens.
        let msg = tokio::select! {
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                count_task_end(&shared.stats, done);
                continue;
            }
            msg = sub.next() => match msg {
                Some(msg) => msg,
                None => break,
            },
        };
        let req: NotificationRequest = match serde_json::from_slice(&msg.payload) {
            Ok(r) => r,
            Err(e) => {
                warn!(%e, "failed to deserialize notification request");
                continue;
            }
        };
        let user_id = req.user_id;
        let config_json = req.config_json.clone();
        let incident_id = retry::incident_id_of(&req.body);
        let kind = retry::kind_of(&req.subject);
        let Some(delivery) = prepare(&mailer, telegram_bot_token.as_deref(), req) else {
            continue;
        };
        let channel_type = match &delivery {
            Delivery::Email { .. } => "Email",
            Delivery::Telegram { .. } => "Telegram",
        };
        let job = Job {
            delivery,
            user_id,
            config_json,
            channel_type,
            incident_id,
            kind,
        };
        // Bounds the deliveries in flight. A hung one frees its permit within
        // `limits.delivery`, so this wait is bounded too; the queue is read again then.
        let Ok(permit) = permits.clone().acquire_owned().await else {
            break;
        };
        let shared = shared.clone();
        tasks.spawn(async move {
            deliver(&shared, job, permit).await;
        });
    }

    info!("Notification dispatcher NATS subscription ended");
    // In-flight deliveries finish or hit their bound; wait for them, but not longer than one bound.
    let _ = tokio::time::timeout(limits.delivery, async {
        while let Some(done) = tasks.join_next().await {
            count_task_end(&shared.stats, done);
        }
    })
    .await;
}

/// A delivery task that ended abnormally (a panic inside the delivery, or an abort) is logged
/// and counted as a failed delivery; a normal end was counted by [`deliver`] itself.
fn count_task_end(stats: &DeliveryStats, done: Result<(), tokio::task::JoinError>) {
    if let Err(e) = done {
        stats.failed.fetch_add(1, Ordering::Relaxed);
        error!(%e, panicked = e.is_panic(), "a notification delivery task failed");
    }
}

/// Validates one request (the checks the loop always made) and turns it into a delivery.
fn prepare(
    mailer: &Arc<dyn Mailer>,
    telegram_bot_token: Option<&str>,
    req: NotificationRequest,
) -> Option<Delivery> {
    match req.channel_type.as_str() {
        "Email" => {
            // (a deployment with no `SMTP_*`: the disabled mailer, dropped before anything is built, as `smtp_config: None` was)
            if !mailer.is_configured() {
                warn!("SMTP not configured, skipping email notification");
                return None;
            }
            // the email should already be in config_json (no user lookup)
            let Some(email) = resolve_email(&req.config_json) else {
                warn!(user_id = %req.user_id, "no email address for notification");
                return None;
            };
            Some(Delivery::Email {
                mailer: mailer.clone(),
                to: email,
                user_id: req.user_id,
                subject: req.subject,
                body: req.body,
            })
        }
        "Telegram" => {
            let Some(token) = telegram_bot_token else {
                warn!("Telegram bot token not configured");
                return None;
            };
            let Some(chat_id) = resolve_telegram_chat_id(&req.config_json) else {
                warn!("invalid Telegram config for notification");
                return None;
            };
            Some(Delivery::Telegram {
                token: token.to_string(),
                chat_id,
                text: format_telegram_html(&req.subject, &req.body),
            })
        }
        other => {
            warn!(channel_type = %other, "unsupported notification channel type");
            None
        }
    }
}

/// One delivery: the attempts (the first, and the retries a TRANSIENT failure earns, see [`retry`]),
/// the count of the outcome and, when it ended failed, the dead letter. `first_permit` is the slot
/// the first attempt runs in; a delivery that waits for a retry gives its slot back and queues for
/// one again, so a wait never holds up the deliveries behind it.
async fn deliver(shared: &Shared, job: Job, first_permit: tokio::sync::OwnedSemaphorePermit) {
    let policy = shared.limits.retry;
    let mut permit = Some(first_permit);
    // the place in the bounded set of waiting deliveries, taken at the first wait
    let mut waiting_place: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let mut attempts: u32 = 0;
    let failure = loop {
        attempts += 1;
        let failure = match attempt(shared, &job.delivery).await {
            Ok(()) => {
                shared.stats.delivered.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(failure) => failure,
        };
        if !failure.class.is_transient() || attempts >= policy.max_attempts {
            break failure;
        }
        if waiting_place.is_none() {
            match shared.retrying.clone().try_acquire_owned() {
                Ok(place) => waiting_place = Some(place),
                Err(_) => {
                    warn!(
                        error_class = failure.class.as_str(),
                        attempts,
                        "[0x00060030] too many notifications are waiting for a retry, this one is not retried"
                    );
                    break failure;
                }
            }
        }
        drop(permit.take());
        let wait = policy.wait_after(attempts, failure.retry_after);
        shared.sleeper.sleep(wait).await;
        match shared.permits.clone().acquire_owned().await {
            Ok(p) => permit = Some(p),
            Err(_) => break failure,
        }
        shared.stats.retried.fetch_add(1, Ordering::Relaxed);
    };
    drop(permit);
    drop(waiting_place);
    shared.stats.failed.fetch_add(1, Ordering::Relaxed);
    let letter = DeadLetter {
        incident_id: job.incident_id,
        kind: job.kind,
        channel_type: job.channel_type,
        attempts,
        error_class: failure.class.as_str(),
    };
    match &shared.dead_letters {
        Some(pool) => {
            match retry::record_dead_letter(pool, job.user_id, &job.config_json, &letter).await {
                Ok(()) => {
                    shared.stats.dead_lettered.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => warn!(
                    error = %e,
                    incident_id = ?letter.incident_id,
                    kind = letter.kind,
                    channel_type = letter.channel_type,
                    attempts,
                    error_class = letter.error_class,
                    "[0x00060030] a notification could not be delivered and its dead letter could not be written"
                ),
            }
        }
        None => warn!(
            incident_id = ?letter.incident_id,
            kind = letter.kind,
            channel_type = letter.channel_type,
            attempts,
            error_class = letter.error_class,
            "[0x00060030] a notification could not be delivered (no database for the dead letter)"
        ),
    }
}

/// One attempt under the outer bound; every failure is logged (mail: the recipient's domain,
/// Telegram: the chat id; never an address or a bot token).
async fn attempt(shared: &Shared, delivery: &Delivery) -> Result<(), AttemptFailure> {
    let limits = shared.limits;
    // an e-mail delivery is bounded by the mailer at `limits.delivery`; this bound outlasts it (see `MAIL_ATTEMPT_BACKSTOP`)
    let outer = match delivery {
        Delivery::Email { .. } => limits.delivery.saturating_add(MAIL_ATTEMPT_BACKSTOP),
        Delivery::Telegram { .. } => limits.delivery,
    };
    match tokio::time::timeout(outer, attempt_within(shared, delivery)).await {
        Ok(result) => result,
        Err(_) => {
            // the counter is bumped first so that the line carries the new total
            let total = shared.stats.timed_out.fetch_add(1, Ordering::Relaxed) + 1;
            match delivery {
                Delivery::Email { to, user_id, .. } => error!(
                    recipient_domain = %crate::mail_log_recipient(to),
                    %user_id,
                    bound_ms = limits.delivery.as_millis() as u64,
                    timed_out_total = total,
                    "[0x00060002] notification email delivery timed out"
                ),
                Delivery::Telegram { chat_id, .. } => error!(
                    %chat_id,
                    bound_ms = limits.delivery.as_millis() as u64,
                    timed_out_total = total,
                    "[0x00060003] telegram notification delivery timed out"
                ),
            }
            Err(AttemptFailure::of(FailureClass::Timeout))
        }
    }
}

/// The attempt itself, without the outer bound.
async fn attempt_within(shared: &Shared, delivery: &Delivery) -> Result<(), AttemptFailure> {
    match delivery {
        Delivery::Email {
            mailer,
            to,
            user_id,
            subject,
            body,
        } => {
            let limits = shared.limits;
            match dispatch_email_within(
                mailer.as_ref(),
                to,
                *user_id,
                subject,
                body,
                MailLimits {
                    connect_timeout: limits.smtp_connect,
                    total_timeout: limits.delivery,
                },
            )
            .await
            {
                Ok(()) => Ok(()),
                Err(failed) => {
                    if failed.bound_hit {
                        // the mailer's bound ended the dialogue: counted and logged as the bound of an attempt is (see `attempt`)
                        let total = shared.stats.timed_out.fetch_add(1, Ordering::Relaxed) + 1;
                        error!(
                            recipient_domain = %crate::mail_log_recipient(to),
                            %user_id,
                            bound_ms = limits.delivery.as_millis() as u64,
                            timed_out_total = total,
                            "[0x00060002] notification email delivery timed out"
                        );
                    }
                    Err(failed.failure)
                }
            }
        }
        Delivery::Telegram {
            token,
            chat_id,
            text,
        } => match send_telegram_once(&shared.http, token, *chat_id, text).await {
            Ok(()) => Ok(()),
            Err(failure) => {
                let (class, retry_after) = failure.classify();
                let timed_out = class == FailureClass::Timeout;
                if timed_out {
                    shared.stats.timed_out.fetch_add(1, Ordering::Relaxed);
                }
                // the reqwest error has its URL removed (it carries the bot token); the text is
                // also scrubbed of the token as a second line of defence
                error!(
                    error = %scrub_secret(&failure.text(), token),
                    %chat_id,
                    timed_out,
                    "[0x00060003] failed to send telegram notification"
                );
                Err(AttemptFailure { class, retry_after })
            }
        },
    }
}

/// `e` and its sources, `: ` apart (reqwest keeps the cause one level down).
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        text.push_str(": ");
        text.push_str(&s.to_string());
        source = s.source();
    }
    text
}

/// `text` without any occurrence of `secret`.
fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "<redacted>")
    }
}

/// Sends one alert mail. A failure is logged (never retried) with the recipient's DOMAIN, the user
/// and the failure's class and fixed text, never the address, the subject or the body (VEZHA-201 / VEZHA-239; the failure text is the
/// adapter's fixed vocabulary since VEZHA-36 O4b, so nothing a relay said can reach the log). The worker calls
/// [`dispatch_email_within`]; this is the same with the production bounds, for the tests.
#[cfg(test)]
async fn dispatch_email(
    mailer: &dyn Mailer,
    email: &str,
    user_id: Uuid,
    subject: &str,
    body: &str,
) {
    let _ = dispatch_email_within(
        mailer,
        email,
        user_id,
        subject,
        body,
        MailLimits {
            connect_timeout: NOTIFY_SMTP_CONNECT_TIMEOUT,
            total_timeout: NOTIFY_DELIVERY_TIMEOUT,
        },
    )
    .await;
}

/// How long the worker's own bound on an attempt outlasts the mailer's, for an e-mail delivery: the mailer is given `limits.delivery` as
/// ITS bound on the dialogue (it knows what a delivered message is, see `vezha-adapter-smtp`: a relay that took the message and never
/// answers the `QUIT` is a success, not a timeout that would be retried into a duplicate), so the attempt's own bound must not fire
/// first; it stays as the backstop for a mailer that does not keep its bound.
const MAIL_ATTEMPT_BACKSTOP: Duration = Duration::from_secs(1);

/// A failed mail attempt: the class that decides the retry, and whether the mailer's own bound on the dialogue ended it (the worker counts
/// and logs that as it counts and logs the bound of an attempt).
struct MailAttemptFailure {
    failure: AttemptFailure,
    bound_hit: bool,
}

/// The class of a failed send for the retry. `NotWired` (a composition error: `Ports::unwired` says it is configured) and
/// `NotConfigured` (a disabled mailer past the `prepare` check) are PERMANENT: a retry cannot fix a wiring.
fn mail_failure_class(error: &MailError) -> FailureClass {
    match error {
        MailError::Failed { class, .. } => FailureClass::from_mail(class.as_str()),
        MailError::NotWired(_) | MailError::NotConfigured => FailureClass::InvalidRequest,
    }
}

/// One mail through the port, within `limits`; `Ok` when the mail was accepted, else the class of the failure (it decides whether the
/// delivery is retried). The subject is cut to what a header line can carry (`crate::truncate_subject`); nothing of the mail is logged
/// but the recipient's domain.
async fn dispatch_email_within(
    mailer: &dyn Mailer,
    email: &str,
    user_id: Uuid,
    subject: &str,
    body: &str,
    limits: MailLimits,
) -> Result<(), MailAttemptFailure> {
    // the only thing about the recipient that is logged
    let domain = crate::mail_log_recipient(email);
    match mailer
        .send(&crate::mail_for(email, subject, body), limits)
        .await
    {
        Ok(()) => {
            info!(recipient_domain = %domain, "email sent");
            Ok(())
        }
        Err(error) => {
            let bound_hit = matches!(
                error,
                MailError::Failed {
                    stage: vezha_application::MailStage::TimedOut,
                    ..
                }
            );
            // (a dialogue ended by the mailer's bound is logged by the caller as a delivery that timed out, once)
            if !bound_hit {
                match &error {
                    MailError::Failed {
                        stage,
                        class,
                        detail,
                    } => error!(
                        recipient_domain = %domain,
                        %user_id,
                        stage = ?stage,
                        class = class.as_str(),
                        detail = %detail,
                        "[0x00060002] failed to send notification email"
                    ),
                    MailError::NotWired(_) => error!(
                        recipient_domain = %domain,
                        %user_id,
                        "[0x00060002] the mail port is not wired (a composition error): the notification is not sent and not retried"
                    ),
                    MailError::NotConfigured => warn!(
                        recipient_domain = %domain,
                        %user_id,
                        "[0x00060002] no mail relay is configured: the notification is not sent"
                    ),
                }
            }
            Err(MailAttemptFailure {
                failure: AttemptFailure::of(mail_failure_class(&error)),
                bound_hit,
            })
        }
    }
}

/// The Telegram Bot API origin. The host is fixed in production; a test build
/// asks the in-process stub registered for the bot token instead and never
/// reaches the real API (VEZHA-47, `telegram_stub`).
#[cfg(not(test))]
fn telegram_api_base(_bot_token: &str) -> String {
    "https://api.telegram.org".to_string()
}

#[cfg(test)]
fn telegram_api_base(bot_token: &str) -> String {
    crate::telegram_stub::base_for(bot_token)
}

fn resolve_email(config_json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(config_json).ok()?;
    v.get("email")?.as_str().map(String::from)
}

fn resolve_telegram_chat_id(config_json: &str) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_str(config_json).ok()?;
    v.get("chat_id")?.as_i64()
}

// lookup_user_email removed — the email should already be in config_json.
// If needed in the future, acquire a client from the PgPool passed to run().

fn format_telegram_html(subject: &str, body: &str) -> String {
    // Determine icon based on subject content
    let icon = if subject.starts_with("Resolved") {
        "✅"
    } else if subject.contains("Critical") {
        "🔴"
    } else if subject.contains("Warning") {
        "🟡"
    } else {
        "🔔"
    };

    let mut html = format!("{icon} <b>{}</b>\n", escape_html(subject));
    html.push_str("━━━━━━━━━━━━━━━━━━\n");

    // Parse body lines into structured fields
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Server ") {
            // "Server entrypoint: cpu.total_pct avg=80.88, threshold=80"
            if let Some(colon) = line.find(": ") {
                let server = &line[7..colon]; // skip "Server "
                let details = &line[colon + 2..];
                html.push_str(&format!(
                    "🖥 <b>Server:</b> <code>{}</code>\n",
                    escape_html(server)
                ));
                // Parse metric details
                if let Some(avg_pos) = details.find("avg=") {
                    let metric = details[..details.find(" avg").unwrap_or(details.len())].trim();
                    html.push_str(&format!(
                        "📊 <b>Metric:</b> <code>{}</code>\n",
                        escape_html(metric)
                    ));
                    // Extract avg and threshold
                    let rest = &details[avg_pos..];
                    html.push_str(&format!("📈 <b>Values:</b> {}\n", escape_html(rest)));
                } else {
                    html.push_str(&format!("📊 {}\n", escape_html(details)));
                }
            } else {
                html.push_str(&format!("🖥 {}\n", escape_html(line)));
            }
        } else if line.starts_with("Incident ID:") {
            let id = line.strip_prefix("Incident ID:").unwrap_or("").trim();
            html.push_str(&format!(
                "🔗 <b>Incident:</b> <code>{}</code>\n",
                escape_html(id)
            ));
        } else if line.contains("returned to normal") {
            html.push_str(&format!("📊 {}\n", escape_html(line)));
        } else {
            html.push_str(&format!("{}\n", escape_html(line)));
        }
    }

    html.push_str("\n<i>— Vezha Monitoring</i>");
    html
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Why one Telegram send failed: the request did not complete (its URL is already removed, it
/// carried the bot token), or Telegram answered with a status that is not a success.
enum TelegramFailure {
    Transport(reqwest::Error),
    Status {
        status: u16,
        body: String,
        retry_after: Option<Duration>,
    },
}

impl TelegramFailure {
    /// The class (transient or permanent, see [`retry`]) and what a 429 asked for.
    fn classify(&self) -> (FailureClass, Option<Duration>) {
        match self {
            TelegramFailure::Transport(e) if e.is_timeout() => (FailureClass::Timeout, None),
            TelegramFailure::Transport(_) => (FailureClass::Network, None),
            TelegramFailure::Status {
                status,
                retry_after,
                ..
            } => (FailureClass::from_telegram_status(*status), *retry_after),
        }
    }

    /// The text the log line (and `send_telegram`'s error) carries.
    fn text(&self) -> String {
        match self {
            TelegramFailure::Transport(e) => error_chain(e),
            TelegramFailure::Status { body, .. } => format!("Telegram API error: {body}"),
        }
    }
}

/// [`send_telegram`] for the worker, which needs the class of a failure.
async fn send_telegram_once(
    http: &reqwest::Client,
    bot_token: &str,
    chat_id: i64,
    text: &str,
) -> Result<(), TelegramFailure> {
    let url = format!(
        "{}/bot{bot_token}/sendMessage",
        telegram_api_base(bot_token)
    );
    let resp = http
        .post(&url)
        .json(&serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
        }))
        .send()
        .await
        // the request URL carries the bot token (`/bot<token>/sendMessage`) and reqwest prints
        // it in the error text: the error must never reach a log with it
        .map_err(|e| TelegramFailure::Transport(e.without_url()))?;
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let header = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = resp.text().await.unwrap_or_default();
        let retry_after = retry::retry_after_of(&body, header.as_deref());
        return Err(TelegramFailure::Status {
            status,
            body,
            retry_after,
        });
    }
    Ok(())
}

/// One Telegram send, the failure as an error (the form the characterization tests read).
#[cfg(test)]
async fn send_telegram(
    http: &reqwest::Client,
    bot_token: &str,
    chat_id: i64,
    text: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    send_telegram_once(http, bot_token, chat_id, text)
        .await
        .map_err(|failure| match failure {
            TelegramFailure::Transport(e) => {
                Box::new(e) as Box<dyn std::error::Error + Send + Sync>
            }
            failure @ TelegramFailure::Status { .. } => failure.text().into(),
        })
}

/// How long Telegram may hold one `getUpdates` request (the `timeout` query parameter).
const TELEGRAM_LONG_POLL_SECS: u64 = 30;
/// The bound on opening a connection to the Telegram Bot API from the poller (VEZHA-134).
pub(crate) const TELEGRAM_POLL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The bound on one poller request. A `getUpdates` is held by Telegram for up to
/// [`TELEGRAM_LONG_POLL_SECS`], so the total bound is that plus 15 s: a peer that stops
/// answering is cut instead of hanging the poller for ever (VEZHA-134).
pub(crate) const TELEGRAM_POLL_TOTAL_TIMEOUT: Duration =
    Duration::from_secs(TELEGRAM_LONG_POLL_SECS + 15);
/// The pause after a failed poll before the next one.
pub(crate) const TELEGRAM_POLL_RETRY_PAUSE: Duration = Duration::from_secs(5);

/// The bounds one poller runs with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PollLimits {
    pub(crate) connect: Duration,
    pub(crate) total: Duration,
    pub(crate) retry_pause: Duration,
}

impl PollLimits {
    pub(crate) const PRODUCTION: PollLimits = PollLimits {
        connect: TELEGRAM_POLL_CONNECT_TIMEOUT,
        total: TELEGRAM_POLL_TOTAL_TIMEOUT,
        retry_pause: TELEGRAM_POLL_RETRY_PAUSE,
    };
}

/// What `telegram_poll` uses.
#[cfg(not(test))]
const POLL_LIMITS: PollLimits = PollLimits::PRODUCTION;
/// The same in a test process, with timeouts long enough never to fire by themselves (the reason
/// of `RUN_LIMITS`); the bounds are tested through `telegram_poll_with` with short limits.
#[cfg(test)]
const POLL_LIMITS: PollLimits = PollLimits {
    connect: Duration::from_secs(300),
    total: Duration::from_secs(300),
    retry_pause: TELEGRAM_POLL_RETRY_PAUSE,
};

/// The text of a failed Telegram request for a log line: the error and its causes, without the
/// request URL (it carries the bot token: `/bot<token>/getUpdates`) and, as a second line of
/// defence, without any occurrence of the token.
fn telegram_error_text(e: reqwest::Error, bot_token: &str) -> String {
    scrub_secret(&error_chain(&e.without_url()), bot_token)
}

/// Telegram bot long-poller — handles `/link <token>` commands.
pub async fn telegram_poll(business_pool: PgPool, telegram_bot_token: Option<String>) {
    telegram_poll_with(POLL_LIMITS, business_pool, telegram_bot_token).await;
}

/// [`telegram_poll`] with explicit bounds (the tests use short ones).
pub(crate) async fn telegram_poll_with(
    limits: PollLimits,
    business_pool: PgPool,
    telegram_bot_token: Option<String>,
) {
    let Some(bot_token) = telegram_bot_token else {
        warn!("Telegram bot token not configured, polling disabled");
        return;
    };

    if bot_token.is_empty() {
        warn!("Telegram bot token is empty, polling disabled");
        return;
    }

    info!("Telegram bot polling started");
    // Bounded like the worker's client: without a timeout a peer that accepts the request and
    // never answers would hang the poller for ever.
    let http = match reqwest::Client::builder()
        .connect_timeout(limits.connect)
        .timeout(limits.total)
        .build()
    {
        Ok(http) => http,
        Err(e) => {
            error!(%e, "[0x00060004] failed to build the Telegram poller HTTP client");
            return;
        }
    };

    // Delete any stale webhook
    let _ = http
        .get(format!(
            "{}/bot{bot_token}/deleteWebhook",
            telegram_api_base(&bot_token)
        ))
        .send()
        .await;

    let mut offset: i64 = 0;

    loop {
        let url = format!(
            "{}/bot{bot_token}/getUpdates?timeout={TELEGRAM_LONG_POLL_SECS}&offset={offset}",
            telegram_api_base(&bot_token)
        );
        let resp = match http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                // the error text names the request URL, which carries the bot token
                warn!(
                    error = %telegram_error_text(e, &bot_token),
                    "Telegram polling error"
                );
                tokio::time::sleep(limits.retry_pause).await;
                continue;
            }
        };

        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => {
                tokio::time::sleep(limits.retry_pause).await;
                continue;
            }
        };

        let doc: serde_json::Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(limits.retry_pause).await;
                continue;
            }
        };

        let Some(results) = doc.get("result").and_then(|r| r.as_array()) else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };

        for update in results {
            let update_id = update
                .get("update_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            offset = update_id + 1;

            match business_pool.get().await {
                Ok(db) => {
                    if let Err(e) = handle_telegram_update(&db, update).await {
                        warn!(%e, %update_id, "failed to handle telegram update");
                    }
                }
                Err(e) => {
                    warn!(?e, %update_id, "telegram poll: DB unavailable");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod retry_tests;

#[cfg(test)]
mod mail_golden_tests;

#[cfg(test)]
mod mail_o4b_tests;

#[cfg(test)]
mod mail_e2e_tests;

#[cfg(test)]
mod qa_o4b_tests;

/// What `telegram_link_tokens.token` holds for a link token (VEZHA-33 D1 QA, finding 3): the
/// lower-case hex SHA-256 of the token, so a read of the table does not hand out a redeemable
/// token. The token is 122 random bits, so an unsalted hash is enough.
pub(crate) fn link_token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

async fn handle_telegram_update(
    db: &PgClient,
    update: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let message = update.get("message").ok_or("no message")?;
    let text = message
        .get("text")
        .and_then(|t| t.as_str())
        .ok_or("no text")?;
    let chat_id = message
        .get("chat")
        .and_then(|c| c.get("id"))
        .and_then(|id| id.as_i64())
        .ok_or("no chat id")?;

    if !text.starts_with("/link ") {
        return Ok(());
    }

    let token = text[6..].trim();
    if token.is_empty() {
        return Ok(());
    }

    // VEZHA-33 D1 QA fix (finding 3): the redemption is ONE statement. The token is consumed
    // (`used_at IS NULL` is part of the UPDATE's own WHERE, so two overlapping redemptions of one
    // token serialise on the row and the second re-checks it and finds nothing) and the channel
    // is inserted FROM what the UPDATE returned, in the same statement: a failed insert leaves the
    // token unused, and a consumed token always has its channel. The table holds the SHA-256 of
    // the token (`link_token_hash`). A row minted by the previous release holds the token itself
    // (32 hex characters, 15 minutes of life), so the lookup also accepts that spelling, and only
    // at that length: the stored hash is 64 characters long and must not be redeemable by
    // sending it.
    let channel_id = Uuid::new_v4();
    let config_json = serde_json::json!({ "chat_id": chat_id }).to_string();
    let mut spellings = vec![link_token_hash(token)];
    if token.len() == 32 {
        spellings.push(token.to_string());
    }
    let linked = db
        .query_opt(
            "WITH used AS ( \
               UPDATE telegram_link_tokens SET used_at = NOW() \
               WHERE token = ANY($1::text[]) AND used_at IS NULL AND expires_at > NOW() \
               RETURNING user_id \
             ) \
             INSERT INTO notification_channels \
               (id, user_id, type, config_json, verified, created_at) \
             SELECT $2::uuid, user_id, 'Telegram', $3::text, true, NOW() FROM used \
             RETURNING user_id",
            &[&spellings, &channel_id, &config_json],
        )
        .await?;

    let Some(linked) = linked else {
        info!(%chat_id, "invalid telegram link token");
        return Ok(());
    };
    let user_id: Uuid = linked.get("user_id");

    info!(
        %user_id, %chat_id, %channel_id,
        "Telegram channel linked and verified"
    );

    Ok(())
}
