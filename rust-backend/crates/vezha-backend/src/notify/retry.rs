//! Bounded retry and the dead letter of the notification worker (VEZHA-116).
//!
//! BEFORE: a failed delivery (a refused mail, a Telegram 500, a relay that was down for a second)
//! was logged once and lost. NOW:
//!
//! * A TRANSIENT failure is retried: [`MAX_ATTEMPTS`] attempts in all (the first and two retries),
//!   waiting [`RETRY_BACKOFF_BASE`] (1 s) and then four times that (4 s) between them (the next step
//!   of the series would be 16 s). Transient is: a transport error (connection refused, reset or
//!   dropped), a timeout (the HTTP bound, the SMTP connect bound or the outer bound of one attempt),
//!   a Telegram 5xx, a Telegram 429 (the wait is the larger of the backoff and the `retry_after` the
//!   answer names, never more than [`RETRY_AFTER_CAP`]) and an SMTP 4xx reply.
//! * A PERMANENT failure is not retried: a Telegram 4xx other than 429 (a chat that does not exist,
//!   a bot that was blocked or removed from the chat, a bad token), an SMTP 5xx reply (an unknown
//!   mailbox, a refused login, a refused message), a TLS or client error, an address or a relay
//!   setting that cannot be built into a message.
//! * A delivery that ends failed, after the last attempt or at the first permanent failure, leaves
//!   ONE row in `notification_dead_letters` ([`DeadLetter`]) and one warn line with the same fields.
//!   The row holds the channel id, the incident id, the kind, the channel type, the number of
//!   attempts, the CLASS of the last error (a fixed word, see [`FailureClass::as_str`]) and the
//!   time. It holds no message text, no address, no chat id, no bot token and no error text. The
//!   table keeps the newest [`DEAD_LETTER_MAX_ROWS`] rows (every insert prunes the older ones).
//!
//! A retry is NOT a new send for the caps of VEZHA-103 and the mail guards of VEZHA-201/235: those
//! count the verification mails of `send-otp` (`verification_mail_guard`, called by the route before
//! it sends); the worker's mail path never calls them, so no attempt of any delivery, first or
//! retried, is counted there. The alert side is the same: the evaluator decides WHETHER to notify
//! (cooldown, dispatch skips) and publishes one request per channel; one request is one delivery
//! however many attempts it takes.
//!
//! The wait does not hold a delivery slot: a delivery that fails transiently gives its slot back
//! (`Shared::permits`), sleeps, and queues for a slot again, so the deliveries behind it are served
//! meanwhile. The deliveries that are waiting are bounded by their own semaphore
//! ([`MAX_RETRYING`]); when it is full a transient failure is dead-lettered at once instead of
//! queuing (the log line says so), so a long outage cannot pile up tasks. A delivery that succeeded
//! is never attempted again (the loop ends at the first success).
//!
//! TESTS: the wait goes through a [`Sleeper`] that the tests replace, so no test sleeps.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tracing::warn;
use uuid::Uuid;

use crate::PgPool;

/// Attempts in all: the first and two retries.
pub(crate) const MAX_ATTEMPTS: u32 = 3;
/// The wait after the first failed attempt; every further wait is four times the one before
/// (1 s, 4 s, [16 s]).
pub(crate) const RETRY_BACKOFF_BASE: Duration = Duration::from_secs(1);
/// The longest wait a 429 can ask for.
pub(crate) const RETRY_AFTER_CAP: Duration = Duration::from_secs(30);
/// Deliveries waiting for their next attempt at the same time.
pub(crate) const MAX_RETRYING: usize = 32;
/// The rows `notification_dead_letters` keeps (the newest).
pub(crate) const DEAD_LETTER_MAX_ROWS: i64 = 1000;

/// The retry rules one worker runs with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryPolicy {
    pub(crate) max_attempts: u32,
    pub(crate) backoff_base: Duration,
    pub(crate) retry_after_cap: Duration,
    pub(crate) max_retrying: usize,
}

impl RetryPolicy {
    pub(crate) const PRODUCTION: RetryPolicy = RetryPolicy {
        max_attempts: MAX_ATTEMPTS,
        backoff_base: RETRY_BACKOFF_BASE,
        retry_after_cap: RETRY_AFTER_CAP,
        max_retrying: MAX_RETRYING,
    };

    /// One attempt and nothing else: the behaviour of the worker before VEZHA-116 (test builds:
    /// the bound tests and `run` in a test process).
    #[cfg(test)]
    pub(crate) const NONE: RetryPolicy = RetryPolicy {
        max_attempts: 1,
        backoff_base: Duration::ZERO,
        retry_after_cap: Duration::ZERO,
        max_retrying: 0,
    };

    /// The wait after `failed` failed attempts (1 -> base, 2 -> 4 x base, ...), at the larger of
    /// that and what a 429 asked for, the ask bounded by the cap.
    pub(crate) fn wait_after(&self, failed: u32, retry_after: Option<Duration>) -> Duration {
        let steps = failed.saturating_sub(1).min(6);
        let backoff = self.backoff_base.saturating_mul(4u32.pow(steps));
        match retry_after {
            Some(ask) => backoff.max(ask.min(self.retry_after_cap)),
            None => backoff,
        }
    }
}

/// What kind of failure ended an attempt. The names are the values of the `error_class` column
/// and of the log field: fixed words, never text that came from a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureClass {
    /// A bound was hit (HTTP, SMTP connect, or the outer bound of the attempt). Transient.
    Timeout,
    /// A connection that was refused, reset, dropped or never made. Transient.
    Network,
    /// Telegram answered 5xx. Transient.
    ServerError,
    /// Telegram answered 429. Transient.
    RateLimited,
    /// The relay answered with a 4xx reply. Transient.
    SmtpTransient,
    /// Telegram answered 4xx (not 429) or another status that is not a success. Permanent.
    ClientError,
    /// The relay answered with a 5xx reply. Permanent.
    SmtpPermanent,
    /// A TLS or client error of the mail transport. Permanent.
    SmtpSetup,
    /// An address, a sender or a relay setting that cannot be turned into a message. Permanent.
    InvalidRequest,
}

impl FailureClass {
    pub(crate) fn is_transient(self) -> bool {
        matches!(
            self,
            FailureClass::Timeout
                | FailureClass::Network
                | FailureClass::ServerError
                | FailureClass::RateLimited
                | FailureClass::SmtpTransient
        )
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            FailureClass::Timeout => "timeout",
            FailureClass::Network => "network",
            FailureClass::ServerError => "server_error",
            FailureClass::RateLimited => "rate_limited",
            FailureClass::SmtpTransient => "smtp_transient",
            FailureClass::ClientError => "client_error",
            FailureClass::SmtpPermanent => "smtp_permanent",
            FailureClass::SmtpSetup => "smtp_setup",
            FailureClass::InvalidRequest => "invalid_request",
        }
    }

    /// The class of a mail failure from the words `send_email_classified` uses.
    pub(crate) fn from_mail(class: &str) -> FailureClass {
        match class {
            "smtp_permanent" => FailureClass::SmtpPermanent,
            "smtp_setup" => FailureClass::SmtpSetup,
            "smtp_transient" => FailureClass::SmtpTransient,
            "timeout" => FailureClass::Timeout,
            "invalid_request" => FailureClass::InvalidRequest,
            _ => FailureClass::Network,
        }
    }

    /// The class of a Telegram answer that was not a success.
    pub(crate) fn from_telegram_status(status: u16) -> FailureClass {
        match status {
            429 => FailureClass::RateLimited,
            500..=599 => FailureClass::ServerError,
            _ => FailureClass::ClientError,
        }
    }
}

/// How one attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttemptFailure {
    pub(crate) class: FailureClass,
    /// What a 429 asked for (the `retry_after` of the body or the `Retry-After` header).
    pub(crate) retry_after: Option<Duration>,
}

impl AttemptFailure {
    pub(crate) fn of(class: FailureClass) -> Self {
        AttemptFailure {
            class,
            retry_after: None,
        }
    }
}

/// The seconds a Telegram 429 asks to wait: `parameters.retry_after` of the JSON body, else the
/// `Retry-After` header. A value that is not a whole number of seconds is ignored.
pub(crate) fn retry_after_of(body: &str, header: Option<&str>) -> Option<Duration> {
    let from_body = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("parameters")?.get("retry_after")?.as_u64());
    let seconds = from_body.or_else(|| header.and_then(|h| h.trim().parse::<u64>().ok()))?;
    Some(Duration::from_secs(seconds))
}

pub(crate) type SleepFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What the worker waits with between attempts. Production sleeps; a test hands in one that
/// records the wait and returns at once.
#[derive(Clone)]
pub(crate) struct Sleeper(Arc<dyn Fn(Duration) -> SleepFuture + Send + Sync>);

impl Sleeper {
    pub(crate) fn tokio() -> Self {
        Sleeper(Arc::new(|d| Box::pin(tokio::time::sleep(d))))
    }

    #[cfg(test)]
    pub(crate) fn new(f: impl Fn(Duration) -> SleepFuture + Send + Sync + 'static) -> Self {
        Sleeper(Arc::new(f))
    }

    pub(crate) async fn sleep(&self, d: Duration) {
        (self.0)(d).await;
    }
}

/// What identifies a delivery in a dead letter, taken from the request.
#[derive(Clone, Debug)]
pub(crate) struct DeadLetter {
    pub(crate) incident_id: Option<Uuid>,
    /// `alert`, `group_alert`, `resolved` or `other` (from the subject of the request).
    pub(crate) kind: &'static str,
    /// `Email` or `Telegram`.
    pub(crate) channel_type: &'static str,
    pub(crate) attempts: u32,
    pub(crate) error_class: &'static str,
}

/// The incident id of a request: the `Incident ID: <uuid>` line of every message the evaluator
/// writes (the Telegram formatter reads the same line).
///
/// The LAST such line counts. The evaluator writes its own line after every piece of text a user
/// controls (the server name and the group name come before it; after it only the link, built
/// from ids, follows), so a name that carries a line break and `Incident ID: <another id>` cannot
/// put another incident into the dead letter (QA, VEZHA-116).
pub(crate) fn incident_id_of(body: &str) -> Option<Uuid> {
    body.lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("Incident ID:"))
        .and_then(|id| id.trim().parse().ok())
}

/// The kind of a request, from its subject: `Resolved: ...`, `Alert Group: ...`, `Alert: ...`.
pub(crate) fn kind_of(subject: &str) -> &'static str {
    if subject.starts_with("Resolved") {
        "resolved"
    } else if subject.starts_with("Alert Group") {
        "group_alert"
    } else if subject.starts_with("Alert") {
        "alert"
    } else {
        "other"
    }
}

/// Writes the dead letter and prunes the table to [`DEAD_LETTER_MAX_ROWS`]. The channel id is
/// looked up by the request's owner, type and configuration (the evaluator's request does not
/// carry it): `NULL` when the channel has been deleted since, the oldest of identical channels
/// otherwise. The configuration is used for the lookup only; it is never stored or logged.
pub(crate) async fn record_dead_letter(
    pool: &PgPool,
    user_id: Uuid,
    config_json: &str,
    letter: &DeadLetter,
) -> Result<(), String> {
    let client = pool.get().await.map_err(|_| "no database connection")?;
    let channel_id: Option<Uuid> = client
        .query_opt(
            "SELECT id FROM notification_channels \
             WHERE user_id = $1 AND type = $2 AND config_json = $3 \
             ORDER BY created_at, id LIMIT 1",
            &[&user_id, &letter.channel_type, &config_json],
        )
        .await
        .map_err(|e| format!("channel lookup failed: {e}"))?
        .map(|row| row.get(0));
    let attempts = letter.attempts as i32;
    client
        .execute(
            "INSERT INTO notification_dead_letters \
             (channel_id, incident_id, kind, channel_type, attempts, error_class) \
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[
                &channel_id,
                &letter.incident_id,
                &letter.kind,
                &letter.channel_type,
                &attempts,
                &letter.error_class,
            ],
        )
        .await
        .map_err(|e| format!("insert failed: {e}"))?;
    client
        .execute(
            "DELETE FROM notification_dead_letters WHERE id <= \
             (SELECT id FROM notification_dead_letters ORDER BY id DESC OFFSET $1 LIMIT 1)",
            &[&DEAD_LETTER_MAX_ROWS],
        )
        .await
        .map_err(|e| format!("prune failed: {e}"))?;
    warn!(
        channel_id = ?channel_id,
        incident_id = ?letter.incident_id,
        kind = letter.kind,
        channel_type = letter.channel_type,
        attempts = letter.attempts,
        error_class = letter.error_class,
        "[0x00060030] a notification could not be delivered and was dead-lettered"
    );
    Ok(())
}
