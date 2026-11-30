//! The mailer port: one plain-text mail through the SMTP relay. Today `send_email_classified` /
//! `send_email_bounded` / `send_email_within` over `SmtpConfig` (`AppState::smtp_config`), called by `send-otp` and by
//! the notification worker; the adapter is `vezha-adapter-smtp` (O4) and owns the relay setup, the sender address and
//! the credentials (`SmtpConfig`), the connect bound and the outer bound on the whole dialogue (VEZHA-134).
//!
//! What stays with the CALLER: the redaction of the recipient in what it logs (`redact_mail_address`,
//! `mail_log_recipient`: they are pure and move to the domain), the fixed text a verification-mail failure answers with, the
//! retry policy of the notification worker (it reads [`MailFailureClass::as_str`]).

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::NotWired;

/// A plain-text mail. The sender is the adapter's configuration.
///
/// `Debug` is written by hand and prints LENGTHS only (VEZHA-36 O4b, QA-F6): the recipient is a third party's address and the body of
/// a verification mail IS the one-time code, so a `{mail:?}` in a log line, a panic message or an assertion must never carry them.
#[derive(Clone, PartialEq, Eq)]
pub struct Mail {
    /// The recipient address.
    pub to: String,
    /// The subject line.
    pub subject: String,
    /// The text body.
    pub body: String,
}

impl fmt::Debug for Mail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mail")
            .field("to_len", &self.to.len())
            .field("subject_len", &self.subject.len())
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// The two bounds of one send (the caller's: `send-otp` passes its own, the notification worker its `DeliveryLimits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailLimits {
    /// The bound on connecting to the relay (lettre applies it to the TCP connect only).
    pub connect_timeout: Duration,
    /// The bound on the whole dialogue; past it the send fails with [`MailStage::TimedOut`].
    pub total_timeout: Duration,
}

/// Where a send failed: one per error code of `send_email_classified` (`0x00FF0008..C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailStage {
    /// The configured sender address does not parse (`0x00FF0008`).
    InvalidFrom,
    /// The recipient address does not parse (`0x00FF0009`).
    InvalidTo,
    /// The message could not be built (`0x00FF000A`).
    BuildMessage,
    /// The relay setup failed (host, TLS) before any network (`0x00FF000B`).
    RelaySetup,
    /// The relay refused or dropped the send (`0x00FF000C`).
    Send,
    /// The outer bound on the dialogue ended it (`0x00FF000C`, a different text).
    TimedOut,
}

/// What kind of failure, for the retry of the notification worker (VEZHA-116): a fixed word each, never a reply text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailFailureClass {
    /// A 4xx reply: a later attempt can succeed.
    SmtpTransient,
    /// A 5xx reply (unknown mailbox, refused login): it cannot.
    SmtpPermanent,
    /// A TLS or client problem: it cannot.
    SmtpSetup,
    /// A timeout: it can pass.
    Timeout,
    /// A refused or dropped connection: it can pass.
    Network,
    /// An address, sender or relay setting that cannot be built into a message: it cannot.
    InvalidRequest,
}

impl MailFailureClass {
    /// The fixed word `notify::retry::FailureClass::from_mail` reads (byte-identical to today's).
    pub fn as_str(self) -> &'static str {
        match self {
            MailFailureClass::SmtpTransient => "smtp_transient",
            MailFailureClass::SmtpPermanent => "smtp_permanent",
            MailFailureClass::SmtpSetup => "smtp_setup",
            MailFailureClass::Timeout => "timeout",
            MailFailureClass::Network => "network",
            MailFailureClass::InvalidRequest => "invalid_request",
        }
    }
}

/// Why a send failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailError {
    /// The send failed at `stage`.
    Failed {
        /// Where.
        stage: MailStage,
        /// What kind, for the retry.
        class: MailFailureClass,
        /// The adapter's text, ALREADY scrubbed of the recipient (VEZHA-239): fit for the log, not for a caller.
        detail: String,
    },
    /// The configuration has no mail relay (`SMTP_*` unset). Callers that skip mail today when `smtp_config` is `None`
    /// skip it on this.
    NotConfigured,
    /// No adapter is wired ([`crate::Ports::unwired`]).
    NotWired(NotWired),
}

impl fmt::Display for MailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MailError::Failed { stage, detail, .. } => {
                write!(f, "mail failed at {stage:?}: {detail}")
            }
            MailError::NotConfigured => f.write_str("no mail relay is configured"),
            MailError::NotWired(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for MailError {}

/// The mail relay.
#[async_trait]
pub trait Mailer: Send + Sync {
    /// Sends `mail` within `limits`. An address that does not parse fails with [`MailStage::InvalidTo`] before any
    /// network is touched.
    async fn send(&self, mail: &Mail, limits: MailLimits) -> Result<(), MailError>;

    /// Whether a mail relay is configured (VEZHA-36 O4). `false` only for the mailer of a deployment with no `SMTP_*` settings
    /// (`DisabledMailer` of `vezha-adapter-smtp`, the double's `RecordingMailer::unconfigured`), whose every send is
    /// [`MailError::NotConfigured`]: the callers that must answer BEFORE any side effect (`send-otp` answers `0x00060009` before it
    /// reads the channel) or skip a delivery they would otherwise prepare (the notification worker's `prepare`) ask this instead of
    /// sending. Default `true`: a wired adapter is configured, and [`crate::Ports::unwired`] stays loud (its `send` says
    /// [`MailError::NotWired`], so a missing wiring is never mistaken for "mail is off").
    fn is_configured(&self) -> bool {
        true
    }
}
