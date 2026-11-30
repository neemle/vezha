//! `SmtpMailer` (the `Mailer` port over lettre) and `DisabledMailer` (the port when `SMTP_*` is unset).
//!
//! One send is one connection and one message (no pool): connect (bounded by `MailLimits::connect_timeout`, lettre applies it to the TCP
//! connect only), `EHLO`, `STARTTLS` (REQUIRED, then `EHLO` again), `AUTH` (PLAIN or LOGIN, whichever the relay offers, only after the TLS
//! upgrade; the credentials are sent even when empty, as today), `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`; the outer bound
//! `MailLimits::total_timeout` covers all of it.
//!
//! The dialogue is driven with lettre's own connection (`AsyncSmtpConnection`: connect, `starttls`, `auth`, `send`, `abort`), the very calls its
//! transport makes for `send_raw`, and not through the transport (VEZHA-36 O4b): the transport cannot say HOW FAR a send got when the outer
//! bound ends it, and that decides what a caller may do next (see below).
//!
//! **After the message is accepted the send is a success.** The relay's `250` to the end of the data is the moment it takes over the message.
//! Everything after it (the `QUIT`) is a courtesy: an error reply or a hang-up there was always ignored, and a relay that never answers the `QUIT`
//! used to turn a DELIVERED mail into a timeout at the outer bound, which the notification worker RETRIES (a duplicate alert) and which makes
//! `send-otp` fail for a code that was mailed. Now the wait for the `QUIT` has a bound of its own ([`QUIT_GRACE`]) and ends in `Ok`; if the outer
//! bound ends the send while the `QUIT` is on its way, the answer is `Ok` as well. What stays a failure (and is retried by the worker, at-least-once):
//! everything BEFORE the `250` to the end of the data, a relay that took the whole message and never said so included (the client cannot know).
//!
//! Cancel safety: nothing outlives the future. Dropped at any await point, the connection is closed (no `QUIT`) and no state
//! is left behind; the relay may or may not have accepted the message when the drop came after the end of the data
//! (at-least-once: a caller that retries a send it never saw the result of can deliver twice).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use lettre::address::Envelope;
use lettre::transport::smtp::Error as SmtpError;
use lettre::transport::smtp::authentication::{Credentials, DEFAULT_MECHANISMS};
use lettre::transport::smtp::client::{AsyncSmtpConnection, Certificate, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

use crate::classify::{self, Facts};
use crate::config::{self, SmtpSettings};
use crate::message::{self, BuildFailure};

/// How long the relay has to answer the `QUIT` that follows an accepted message. It is a courtesy: the message is the relay's already.
const QUIT_GRACE: Duration = Duration::from_secs(2);

fn failed(stage: MailStage, class: MailFailureClass, detail: &str) -> MailError {
    MailError::Failed {
        stage,
        class,
        detail: detail.to_string(),
    }
}

/// How the connection to the relay is protected, as one send needs it.
enum Mode {
    /// `STARTTLS` is required: the parameters are the host name and the roots the certificate is checked against.
    StartTls(TlsParameters),
    /// No TLS, a relay on this machine (tests only: the settings refuse any other host).
    Plain,
}

/// The mail relay over SMTP.
pub struct SmtpMailer {
    settings: SmtpSettings,
}

impl SmtpMailer {
    /// A mailer for `settings`. Nothing is connected until the first send.
    pub fn new(settings: SmtpSettings) -> Self {
        SmtpMailer { settings }
    }

    /// The protection of the connection of one send.
    fn mode(&self) -> Result<Mode, MailError> {
        let setup_error = || {
            failed(
                MailStage::RelaySetup,
                MailFailureClass::InvalidRequest,
                classify::RELAY_SETUP,
            )
        };
        let s = &self.settings;
        match &s.tls {
            config::Tls::StartTlsRequired { extra_roots } => {
                let mut params = TlsParameters::builder(s.host.clone());
                for der in extra_roots {
                    let root = Certificate::from_der(der.clone()).map_err(|_| setup_error())?;
                    params = params.add_root_certificate(root);
                }
                Ok(Mode::StartTls(params.build().map_err(|_| setup_error())?))
            }
            config::Tls::PlaintextLoopback => {
                if config::is_loopback_host(&s.host) {
                    Ok(Mode::Plain)
                } else {
                    Err(setup_error())
                }
            }
        }
    }

    /// The dialogue of one send, up to and including the `QUIT`. `accepted` is set the moment the relay says `250` to the end of the data.
    async fn dialogue(
        &self,
        mode: Mode,
        envelope: &Envelope,
        bytes: &[u8],
        connect_timeout: Duration,
        accepted: &AtomicBool,
    ) -> Result<(), SmtpError> {
        let s = &self.settings;
        let hello = ClientId::default();
        let mut connection = AsyncSmtpConnection::connect_tokio1(
            (s.host.as_str(), s.port),
            Some(connect_timeout),
            &hello,
            None,
            None,
        )
        .await?;
        if let Mode::StartTls(params) = mode {
            connection.starttls(params, &hello).await?;
        }
        connection
            .auth(
                DEFAULT_MECHANISMS,
                &Credentials::new(s.user.clone(), s.pass.clone()),
            )
            .await?;
        connection.send(envelope, bytes).await?;
        accepted.store(true, Ordering::SeqCst);
        // the QUIT (lettre's `abort` sends it, waits for the answer and closes the socket): a courtesy, with a bound of its own
        if tokio::time::timeout(QUIT_GRACE, connection.abort())
            .await
            .is_err()
        {
            tracing::debug!("mail relay: the QUIT was not answered, the message was accepted");
        }
        Ok(())
    }

    async fn send_within(
        &self,
        mail: &Mail,
        connect_timeout: Duration,
        accepted: &AtomicBool,
    ) -> Result<(), MailError> {
        let (envelope, bytes) =
            message::build_checked(&self.settings.from, mail).map_err(|why| match why {
                BuildFailure::InvalidFrom => failed(
                    MailStage::InvalidFrom,
                    MailFailureClass::InvalidRequest,
                    classify::INVALID_FROM,
                ),
                BuildFailure::InvalidTo => failed(
                    MailStage::InvalidTo,
                    MailFailureClass::InvalidRequest,
                    classify::INVALID_TO,
                ),
                BuildFailure::BuildMessage => failed(
                    MailStage::BuildMessage,
                    MailFailureClass::InvalidRequest,
                    classify::BUILD_MESSAGE,
                ),
            })?;
        let mode = self.mode()?;
        match self
            .dialogue(mode, &envelope, &bytes, connect_timeout, accepted)
            .await
        {
            Ok(()) => {
                tracing::debug!("mail relay: sent");
                Ok(())
            }
            Err(error) => {
                let facts = Facts::of(&error);
                let class = facts.class();
                tracing::warn!(class = class.as_str(), "mail relay: the send failed");
                Err(MailError::Failed {
                    stage: MailStage::Send,
                    class,
                    detail: facts.detail(),
                })
            }
        }
    }
}

impl std::fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpMailer")
            .field("settings", &self.settings)
            .finish()
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: &Mail, limits: MailLimits) -> Result<(), MailError> {
        let accepted = AtomicBool::new(false);
        match tokio::time::timeout(
            limits.total_timeout,
            self.send_within(mail, limits.connect_timeout, &accepted),
        )
        .await
        {
            Ok(result) => result,
            // the outer bound ended the send AFTER the relay took the message (the QUIT was on its way): it is delivered
            Err(_) if accepted.load(Ordering::SeqCst) => {
                tracing::debug!("mail relay: the bound ended the QUIT, the message was accepted");
                Ok(())
            }
            Err(_) => {
                tracing::warn!("mail relay: the dialogue timed out");
                Err(MailError::Failed {
                    stage: MailStage::TimedOut,
                    class: MailFailureClass::Timeout,
                    detail: format!(
                        "failed to send email: timed out after {} ms",
                        limits.total_timeout.as_millis()
                    ),
                })
            }
        }
    }
}

/// The mailer of a deployment with no `SMTP_*` settings: every send says so and touches nothing (no address is parsed, no socket
/// is opened). The callers that skip mail today when `smtp_config` is `None` skip it on [`MailError::NotConfigured`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledMailer;

#[async_trait]
impl Mailer for DisabledMailer {
    async fn send(&self, _mail: &Mail, _limits: MailLimits) -> Result<(), MailError> {
        Err(MailError::NotConfigured)
    }

    fn is_configured(&self) -> bool {
        false
    }
}
