//! `SmtpMailer` (the `Mailer` port over lettre) and `DisabledMailer` (the port when `SMTP_*` is unset).
//!
//! One send is one connection and one message (no pool: lettre's `pool` feature is off, as in the backend): connect (bounded by
//! `MailLimits::connect_timeout`, lettre applies it to the TCP connect only), `EHLO localhost`, `STARTTLS` (REQUIRED, then `EHLO`
//! again), `AUTH` (PLAIN or LOGIN, whichever the relay offers, only after the TLS upgrade; the credentials are sent even when empty,
//! as today), `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`; the outer bound `MailLimits::total_timeout` covers all of it.
//!
//! Cancel safety: nothing outlives the future. Dropped at any await point, the connection is closed (no `QUIT`) and no state
//! is left behind; the relay may or may not have accepted the message when the drop came after the end of the data
//! (at-least-once: a caller that retries a send it never saw the result of can deliver twice).

use async_trait::async_trait;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

use crate::classify::{self, Facts};
use crate::config::{self, SmtpSettings};
use crate::message::{self, BuildFailure};

fn failed(stage: MailStage, class: MailFailureClass, detail: &str) -> MailError {
    MailError::Failed {
        stage,
        class,
        detail: detail.to_string(),
    }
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

    /// The transport of one send: the relay, the credentials, the connect bound.
    fn transport(
        &self,
        connect_timeout: std::time::Duration,
    ) -> Result<AsyncSmtpTransport<Tokio1Executor>, MailError> {
        let setup_error = || {
            failed(
                MailStage::RelaySetup,
                MailFailureClass::InvalidRequest,
                classify::RELAY_SETUP,
            )
        };
        let s = &self.settings;
        let relay = match &s.tls {
            config::Tls::StartTlsRequired { extra_roots } if extra_roots.is_empty() => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&s.host)
                    .map_err(|_| setup_error())?
            }
            config::Tls::StartTlsRequired { extra_roots } => {
                let mut params = TlsParameters::builder(s.host.clone());
                for der in extra_roots {
                    let root = Certificate::from_der(der.clone()).map_err(|_| setup_error())?;
                    params = params.add_root_certificate(root);
                }
                let params = params.build().map_err(|_| setup_error())?;
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(s.host.as_str())
                    .port(config::DEFAULT_PORT)
                    .tls(Tls::Required(params))
            }
            config::Tls::PlaintextLoopback => {
                if !config::is_loopback_host(&s.host) {
                    return Err(setup_error());
                }
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(s.host.as_str())
            }
        };
        Ok(relay
            .port(s.port)
            .credentials(Credentials::new(s.user.clone(), s.pass.clone()))
            .timeout(Some(connect_timeout))
            .build())
    }

    async fn send_within(
        &self,
        mail: &Mail,
        connect_timeout: std::time::Duration,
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
        let transport = self.transport(connect_timeout)?;
        match transport.send_raw(&envelope, &bytes).await {
            Ok(_) => {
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
        match tokio::time::timeout(
            limits.total_timeout,
            self.send_within(mail, limits.connect_timeout),
        )
        .await
        {
            Ok(result) => result,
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
