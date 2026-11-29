//! The failure of a send as the port says it: a class for the retry of the notification worker and a text from a FIXED vocabulary.
//!
//! The class is today's `if e.is_permanent() .. else if e.is_tls() || e.is_client() .. else if e.is_transient() .. else if
//! e.is_timeout() .. else network`, in that order. The text is NOT today's: `send_email_classified` returned lettre's text with the
//! recipient scrubbed out (`redact_mail_address`), which still carried whatever the relay chose to say (a banner, a quoted
//! address in another spelling, an escape sequence). Here the text is one of the phrases below plus, for a reply of the relay, its
//! three-digit code (digits only); nothing the relay, the address or the configuration said is repeated (VEZHA-36 O4).

use lettre::transport::smtp::Error as SmtpError;
use vezha_application::MailFailureClass;

/// What lettre says about a failed send, as plain facts (so the table below can be tested without building lettre errors).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) permanent: bool,
    pub(crate) tls: bool,
    pub(crate) client: bool,
    pub(crate) transient: bool,
    pub(crate) timeout: bool,
    /// The three digits of the reply code, when the failure is a 4xx / 5xx reply.
    pub(crate) code: Option<[u8; 3]>,
}

impl Facts {
    pub(crate) fn of(error: &SmtpError) -> Facts {
        Facts {
            permanent: error.is_permanent(),
            tls: error.is_tls(),
            client: error.is_client(),
            transient: error.is_transient(),
            timeout: error.is_timeout(),
            code: error.status().and_then(|code| {
                let digits = code.to_string();
                let digits = digits.as_bytes();
                (digits.len() == 3 && digits.iter().all(u8::is_ascii_digit))
                    .then(|| [digits[0], digits[1], digits[2]])
            }),
        }
    }

    /// Today's order: a 5xx reply first, then a TLS or client problem, then a 4xx reply, then a timeout, else the network.
    pub(crate) fn class(&self) -> MailFailureClass {
        if self.permanent {
            MailFailureClass::SmtpPermanent
        } else if self.tls || self.client {
            MailFailureClass::SmtpSetup
        } else if self.transient {
            MailFailureClass::SmtpTransient
        } else if self.timeout {
            MailFailureClass::Timeout
        } else {
            MailFailureClass::Network
        }
    }

    /// The text of the failure: a fixed phrase for the class (+ the reply code when there is one).
    pub(crate) fn detail(&self) -> String {
        let code = match self.code {
            Some(digits) => format!(
                " ({}{}{})",
                digits[0] as char, digits[1] as char, digits[2] as char
            ),
            None => String::new(),
        };
        let phrase = match self.class() {
            MailFailureClass::SmtpPermanent => "the relay refused the mail for good",
            MailFailureClass::SmtpSetup => {
                "the relay could not be used as configured (TLS, authentication or an extension)"
            }
            MailFailureClass::SmtpTransient => "the relay asked to try again later",
            MailFailureClass::Timeout => "the connection to the relay timed out",
            MailFailureClass::Network | MailFailureClass::InvalidRequest => {
                "the connection to the relay failed or was dropped"
            }
        };
        format!("failed to send email: {phrase}{code}")
    }
}

/// The fixed texts of the failures that happen before any network.
pub(crate) const INVALID_FROM: &str = "invalid from address";
pub(crate) const INVALID_TO: &str = "invalid to address";
pub(crate) const BUILD_MESSAGE: &str = "failed to build email";
pub(crate) const RELAY_SETUP: &str = "SMTP relay error";
