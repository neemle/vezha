//! The SMTP adapter of the hexagon (VEZHA-36 O4): [`SmtpMailer`] implements the `Mailer` port of `vezha-application` over lettre (the
//! crate the backend already sends its mail with, at the same features), and [`DisabledMailer`] is the port of a deployment with no
//! relay. The crate reads no environment and no file: the composition root passes [`SmtpSettings`] (see
//! [`SmtpSettings::from_values`] for what the `SMTP_*` values mean).
//!
//! Behaviour is that of the backend's former `send_email_classified` / `send_email_bounded`, step for step: the message
//! (`message.rs`), the dialogue (`mailer.rs`), the class of a failure for the retry of the notification worker (`classify.rs`).
//! What differs on purpose: the TEXT of a failure comes from a fixed vocabulary (no address, credential, banner or reply text), the
//! adapter logs neither the recipient nor the subject (the caller logs what it chooses to), a message the relay has accepted is a
//! delivery whatever the relay does at the `QUIT`, and a blank host or sender is no relay. The backend links it since VEZHA-36 O4b
//! (see rust-backend/TESTING.md, `## VEZHA-36 O4` and `## VEZHA-36 O4b`); [`parse_mailbox`] is the sender's address parser for the
//! backend's own checks, so that the backend names no mail library.

mod address;
mod classify;
mod config;
mod mailer;
mod message;

pub use address::{ParsedMailbox, parse_mailbox};
pub use config::{DEFAULT_PORT, SmtpSettings};
pub use mailer::{DisabledMailer, SmtpMailer};

#[cfg(test)]
mod address_tests;
#[cfg(test)]
mod audit3_tests;
#[cfg(test)]
mod audit4_tests;
#[cfg(test)]
mod classify_tests;
#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod mailer_tests;
#[cfg(test)]
mod qa_audit2_tests;
#[cfg(test)]
mod qa_audit3_mime_tests;
#[cfg(test)]
mod qa_audit3_tests;
#[cfg(test)]
mod qa_audit4_tests;
