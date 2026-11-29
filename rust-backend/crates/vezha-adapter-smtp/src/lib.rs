//! The SMTP adapter of the hexagon (VEZHA-36 O4): [`SmtpMailer`] implements the `Mailer` port of `vezha-application` over lettre (the
//! crate the backend already sends its mail with, at the same features), and [`DisabledMailer`] is the port of a deployment with no
//! relay. The crate reads no environment and no file: the composition root passes [`SmtpSettings`] (see
//! [`SmtpSettings::from_values`] for what the `SMTP_*` values mean).
//!
//! Behaviour is today's `send_email_classified` / `send_email_bounded` (`integration/mail.rs`), step for step: the message
//! (`message.rs`), the transport (`mailer.rs`), the class of a failure for the retry of the notification worker (`classify.rs`).
//! What differs on purpose: the TEXT of a failure comes from a fixed vocabulary (no address, credential, banner or reply text), and
//! the adapter logs neither the recipient nor the subject (the caller logs what it chooses to). Not linked into the backend yet: the
//! migration of the call sites is O4b (see rust-backend/TESTING.md, `## VEZHA-36 O4`).

mod classify;
mod config;
mod mailer;
mod message;

pub use config::{DEFAULT_PORT, SmtpSettings};
pub use mailer::{DisabledMailer, SmtpMailer};

#[cfg(test)]
mod classify_tests;
#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod mailer_tests;
