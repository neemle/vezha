// VEZHA-36 O4b: the composition of the mail port.
//
// ONE reader of the `SMTP_*` settings (`SmtpSettings::from_values`, in the adapter: what the values mean is written once there) and ONE
// function that turns them into the process's mailer. The two processes that send mail call the pair:
//
// * `business-api` (`assemble_app_state_with`): the mailer goes into `BusinessAdapters::mailer`, so into `AppState::ports`;
// * `notifications` (`spawn_aux_workers`): this mode builds neither `Ports` nor an `AppState`, so it composes its own mailer here and hands
//   it to `notify::run` (a `NotificationPorts` struct would hold this one field: it is added with the second port the worker needs).
//
// Production never turns TLS off: the only constructor used is `SmtpSettings::from_values` (STARTTLS required). The plain-loopback switch
// is named in test code only (`mail_stub::loopback_for_tests`, a `#[cfg(test)]` module), and the test builds apply it here.

use std::sync::Arc;

use vezha_adapter_smtp::{DisabledMailer, SmtpMailer, SmtpSettings};
use vezha_application::Mailer;

use crate::*;

/// The settings the `SMTP_*` variables mean (`SMTP_HOST`, `SMTP_FROM`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`): `None` unless both a
/// (non-blank) host and a (non-blank) sender are set. `lookup` is the environment in production (`env_lookup`) and a map in a test.
pub(crate) fn smtp_settings_from_lookup(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<SmtpSettings> {
    SmtpSettings::from_values(
        lookup("SMTP_HOST"),
        lookup("SMTP_FROM"),
        lookup("SMTP_PORT"),
        lookup("SMTP_USER"),
        lookup("SMTP_PASS"),
    )
}

/// The mailer of a process: the SMTP adapter for the settings, the disabled mailer for none (`send-otp` then answers `0x00060009` and
/// the notification worker drops an e-mail delivery). Logs once, as the two readers did: the relay's host and the sender, never a
/// credential.
pub(crate) fn compose_mailer(settings: Option<SmtpSettings>) -> Arc<dyn Mailer> {
    match settings {
        Some(settings) => {
            info!(host = %settings.host(), from = %settings.sender(), "SMTP configured");
            #[cfg(test)]
            let settings = crate::mail_stub::loopback_for_tests(settings);
            Arc::new(SmtpMailer::new(settings))
        }
        None => {
            warn!("SMTP env vars not configured; email sending disabled");
            Arc::new(DisabledMailer)
        }
    }
}

/// The mailer of the `notifications` process: composed from the environment, the same way `business-api` composes its own.
pub(crate) fn notification_mailer(lookup: &dyn Fn(&str) -> Option<String>) -> Arc<dyn Mailer> {
    compose_mailer(smtp_settings_from_lookup(lookup))
}
