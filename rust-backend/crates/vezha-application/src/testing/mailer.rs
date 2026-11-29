//! The mailer double: records what was sent, refuses an address that cannot be built into a message (before any "network"),
//! and fails on demand.

use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;

use crate::mailer::{Mail, MailError, MailFailureClass, MailLimits, MailStage, Mailer};

#[derive(Default)]
struct State {
    sent: Vec<(Mail, MailLimits)>,
    failures: Vec<MailError>,
    /// A mailer of a deployment with no relay (see `RecordingMailer::unconfigured`).
    unconfigured: bool,
}

/// A mailer that delivers to a list.
#[derive(Default)]
pub struct RecordingMailer {
    state: Mutex<State>,
}

/// A SHAPE check, not the address parser (VEZHA-36 O0 F10, O4): one `@`, something on both sides, no space, no control character.
/// The real adapter parses with lettre's `Mailbox`, which differs on the odd addresses (it accepts `Name <a@b.test>` and a quoted
/// local part, which this refuses; it refuses `a..b@b.test` and `a@b..test`, which this accepts): the contract suites only use
/// addresses on which the two agree (a plain `local@domain`, and the hostile shapes of `port_contract_mailer_hostile_input`), and the
/// exact parse is pinned by the adapter's golden tests (`vezha-adapter-smtp`).
fn is_plausible_address(address: &str) -> bool {
    let mut parts = address.splitn(2, '@');
    let (local, domain) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !address.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl RecordingMailer {
    /// A mailer that has sent nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// The mailer of a deployment with no relay: `is_configured` is `false` and every send is [`MailError::NotConfigured`] (before
    /// the address is looked at), like `DisabledMailer`.
    pub fn unconfigured() -> Self {
        let mailer = Self::default();
        mailer.lock().unconfigured = true;
        mailer
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every mail delivered so far, in order.
    pub fn sent(&self) -> Vec<Mail> {
        self.lock()
            .sent
            .iter()
            .map(|(mail, _)| mail.clone())
            .collect()
    }

    /// The limits each delivered mail was sent with.
    pub fn limits_used(&self) -> Vec<MailLimits> {
        self.lock().sent.iter().map(|(_, limits)| *limits).collect()
    }

    /// Makes the next send fail with `error` (one shot; several can be queued, first in first out).
    pub fn fail_next(&self, error: MailError) {
        self.lock().failures.push(error);
    }
}

#[async_trait]
impl Mailer for RecordingMailer {
    async fn send(&self, mail: &Mail, limits: MailLimits) -> Result<(), MailError> {
        let mut state = self.lock();
        if state.unconfigured {
            return Err(MailError::NotConfigured);
        }
        if !is_plausible_address(&mail.to) {
            return Err(MailError::Failed {
                stage: MailStage::InvalidTo,
                class: MailFailureClass::InvalidRequest,
                detail: "invalid to address".to_string(),
            });
        }
        if !state.failures.is_empty() {
            return Err(state.failures.remove(0));
        }
        state.sent.push((mail.clone(), limits));
        Ok(())
    }

    fn is_configured(&self) -> bool {
        !self.lock().unconfigured
    }
}
