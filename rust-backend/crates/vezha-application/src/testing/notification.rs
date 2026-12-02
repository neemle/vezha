//! The notification channel double: records what was sent, validates a config the way a real channel does (the required fields
//! are there, no control character in a value), and fails on demand.

use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;

use crate::notification::{
    ChannelConfig, ChannelError, ChannelErrorKind, Delivery, NotificationChannel,
    NotificationMessage, SendLimits,
};

#[derive(Default)]
struct State {
    sent: Vec<(ChannelConfig, NotificationMessage, SendLimits)>,
    failures: Vec<ChannelError>,
}

/// A channel of one kind that delivers to a list.
pub struct RecordingChannel {
    kind: &'static str,
    required: &'static [&'static str],
    plain_required: &'static [&'static str],
    secrets: &'static [&'static str],
    state: Mutex<State>,
}

impl RecordingChannel {
    /// A channel of `kind` whose config must hold every name of `required` (non-empty, no control character). Every required
    /// name is a secret field (the strictest reading, so the suites exercise the redaction).
    pub fn new(kind: &'static str, required: &'static [&'static str]) -> Self {
        RecordingChannel {
            kind,
            required,
            plain_required: &[],
            secrets: required,
            state: Mutex::new(State::default()),
        }
    }

    /// A channel of `kind` whose config must hold every name of `secrets` (these are its secret fields) and of `plain` (these are
    /// not): the storage suites need a kind with both sorts of field, and one with no secret at all (`secrets` empty).
    pub fn with_fields(
        kind: &'static str,
        secrets: &'static [&'static str],
        plain: &'static [&'static str],
    ) -> Self {
        RecordingChannel {
            kind,
            required: secrets,
            plain_required: plain,
            secrets,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every message delivered so far, in order.
    pub fn sent(&self) -> Vec<NotificationMessage> {
        self.lock().sent.iter().map(|(_, m, _)| m.clone()).collect()
    }

    /// The config each delivered message was sent with.
    pub fn configs_used(&self) -> Vec<ChannelConfig> {
        self.lock().sent.iter().map(|(c, _, _)| c.clone()).collect()
    }

    /// The limits each delivered message was sent with.
    pub fn limits_used(&self) -> Vec<SendLimits> {
        self.lock().sent.iter().map(|(_, _, l)| *l).collect()
    }

    /// Makes the next send fail with `error` (one shot; several can be queued, first in first out).
    pub fn fail_next(&self, error: ChannelError) {
        self.lock().failures.push(error);
    }
}

#[async_trait]
impl NotificationChannel for RecordingChannel {
    fn kind(&self) -> &'static str {
        self.kind
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        self.secrets
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        self.plain_required
    }

    fn validate_config(&self, config: &ChannelConfig) -> Result<(), ChannelError> {
        for name in self.required.iter().chain(self.plain_required) {
            match config.get(name) {
                None => return Err(ChannelError::invalid_config(format!("{name} is required"))),
                Some(value) if value.trim().is_empty() => {
                    return Err(ChannelError::invalid_config(format!("{name} is empty")));
                }
                Some(value) if value.chars().any(char::is_control) => {
                    return Err(ChannelError::invalid_config(format!(
                        "{name} has a control character"
                    )));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    async fn send(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        limits: SendLimits,
    ) -> Result<Delivery, ChannelError> {
        self.validate_config(config)?;
        let mut state = self.lock();
        if !state.failures.is_empty() {
            return Err(state.failures.remove(0));
        }
        state.sent.push((config.clone(), message.clone(), limits));
        Ok(Delivery {
            remote_id: Some(format!("recorded-{}", state.sent.len())),
        })
    }
}

/// The error a failing destination answers with in the suites: a retryable one with a text that holds nothing secret.
pub fn unavailable_error() -> ChannelError {
    ChannelError::new(ChannelErrorKind::Unavailable, "http 503")
}
