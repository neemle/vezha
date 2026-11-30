//! `DisabledBus`: the bus of a deployment that has none (VEZHA-36 O1b).
//!
//! `NATS_URL` is optional: unset (or credentials the client cannot use, see `connect`) the backend runs with `nats_client: None`,
//! and every call site tests that `Option` and does without. Behind the port that state is this adapter: every call answers
//! [`BusError::NotConfigured`] and [`EventBus::is_configured`] says `false`. What each of today's sites does with no NATS (kept by
//! the facades of O1b, each pinned by a test in the backend):
//!
//! * the rule announcement (`announce_rules_changed`): nothing is published, the local cache entry is dropped;
//! * the agent command relay (`execute_agent_command`, the upgrade): 502 `ERR_AGENT_NOT_CONNECTED` "Agent not connected";
//! * the ingress node's listener (`run_nats_command_listener`): one line "NATS relay disabled (no client)", no subscription;
//! * the browser sessions (terminal, VNC, docker exec) of an agent that is not on this node: the socket is closed;
//! * the telemetry publish, the tunnel frames, the mode messages, the config push: nothing, no line.
//!
//! This is what `Ports` holds when the configuration names no NATS; `Ports::unwired` is what it holds when nobody wired one at all (a
//! bug of the composition root, not a configuration).

use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use vezha_application::{BusError, EventBus, Subject, SubjectPattern, Subscription};

/// A bus that is not configured: every call is [`BusError::NotConfigured`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledBus;

#[async_trait]
impl EventBus for DisabledBus {
    async fn publish(&self, _subject: &Subject, _payload: Bytes) -> Result<(), BusError> {
        Err(BusError::NotConfigured)
    }

    async fn request(
        &self,
        _subject: &Subject,
        _payload: Bytes,
        _timeout: Duration,
    ) -> Result<Bytes, BusError> {
        Err(BusError::NotConfigured)
    }

    async fn subscribe(
        &self,
        _pattern: &SubjectPattern,
    ) -> Result<Box<dyn Subscription>, BusError> {
        Err(BusError::NotConfigured)
    }

    fn is_configured(&self) -> bool {
        false
    }
}
