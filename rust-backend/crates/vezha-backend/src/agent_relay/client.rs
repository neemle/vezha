//! VEZHA-36 O5b: the relay client, the second implementation of the agent gateway port: it reaches an agent whose connection is on
//! ANOTHER node, through the event bus. Today's `execute_command_via_nats` and the publish of the agent upgrade, moved behind the
//! port; the ingress node that holds the agent answers them (`grpc_modes::nats_dispatch`, the same wire: [`super::wire`]).
//!
//! * `send_command`: ONE `request` on `vezha.cmd.<server>` (the subject comes from the registry, `Subjects::cmd`), 30 s over
//!   subscribe, flush, publish and the wait; a server with nobody listening answers at once ("no responders").
//! * `fire_command`: ONE publish of the SAME request on the same subject (no reply subject: the ingress node runs it as a command
//!   with a waiter and drops the answer; O-1 of the O5a QA: a new "fire" message would be ignored by an older ingress node).
//! * `open_tunnel`: the relayed browser sessions ([`super::tunnel`], O5c); `is_online` is `false` (a relay never knows) and `reachable` is
//!   `true` (it can publish, whoever holds the agent: VEZHA-36 O6);
//!   `live_session_counts` is the sessions this relay opened and that are not over (the hub no longer counts them: the routing gateway's
//!   sum counts each once).
//!
//! No backend type appears here, only the application's port types and the bus port. A failed step of the bus is ONE
//! [`GatewayError`] by [`bus_error`], whose text is the text the backend has always answered (`NATS subscribe: ...`).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;
use vezha_application::{
    AgentGateway, BusError, Command, CommandReply, EventBus, GatewayError, GatewayErrorKind,
    LiveSessionCounts, Route, SessionId, Subjects, Tunnel, TunnelKind,
};

use super::tunnel::{self, RelaySessions, TunnelOutGate};
use super::wire;

/// The one deadline of a relayed command: subscribe, flush, publish and the wait for the reply (O1b: the 30 s used to start after the
/// publish, and the old `flush` had no bound).
pub(crate) const RELAY_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// What a failed step of the bus is, as the gateway says it: the text and the kind of the answer the backend has always given
/// (the table of `## VEZHA-36 O1b`, "The relay codes": subscribe `0x000D0009`, flush `0x000D000A`, publish `0x000D000B`, no agent
/// `0x000D0011`, the lost reply `0x000D0014`, the relay's own wait `0x000D0015`). The facade maps the kind to the code
/// (`http/agent_answer.rs`, the one table).
pub(crate) fn bus_error(error: &BusError) -> GatewayError {
    let (kind, message) = match error {
        BusError::NoResponders | BusError::NotConfigured => (
            GatewayErrorKind::NoResponders,
            "Agent not connected".to_string(),
        ),
        BusError::Timeout => (GatewayErrorKind::Timeout, "Command timed out".to_string()),
        // the reply subscription closed after the publish: the command may have run, the answer is lost (not "not connected")
        BusError::ReplyLost => (GatewayErrorKind::ReplyLost, "Agent reply lost".to_string()),
        BusError::SubscribeFailed(e) => (
            GatewayErrorKind::RelaySubscribeFailed,
            format!("NATS subscribe: {e}"),
        ),
        BusError::FlushFailed(e) => (
            GatewayErrorKind::RelayFlushFailed,
            format!("NATS flush: {e}"),
        ),
        BusError::PublishFailed(e) | BusError::PayloadTooLarge(e) | BusError::Down(e) => (
            GatewayErrorKind::RelayPublishFailed,
            format!("NATS publish: {e}"),
        ),
        BusError::NotWired(e) => (
            GatewayErrorKind::RelayPublishFailed,
            format!("NATS publish: {e}"),
        ),
    };
    GatewayError {
        kind,
        route: Route::Relay,
        message,
    }
}

/// The relay over the event bus.
pub(crate) struct RelayAgentLink {
    bus: Arc<dyn EventBus>,
    timeout: Duration,
    /// The owner gate of the frames the tunnels receive (the hub's: its counters and its switch stay where `/metrics` reads them).
    gate: Arc<dyn TunnelOutGate>,
    /// The sessions this relay opened (the dashboard counts them: [`AgentGateway::live_session_counts`]).
    sessions: Arc<RelaySessions>,
}

impl RelayAgentLink {
    pub(crate) fn new(bus: Arc<dyn EventBus>, gate: Arc<dyn TunnelOutGate>) -> Self {
        RelayAgentLink {
            bus,
            timeout: RELAY_COMMAND_TIMEOUT,
            gate,
            sessions: Arc::default(),
        }
    }

    /// TEST ONLY: a relay whose tunnels take every message of the agent for a payload (no hub behind the owner gate): the tests of the
    /// commands, which open no tunnel.
    #[cfg(test)]
    pub(crate) fn for_tests(bus: Arc<dyn EventBus>) -> Self {
        Self::new(bus, Arc::new(super::tunnel::AdmitEverything))
    }
}

#[async_trait]
impl AgentGateway for RelayAgentLink {
    async fn send_command(
        &self,
        server: Uuid,
        command: Command,
    ) -> Result<CommandReply, GatewayError> {
        let reply = self
            .bus
            .request(
                &Subjects::cmd(server),
                wire::encode_request(&command),
                self.timeout,
            )
            .await
            .map_err(|e| bus_error(&e))?;
        wire::decode_reply(&reply)
    }

    async fn fire_command(&self, server: Uuid, command: Command) -> Result<(), GatewayError> {
        crate::nats_calls::publish_cmd(&*self.bus, server, wire::encode_request(&command))
            .await
            .map_err(|e| bus_error(&e))
    }

    async fn open_tunnel(
        &self,
        server: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        tunnel::open(
            &self.bus,
            &self.gate,
            &self.sessions,
            server,
            session,
            kind,
            start,
        )
        .await
    }

    async fn is_online(&self, _server: Uuid) -> bool {
        false
    }

    /// A relay has a way to every server: it publishes on the bus and the node that holds the agent, if any, answers (VEZHA-36 O6: the
    /// second term of `remote_session_has_agent` of before, "a bus is configured"; the relay is composed only when there is one). It
    /// does NOT ask the bus whether anybody listens: the code of before did not either (a publish on a subject nobody listens on
    /// succeeds, so the VNC or docker-exec session of such an agent opens and stays silent until the relay's watchdog ends it).
    async fn reachable(&self, _server: Uuid) -> bool {
        true
    }

    async fn live_session_counts(&self, server: Option<Uuid>) -> LiveSessionCounts {
        self.sessions.counts(server)
    }
}
