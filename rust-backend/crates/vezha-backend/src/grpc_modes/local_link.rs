//! VEZHA-36 O5b: the LOCAL link, the first implementation of the agent gateway port: an adapter over [`AgentHub`], which keeps owning the
//! agents' streams, the 30 s waits, the command-waiter guard and the bounded sends (`send_bounded`): nothing of those moves, the link only
//! delegates (so the paused-time tests of the hub stay the proof that it adds nothing).
//!
//! * `send_command` / `fire_command`: the hub's own (`send_command`, `fire_command`); a hub error is a `String`, and ONE function,
//!   [`hub_error`], turns it into a [`GatewayError`] by the hub's classifier ([`HubErrorKind::classify`]); the text is the hub's, untouched
//!   (the VEZHA-211 outcome classifier reads it).
//! * `is_online` / `live_session_counts`: the hub's registry (the sessions whose agent's stream is on this node; the sessions relayed over the
//!   bus are the relay's: since O5c the hub counts none of them, so the routing gateway's sum counts each session once).
//! * `open_tunnel`: [`super::local_tunnel`] (O5c). It lives in this tree because it needs the hub's tunnel internals (the registration of a
//!   tunnel, the start on its generation, the guard's flags).

use async_trait::async_trait;
use bytes::Bytes;
use vezha_application as app;

use super::*;

/// The hub's answer to a command as the port says it: the agent's three fields, or the failure of the hub (see [`hub_error`]).
pub(crate) fn hub_result(
    result: Result<grpc::CommandResult, String>,
) -> Result<app::CommandReply, app::GatewayError> {
    match result {
        Ok(r) => Ok(app::CommandReply {
            success: r.success,
            output: r.output,
            error: r.error,
        }),
        Err(e) => Err(hub_error(e)),
    }
}

/// A failure of the HUB (a text) as a gateway error of the local route: the kind its classifier reads from the text
/// ([`HubErrorKind::classify`]: the exact words of the hub and, for "not connected", the prefix that the stuck-agent error also
/// starts with), the text untouched. The ONE place that turns the hub's strings into kinds on the business side; the ingress node's
/// reply (`transport_error`) goes through it too (`command_reply_json`).
pub(crate) fn hub_error(text: String) -> app::GatewayError {
    let kind = match HubErrorKind::classify(&text) {
        HubErrorKind::NotConnected => app::GatewayErrorKind::Offline,
        HubErrorKind::TimedOut => app::GatewayErrorKind::Timeout,
        HubErrorKind::SendFailed => app::GatewayErrorKind::SendFailed,
        HubErrorKind::WaiterDropped => app::GatewayErrorKind::WaiterDropped,
        HubErrorKind::Other => app::GatewayErrorKind::Other,
    };
    app::GatewayError {
        kind,
        route: app::Route::Local,
        message: text,
    }
}

/// The agents that are connected to THIS node.
pub(crate) struct LocalAgentLink {
    hub: Arc<AgentHub>,
}

impl LocalAgentLink {
    pub(crate) fn new(hub: Arc<AgentHub>) -> Self {
        LocalAgentLink { hub }
    }
}

#[async_trait]
impl app::AgentGateway for LocalAgentLink {
    async fn send_command(
        &self,
        server: Uuid,
        command: app::Command,
    ) -> Result<app::CommandReply, app::GatewayError> {
        hub_result(
            self.hub
                .send_command(server, command.kind, command.params)
                .await,
        )
    }

    async fn fire_command(
        &self,
        server: Uuid,
        command: app::Command,
    ) -> Result<(), app::GatewayError> {
        self.hub
            .fire_command(server, command.kind, command.params)
            .await
            .map_err(hub_error)
    }

    /// The browser tunnels of the agents on this node ([`super::local_tunnel`]): register, arm the stop, THEN start, on the generation the tunnel
    /// was recorded with.
    async fn open_tunnel(
        &self,
        server: Uuid,
        session: app::SessionId,
        kind: app::TunnelKind,
        start: Bytes,
    ) -> Result<app::Tunnel, app::GatewayError> {
        super::local_tunnel::open(&self.hub, server, session, kind, start).await
    }

    async fn is_online(&self, server: Uuid) -> bool {
        self.hub.is_online(server).await
    }

    async fn live_session_counts(&self, server: Option<Uuid>) -> app::LiveSessionCounts {
        let counts = match server {
            Some(server) => self.hub.live_session_counts_of(server).await,
            None => self.hub.live_session_counts().await,
        };
        app::LiveSessionCounts {
            terminals: counts.terminals,
            vnc: counts.vnc,
            docker_exec: counts.docker_exec,
        }
    }
}

// The tests of the link: the contract suites of the port against the real hub and the real relay, the rules of the commands and the routing
// that only the double's unit tests pinned, and a command end to end through the real `Ports`. (Declared below the production code, as
// every child of `grpc_modes` does: `source_corpus`.)
#[cfg(test)]
mod contract_tests;

#[cfg(test)]
mod e2e_tests;

#[cfg(test)]
mod rules_tests;

#[cfg(test)]
mod tunnel_rules_tests;

#[cfg(test)]
mod real_tunnel_tests;
