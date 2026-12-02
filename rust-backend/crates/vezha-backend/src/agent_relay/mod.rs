//! VEZHA-36 O5b / O5c: the agent gateway's relay: the way to an agent whose connection lives on another node, over the event bus.
//!
//! * [`client`]: [`RelayAgentLink`], the `AgentGateway` implementation the business node composes behind the routing gateway (the commands);
//! * [`tunnel`]: its tunnels (the browser sessions: subscribe, start, the owner gate, the silence watchdog, the stop, its own session count);
//! * [`wire`]: the JSON request and reply and the `transport_error` words, shared with the ingress node's handler.
//!
//! Layer `adapters` of `ci/arch/architecture.toml` (an adapter of the gateway port over the bus port): it names application types
//! and the backend's NATS vocabulary (`nats_calls`, which spells no subject), never a backend module of the hub or the http side. What it needs
//! of the hub (the owner gate of the tunnel's frames) it is GIVEN as a trait ([`TunnelOutGate`]); the hub implements it.

mod client;
mod tunnel;
pub(crate) mod wire;

pub(crate) use client::RelayAgentLink;
#[cfg(test)]
pub(crate) use client::bus_error;
#[cfg(test)]
pub(crate) use tunnel::{
    ModeRefusal, RESUB_MAX_ATTEMPTS, SILENCE_THRESHOLD, admit_mode_message, resub_backoff,
    tunnel_tx_for_tests,
};
pub(crate) use tunnel::{OutVerdict, TunnelOutGate};

#[cfg(test)]
mod tunnel_tests;
#[cfg(test)]
mod wire_tests;
