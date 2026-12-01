//! VEZHA-36 O5b: the agent gateway's relay: the way to an agent whose connection lives on another node, over the event bus.
//!
//! * [`client`]: [`RelayAgentLink`], the `AgentGateway` implementation the business node composes behind the routing gateway;
//! * [`wire`]: the JSON request and reply and the `transport_error` words, shared with the ingress node's handler.
//!
//! Layer `adapters` of `ci/arch/architecture.toml` (an adapter of the gateway port over the bus port): it names application types
//! and the backend's NATS vocabulary (`nats_calls`, which spells no subject), never a backend module of the hub or the http side.

mod client;
pub(crate) mod wire;

pub(crate) use client::RelayAgentLink;
#[cfg(test)]
pub(crate) use client::bus_error;

#[cfg(test)]
mod wire_tests;
