//! VEZHA-36 O6: the LOCAL implementation of the agent directory ports, an adapter over [`AgentHub`], which keeps owning the agents'
//! streams, their registrations, the latest sample of each, the ingest gates and the viewer counts of the on-demand collectors:
//! nothing of those moves, the adapter only delegates (the reads of the hub that the handlers of the HTTP side made themselves, until O6,
//! through `state.agent_hub`).
//!
//! * `connected_count`, `ip_mismatch_ignored`: the hub's own reads, unchanged.
//! * `latest_telemetry`: the hub holds the DECODED sample (`grpc::TelemetrySample`), the port speaks the bytes of its wire form (the
//!   application crate knows no protobuf type, and the cache port carries the same bytes): the sample is encoded on read, and the one
//!   decoder is the backend's (`http::telemetry_live::read_telemetry_sample`, which decodes the cache's bytes the same way). The wire
//!   form of a decoded sample decodes to the same sample (prost keeps no unknown fields), which `local_directory/contract_tests.rs` pins
//!   on samples of every shape.
//! * `viewer_joined`, `viewer_left`: the hub's `increment_viewers` / `decrement_viewers` by the name the hub knows the feature by
//!   ([`app::OnDemandFeature::as_str`]); the hub keeps the counts, the 5 s debounce and the push of the configuration (directly to the
//!   stream, or over the bus for an agent on another node).

use async_trait::async_trait;
use bytes::Bytes;
use prost::Message;
use vezha_application as app;

use super::*;

/// The agents that are connected to THIS node, as the handlers read them.
pub(crate) struct LocalAgentDirectory {
    hub: Arc<AgentHub>,
}

impl LocalAgentDirectory {
    pub(crate) fn new(hub: Arc<AgentHub>) -> Self {
        LocalAgentDirectory { hub }
    }
}

#[async_trait]
impl app::AgentDirectory for LocalAgentDirectory {
    async fn connected_count(&self) -> usize {
        self.hub.connected_count().await
    }

    async fn latest_telemetry(&self, server: Uuid) -> Option<Bytes> {
        self.hub
            .latest_telemetry(server)
            .await
            .map(|sample| Bytes::from(sample.encode_to_vec()))
    }

    fn ip_mismatch_ignored(&self, server: Uuid) -> bool {
        self.hub.ip_mismatch_ignored_of(server)
    }
}

#[async_trait]
impl app::TelemetryViewers for LocalAgentDirectory {
    async fn viewer_joined(&self, server: Uuid, feature: app::OnDemandFeature) -> u32 {
        self.hub.increment_viewers(server, feature.as_str()).await
    }

    async fn viewer_left(&self, server: Uuid, feature: app::OnDemandFeature) {
        self.hub.decrement_viewers(server, feature.as_str()).await
    }
}

#[cfg(test)]
mod contract_tests;
