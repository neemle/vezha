//! The agent directory double (VEZHA-36 O6): agents that are connected or not, the samples they last sent, the ingest policy of their
//! streams and the viewers of their on-demand collectors, as plain maps. Deterministic: no timer (the hub's 5 s debounce of the last
//! leave belongs to the real implementation; the double only counts), no clock, no runtime.
//!
//! The double is both ports ([`AgentDirectory`] and [`TelemetryViewers`]), as the hub is behind the local implementation. It does not
//! share state with [`super::InMemoryAgents`]: a test that wants an agent to be both connected to the gateway and counted by the
//! directory connects it on both (they are two ports; in production the hub backs both, here nothing hides the pairing).

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::agent_directory::{AgentDirectory, OnDemandFeature, TelemetryViewers};

#[derive(Default)]
struct State {
    connected: HashSet<Uuid>,
    samples: HashMap<Uuid, Bytes>,
    ignored_for_address: HashSet<Uuid>,
    viewers: HashMap<(Uuid, OnDemandFeature), u32>,
}

/// The in-memory agent directory and viewers.
#[derive(Default)]
pub struct InMemoryAgentDirectory {
    state: Mutex<State>,
}

fn lock(directory: &InMemoryAgentDirectory) -> MutexGuard<'_, State> {
    directory
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

impl InMemoryAgentDirectory {
    /// No agent connected, no sample, no viewer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The agent of `server` connects. A second `connect` of a connected server is a newer stream that REPLACES the first: still one
    /// agent, and, as in the hub, the last sample stays until the newer stream sends one (the hub removes a sample only when the
    /// current stream ENDS). A first connect starts with no sample and no address policy.
    pub fn connect(&self, server: Uuid) {
        let mut state = lock(self);
        if state.connected.insert(server) {
            state.samples.remove(&server);
            state.ignored_for_address.remove(&server);
        }
    }

    /// The agent of `server` goes away: its sample and its address policy go with it.
    pub fn disconnect(&self, server: Uuid) {
        let mut state = lock(self);
        state.connected.remove(&server);
        state.samples.remove(&server);
        state.ignored_for_address.remove(&server);
    }

    /// The agent of `server` sends a sample (its wire bytes); refused (`false`, nothing stored) when no agent of it is connected,
    /// as the hub refuses the sample of a stream that no longer owns the registration.
    pub fn report(&self, server: Uuid, sample: Bytes) -> bool {
        let mut state = lock(self);
        if !state.connected.contains(&server) {
            return false;
        }
        state.samples.insert(server, sample);
        true
    }

    /// The stream of `server` is (or is no longer) decided Ignore for the reason IP_MISMATCH. Nothing happens for a server with no
    /// stream (the hub has no gate of it).
    pub fn ignore_for_address(&self, server: Uuid, ignored: bool) {
        let mut state = lock(self);
        if !state.connected.contains(&server) {
            return;
        }
        if ignored {
            state.ignored_for_address.insert(server);
        } else {
            state.ignored_for_address.remove(&server);
        }
    }

    /// How many viewers of `feature` of `server` there are.
    pub fn viewers(&self, server: Uuid, feature: OnDemandFeature) -> u32 {
        lock(self)
            .viewers
            .get(&(server, feature))
            .copied()
            .unwrap_or(0)
    }
}

#[async_trait]
impl AgentDirectory for InMemoryAgentDirectory {
    async fn connected_count(&self) -> usize {
        lock(self).connected.len()
    }

    async fn latest_telemetry(&self, server: Uuid) -> Option<Bytes> {
        lock(self).samples.get(&server).cloned()
    }

    fn ip_mismatch_ignored(&self, server: Uuid) -> bool {
        lock(self).ignored_for_address.contains(&server)
    }
}

#[async_trait]
impl TelemetryViewers for InMemoryAgentDirectory {
    async fn viewer_joined(&self, server: Uuid, feature: OnDemandFeature) -> u32 {
        let mut state = lock(self);
        let count = state.viewers.entry((server, feature)).or_insert(0);
        *count += 1;
        *count
    }

    async fn viewer_left(&self, server: Uuid, feature: OnDemandFeature) {
        let mut state = lock(self);
        let count = state.viewers.entry((server, feature)).or_insert(0);
        *count = count.saturating_sub(1);
    }
}
