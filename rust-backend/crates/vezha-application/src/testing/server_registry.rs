//! The server registry double (VEZHA-29 S-RAW-7): the rules of the port over plain collections: clusters, servers in creation order,
//! incidents with their events, reconnect codes and the rows of the legacy table. A delete is ALL or NOTHING (a step that is made to fail
//! changes nothing, as the real transaction rolls back), and `fail_with` scripts a failing store. The double plays the
//! [`RegistryFixture`] of the contract suite for itself.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::entities::Server;

use super::clock::ManualClock;
use super::contract_server_registry::{DeleteStep, Held, RegistryFixture};
use super::favorites::counter_id;
use crate::clock::Clock;
use crate::repo::RepoError;
use crate::server_registry::{AliasChange, ServerRegistry, ServerUpdate};

struct Incident {
    server: Uuid,
    events: usize,
}

#[derive(Default)]
struct State {
    clusters: Vec<Uuid>,
    servers: Vec<Server>,
    incidents: Vec<Incident>,
    codes: Vec<Uuid>,
    legacy: Vec<Uuid>,
    broken: Option<DeleteStep>,
    failing: Option<RepoError>,
    issued: usize,
}

/// The in-memory server registry.
pub struct InMemoryServerRegistry {
    clock: Arc<ManualClock>,
    state: Mutex<State>,
}

impl InMemoryServerRegistry {
    /// An empty registry stamping every server with `clock` (which a server creation moves on by a second, so creation order is time order).
    pub fn new(clock: Arc<ManualClock>) -> Self {
        InMemoryServerRegistry {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn up(&self) -> Result<MutexGuard<'_, State>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state),
        }
    }
}

#[async_trait]
impl ServerRegistry for InMemoryServerRegistry {
    async fn list_by_cluster(&self, cluster: Uuid) -> Result<Vec<Server>, RepoError> {
        let state = self.up()?;
        let mut found: Vec<Server> = state
            .servers
            .iter()
            .filter(|s| s.cluster_id == cluster)
            .cloned()
            .collect();
        found.sort_by_key(|s| s.created_at);
        Ok(found)
    }

    async fn get(&self, server: Uuid) -> Result<Option<Server>, RepoError> {
        Ok(self.up()?.servers.iter().find(|s| s.id == server).cloned())
    }

    async fn update(
        &self,
        server: Uuid,
        update: ServerUpdate,
    ) -> Result<Option<Server>, RepoError> {
        let mut state = self.up()?;
        let Some(row) = state.servers.iter_mut().find(|s| s.id == server) else {
            return Ok(None);
        };
        if let Some(name) = update.name {
            row.name = name;
        }
        if let Some(mode) = update.ingest_mode {
            row.ingest_mode = mode;
        }
        match update.alias {
            AliasChange::Keep => {}
            AliasChange::Set(alias) => row.alias = Some(alias),
            AliasChange::Clear => row.alias = None,
        }
        Ok(Some(row.clone()))
    }

    async fn set_platform_paused(
        &self,
        server: Uuid,
        paused: bool,
    ) -> Result<Option<Server>, RepoError> {
        let mut state = self.up()?;
        let Some(row) = state.servers.iter_mut().find(|s| s.id == server) else {
            return Ok(None);
        };
        row.platform_paused = paused;
        Ok(Some(row.clone()))
    }

    async fn delete(&self, server: Uuid) -> Result<(), RepoError> {
        let mut state = self.up()?;
        if state.servers.iter().all(|s| s.id != server) {
            return Ok(());
        }
        // all or nothing: a step that fails changes nothing (the real unit rolls back, the legacy row with it)
        if let Some(step) = state.broken {
            return Err(RepoError::Internal(format!(
                "the {step:?} step of the delete failed"
            )));
        }
        state.legacy.retain(|s| *s != server);
        state.incidents.retain(|i| i.server != server);
        state.codes.retain(|s| *s != server);
        state.servers.retain(|s| s.id != server);
        Ok(())
    }
}

#[async_trait]
impl RegistryFixture for InMemoryServerRegistry {
    async fn cluster(&self) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = counter_id(0x5e01, state.issued);
        state.clusters.push(id);
        id
    }

    async fn server(&self, cluster: Uuid, name: &str) -> Uuid {
        self.clock.advance_seconds(1);
        let mut state = self.lock();
        state.issued += 1;
        let id = counter_id(0x5e02, state.issued);
        state.servers.push(Server {
            id,
            cluster_id: cluster,
            name: name.to_string(),
            hostname: None,
            os: None,
            pinned_ip: None,
            platform_paused: false,
            ingest_mode: "Active".to_string(),
            alias: None,
            ip_stick_mode: true,
            created_at: self.clock.now(),
            agent_version: None,
            arch: None,
            last_ip: None,
            last_seen_at: None,
            has_gui: None,
        });
        id
    }

    async fn incident(&self, server: Uuid, events: usize) {
        self.lock().incidents.push(Incident { server, events });
    }

    async fn reconnect_code(&self, server: Uuid) {
        self.lock().codes.push(server);
    }

    async fn legacy_row(&self, server: Uuid) {
        self.lock().legacy.push(server);
    }

    async fn held(&self, server: Uuid) -> Held {
        let state = self.lock();
        Held {
            server: state.servers.iter().any(|s| s.id == server),
            incidents: state
                .incidents
                .iter()
                .filter(|i| i.server == server)
                .count(),
            events: state
                .incidents
                .iter()
                .filter(|i| i.server == server)
                .map(|i| i.events)
                .sum(),
            codes: state.codes.iter().filter(|s| **s == server).count(),
            legacy: state.legacy.iter().filter(|s| **s == server).count(),
        }
    }

    async fn break_step(&self, step: DeleteStep) {
        self.lock().broken = Some(step);
    }

    async fn repair(&self) {
        self.lock().broken = None;
    }
}
