//! The cluster directory double: the rules of the port over a plain map. The real table has foreign keys to its users, a double
//! of a port that reads one column has no use for them: the test makes the users it needs and the clusters it needs, and
//! `fail_with` scripts a failing store.
//!
//! The favourites double reads its clusters from the SAME registry (`InMemoryFavorites::over`): a cluster is one thing, as the
//! `clusters` table is one table to both adapters. The double also plays the [`ClusterFixture`] of the contract suite for itself.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::OwnerState;

use super::contract_clusters::ClusterFixture;
use super::favorites::counter_id;
use crate::cluster_access::{ClusterAccess, ClusterOwner};
use crate::clusters::ClusterDirectory;
use crate::repo::RepoError;

#[derive(Default)]
struct State {
    /// cluster -> owner
    owners: HashMap<Uuid, Uuid>,
    failing: Option<RepoError>,
    /// ids this registry has handed out (never reused, a removed cluster included)
    issued: usize,
    /// user -> the standing of the account (a user with no entry is a live account: the double has no `app_users`)
    standings: HashMap<Uuid, OwnerState>,
    /// server -> the cluster it belongs to (a server goes with its cluster)
    servers: HashMap<Uuid, Uuid>,
    /// (cluster, user) -> the role text of the member row
    members: HashMap<(Uuid, Uuid), String>,
    /// is the legacy grants table there? A fresh registry has no such table, like the baseline schema
    grants_table: bool,
    /// the rows of the legacy grants table (kept while the table is not there: dropping a table and creating it again is an
    /// empty table, see `set_grants_table`)
    grants: HashSet<(Uuid, Uuid)>,
}

/// The in-memory clusters.
#[derive(Default)]
pub struct InMemoryClusters {
    state: Mutex<State>,
}

impl InMemoryClusters {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a cluster owned by `owner`.
    pub fn add_cluster(&self, cluster: Uuid, owner: Uuid) {
        self.lock().owners.insert(cluster, owner);
    }

    /// Adds a cluster owned by `owner` under a fresh id (a counter laid into a `Uuid`: this crate has no random source).
    pub fn new_cluster(&self, owner: Uuid) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let cluster = counter_id(2, state.issued);
        state.owners.insert(cluster, owner);
        cluster
    }

    /// Hands `cluster` to `owner` (a cluster that does not exist stays absent).
    pub fn set_owner(&self, cluster: Uuid, owner: Uuid) {
        if let Some(current) = self.lock().owners.get_mut(&cluster) {
            *current = owner;
        }
    }

    /// Removes `cluster` and, with it, its member rows and grants (the foreign keys cascade); `true` when it was there.
    pub fn remove(&self, cluster: Uuid) -> bool {
        let mut state = self.lock();
        state.members.retain(|(of, _), _| *of != cluster);
        state.grants.retain(|(of, _)| *of != cluster);
        state.servers.retain(|_, of| *of != cluster);
        state.owners.remove(&cluster).is_some()
    }

    /// Adds a server to `cluster` under a fresh id (a server is one row of one cluster; a cluster that is not there takes none, as the
    /// foreign key refuses it: the returned id then belongs to no server).
    pub fn new_server(&self, cluster: Uuid) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let server = counter_id(4, state.issued);
        if state.owners.contains_key(&cluster) {
            state.servers.insert(server, cluster);
        }
        server
    }

    /// Moves `server` to `cluster` (a server or a cluster that is not there changes nothing).
    pub fn move_server(&self, server: Uuid, cluster: Uuid) {
        let mut state = self.lock();
        if state.owners.contains_key(&cluster)
            && let Some(current) = state.servers.get_mut(&server)
        {
            *current = cluster;
        }
    }

    /// Deletes `server`.
    pub fn remove_server(&self, server: Uuid) {
        self.lock().servers.remove(&server);
    }

    /// Sets the member row of `user` in `cluster` (a role text, stored as it is: the column is free text); a second call replaces it.
    pub fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        self.lock()
            .members
            .insert((cluster, user), role.to_string());
    }

    /// Removes the member row of `user` in `cluster`.
    pub fn remove_member(&self, cluster: Uuid, user: Uuid) {
        self.lock().members.remove(&(cluster, user));
    }

    /// Sets the standing of the account of `user` (the state `OwnerState::classify` would give its marks).
    pub fn set_standing(&self, user: Uuid, state: OwnerState) {
        self.lock().standings.insert(user, state);
    }

    /// Creates (`true`) or drops (`false`) the legacy grants table: a table that is dropped and created again is EMPTY.
    pub fn set_grants_table(&self, present: bool) {
        let mut state = self.lock();
        state.grants.clear();
        state.grants_table = present;
    }

    /// Adds a row to the legacy grants table (which must be there).
    pub fn grant(&self, cluster: Uuid, user: Uuid) {
        let mut state = self.lock();
        assert!(state.grants_table, "the legacy grants table is not there");
        state.grants.insert((cluster, user));
    }

    /// Does `cluster` exist?
    pub fn contains(&self, cluster: Uuid) -> bool {
        self.lock().owners.contains_key(&cluster)
    }

    /// `Some(error)`: every call fails with it until called again with `None`.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    fn next_id(&self, kind: u64) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        counter_id(kind, state.issued)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl ClusterDirectory for InMemoryClusters {
    async fn owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state.owners.get(&cluster).copied()),
        }
    }
}

#[async_trait]
impl ClusterAccess for InMemoryClusters {
    async fn owner(&self, cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        let state = self.lock();
        if let Some(error) = &state.failing {
            return Err(error.clone());
        }
        Ok(state.owners.get(&cluster).map(|&id| ClusterOwner {
            id,
            state: state
                .standings
                .get(&id)
                .copied()
                .unwrap_or(OwnerState::Active),
        }))
    }

    async fn member_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state.members.get(&(cluster, user)).cloned()),
        }
    }

    async fn holds_grant(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state.grants_table && state.grants.contains(&(cluster, user))),
        }
    }

    async fn server_cluster(&self, server: Uuid) -> Result<Option<Uuid>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state.servers.get(&server).copied()),
        }
    }
}

#[async_trait]
impl super::contract_cluster_access::AccessFixture for InMemoryClusters {
    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        InMemoryClusters::set_member(self, cluster, user, role);
    }

    async fn remove_member(&self, cluster: Uuid, user: Uuid) {
        InMemoryClusters::remove_member(self, cluster, user);
    }

    async fn set_standing(&self, user: Uuid, state: OwnerState) {
        InMemoryClusters::set_standing(self, user, state);
    }

    async fn grants_table(&self, present: bool) {
        self.set_grants_table(present);
    }

    async fn grant(&self, cluster: Uuid, user: Uuid) {
        InMemoryClusters::grant(self, cluster, user);
    }

    async fn server(&self, cluster: Uuid) -> Uuid {
        self.new_server(cluster)
    }

    async fn move_server(&self, server: Uuid, cluster: Uuid) {
        InMemoryClusters::move_server(self, server, cluster);
    }

    async fn remove_server(&self, server: Uuid) {
        InMemoryClusters::remove_server(self, server);
    }
}

#[async_trait]
impl ClusterFixture for InMemoryClusters {
    async fn id(&self) -> Uuid {
        self.next_id(3)
    }

    async fn user(&self) -> Uuid {
        self.next_id(1)
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        self.new_cluster(owner)
    }

    async fn full_cluster(&self, owner: Uuid) -> Uuid {
        // the double has no optional columns: the shape of the row does not exist here
        self.new_cluster(owner)
    }

    async fn change_owner(&self, cluster: Uuid, owner: Uuid) {
        self.set_owner(cluster, owner);
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.remove(cluster);
    }
}
