//! The cluster directory double: the rules of the port over a plain map. The real table has foreign keys to its users, a double
//! of a port that reads one column has no use for them: the test makes the users it needs and the clusters it needs, and
//! `fail_with` scripts a failing store.
//!
//! The favourites double reads its clusters from the SAME registry (`InMemoryFavorites::over`): a cluster is one thing, as the
//! `clusters` table is one table to both adapters. The double also plays the [`ClusterFixture`] of the contract suite for itself.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;

use super::contract_clusters::ClusterFixture;
use super::favorites::counter_id;
use crate::clusters::ClusterDirectory;
use crate::repo::RepoError;

#[derive(Default)]
struct State {
    /// cluster -> owner
    owners: HashMap<Uuid, Uuid>,
    failing: Option<RepoError>,
    /// ids this registry has handed out (never reused, a removed cluster included)
    issued: usize,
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

    /// Removes `cluster`; `true` when it was there.
    pub fn remove(&self, cluster: Uuid) -> bool {
        self.lock().owners.remove(&cluster).is_some()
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
