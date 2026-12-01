//! The process favourites double: the rules of the port over plain collections. A user and a cluster are made by the test
//! (the real tables have foreign keys to them), the clock stamps `created_at` (the real one is the database's), and
//! `fail_with` scripts a failing store.
//!
//! The double also plays the [`FavoritesFixture`] of the contract suite for itself: it is the fixture of the in-memory
//! run, the adapter's tests bring one over the real database.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;

use super::clock::ManualClock;
use super::clusters::InMemoryClusters;
use super::contract_favorites::{AuditEntry, FavoritesFixture};
use crate::clock::Clock;
use crate::favorites::{
    AUDIT_CREATE_PROCESS_FAVORITE, AUDIT_DELETE_PROCESS_FAVORITE, AUDIT_NAME_CHARACTERS,
    AUDIT_RESOURCE_PROCESS_FAVORITE, CreateOutcome, FavoriteOwnership, NewProcessFavorite,
    ProcessFavorite, ProcessFavorites,
};
use crate::repo::RepoError;

#[derive(Default)]
struct State {
    users: HashSet<Uuid>,
    /// in insertion order
    favorites: Vec<ProcessFavorite>,
    /// `(cluster, entry)` in write order
    audit: Vec<(Uuid, AuditEntry)>,
    failing: Option<RepoError>,
    /// ids the fixture has handed out (never reused, a removed cluster included)
    issued: usize,
}

/// The in-memory process favourites.
pub struct InMemoryFavorites {
    clock: Arc<ManualClock>,
    /// the clusters: the same registry the cluster directory double answers from (one table, two ports)
    clusters: Arc<InMemoryClusters>,
    state: Mutex<State>,
}

impl InMemoryFavorites {
    /// An empty store stamping rows with `clock`, over a registry of clusters of its own.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self::over(clock, Arc::new(InMemoryClusters::new()))
    }

    /// An empty store stamping rows with `clock`, over `clusters` (the registry the cluster directory double answers from: a
    /// cluster the one knows is a cluster to the other, as the `clusters` table is one table to both adapters).
    pub fn over(clock: Arc<ManualClock>, clusters: Arc<InMemoryClusters>) -> Self {
        InMemoryFavorites {
            clock,
            clusters,
            state: Mutex::new(State::default()),
        }
    }

    /// The clusters this store checks the foreign key of `cluster_id` against.
    pub fn clusters(&self) -> &Arc<InMemoryClusters> {
        &self.clusters
    }

    /// Adds a user (the foreign key of `user_id`).
    pub fn add_user(&self, user: Uuid) {
        self.lock().users.insert(user);
    }

    /// Adds a cluster owned by `owner` (the foreign key of `cluster_id`).
    pub fn add_cluster(&self, cluster: Uuid, owner: Uuid) {
        self.clusters.add_cluster(cluster, owner);
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    /// How many favourites are stored, in every cluster.
    pub fn stored(&self) -> usize {
        self.lock().favorites.len()
    }

    fn next_id(&self, kind: u64) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        counter_id(kind, state.issued)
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

/// The first `AUDIT_NAME_CHARACTERS` characters of `name` (`left(name, 64)`: characters, not bytes).
fn audit_name(name: &str) -> String {
    name.chars().take(AUDIT_NAME_CHARACTERS).collect()
}

#[async_trait]
impl ProcessFavorites for InMemoryFavorites {
    async fn list(&self, cluster: Uuid) -> Result<Vec<ProcessFavorite>, RepoError> {
        let state = self.up()?;
        let mut rows: Vec<ProcessFavorite> = state
            .favorites
            .iter()
            .filter(|f| f.cluster_id == cluster)
            .cloned()
            .collect();
        // oldest first; equal dates keep their insertion order (the sort is stable)
        rows.sort_by_key(|f| f.created_at);
        Ok(rows)
    }

    async fn create(
        &self,
        new: NewProcessFavorite,
        client_ip: Option<&str>,
    ) -> Result<CreateOutcome, RepoError> {
        let mut state = self.up()?;
        if !self.clusters.contains(new.cluster_id) {
            return Err(RepoError::Reference {
                constraint: Some("process_favorites_cluster_id_fkey".into()),
            });
        }
        if !state.users.contains(&new.user_id) {
            return Err(RepoError::Reference {
                constraint: Some("process_favorites_user_id_fkey".into()),
            });
        }
        if state
            .favorites
            .iter()
            .any(|f| f.cluster_id == new.cluster_id && f.cmdline_pattern == new.cmdline_pattern)
        {
            return Ok(CreateOutcome::Duplicate);
        }
        let row = ProcessFavorite {
            id: new.id,
            user_id: new.user_id,
            cluster_id: new.cluster_id,
            cmdline_pattern: new.cmdline_pattern,
            display_name: new.display_name,
            created_at: self.clock.now(),
        };
        state.audit.push((
            row.cluster_id,
            AuditEntry {
                actor_id: row.user_id,
                action: AUDIT_CREATE_PROCESS_FAVORITE.to_string(),
                resource_type: AUDIT_RESOURCE_PROCESS_FAVORITE.to_string(),
                resource_id: Some(row.id),
                name: Some(audit_name(&row.display_name)),
                client_ip: client_ip.map(str::to_string),
            },
        ));
        state.favorites.push(row.clone());
        Ok(CreateOutcome::Created(row))
    }

    async fn ownership(&self, favorite: Uuid) -> Result<Option<FavoriteOwnership>, RepoError> {
        Ok(self
            .up()?
            .favorites
            .iter()
            .find(|f| f.id == favorite)
            .map(|f| FavoriteOwnership {
                user_id: f.user_id,
                cluster_id: f.cluster_id,
            }))
    }

    async fn delete(
        &self,
        favorite: Uuid,
        actor: Uuid,
        client_ip: Option<&str>,
    ) -> Result<bool, RepoError> {
        let mut state = self.up()?;
        let Some(at) = state.favorites.iter().position(|f| f.id == favorite) else {
            return Ok(false);
        };
        let row = state.favorites.remove(at);
        state.audit.push((
            row.cluster_id,
            AuditEntry {
                actor_id: actor,
                action: AUDIT_DELETE_PROCESS_FAVORITE.to_string(),
                resource_type: AUDIT_RESOURCE_PROCESS_FAVORITE.to_string(),
                resource_id: Some(row.id),
                name: Some(audit_name(&row.display_name)),
                client_ip: client_ip.map(str::to_string),
            },
        ));
        Ok(true)
    }
}

#[async_trait]
impl FavoritesFixture for InMemoryFavorites {
    async fn id(&self) -> Uuid {
        self.next_id(3)
    }

    async fn user(&self) -> Uuid {
        let user = self.next_id(1);
        self.add_user(user);
        user
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        // the registry issues the ids of clusters (its own counter: no id of another fixture over the same registry collides)
        self.clusters.new_cluster(owner)
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.clusters.remove(cluster);
        let mut state = self.lock();
        state.favorites.retain(|f| f.cluster_id != cluster);
        state.audit.retain(|(c, _)| *c != cluster);
    }

    async fn audit(&self, cluster: Uuid) -> Vec<AuditEntry> {
        self.lock()
            .audit
            .iter()
            .filter(|(c, _)| *c == cluster)
            .map(|(_, entry)| entry.clone())
            .collect()
    }

    async fn settle(&self) {
        self.clock.advance_seconds(1);
    }
}

/// Ids for the double's fixture: this crate has no random source, so a counter laid into the low bytes of a `Uuid`, with the
/// kind of object in the high half, keeps users and clusters apart.
pub(super) fn counter_id(kind: u64, counter: usize) -> Uuid {
    Uuid::from_u128((u128::from((0x7e57_u64 << 48) | kind) << 64) | counter as u128)
}
