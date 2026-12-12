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
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime::{self, Day};
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::LicenceFacts;

use super::contract_cluster_access::LicenceSpec;
use super::contract_clusters::ClusterFixture;
use super::favorites::counter_id;
use crate::cluster_access::{ClusterAccess, ClusterOwner};
use crate::clusters::{ClusterDirectory, ServerOwner};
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
    /// the users that HAVE an account (PG2c-3: `account_standing` of any other id is `None`); the fixture's `user()` makes one
    accounts: HashSet<Uuid>,
    /// the accounts whose stored platform-admin flag is set (PG2c-3)
    admins: HashSet<Uuid>,
    /// server -> the cluster it belongs to (a server goes with its cluster)
    servers: HashMap<Uuid, Uuid>,
    /// (cluster, user) -> the role text of the member row
    members: HashMap<(Uuid, Uuid), String>,
    /// is the legacy grants table there? A fresh registry has no such table, like the baseline schema
    grants_table: bool,
    /// the rows of the legacy grants table (kept while the table is not there: dropping a table and creating it again is an
    /// empty table, see `set_grants_table`)
    grants: HashSet<(Uuid, Uuid)>,
    /// the servers the platform has paused (PG2c-2)
    paused_servers: HashSet<Uuid>,
    /// licence -> (its customer, its facts) (PG2c-2)
    licences: HashMap<Uuid, (Uuid, LicenceSpec)>,
    /// the assignments, in the order they were made: the position is the creation instant of the real table (PG2c-2)
    assignments: Vec<AssignmentRow>,
    /// the database's today (`CURRENT_DATE`), as the test sets it
    today: Option<Day>,
}

/// One row of `server_license_assignments`.
struct AssignmentRow {
    id: Uuid,
    server: Uuid,
    licence: Uuid,
    activates_at: Day,
    deactivated: bool,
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
        let gone: Vec<Uuid> = state
            .servers
            .iter()
            .filter(|(_, of)| **of == cluster)
            .map(|(server, _)| *server)
            .collect();
        state.servers.retain(|_, of| *of != cluster);
        for server in gone {
            state.paused_servers.remove(&server);
            state.assignments.retain(|row| row.server != server);
        }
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

    /// Deletes `server` (its pause and its assignments go with it).
    pub fn remove_server(&self, server: Uuid) {
        let mut state = self.lock();
        state.servers.remove(&server);
        state.paused_servers.remove(&server);
        state.assignments.retain(|row| row.server != server);
    }

    /// Sets the platform pause of `server` (a server that is not there stays absent).
    pub fn set_server_paused(&self, server: Uuid, paused: bool) {
        let mut state = self.lock();
        if !state.servers.contains_key(&server) {
            return;
        }
        if paused {
            state.paused_servers.insert(server);
        } else {
            state.paused_servers.remove(&server);
        }
    }

    /// Sets the database's today (the date the licence facts are judged by); the default is 2027-01-01.
    pub fn set_today(&self, today: Day) {
        self.lock().today = Some(today);
    }

    /// The database's today.
    pub fn today(&self) -> Day {
        self.lock().today.unwrap_or_else(default_today)
    }

    /// Makes a licence of `customer` under a fresh id.
    pub fn new_licence(&self, customer: Uuid, spec: LicenceSpec) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let licence = counter_id(5, state.issued);
        state.licences.insert(licence, (customer, spec));
        licence
    }

    /// Rewrites the facts of `licence` (its customer stays); a licence that is not there changes nothing.
    pub fn set_licence(&self, licence: Uuid, spec: LicenceSpec) {
        if let Some((_, current)) = self.lock().licences.get_mut(&licence) {
            *current = spec;
        }
    }

    /// Assigns `licence` to `server` from `activates_at`; the id of the assignment. A server or a licence that is not there takes no
    /// assignment (the foreign keys refuse it): the returned id then belongs to none.
    pub fn assign_licence(&self, server: Uuid, licence: Uuid, activates_at: Day) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        let id = counter_id(6, state.issued);
        if state.servers.contains_key(&server) && state.licences.contains_key(&licence) {
            state.assignments.push(AssignmentRow {
                id,
                server,
                licence,
                activates_at,
                deactivated: false,
            });
        }
        id
    }

    /// Marks an assignment deactivated.
    pub fn deactivate_assignment(&self, assignment: Uuid) {
        for row in &mut self.lock().assignments {
            if row.id == assignment {
                row.deactivated = true;
            }
        }
    }

    /// Deletes a licence and, with it, its assignments.
    pub fn remove_licence(&self, licence: Uuid) {
        let mut state = self.lock();
        state.licences.remove(&licence);
        state.assignments.retain(|row| row.licence != licence);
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

    /// Gives `user` an account (`account_standing` then answers it, live and not an admin until the test says otherwise). The users of
    /// the contract's fixture are made with their account; a test that names a user of its own adds it here.
    pub fn add_account(&self, user: Uuid) {
        self.lock().accounts.insert(user);
    }

    /// Sets the stored platform-admin flag of the account of `user` (PG2c-3).
    pub fn set_stored_admin(&self, user: Uuid, admin: bool) {
        let mut state = self.lock();
        if admin {
            state.admins.insert(user);
        } else {
            state.admins.remove(&user);
        }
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

/// The default date of the double's database: the day of `Doubles`' clock.
fn default_today() -> Day {
    datetime::parse_day("2027-01-01").expect("a day")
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

    async fn server_owner(&self, server: Uuid) -> Result<Option<ServerOwner>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state.servers.get(&server).and_then(|cluster| {
                state.owners.get(cluster).map(|owner| ServerOwner {
                    cluster: *cluster,
                    owner: *owner,
                })
            })),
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

    async fn server_paused(&self, server: Uuid) -> Result<Option<bool>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state
                .servers
                .contains_key(&server)
                .then(|| state.paused_servers.contains(&server))),
        }
    }

    async fn server_licences(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        let state = self.lock();
        if let Some(error) = &state.failing {
            return Err(error.clone());
        }
        // the statement's order: newest activation first, then the assignment made later first (the creation instant), then the id
        let mut rows: Vec<(usize, &AssignmentRow)> = state
            .assignments
            .iter()
            .enumerate()
            .filter(|(_, row)| row.server == server)
            .collect();
        if rows.is_empty() {
            return Ok(None);
        }
        rows.sort_by(|(made_a, a), (made_b, b)| {
            b.activates_at
                .cmp(&a.activates_at)
                .then(made_b.cmp(made_a))
                .then(a.id.cmp(&b.id))
        });
        let assignments = rows
            .into_iter()
            .filter_map(|(_, row)| {
                let (_, licence) = state.licences.get(&row.licence)?;
                Some(Assignment {
                    level: licence.level.clone(),
                    start_date: licence.start,
                    end_date: licence.end,
                    is_active: licence.is_active,
                    paused: licence.paused,
                    deleted: licence.deleted,
                    activates_at: row.activates_at,
                    deactivated: row.deactivated,
                })
            })
            .collect();
        Ok(Some(LicenceFacts {
            judged_on: state.today.unwrap_or_else(default_today),
            assignments,
        }))
    }

    async fn licence_of_server_owner(
        &self,
        server: Uuid,
        licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        let state = self.lock();
        if let Some(error) = &state.failing {
            return Err(error.clone());
        }
        let Some(maker) = state
            .servers
            .get(&server)
            .and_then(|cluster| state.owners.get(cluster))
        else {
            return Ok(None);
        };
        Ok(state
            .licences
            .get(&licence)
            .map(|(customer, _)| customer == maker))
    }

    async fn account_standing(&self, user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
        let state = self.lock();
        if let Some(error) = &state.failing {
            return Err(error.clone());
        }
        Ok(state.accounts.contains(&user).then(|| OwnerStanding {
            state: state
                .standings
                .get(&user)
                .copied()
                .unwrap_or(OwnerState::Active),
            is_admin: state.admins.contains(&user),
        }))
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

    async fn set_stored_admin(&self, user: Uuid, admin: bool) {
        InMemoryClusters::set_stored_admin(self, user, admin);
    }

    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool) {
        // the double keeps the CLASSIFIED state: the domain's own rule classifies the marks, as the adapter's statement does
        let mark = |on: bool| datetime::from_unix(0, 0).filter(|_| on);
        let state = OwnerState::classify(true, mark(deleted), mark(blocked), paused);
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

    async fn pause_server(&self, server: Uuid, paused: bool) {
        self.set_server_paused(server, paused);
    }

    async fn today(&self) -> Day {
        InMemoryClusters::today(self)
    }

    async fn licence(&self, customer: Uuid, spec: &LicenceSpec) -> Uuid {
        self.new_licence(customer, spec.clone())
    }

    async fn change_licence(&self, licence: Uuid, spec: &LicenceSpec) {
        self.set_licence(licence, spec.clone());
    }

    async fn assign(&self, server: Uuid, licence: Uuid, activates_at: Day) -> Uuid {
        self.assign_licence(server, licence, activates_at)
    }

    async fn deactivate(&self, assignment: Uuid) {
        self.deactivate_assignment(assignment);
    }

    async fn remove_licence(&self, licence: Uuid) {
        InMemoryClusters::remove_licence(self, licence);
    }
}

#[async_trait]
impl ClusterFixture for InMemoryClusters {
    async fn id(&self) -> Uuid {
        self.next_id(3)
    }

    async fn user(&self) -> Uuid {
        let user = self.next_id(1);
        self.add_account(user);
        user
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
