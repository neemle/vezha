//! The notification policy store double: the rules of the port over plain collections. A cluster is made by the test
//! (the real tables have a foreign key to it); `fail_with` scripts a failing store. The double plays the
//! [`PolicyFixture`] of the contract suite for itself.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::notification_policy::{AlertState, PolicySet, Secs};

use super::clusters::InMemoryClusters;
use super::contract_policy_repo::PolicyFixture;
use crate::policy_repo::{
    CommitOutcome, FULL_TICK_PERIOD_SECS, LoggedDecision, NewLogEntry, NewOutbox,
    NotificationPolicyRepo, OutboxEntry, PruneBatch, Pruned, Row, RowWrite, SaveOutcome,
    SliceRequest, StateChange, StateSlice, StoredPolicy, Writes, retention_retry_secs,
};
use crate::repo::RepoError;

#[derive(Default)]
struct ClusterRows {
    policy: Option<PolicySet>,
    policy_version: i64,
    state_version: i64,
    full_tick_at: Option<Secs>,
    retention_failures: u32,
    state: StateSlice,
    outbox: Vec<OutboxEntry>,
    log: Vec<LoggedDecision>,
}

#[derive(Default)]
struct State {
    clusters: BTreeMap<Uuid, ClusterRows>,
    next_outbox: i64,
    next_log: i64,
    failing: Option<RepoError>,
}

/// The in-memory policy store.
pub struct InMemoryPolicyStore {
    registry: Arc<InMemoryClusters>,
    state: Mutex<State>,
}

impl InMemoryPolicyStore {
    /// An empty store over `registry` (a cluster the registry does not know is a cluster that does not exist).
    pub fn over(registry: Arc<InMemoryClusters>) -> Self {
        InMemoryPolicyStore {
            registry,
            state: Mutex::new(State::default()),
        }
    }

    /// An empty store over a registry of its own.
    pub fn new() -> Self {
        Self::over(Arc::new(InMemoryClusters::new()))
    }

    /// The registry of clusters.
    pub fn registry(&self) -> &Arc<InMemoryClusters> {
        &self.registry
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    /// How many notices `cluster` holds in its outbox, sent or not (what a retention test counts).
    pub fn outbox_len(&self, cluster: Uuid) -> usize {
        let state = self.lock();
        state
            .clusters
            .get(&cluster)
            .map_or(0, |rows| rows.outbox.len())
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

    fn require(&self, cluster: Uuid) -> Result<(), RepoError> {
        if self.registry.contains(cluster) {
            Ok(())
        } else {
            Err(RepoError::Reference {
                constraint: Some("policy_clusters_cluster_id_fkey".to_string()),
            })
        }
    }
}

impl Default for InMemoryPolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

fn earliest(rows: &ClusterRows) -> Option<Secs> {
    let slice = &rows.state;
    let alerts = slice.alerts.values().filter_map(|row| row.wake_at);
    let groups = slice.groups.values().filter_map(|row| row.wake_at);
    let clears = slice.held_clears.values().filter_map(|row| row.wake_at);
    alerts.chain(groups).chain(clears).min()
}

fn pick<T: Clone>(
    from: &BTreeMap<String, Row<T>>,
    into: &mut BTreeMap<String, Row<T>>,
    wanted: impl Fn(&str, &Row<T>) -> bool,
) {
    for (key, row) in from {
        if wanted(key, row) {
            into.insert(key.clone(), row.clone());
        }
    }
}

fn is_due(row: &Row<impl Sized>, now: Secs) -> bool {
    row.wake_at.is_some_and(|wake| wake <= now)
}

fn stored_policy(rows: &ClusterRows) -> StoredPolicy {
    StoredPolicy {
        policy: rows
            .policy
            .clone()
            .unwrap_or_else(|| PolicySet::routed(Vec::new())),
        version: rows.policy_version,
    }
}

/// When the next full tick is, after a commit that says it ran one at `now`.
fn next_full_tick(change: &StateChange) -> Secs {
    let after = if change.retention_unfinished {
        retention_retry_secs(change.retention_failures)
    } else {
        FULL_TICK_PERIOD_SECS
    };
    change.now.saturating_add(after)
}

fn read(rows: &ClusterRows, request: &SliceRequest) -> StateSlice {
    let full = request.allow_full && rows.full_tick_at.is_some_and(|at| at <= request.now);
    let mut slice = StateSlice {
        version: rows.state_version,
        policy: if request.policy {
            stored_policy(rows)
        } else {
            StoredPolicy::default()
        },
        retention_failures: rows.retention_failures,
        wakeup: earliest(rows),
        full,
        ..StateSlice::default()
    };
    if full {
        let stored = &rows.state;
        slice.alerts = stored.alerts.clone();
        slice.groups = stored.groups.clone();
        slice.flaps = stored.flaps.clone();
        slice.legacy = stored.legacy.clone();
        slice.held_clears = stored.held_clears.clone();
    } else {
        read_targeted(rows, request, &mut slice);
    }
    slice
}

/// The rows an event needs: the named ones, the groups, the due ones, the flap histories of what was loaded.
fn read_targeted(rows: &ClusterRows, request: &SliceRequest, slice: &mut StateSlice) {
    let stored = &rows.state;
    let names: Vec<String> = request.keys.iter().map(|key| key.dedupe_key()).collect();
    let named = |key: &str| names.iter().any(|name| name == key);
    pick(&stored.alerts, &mut slice.alerts, |key, _| named(key));
    pick(&stored.legacy, &mut slice.legacy, |key, _| named(key));
    pick(&stored.held_clears, &mut slice.held_clears, |key, row| {
        named(key) || request.due && is_due(row, request.now)
    });
    slice.groups = stored.groups.clone();
    if request.due {
        load_due(rows, request, slice);
    }
    let loaded: Vec<String> = slice.alerts.keys().cloned().collect();
    pick(&stored.flaps, &mut slice.flaps, |key, _| {
        named(key) || loaded.iter().any(|name| name == key)
    });
}

fn load_due(rows: &ClusterRows, request: &SliceRequest, slice: &mut StateSlice) {
    let stored = &rows.state;
    let mut due: Vec<(&String, &Row<AlertState>)> = stored
        .alerts
        .iter()
        .filter(|(key, row)| is_due(row, request.now) && !slice.alerts.contains_key(*key))
        .collect();
    due.sort_by_key(|(key, row)| (row.wake_at, (*key).clone()));
    slice.more_due = due.len() > request.due_limit;
    for (key, row) in due.into_iter().take(request.due_limit) {
        slice.alerts.insert(key.clone(), row.clone());
    }
    let flushing: Vec<Vec<String>> = stored
        .groups
        .values()
        .filter(|group| is_due(group, request.now))
        .map(|group| group.value.members.clone())
        .collect();
    for member in flushing.into_iter().flatten() {
        if let Some(row) = stored.alerts.get(&member) {
            slice.alerts.insert(member, row.clone());
        }
    }
}

fn apply<T: Clone>(rows: &mut BTreeMap<String, Row<T>>, writes: Writes<T>) {
    for key in writes.delete {
        rows.remove(&key);
    }
    for RowWrite {
        key,
        value,
        wake_at,
    } in writes.upsert
    {
        rows.insert(key, Row { value, wake_at });
    }
}

/// Adds the notices of one commit to the outbox of the cluster, numbering them from `next_id`.
fn append_notices(
    rows: &mut ClusterRows,
    next_id: &mut i64,
    notices: (Uuid, Secs, Vec<NewOutbox>),
) {
    let (cluster, created_at, outbox) = notices;
    for new in outbox {
        *next_id += 1;
        rows.outbox.push(OutboxEntry {
            id: *next_id,
            cluster,
            identity: new.identity,
            notice: new.notice,
            created_at,
            sent_at: None,
        });
    }
}

/// Adds the decisions of one commit to the log of the cluster, numbering them from `next_id`.
fn append_log(rows: &mut ClusterRows, next_id: &mut i64, log: Vec<NewLogEntry>) {
    for new in log {
        *next_id += 1;
        rows.log.push(LoggedDecision {
            id: *next_id,
            at: new.at,
            word: new.word,
            alert: new.alert,
            decision: new.decision,
        });
    }
}

/// `(logged at, id)` of the decisions logged before `bound`.
fn logged_before(rows: &ClusterRows, bound: Secs) -> Vec<(Secs, i64)> {
    let old = rows.log.iter().filter(|entry| entry.at < bound);
    old.map(|entry| (entry.at, entry.id)).collect()
}

/// `(sent at, id)` of the notices marked sent before `bound`.
fn sent_before_the(rows: &ClusterRows, bound: Secs) -> Vec<(Secs, i64)> {
    let sent = rows.outbox.iter().filter_map(|entry| {
        let at = entry.sent_at.filter(|at| *at < bound)?;
        Some((at, entry.id))
    });
    sent.collect()
}

/// The ids of at most `limit` entries, oldest first, from `(time, id)` pairs.
fn oldest_ids(mut aged: Vec<(Secs, i64)>, limit: usize) -> Vec<i64> {
    aged.sort_unstable();
    aged.into_iter().take(limit).map(|(_, id)| id).collect()
}

#[async_trait]
impl NotificationPolicyRepo for InMemoryPolicyStore {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
        let state = self.up()?;
        let stored = self
            .registry
            .contains(cluster)
            .then(|| state.clusters.get(&cluster))
            .flatten();
        Ok(StoredPolicy {
            policy: stored
                .and_then(|rows| rows.policy.clone())
                .unwrap_or_else(|| PolicySet::routed(Vec::new())),
            version: stored.map_or(0, |rows| rows.policy_version),
        })
    }

    async fn save_policy(
        &self,
        cluster: Uuid,
        policy: &PolicySet,
        expected_version: i64,
        now: Secs,
    ) -> Result<SaveOutcome, RepoError> {
        let mut state = self.up()?;
        self.require(cluster)?;
        let rows = state.clusters.entry(cluster).or_default();
        if rows.policy_version != expected_version {
            return Ok(SaveOutcome::Stale {
                current: rows.policy_version,
            });
        }
        rows.policy = Some(policy.clone());
        rows.policy_version += 1;
        rows.state_version += 1;
        rows.full_tick_at = Some(now);
        Ok(SaveOutcome::Saved {
            version: rows.policy_version,
        })
    }

    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, RepoError> {
        let state = self.up()?;
        if !self.registry.contains(cluster) {
            return Ok(StateSlice::default());
        }
        Ok(state
            .clusters
            .get(&cluster)
            .map_or_else(StateSlice::default, |rows| read(rows, request)))
    }

    async fn commit(&self, cluster: Uuid, change: StateChange) -> Result<CommitOutcome, RepoError> {
        let mut guard = self.up()?;
        self.require(cluster)?;
        let state = &mut *guard;
        let rows = state.clusters.entry(cluster).or_default();
        if rows.state_version != change.expected_version {
            return Ok(CommitOutcome::Conflict);
        }
        rows.full_tick_at = match (change.full_tick_done, rows.full_tick_at) {
            (true, _) | (false, None) => Some(next_full_tick(&change)),
            (false, kept) => kept,
        };
        if change.full_tick_done {
            rows.retention_failures = change.retention_failures;
        }
        apply(&mut rows.state.alerts, change.alerts);
        apply(&mut rows.state.groups, change.groups);
        apply(&mut rows.state.flaps, change.flaps);
        apply(&mut rows.state.legacy, change.legacy);
        apply(&mut rows.state.held_clears, change.held_clears);
        let notices = (cluster, change.now, change.outbox);
        append_notices(rows, &mut state.next_outbox, notices);
        append_log(rows, &mut state.next_log, change.log);
        rows.state_version += 1;
        Ok(CommitOutcome::Committed {
            version: rows.state_version,
        })
    }

    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError> {
        let state = self.up()?;
        let mut due: Vec<(Secs, Uuid)> = state
            .clusters
            .iter()
            .filter(|(cluster, _)| self.registry.contains(**cluster))
            .filter_map(|(cluster, rows)| {
                let wake = earliest(rows).into_iter().chain(rows.full_tick_at).min()?;
                (wake <= now).then_some((wake, *cluster))
            })
            .collect();
        due.sort();
        Ok(due
            .into_iter()
            .take(limit)
            .map(|(_, cluster)| cluster)
            .collect())
    }

    async fn pending_outbox(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, RepoError> {
        let state = self.up()?;
        if !self.registry.contains(cluster) {
            return Ok(Vec::new());
        }
        Ok(state.clusters.get(&cluster).map_or_else(Vec::new, |rows| {
            rows.outbox
                .iter()
                .filter(|entry| entry.sent_at.is_none())
                .take(limit)
                .cloned()
                .collect()
        }))
    }

    async fn mark_outbox_sent(
        &self,
        cluster: Uuid,
        ids: &[i64],
        now: Secs,
    ) -> Result<u64, RepoError> {
        let mut state = self.up()?;
        if !self.registry.contains(cluster) {
            return Ok(0);
        }
        let Some(rows) = state.clusters.get_mut(&cluster) else {
            return Ok(0);
        };
        let mut marked = 0;
        let wanted: BTreeSet<i64> = ids.iter().copied().collect();
        for entry in &mut rows.outbox {
            if entry.sent_at.is_none() && wanted.contains(&entry.id) {
                entry.sent_at = Some(now);
                marked += 1;
            }
        }
        Ok(marked)
    }

    async fn decision_log(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<LoggedDecision>, RepoError> {
        let state = self.up()?;
        if !self.registry.contains(cluster) {
            return Ok(Vec::new());
        }
        Ok(state.clusters.get(&cluster).map_or_else(Vec::new, |rows| {
            rows.log.iter().rev().take(limit).cloned().collect()
        }))
    }

    async fn prune(
        &self,
        cluster: Uuid,
        decisions_before: Secs,
        sent_before: Secs,
        limit: usize,
    ) -> Result<PruneBatch, RepoError> {
        let mut state = self.up()?;
        let Some(rows) = state
            .clusters
            .get_mut(&cluster)
            .filter(|_| self.registry.contains(cluster))
        else {
            return Ok(PruneBatch::default());
        };
        let log_ids: BTreeSet<i64> = oldest_ids(logged_before(rows, decisions_before), limit)
            .into_iter()
            .collect();
        let outbox_ids: BTreeSet<i64> = oldest_ids(sent_before_the(rows, sent_before), limit)
            .into_iter()
            .collect();
        rows.log.retain(|entry| !log_ids.contains(&entry.id));
        rows.outbox.retain(|entry| !outbox_ids.contains(&entry.id));
        Ok(batch_of(log_ids.len(), outbox_ids.len(), limit))
    }
}

/// What a prune that took `decisions` log rows and `notices` sent notices under `limit` answers: a full batch of
/// either kind says there may be more.
fn batch_of(decisions: usize, notices: usize, limit: usize) -> PruneBatch {
    let full = |taken: usize| limit > 0 && taken >= limit;
    PruneBatch {
        removed: Pruned {
            decisions: decisions as u64,
            outbox: notices as u64,
        },
        more: full(decisions) || full(notices),
    }
}

#[async_trait]
impl PolicyFixture for InMemoryPolicyStore {
    async fn cluster(&self) -> Uuid {
        self.registry.new_cluster(Uuid::from_u128(0xfeed))
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.registry.remove(cluster);
    }
}
