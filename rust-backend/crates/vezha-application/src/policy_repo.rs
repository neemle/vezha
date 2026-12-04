//! The notification policy store port (VEZHA-208 S9b): where the policy of a cluster, the state of its alerts and the
//! notices that are due to be sent live. The pure engine is `vezha_domain::notification_policy`; this port is its
//! memory. The adapter is `vezha-adapter-postgres`; the tables and the SQL live there and nowhere else.
//!
//! Classification (rulebook 201.1): Persistence, authoritative: a failed call is an error the caller shows, never a
//! cache miss.
//!
//! # What is stored, and why it is split
//!
//! The S9a QA measured one JSON document per cluster at 1.7 KB per open alert, 16.9 MB and 300 ms to write and read at
//! 10 000 alerts, with every telemetry message an event. So the state is stored as ROWS, one per alert, per group, per
//! flap history, per legacy incident list and per held clear, and an event reads a SLICE: the rows of the alerts it
//! names, the rows that are DUE (a chain whose time came, a group to flush, a clear a silence let go), the groups and
//! the flap histories those need. Every row carries the time it wants to be woken (`wake_at`); the cluster's own
//! wake-up is the earliest of them, so a scheduler asks [`NotificationPolicyRepo::due_clusters`] instead of polling
//! every cluster.
//!
//! # The rules every implementation keeps (the contract suite `port_contract_notification_policy_repo` pins them)
//!
//! * ONE version per cluster, compare-and-set: [`NotificationPolicyRepo::commit`] applies a [`StateChange`] only if the
//!   cluster's version is the one the slice was read at; otherwise it answers [`CommitOutcome::Conflict`] and writes
//!   NOTHING. A conflict is an answer, not an error: the caller reads again and decides again. There is no lock.
//! * A commit is ONE unit: the changed rows, the outbox rows (one per notice to send) and the decision log either all
//!   happen or none does. A crash between "saved" and "sent" cannot lose a page: the intent is in the outbox, committed
//!   with the state that produced it. Delivery is at-least-once and the receiver deduplicates on
//!   [`OutboxEntry::identity`].
//! * A slice never holds a row of another cluster; a deleted cluster takes its rows with it.
//! * Rows are applied in the order of the change; a key in both lists of a [`Writes`] is a bug of the caller (the
//!   deletes are applied first).
//! * A saved policy asks for a FULL tick at once (every wake-up is recomputed under the new silences and routes), and a
//!   commit that says it ran the full tick moves the next one a day away ([`FULL_TICK_PERIOD_SECS`]), or only
//!   [`RETENTION_RETRY_SECS`] away when it says the retention pass left rows behind
//!   ([`StateChange::retention_unfinished`], S9b QA F-2); when the pass FAILED, the delay doubles with every failure of
//!   a streak up to the day ([`retention_retry_secs`], [`StateChange::retention_failures`], S9b-2 QA F-17).
//! * A slice read with [`SliceRequest::policy`] carries the policy of the version it carries (S9b QA F-3).
//! * Times are whole seconds (`Secs`) of the caller's clock; the store has no clock of its own for anything it decides.

use std::collections::BTreeMap;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::notification_policy::{
    AlertKey, AlertState, Decision, GroupState, HeldClear, LegacyIncident, Notice, PolicySet,
    PolicyState, Secs,
};

use crate::repo::RepoError;

/// How long a cluster may go without a full tick, in seconds: the maintenance pass that prunes what only a tick prunes
/// (the legacy incidents, the flap histories nobody asked for) and recomputes every wake-up.
pub const FULL_TICK_PERIOD_SECS: i64 = 86_400;

/// The most due rows one slice loads unless the request says otherwise. A cluster with more due rows is ticked again
/// ([`StateSlice::more_due`]).
pub const DEFAULT_DUE_LIMIT: usize = 500;

/// How far away the next full tick is when the retention pass of the full tick did not finish (it hit its budget of
/// rows or failed), in seconds: the cluster comes back for the rest soon and not a day later (S9b QA F-2).
pub const RETENTION_RETRY_SECS: i64 = 300;

/// The longest the next full tick is put off after a retention pass that did not finish: the daily cadence of a full
/// tick (S9b-3, S9b-2 QA F-17).
pub const RETENTION_RETRY_MAX_SECS: i64 = FULL_TICK_PERIOD_SECS;

/// How many times the retry delay of a failing retention doubles at most (300 s doubled 16 times is far above a day).
const RETENTION_MAX_DOUBLINGS: u32 = 16;

/// How far away the next full tick is after a retention pass that did not finish, in seconds, given how many retention
/// passes of the cluster have failed in a row counting this one (S9b-3, S9b-2 QA F-17): `0` is a pass that only ran out
/// of its budget (progress was made: [`RETENTION_RETRY_SECS`]), and each failure of a streak doubles the delay
/// (300, 600, 1 200, .. seconds) up to [`RETENTION_RETRY_MAX_SECS`], so a retention that keeps failing costs a full
/// tick a day in the end and not one every five minutes.
pub fn retention_retry_secs(failures: u32) -> i64 {
    let doublings = failures.saturating_sub(1).min(RETENTION_MAX_DOUBLINGS);
    RETENTION_RETRY_SECS
        .saturating_mul(1_i64 << doublings)
        .min(RETENTION_RETRY_MAX_SECS)
}

/// The legacy incidents are forgotten by the full tick when they ended longer ago than this (seven days: the evaluator
/// validates a cooldown to one day, and a rule stored before that check may hold a longer one).
pub const LEGACY_RETENTION_SECS: i32 = 7 * 86_400;

/// The stored policy of a cluster and the version it was read at (`0`: never saved, the policy is empty and routed).
#[derive(Clone, Debug, PartialEq)]
pub struct StoredPolicy {
    /// Routes, silences and flap settings; its mode is always `Routed` (the legacy policy is made per rule).
    pub policy: PolicySet,
    /// Compared and bumped by every save.
    pub version: i64,
}

impl Default for StoredPolicy {
    fn default() -> Self {
        StoredPolicy {
            policy: PolicySet::routed(Vec::new()),
            version: 0,
        }
    }
}

/// The answer of [`NotificationPolicyRepo::save_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Stored; the new version.
    Saved { version: i64 },
    /// The stored version is not the expected one: nothing was written; the version now stored.
    Stale { current: i64 },
}

/// What a slice is asked to hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceRequest {
    /// The instant the caller evaluates at: a row is due when its `wake_at` is at or before it.
    pub now: Secs,
    /// The alerts the event is about: their alert, flap, legacy and held-clear rows.
    pub keys: Vec<AlertKey>,
    /// Also load the rows that are due at `now` (a routed evaluation needs them; a legacy one must not see them).
    pub due: bool,
    /// The most due ALERT rows to load; the groups that are due bring their members whatever the limit.
    pub due_limit: usize,
    /// Load EVERYTHING of the cluster when its full tick is due (the maintenance pass).
    pub allow_full: bool,
    /// Also load the stored policy, from the same snapshot and the same row as the version ([`StateSlice::policy`]).
    pub policy: bool,
}

/// A row as stored: its value and the time it wants to be woken.
#[derive(Clone, Debug, PartialEq)]
pub struct Row<T> {
    /// The value.
    pub value: T,
    /// When the engine wants to look at it again; `None`: only an event decides.
    pub wake_at: Option<Secs>,
}

/// The rows an evaluation reads, with the version of the cluster they were read at.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StateSlice {
    /// The version to hand back to [`NotificationPolicyRepo::commit`] (`0` for a cluster with no state yet).
    pub version: i64,
    /// The policy of the cluster as it was AT `version` (S9b QA F-3): read in the same snapshot and the same row as
    /// the version, so a policy saved afterwards bumps the version and the commit of a decision made under this one is
    /// a conflict. Only when [`SliceRequest::policy`] asked for it; otherwise the empty policy at version `0`.
    pub policy: StoredPolicy,
    /// How many retention passes of the cluster failed in a row, as of `version` (`0`: the last full tick's pass did
    /// not fail): the full tick that reads this slice adds one when its own pass fails (S9b-2 QA F-17).
    pub retention_failures: u32,
    /// The earliest `wake_at` of the whole cluster at the time of the read (`None`: nothing waits).
    pub wakeup: Option<Secs>,
    /// Everything of the cluster was loaded (the full tick).
    pub full: bool,
    /// Due alert rows were left out because of the limit: tick again.
    pub more_due: bool,
    /// The open alerts, by `AlertKey::dedupe_key`.
    pub alerts: BTreeMap<String, Row<AlertState>>,
    /// Every group of the cluster (a join needs the group it joins), by group key.
    pub groups: BTreeMap<String, Row<GroupState>>,
    /// The flap histories of the loaded alerts and of the requested keys.
    pub flaps: BTreeMap<String, Row<Vec<Secs>>>,
    /// The legacy incidents of the requested keys.
    pub legacy: BTreeMap<String, Row<Vec<LegacyIncident>>>,
    /// The clears a silence holds back: the requested keys' and the ones that are due.
    pub held_clears: BTreeMap<String, Row<HeldClear>>,
}

impl StateSlice {
    /// The slice as the engine's state.
    pub fn state(&self) -> PolicyState {
        PolicyState {
            alerts: values(&self.alerts),
            groups: values(&self.groups),
            flaps: values(&self.flaps),
            legacy: values(&self.legacy),
            held_clears: values(&self.held_clears),
        }
    }
}

fn values<T: Clone>(rows: &BTreeMap<String, Row<T>>) -> BTreeMap<String, T> {
    rows.iter()
        .map(|(key, row)| (key.clone(), row.value.clone()))
        .collect()
}

/// One row to store.
#[derive(Clone, Debug, PartialEq)]
pub struct RowWrite<T> {
    /// The row's key (`AlertKey::dedupe_key` or the group key).
    pub key: String,
    /// The value.
    pub value: T,
    /// When the engine wants to look at it again.
    pub wake_at: Option<Secs>,
}

/// The rows of one family to write and to remove.
#[derive(Clone, Debug, PartialEq)]
pub struct Writes<T> {
    /// Inserted, or replaced when the key exists.
    pub upsert: Vec<RowWrite<T>>,
    /// Removed; a key that is not there is not an error.
    pub delete: Vec<String>,
}

impl<T> Default for Writes<T> {
    fn default() -> Self {
        Writes {
            upsert: Vec::new(),
            delete: Vec::new(),
        }
    }
}

impl<T> Writes<T> {
    /// Whether there is nothing to do.
    pub fn is_empty(&self) -> bool {
        self.upsert.is_empty() && self.delete.is_empty()
    }
}

/// A notice to send, as the outbox holds it.
#[derive(Clone, Debug, PartialEq)]
pub struct NewOutbox {
    /// `notice_identity(&notice)`: what a receiver deduplicates on.
    pub identity: String,
    /// The notice; the dispatcher turns its target into channels at send time.
    pub notice: Notice,
}

/// What the decision log says about a decision: a fixed word, the alert it is about, and the decision itself.
#[derive(Clone, Debug, PartialEq)]
pub struct NewLogEntry {
    /// The instant of the evaluation.
    pub at: Secs,
    /// A fixed word: `opened`, `escalated`, `acknowledged`, `resolved` or `suppressed`.
    pub word: String,
    /// The key of the first alert the decision is about (`AlertKey::dedupe_key`).
    pub alert: String,
    /// The decision: a `Record` or a `Suppress`.
    pub decision: Decision,
}

/// Everything one evaluation changes, applied as one unit.
#[derive(Clone, Debug, PartialEq)]
pub struct StateChange {
    /// The version the slice was read at.
    pub expected_version: i64,
    /// The instant of the evaluation.
    pub now: Secs,
    /// This change is the result of a full tick: the next one is [`FULL_TICK_PERIOD_SECS`] away.
    pub full_tick_done: bool,
    /// With `full_tick_done`: the retention pass of the tick did not finish, so the next full tick is only
    /// [`retention_retry_secs`] of `retention_failures` away.
    pub retention_unfinished: bool,
    /// With `full_tick_done`: the retention failure streak AFTER this tick (`0`: its pass did not fail), stored with
    /// the commit and read back in [`StateSlice::retention_failures`].
    pub retention_failures: u32,
    /// The alert rows.
    pub alerts: Writes<AlertState>,
    /// The group rows.
    pub groups: Writes<GroupState>,
    /// The flap histories.
    pub flaps: Writes<Vec<Secs>>,
    /// The legacy incident lists.
    pub legacy: Writes<Vec<LegacyIncident>>,
    /// The held clears.
    pub held_clears: Writes<HeldClear>,
    /// The notices to send, in order.
    pub outbox: Vec<NewOutbox>,
    /// The decisions to log, in order.
    pub log: Vec<NewLogEntry>,
}

impl StateChange {
    /// A change that does nothing, at `now`, against `expected_version`.
    pub fn empty(expected_version: i64, now: Secs) -> Self {
        StateChange {
            expected_version,
            now,
            full_tick_done: false,
            retention_unfinished: false,
            retention_failures: 0,
            alerts: Writes::default(),
            groups: Writes::default(),
            flaps: Writes::default(),
            legacy: Writes::default(),
            held_clears: Writes::default(),
            outbox: Vec::new(),
            log: Vec::new(),
        }
    }

    /// Whether the change writes nothing at all (a full tick still moves the next one, so it is never empty).
    pub fn is_empty(&self) -> bool {
        !self.full_tick_done
            && self.alerts.is_empty()
            && self.groups.is_empty()
            && self.flaps.is_empty()
            && self.legacy.is_empty()
            && self.held_clears.is_empty()
            && self.outbox.is_empty()
            && self.log.is_empty()
    }
}

/// The answer of [`NotificationPolicyRepo::commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// Applied: the new version of the cluster.
    Committed { version: i64 },
    /// The cluster is no longer at the expected version: NOTHING was written.
    Conflict,
}

/// A notice waiting to be sent, or sent.
#[derive(Clone, Debug, PartialEq)]
pub struct OutboxEntry {
    /// The row; grows with the order the notices were committed in.
    pub id: i64,
    /// The cluster.
    pub cluster: Uuid,
    /// What a receiver deduplicates on.
    pub identity: String,
    /// The notice.
    pub notice: Notice,
    /// The instant of the evaluation that produced it.
    pub created_at: Secs,
    /// When it was marked sent; `None` while it waits.
    pub sent_at: Option<Secs>,
}

/// A decision the log holds.
#[derive(Clone, Debug, PartialEq)]
pub struct LoggedDecision {
    /// The row; grows with the order of the log.
    pub id: i64,
    /// The instant of the evaluation.
    pub at: Secs,
    /// The fixed word.
    pub word: String,
    /// The key of the first alert the decision is about.
    pub alert: String,
    /// The decision.
    pub decision: Decision,
}

/// How much [`NotificationPolicyRepo::prune`] removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Decision log rows.
    pub decisions: u64,
    /// Outbox rows that were sent.
    pub outbox: u64,
}

impl Pruned {
    /// The sum of two counts (saturating).
    pub fn plus(self, other: Pruned) -> Pruned {
        Pruned {
            decisions: self.decisions.saturating_add(other.decisions),
            outbox: self.outbox.saturating_add(other.outbox),
        }
    }
}

/// What one call of [`NotificationPolicyRepo::prune`] did (S9b-3, S9b-2 QA F-12).
///
/// `more` is about the rows SELECTED for the batch, never about how many were deleted: two evaluators that prune one
/// cluster at once must not take each other's rows for the end of the backlog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneBatch {
    /// What this call removed.
    pub removed: Pruned,
    /// The call selected a FULL batch (`limit` rows) of either kind, so rows may be left: call again. `false`: it found
    /// fewer than `limit` rows it could take of each kind, so nothing is left for it (rows another call holds are that
    /// call's to remove).
    pub more: bool,
}

/// The notification policy store.
#[async_trait]
pub trait NotificationPolicyRepo: Send + Sync {
    /// The policy of `cluster`; the empty routed policy at version `0` for a cluster that never saved one.
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError>;

    /// Stores `policy` (routed) if the stored version is `expected_version`, and asks for a full tick at `now`. An
    /// unknown cluster is [`RepoError::Reference`].
    async fn save_policy(
        &self,
        cluster: Uuid,
        policy: &PolicySet,
        expected_version: i64,
        now: Secs,
    ) -> Result<SaveOutcome, RepoError>;

    /// The rows `request` asks for, and the version they were read at (read BEFORE the rows, so a commit in between
    /// makes the later [`NotificationPolicyRepo::commit`] a conflict and never a lost update). The policy, when asked
    /// for, comes from the same snapshot: a decision is made under the policy of the version it commits at.
    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, RepoError>;

    /// Applies `change` as one unit, if the cluster is at `change.expected_version`. An unknown cluster is
    /// [`RepoError::Reference`].
    async fn commit(&self, cluster: Uuid, change: StateChange) -> Result<CommitOutcome, RepoError>;

    /// The clusters whose earliest wake-up, or whose full tick, is at or before `now`, the earliest first, at most
    /// `limit`.
    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError>;

    /// The notices of `cluster` that are not marked sent, oldest first, at most `limit`.
    async fn pending_outbox(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, RepoError>;

    /// Marks the notices `ids` of `cluster` as sent at `now`; how many were pending and are now marked (an id that is
    /// unknown, another cluster's or already sent counts for nothing).
    async fn mark_outbox_sent(
        &self,
        cluster: Uuid,
        ids: &[i64],
        now: Secs,
    ) -> Result<u64, RepoError>;

    /// The decision log of `cluster`, newest first, at most `limit`.
    async fn decision_log(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<LoggedDecision>, RepoError>;

    /// Removes the decisions of `cluster` logged before `decisions_before` and its sent notices marked before
    /// `sent_before`, at most `limit` rows of each kind per call (oldest first); the notices that wait are never
    /// removed. The full tick of a cluster calls it for that cluster, so the retention costs one statement a day each.
    ///
    /// The rows of a batch are TAKEN (locked, in a store that has locks) before they are removed, and a row another
    /// concurrent call has taken is skipped, not waited for: two callers pruning one cluster at once remove different
    /// rows (S9b-3, S9b-2 QA F-12). The answer says whether the call selected a full batch ([`PruneBatch::more`]).
    async fn prune(
        &self,
        cluster: Uuid,
        decisions_before: Secs,
        sent_before: Secs,
        limit: usize,
    ) -> Result<PruneBatch, RepoError>;
}
