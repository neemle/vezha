//! The policy evaluator (VEZHA-208 S9b): the call site the alert evaluator and the scheduler use to run the pure
//! engine of `vezha_domain::notification_policy` against the stored state.
//!
//! Where this stands: it reads a slice through [`NotificationPolicyRepo`], plans the change with [`crate::policy_plan`]
//! and commits it with the version it read at (a conflict is a re-read, not an error: [`MAX_ATTEMPTS`] times). It
//! stops at the OUTBOX: the notices it decides to send are rows committed with the state that produced them.
//! Nothing delivers them yet (S7d-2 wires the worker, which resolves each target into the verified channels at send
//! time and sends through [`crate::NotificationChannel`]), and nothing calls [`PolicyEvaluator::on_event`] yet: the
//! alert evaluator (`alert_eval.rs`) still decides alone, and its cut-over waits for the `alert_eval` cut (VEZHA-37)
//! and for the side-by-side equivalence proof of the S9a handover.
//!
//! What a caller may rely on:
//!
//! * a breach that is already known, a clear that finds nothing, a second tick at the same time: no write, no version
//!   bump (a level-triggered feed costs reads only);
//! * the decisions it returns are exactly the ones committed (a conflict discards the attempt and decides again);
//! * [`RulePolicy`] says how an alert's rule is judged: `Routed` under the cluster's stored policy, or the legacy
//!   cooldown of the rule (what the evaluator does today), whose state lives beside the routed one and is never mixed
//!   with it.

use std::sync::Arc;

use uuid::Uuid;
use vezha_domain::datetime;
use vezha_domain::notification_policy::{
    AlertKey, Decision, Event, PolicyIssue, PolicySet, Secs, Target, validate_policy,
};

use crate::clock::Clock;
use crate::policy_plan::{Plan, plan_event, plan_full_tick};
use crate::policy_repo::{
    CommitOutcome, DEFAULT_DUE_LIMIT, NotificationPolicyRepo, Pruned, SaveOutcome, SliceRequest,
    StateSlice,
};
use crate::repo::RepoError;

/// How many times one call reads and decides again after another writer got in first.
pub const MAX_ATTEMPTS: usize = 5;

/// How many rounds one cluster is ticked in a single pass when it has more due rows than a slice holds.
pub const MAX_TICK_ROUNDS: usize = 20;

/// How a rule's alerts are judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RulePolicy {
    /// By the routes, silences and flap settings stored for the cluster.
    Routed,
    /// By today's cooldown of a RULE (a notice when an incident closes), sending to `target`.
    Legacy { cooldown_secs: i32, target: Target },
    /// By today's cooldown of an AND-GROUP (no notice when an incident closes), sending to `target`.
    LegacyGroup { cooldown_secs: i32, target: Target },
}

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// The store failed.
    Repo(RepoError),
    /// Another writer won [`MAX_ATTEMPTS`] times in a row; nothing was written, the call may be repeated.
    Busy,
    /// The policy cannot be stored; every issue.
    Invalid(Vec<PolicyIssue>),
    /// The event names an alert of another cluster: nothing was read or written (a key is kept under its own cluster).
    WrongCluster,
}

impl From<RepoError> for PolicyError {
    fn from(error: RepoError) -> Self {
        PolicyError::Repo(error)
    }
}

/// What an evaluation decided.
#[derive(Clone, Debug, PartialEq)]
pub struct Evaluated {
    /// Every decision, in order; the notices among them are in the outbox.
    pub decisions: Vec<Decision>,
    /// Whether anything was written (a no-op writes nothing).
    pub committed: bool,
    /// How many notices were put in the outbox.
    pub notices: usize,
    /// The cluster has more due work than the slice held: tick it again.
    pub more_due: bool,
}

/// What a pass over the due clusters did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TickSummary {
    /// Clusters ticked without error.
    pub ticked: usize,
    /// Clusters whose tick failed (the others went on).
    pub failed: usize,
    /// Notices put in the outbox.
    pub notices: usize,
}

/// The evaluator: a store and a clock.
#[derive(Clone)]
pub struct PolicyEvaluator {
    repo: Arc<dyn NotificationPolicyRepo>,
    clock: Arc<dyn Clock>,
}

impl PolicyEvaluator {
    /// An evaluator over `repo`, reading time from `clock`.
    pub fn new(repo: Arc<dyn NotificationPolicyRepo>, clock: Arc<dyn Clock>) -> Self {
        PolicyEvaluator { repo, clock }
    }

    fn now(&self) -> Secs {
        datetime::unix_secs(self.clock.now())
    }

    /// Validates `policy` and stores it if the stored version is `expected_version`.
    pub async fn save_policy(
        &self,
        cluster: Uuid,
        policy: &PolicySet,
        expected_version: i64,
    ) -> Result<SaveOutcome, PolicyError> {
        let issues = validate_policy(policy);
        if !issues.is_empty() {
            return Err(PolicyError::Invalid(issues));
        }
        let now = self.now();
        Ok(self
            .repo
            .save_policy(cluster, policy, expected_version, now)
            .await?)
    }

    /// Applies one event of an alert of `cluster`, judged as `rule` says. The slice is the event's alert, and for a
    /// routed rule the rows that are due; a due step goes out BEFORE the event is applied (tick first).
    pub async fn on_event(
        &self,
        cluster: Uuid,
        rule: &RulePolicy,
        event: Event,
    ) -> Result<Evaluated, PolicyError> {
        if keys_of(&event).iter().any(|key| key.cluster != cluster) {
            return Err(PolicyError::WrongCluster);
        }
        for _ in 0..MAX_ATTEMPTS {
            let now = self.now();
            let policy = self.policy_for(cluster, rule).await?;
            let routed = matches!(rule, RulePolicy::Routed);
            let request = SliceRequest {
                now,
                keys: keys_of(&event),
                due: routed,
                due_limit: DEFAULT_DUE_LIMIT,
                allow_full: false,
            };
            let slice = self.repo.load_slice(cluster, &request).await?;
            let plan = plan_event(&policy, &slice, &event, now);
            if let Some(done) = self.apply(cluster, &slice, plan).await? {
                return Ok(done);
            }
        }
        Err(PolicyError::Busy)
    }

    /// Ticks one cluster: the rows that are due, or everything when the cluster's full tick is due.
    pub async fn tick(&self, cluster: Uuid) -> Result<Evaluated, PolicyError> {
        for _ in 0..MAX_ATTEMPTS {
            let now = self.now();
            let stored = self.repo.load_policy(cluster).await?;
            let request = SliceRequest {
                now,
                keys: Vec::new(),
                due: true,
                due_limit: DEFAULT_DUE_LIMIT,
                allow_full: true,
            };
            let slice = self.repo.load_slice(cluster, &request).await?;
            let plan = if slice.full {
                plan_full_tick(&stored.policy, &slice, now)
            } else {
                plan_event(&stored.policy, &slice, &Event::Tick, now)
            };
            if let Some(done) = self.apply(cluster, &slice, plan).await? {
                if slice.full {
                    let _ = self.prune(cluster).await;
                }
                return Ok(done);
            }
        }
        Err(PolicyError::Busy)
    }

    /// Ticks the clusters that are due, at most `limit` of them (each until it has no more due rows, at most
    /// [`MAX_TICK_ROUNDS`] rounds). A cluster whose tick fails does not stop the others.
    pub async fn tick_due(&self, limit: usize) -> Result<TickSummary, PolicyError> {
        let due = self.repo.due_clusters(self.now(), limit).await?;
        let mut summary = TickSummary::default();
        for cluster in due {
            match self.tick_until_done(cluster).await {
                Ok(notices) => {
                    summary.ticked += 1;
                    summary.notices += notices;
                }
                Err(_) => summary.failed += 1,
            }
        }
        Ok(summary)
    }

    async fn tick_until_done(&self, cluster: Uuid) -> Result<usize, PolicyError> {
        let mut notices = 0;
        for _ in 0..MAX_TICK_ROUNDS {
            let done = self.tick(cluster).await?;
            notices += done.notices;
            if !done.more_due {
                break;
            }
        }
        Ok(notices)
    }

    async fn policy_for(&self, cluster: Uuid, rule: &RulePolicy) -> Result<PolicySet, RepoError> {
        Ok(match rule {
            RulePolicy::Routed => self.repo.load_policy(cluster).await?.policy,
            RulePolicy::Legacy {
                cooldown_secs,
                target,
            } => PolicySet::legacy_cooldown(*cooldown_secs, target.clone()),
            RulePolicy::LegacyGroup {
                cooldown_secs,
                target,
            } => PolicySet::legacy_group_cooldown(*cooldown_secs, target.clone()),
        })
    }

    /// Commits the plan; `None` when another writer got in first and the caller must decide again.
    async fn apply(
        &self,
        cluster: Uuid,
        slice: &StateSlice,
        plan: Plan,
    ) -> Result<Option<Evaluated>, PolicyError> {
        let notices = plan.change.outbox.len();
        let more_due = slice.more_due;
        if plan.change.is_empty() {
            return Ok(Some(Evaluated {
                decisions: plan.decisions,
                committed: false,
                notices: 0,
                more_due,
            }));
        }
        match self.repo.commit(cluster, plan.change).await? {
            CommitOutcome::Committed { .. } => Ok(Some(Evaluated {
                decisions: plan.decisions,
                committed: true,
                notices,
                more_due,
            })),
            CommitOutcome::Conflict => Ok(None),
        }
    }

    /// Removes the decision log and the sent notices of `cluster` that are older than their retention (30 and 7 days),
    /// at most [`PRUNE_BATCH`] of each per call.
    pub async fn prune(&self, cluster: Uuid) -> Result<Pruned, PolicyError> {
        let now = self.now();
        let before = (
            now.saturating_sub(DECISION_RETENTION_SECS),
            now.saturating_sub(SENT_RETENTION_SECS),
        );
        Ok(self
            .repo
            .prune(cluster, before.0, before.1, PRUNE_BATCH)
            .await?)
    }
}

/// How many rows of each kind one prune removes.
pub const PRUNE_BATCH: usize = 5_000;

/// How long the decision log is kept, in seconds (30 days).
pub const DECISION_RETENTION_SECS: i64 = 30 * 86_400;

/// How long a sent notice is kept in the outbox, in seconds (7 days).
pub const SENT_RETENTION_SECS: i64 = 7 * 86_400;

fn keys_of(event: &Event) -> Vec<AlertKey> {
    match event {
        Event::Breach(alert) => vec![alert.key.clone()],
        Event::Clear(key) | Event::Ack { key, .. } => vec![key.clone()],
        Event::Tick => Vec::new(),
    }
}
