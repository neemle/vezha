//! The policy evaluator (VEZHA-208 S9b): the call site the alert evaluator and the scheduler use to run the pure
//! engine of `vezha_domain::notification_policy` against the stored state.
//!
//! Where this stands: it reads a slice through [`NotificationPolicyRepo`], plans the change with [`crate::policy_plan`]
//! and commits it with the version it read at (a conflict is a re-read after a jittered wait, not an error:
//! [`MAX_ATTEMPTS`] times). It stops at the OUTBOX: the notices it decides to send are rows committed with the state
//! that produced them. Nothing delivers them yet (S7d-2 wires the worker, which resolves each target into the verified
//! channels at send time and sends through [`crate::NotificationChannel`]), and nothing calls
//! [`PolicyEvaluator::on_event`] yet: the alert evaluator (`alert_eval.rs`) still decides alone, and its cut-over waits
//! for the `alert_eval` cut (VEZHA-37) and for the side-by-side equivalence proof of the S9a handover.
//!
//! What a caller may rely on:
//!
//! * a breach that is already known, a clear that finds nothing, a second tick at the same time: no write, no version
//!   bump (a level-triggered feed costs reads only);
//! * the decisions it returns are exactly the ones committed (a conflict discards the attempt and decides again);
//! * the policy a decision is made under is the one stored at the version the decision commits at: it comes in the
//!   same snapshot as the rows (S9b QA F-3), so a policy saved meanwhile is a conflict and the decision is made again;
//! * the keys and the labels of an event are cleaned before anything reads them (a NUL, a very long dimension: S9b QA
//!   F-5, `vezha_domain::notification_policy::clean_event`), so the decisions name the cleaned keys;
//! * the retention pass of a full tick is judged by the rows each batch SELECTED (two evaluators that prune one cluster
//!   at once take different rows: S9b-2 QA F-12), a retention that keeps failing is asked again after 5 minutes, then
//!   10, and so on up to a day, and [`TickSummary::retention_errors`] carries the failed passes (the first 16 of a
//!   pass) as bounded text, the first of a streak ([`RetentionFailure::starts_a_streak`]) being the one line a caller
//!   logs (S9b-3: F-16, F-17);
//! * [`RulePolicy`] says how an alert's rule is judged: `Routed` under the cluster's stored policy, or the legacy
//!   cooldown of the rule (what the evaluator does today), whose state lives beside the routed one and is never mixed
//!   with it.
//!
//! What a caller MUST do: repeat a call that answers [`PolicyError::Busy`] (see there).

use std::borrow::Cow;
use std::sync::Arc;

use uuid::Uuid;
use vezha_domain::datetime;
use vezha_domain::notification_policy::{
    AlertKey, Decision, Event, PolicyIssue, PolicySet, Secs, Target, clean_event, validate_policy,
};

use crate::clock::Clock;
use crate::policy_backoff::Backoff;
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

/// How many rows of each kind one prune removes.
pub const PRUNE_BATCH: usize = 5_000;

/// How many prune batches one full tick runs at most: the retention pass of a tick removes at most
/// `PRUNE_MAX_ROUNDS * PRUNE_BATCH` rows of each kind and leaves the rest for the next full tick, which is
/// [`crate::policy_repo::RETENTION_RETRY_SECS`] away when rows were left.
pub const PRUNE_MAX_ROUNDS: usize = 10;

/// How long the decision log is kept, in seconds (30 days).
pub const DECISION_RETENTION_SECS: i64 = 30 * 86_400;

/// How long a sent notice is kept in the outbox, in seconds (7 days).
pub const SENT_RETENTION_SECS: i64 = 7 * 86_400;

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
    /// Another writer won [`MAX_ATTEMPTS`] times in a row; NOTHING was written and nothing is queued anywhere.
    ///
    /// THE CALLER MUST REPEAT THE CALL (S9b QA F-7): `Busy` is capacity, not a verdict, and an event that is dropped
    /// here is lost until the feed says it again. So the feed of the `alert_eval` cut must be LEVEL-TRIGGERED (every
    /// message that breaches is a `Breach`, every message that clears is a `Clear`; a repeated one costs reads only)
    /// and a `Busy` event is applied again, after a wait of the caller's own, by the same call with the same event.
    /// A scheduler's tick needs no repeat of its own: the cluster is due again at its next pass.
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

/// How many failed retention passes one [`TickSummary`] lists at most (the count of all of them is
/// [`TickSummary::retention_failed`]).
pub const MAX_REPORTED_FAILURES: usize = 16;

/// The longest text of a reported failure, in characters.
pub const MAX_ERROR_TEXT_CHARS: usize = 200;

/// What the retention pass of a full tick did (S9b QA F-2): the decision log and the sent notices older than their
/// retention are removed in batches of [`PRUNE_BATCH`] until a batch selects fewer rows than that (a batch is judged by
/// the rows it SELECTED, never by how many it removed: S9b-2 QA F-12), at most [`PRUNE_MAX_ROUNDS`] batches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Retention {
    /// What was removed.
    pub pruned: Pruned,
    /// Rows may be left (the budget ran out or a batch failed): the full tick is asked again soon.
    pub unfinished: bool,
    /// The failure that stopped the pass; the caller shows it. The full tick itself was committed all the same.
    pub error: Option<RepoError>,
    /// How many passes of the cluster failed in a row counting this one (`0`: this pass did not fail; `1`: a streak
    /// starts). The delay to the next full tick doubles with it up to a day (S9b-2 QA F-17).
    pub failures: u32,
}

/// One retention pass that failed, as a caller logs it (S9b-3, S9b-2 QA F-16 and F-17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionFailure {
    /// The cluster.
    pub cluster: Uuid,
    /// How many passes of the cluster failed in a row counting this one.
    pub streak: u32,
    /// The failure as text: the display of the port's error (which never holds a bound value or a connection string),
    /// with every control character replaced by a space and at most [`MAX_ERROR_TEXT_CHARS`] characters.
    pub error: String,
}

impl RetentionFailure {
    /// The first failure of a streak: the one a caller logs (the later ones of the same streak are counted, and the
    /// full tick backs off, but they are not a new line in the log).
    pub fn starts_a_streak(&self) -> bool {
        self.streak == 1
    }
}

fn error_text(error: &RepoError) -> String {
    error
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_TEXT_CHARS)
        .collect()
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
    /// What the retention pass did, when the evaluation was a full tick.
    pub retention: Option<Retention>,
}

/// What a pass over the due clusters did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickSummary {
    /// Clusters ticked without error.
    pub ticked: usize,
    /// Clusters whose tick failed (the others went on).
    pub failed: usize,
    /// Notices put in the outbox.
    pub notices: usize,
    /// Decision log rows and sent notices removed by the retention passes of the full ticks of this pass.
    pub pruned: Pruned,
    /// Full ticks whose retention pass failed (the tick was committed; the next one is asked for soon).
    pub retention_failed: usize,
    /// Full ticks whose retention pass left rows behind (a failure or the budget of the tick).
    pub retention_unfinished: usize,
    /// The first [`MAX_REPORTED_FAILURES`] of those failures, with the text of each (S9b-2 QA F-16): what the caller
    /// logs, the ones that [`RetentionFailure::starts_a_streak`] as a new line.
    pub retention_errors: Vec<RetentionFailure>,
}

/// What ticking one cluster until it has no more due rows did.
#[derive(Default)]
struct Ticked {
    notices: usize,
    retention: Option<Retention>,
}

impl TickSummary {
    fn record(&mut self, cluster: Uuid, ticked: Ticked) {
        self.ticked += 1;
        self.notices += ticked.notices;
        let Some(retention) = ticked.retention else {
            return;
        };
        self.pruned = self.pruned.plus(retention.pruned);
        self.retention_unfinished += usize::from(retention.unfinished);
        let Some(error) = &retention.error else {
            return;
        };
        self.retention_failed += 1;
        if self.retention_errors.len() < MAX_REPORTED_FAILURES {
            self.retention_errors.push(RetentionFailure {
                cluster,
                streak: retention.failures,
                error: error_text(error),
            });
        }
    }
}

/// The evaluator: a store, a clock and the wait between two attempts.
#[derive(Clone)]
pub struct PolicyEvaluator {
    repo: Arc<dyn NotificationPolicyRepo>,
    clock: Arc<dyn Clock>,
    backoff: Backoff,
}

impl PolicyEvaluator {
    /// An evaluator over `repo`, reading time from `clock`, waiting between two attempts as `backoff` says
    /// ([`Backoff::none`]: not at all).
    pub fn new(
        repo: Arc<dyn NotificationPolicyRepo>,
        clock: Arc<dyn Clock>,
        backoff: Backoff,
    ) -> Self {
        PolicyEvaluator {
            repo,
            clock,
            backoff,
        }
    }

    fn now(&self) -> Secs {
        datetime::unix_secs(self.clock.now())
    }

    /// Waits before attempt `attempt` (the first attempt does not wait).
    async fn before_attempt(&self, attempt: usize) {
        if let Some(retry) = attempt.checked_sub(1) {
            self.backoff.wait(retry).await;
        }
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
    /// routed rule the rows that are due and the stored policy (one snapshot); a due step goes out BEFORE the event
    /// is applied (tick first). A [`PolicyError::Busy`] answer must be repeated by the caller.
    pub async fn on_event(
        &self,
        cluster: Uuid,
        rule: &RulePolicy,
        event: Event,
    ) -> Result<Evaluated, PolicyError> {
        let event = clean_event(event);
        if keys_of(&event).iter().any(|key| key.cluster != cluster) {
            return Err(PolicyError::WrongCluster);
        }
        for attempt in 0..MAX_ATTEMPTS {
            self.before_attempt(attempt).await;
            if let Some(done) = self.event_attempt(cluster, rule, &event).await? {
                return Ok(done);
            }
        }
        Err(PolicyError::Busy)
    }

    async fn event_attempt(
        &self,
        cluster: Uuid,
        rule: &RulePolicy,
        event: &Event,
    ) -> Result<Option<Evaluated>, PolicyError> {
        let now = self.now();
        let routed = matches!(rule, RulePolicy::Routed);
        let request = SliceRequest {
            now,
            keys: keys_of(event),
            due: routed,
            due_limit: DEFAULT_DUE_LIMIT,
            allow_full: false,
            policy: routed,
        };
        let slice = self.repo.load_slice(cluster, &request).await?;
        let plan = plan_event(&policy_of(rule, &slice), &slice, event, now);
        self.apply(cluster, &slice, plan).await
    }

    /// Ticks one cluster: the rows that are due, or everything when the cluster's full tick is due.
    pub async fn tick(&self, cluster: Uuid) -> Result<Evaluated, PolicyError> {
        for attempt in 0..MAX_ATTEMPTS {
            self.before_attempt(attempt).await;
            if let Some(done) = self.tick_attempt(cluster).await? {
                return Ok(done);
            }
        }
        Err(PolicyError::Busy)
    }

    async fn tick_attempt(&self, cluster: Uuid) -> Result<Option<Evaluated>, PolicyError> {
        let now = self.now();
        let request = SliceRequest {
            now,
            keys: Vec::new(),
            due: true,
            due_limit: DEFAULT_DUE_LIMIT,
            allow_full: true,
            policy: true,
        };
        let slice = self.repo.load_slice(cluster, &request).await?;
        let policy = &slice.policy.policy;
        if !slice.full {
            let plan = plan_event(policy, &slice, &Event::Tick, now);
            return self.apply(cluster, &slice, plan).await;
        }
        let mut plan = plan_full_tick(policy, &slice, now);
        let retention = self
            .retention_pass(cluster, now, slice.retention_failures)
            .await;
        plan.change.retention_unfinished = retention.unfinished;
        plan.change.retention_failures = retention.failures;
        let done = self.apply(cluster, &slice, plan).await?;
        Ok(done.map(|done| Evaluated {
            retention: Some(retention),
            ..done
        }))
    }

    /// Ticks the clusters that are due, at most `limit` of them (each until it has no more due rows, at most
    /// [`MAX_TICK_ROUNDS`] rounds). A cluster whose tick fails does not stop the others.
    pub async fn tick_due(&self, limit: usize) -> Result<TickSummary, PolicyError> {
        let due = self.repo.due_clusters(self.now(), limit).await?;
        let mut summary = TickSummary::default();
        for cluster in due {
            match self.tick_until_done(cluster).await {
                Ok(ticked) => summary.record(cluster, ticked),
                Err(_) => summary.failed += 1,
            }
        }
        Ok(summary)
    }

    async fn tick_until_done(&self, cluster: Uuid) -> Result<Ticked, PolicyError> {
        let mut ticked = Ticked::default();
        for _ in 0..MAX_TICK_ROUNDS {
            let done = self.tick(cluster).await?;
            ticked.notices += done.notices;
            ticked.retention = ticked.retention.or(done.retention);
            if !done.more_due {
                break;
            }
        }
        Ok(ticked)
    }

    /// Commits the plan; `None` when another writer got in first and the caller must decide again.
    async fn apply(
        &self,
        cluster: Uuid,
        slice: &StateSlice,
        plan: Plan,
    ) -> Result<Option<Evaluated>, PolicyError> {
        let notices = plan.change.outbox.len();
        let committed = !plan.change.is_empty();
        let done = Evaluated {
            decisions: plan.decisions,
            committed,
            notices: if committed { notices } else { 0 },
            more_due: slice.more_due,
            retention: None,
        };
        if !committed {
            return Ok(Some(done));
        }
        match self.repo.commit(cluster, plan.change).await? {
            CommitOutcome::Committed { .. } => Ok(Some(done)),
            CommitOutcome::Conflict => Ok(None),
        }
    }

    /// Removes the decision log and the sent notices of `cluster` that are older than their retention (30 and 7 days):
    /// batches of [`PRUNE_BATCH`] until one selects fewer rows than that, at most [`PRUNE_MAX_ROUNDS`] of them. A
    /// pass called on its own knows no failure streak: a failure is the first of one.
    pub async fn prune(&self, cluster: Uuid) -> Retention {
        self.retention_pass(cluster, self.now(), 0).await
    }

    /// The retention pass of `cluster` at `now`, which follows `failed_before` failed passes in a row.
    async fn retention_pass(&self, cluster: Uuid, now: Secs, failed_before: u32) -> Retention {
        let decisions_before = now.saturating_sub(DECISION_RETENTION_SECS);
        let sent_before = now.saturating_sub(SENT_RETENTION_SECS);
        let mut retention = Retention::default();
        for _ in 0..PRUNE_MAX_ROUNDS {
            let round = self
                .repo
                .prune(cluster, decisions_before, sent_before, PRUNE_BATCH)
                .await;
            match round {
                Ok(batch) => {
                    retention.pruned = retention.pruned.plus(batch.removed);
                    if !batch.more {
                        return retention;
                    }
                }
                Err(error) => {
                    retention.error = Some(error);
                    retention.failures = failed_before.saturating_add(1);
                    break;
                }
            }
        }
        retention.unfinished = true;
        retention
    }
}

/// The policy a rule's alerts are judged under: the stored one (from the slice) or the legacy cooldown of the rule.
fn policy_of<'a>(rule: &RulePolicy, slice: &'a StateSlice) -> Cow<'a, PolicySet> {
    match rule {
        RulePolicy::Routed => Cow::Borrowed(&slice.policy.policy),
        RulePolicy::Legacy {
            cooldown_secs,
            target,
        } => Cow::Owned(PolicySet::legacy_cooldown(*cooldown_secs, target.clone())),
        RulePolicy::LegacyGroup {
            cooldown_secs,
            target,
        } => Cow::Owned(PolicySet::legacy_group_cooldown(
            *cooldown_secs,
            target.clone(),
        )),
    }
}

fn keys_of(event: &Event) -> Vec<AlertKey> {
    match event {
        Event::Breach(alert) => vec![alert.key.clone()],
        Event::Clear(key) | Event::Ack { key, .. } => vec![key.clone()],
        Event::Tick => Vec::new(),
    }
}
