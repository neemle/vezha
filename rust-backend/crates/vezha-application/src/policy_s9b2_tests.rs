//! The S9b QA findings the evaluator fixes (VEZHA-208 S9b-2), over the in-memory store: the wait between two attempts
//! (F-7), the policy read with the rows (F-3), the retention of the full tick (F-2) and the cleaned keys (F-5).
//! The identity (F-1) is pinned in the domain, the index (F-8) in the adapter.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::notification_policy::{
    Alert, AlertKey, Decision, EscalationStep, Event, Notice, NoticeKind, PolicySet, Recorded,
    Role, Route, Scope, Secs, Severity, Silence, Target,
};

use crate::policy_backoff::Backoff;
use crate::policy_eval::{
    MAX_ATTEMPTS, PRUNE_BATCH, PRUNE_MAX_ROUNDS, PolicyError, PolicyEvaluator, RulePolicy,
};
use crate::policy_repo::{
    CommitOutcome, LoggedDecision, NewLogEntry, NewOutbox, NotificationPolicyRepo, OutboxEntry,
    PruneBatch, Pruned, RETENTION_RETRY_SECS, SaveOutcome, SliceRequest, StateChange, StateSlice,
    StoredPolicy,
};
use crate::repo::RepoError;
use crate::testing::{
    InMemoryPolicyStore, ManualClock, POLICY_T0, PolicyFixture, RecordingPause, ScriptedJitter,
    block_on,
};

pub(crate) fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// The in-memory store with the hands a test needs: losing commits to a rival, saving a policy between two calls,
/// failing the prune, and counters of what the evaluator asked.
pub(crate) struct Spy {
    pub(crate) inner: Arc<InMemoryPolicyStore>,
    pub(crate) rivals: AtomicUsize,
    pub(crate) slices: AtomicUsize,
    pub(crate) policy_loads: AtomicUsize,
    pub(crate) prunes: AtomicUsize,
    pub(crate) fail_prune: AtomicBool,
    pub(crate) prune_script: Mutex<VecDeque<Result<PruneBatch, RepoError>>>,
    pub(crate) save_before_slice: Mutex<Option<(PolicySet, i64)>>,
    pub(crate) save_after_slice: Mutex<Option<(PolicySet, i64)>>,
}

impl Spy {
    fn over(inner: Arc<InMemoryPolicyStore>) -> Self {
        Spy {
            inner,
            rivals: AtomicUsize::new(0),
            slices: AtomicUsize::new(0),
            policy_loads: AtomicUsize::new(0),
            prunes: AtomicUsize::new(0),
            fail_prune: AtomicBool::new(false),
            prune_script: Mutex::new(VecDeque::new()),
            save_before_slice: Mutex::new(None),
            save_after_slice: Mutex::new(None),
        }
    }

    fn lose_commits(&self, times: usize) {
        self.rivals.store(times, Ordering::SeqCst);
    }

    async fn run_hook(
        &self,
        hook: &Mutex<Option<(PolicySet, i64)>>,
        cluster: Uuid,
        now: Secs,
    ) -> Result<(), RepoError> {
        let hooked = hook.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some((policy, version)) = hooked {
            self.inner
                .save_policy(cluster, &policy, version, now)
                .await?;
        }
        Ok(())
    }

    fn rival_turn(&self) -> bool {
        let step = |n: usize| n.checked_sub(1);
        self.rivals
            .try_update(Ordering::SeqCst, Ordering::SeqCst, step)
            .is_ok()
    }
}

#[async_trait]
impl NotificationPolicyRepo for Spy {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
        self.policy_loads.fetch_add(1, Ordering::SeqCst);
        self.inner.load_policy(cluster).await
    }

    async fn save_policy(
        &self,
        cluster: Uuid,
        policy: &PolicySet,
        expected_version: i64,
        now: Secs,
    ) -> Result<SaveOutcome, RepoError> {
        self.inner
            .save_policy(cluster, policy, expected_version, now)
            .await
    }

    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, RepoError> {
        self.run_hook(&self.save_before_slice, cluster, request.now)
            .await?;
        self.slices.fetch_add(1, Ordering::SeqCst);
        let slice = self.inner.load_slice(cluster, request).await?;
        if self.rival_turn() {
            let rival = StateChange::empty(slice.version, request.now);
            self.inner.commit(cluster, rival).await?;
        }
        self.run_hook(&self.save_after_slice, cluster, request.now)
            .await?;
        Ok(slice)
    }

    async fn commit(&self, cluster: Uuid, change: StateChange) -> Result<CommitOutcome, RepoError> {
        self.inner.commit(cluster, change).await
    }

    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError> {
        self.inner.due_clusters(now, limit).await
    }

    async fn pending_outbox(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, RepoError> {
        self.inner.pending_outbox(cluster, limit).await
    }

    async fn mark_outbox_sent(
        &self,
        cluster: Uuid,
        ids: &[i64],
        now: Secs,
    ) -> Result<u64, RepoError> {
        self.inner.mark_outbox_sent(cluster, ids, now).await
    }

    async fn decision_log(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<LoggedDecision>, RepoError> {
        self.inner.decision_log(cluster, limit).await
    }

    async fn prune(
        &self,
        cluster: Uuid,
        decisions_before: Secs,
        sent_before: Secs,
        limit: usize,
    ) -> Result<PruneBatch, RepoError> {
        self.prunes.fetch_add(1, Ordering::SeqCst);
        let scripted = self
            .prune_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        if let Some(answer) = scripted {
            return answer;
        }
        if self.fail_prune.load(Ordering::SeqCst) {
            return Err(RepoError::Timeout);
        }
        self.inner
            .prune(cluster, decisions_before, sent_before, limit)
            .await
    }
}

pub(crate) struct World {
    pub(crate) clock: Arc<ManualClock>,
    pub(crate) store: Arc<InMemoryPolicyStore>,
    pub(crate) spy: Arc<Spy>,
    pub(crate) pause: Arc<RecordingPause>,
    pub(crate) eval: PolicyEvaluator,
    pub(crate) cluster: Uuid,
}

/// A world whose jitter always draws `draw` (above every bound: the evaluator waits the CEILING of each retry).
pub(crate) fn world(draw: u64) -> World {
    let clock = Arc::new(ManualClock::at_unix(POLICY_T0));
    let store = Arc::new(InMemoryPolicyStore::new());
    let cluster = block_on(store.cluster());
    let spy = Arc::new(Spy::over(store.clone()));
    let pause = Arc::new(RecordingPause::default());
    let jitter = Arc::new(ScriptedJitter::always(draw));
    let backoff = Backoff::new(pause.clone(), jitter);
    let eval = PolicyEvaluator::new(spy.clone(), clock.clone(), backoff);
    World {
        clock,
        store,
        spy,
        pause,
        eval,
        cluster,
    }
}

pub(crate) fn key(cluster: Uuid, rule: u128, dim: &str) -> AlertKey {
    AlertKey {
        cluster,
        server: id(2),
        rule: id(rule),
        dim: dim.to_string(),
    }
}

fn breach_of(key: &AlertKey, labels: &[(&str, &str)]) -> Event {
    let pair = |(name, value): &(&str, &str)| (name.to_string(), value.to_string());
    Event::Breach(Alert {
        key: key.clone(),
        severity: Severity::Warning,
        labels: labels.iter().map(pair).collect::<BTreeMap<_, _>>(),
        flapping: false,
    })
}

pub(crate) fn to_channel() -> PolicySet {
    PolicySet::routed(vec![Route::new(id(1), vec![Target::Channel(id(11))])])
}

fn escalating() -> PolicySet {
    let mut route = Route::new(id(1), vec![Target::Channel(id(11))]);
    route.steps = vec![EscalationStep {
        delay_secs: 120,
        targets: vec![Target::Role(Role::Admin)],
    }];
    PolicySet::routed(vec![route])
}

fn silenced(mut policy: PolicySet, start: Secs, end: Secs) -> PolicySet {
    policy.silences.push(Silence {
        id: id(7),
        creator: id(9),
        created_at: 0,
        comment: String::new(),
        scope: Scope::default(),
        start,
        end,
        recurrence: None,
    });
    policy
}

impl World {
    pub(crate) fn save(&self, policy: &PolicySet, expected: i64) {
        let saved = block_on(self.eval.save_policy(self.cluster, policy, expected));
        assert!(matches!(saved, Ok(SaveOutcome::Saved { .. })), "{saved:?}");
    }

    fn event(&self, event: Event) -> Result<crate::policy_eval::Evaluated, PolicyError> {
        block_on(self.eval.on_event(self.cluster, &RulePolicy::Routed, event))
    }

    fn outbox(&self) -> Vec<OutboxEntry> {
        block_on(self.store.pending_outbox(self.cluster, usize::MAX)).unwrap()
    }

    fn kinds(&self) -> Vec<NoticeKind> {
        self.outbox().iter().map(|e| e.notice.kind).collect()
    }

    fn full_slice(&self) -> StateSlice {
        let request = SliceRequest {
            now: i64::MAX,
            keys: Vec::new(),
            due: false,
            due_limit: 1,
            allow_full: true,
            policy: false,
        };
        block_on(self.store.load_slice(self.cluster, &request)).unwrap()
    }

    fn settle(&self) {
        let ticked = block_on(self.eval.tick_due(10)).unwrap();
        assert_eq!(ticked.ticked, 1, "the full tick of a saved policy");
    }
}

fn sends(done: &crate::policy_eval::Evaluated) -> usize {
    let sent = done.decisions.iter();
    sent.filter(|d| matches!(d, Decision::Send(_))).count()
}

fn waits(w: &World) -> Vec<u64> {
    w.pause.millis()
}

#[test]
fn a_commit_that_loses_waits_a_growing_jittered_time_before_it_reads_again() {
    let w = world(u64::MAX);
    w.save(&to_channel(), 0);
    w.spy.lose_commits(3);
    let done = w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert!(done.committed);
    assert_eq!(
        waits(&w),
        vec![100, 200, 400],
        "the ceilings 100, 200 and 400 ms: one per loss"
    );
    assert_eq!(w.spy.slices.load(Ordering::SeqCst), 4);
    assert_eq!(
        w.kinds(),
        vec![NoticeKind::Alert],
        "one notice, not one per attempt"
    );
}

#[test]
fn the_wait_is_drawn_below_the_ceiling_and_the_draw_is_what_is_slept() {
    let w = world(3);
    w.save(&to_channel(), 0);
    w.spy.lose_commits(2);
    w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert_eq!(waits(&w), vec![3, 3], "the jitter said 3 ms twice");
}

#[test]
fn a_jitter_that_draws_zero_sleeps_nothing() {
    let w = world(0);
    w.save(&to_channel(), 0);
    w.spy.lose_commits(2);
    w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert_eq!(waits(&w), Vec::<u64>::new());
}

#[test]
fn a_cluster_that_is_always_busy_waits_between_attempts_and_not_after_the_last() {
    let w = world(u64::MAX);
    w.save(&to_channel(), 0);
    w.spy.lose_commits(usize::MAX);
    let busy = w.event(breach_of(&key(w.cluster, 10, "d"), &[]));
    assert_eq!(busy, Err(PolicyError::Busy));
    assert_eq!(w.spy.slices.load(Ordering::SeqCst), MAX_ATTEMPTS);
    assert_eq!(
        waits(&w),
        vec![100, 200, 400, 800],
        "four waits for five attempts"
    );
}

#[test]
fn the_first_attempt_never_waits_and_a_tick_waits_like_an_event() {
    let w = world(u64::MAX);
    w.save(&to_channel(), 0);
    w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert!(waits(&w).is_empty(), "no loss, no wait");
    w.spy.lose_commits(2);
    w.clock.advance_seconds(1);
    block_on(w.eval.tick(w.cluster)).unwrap();
    assert_eq!(waits(&w), vec![100, 200]);
}

#[test]
fn a_busy_call_changes_nothing_and_the_same_event_repeated_is_applied_once() {
    let w = world(0);
    w.save(&to_channel(), 0);
    let k = key(w.cluster, 10, "d");
    w.spy.lose_commits(usize::MAX);
    assert_eq!(w.event(breach_of(&k, &[])), Err(PolicyError::Busy));
    assert!(
        w.outbox().is_empty(),
        "Busy wrote nothing and queued nothing"
    );
    assert!(w.full_slice().alerts.is_empty());
    w.spy.lose_commits(0);
    let again = w.event(breach_of(&k, &[])).unwrap();
    assert_eq!(
        (again.committed, again.notices),
        (true, 1),
        "the caller's repeat is the event"
    );
    let repeated_again = w.event(breach_of(&k, &[])).unwrap();
    assert!(!repeated_again.committed, "a third time costs reads only");
    assert_eq!(w.kinds(), vec![NoticeKind::Alert]);
}

#[test]
fn a_policy_saved_before_the_rows_are_read_is_the_policy_of_the_decision() {
    let w = world(0);
    w.save(&to_channel(), 0);
    let silence = silenced(to_channel(), POLICY_T0 - 10, POLICY_T0 + 3_600);
    *w.spy.save_before_slice.lock().unwrap() = Some((silence, 1));
    let done = w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert_eq!(
        sends(&done),
        0,
        "a page went out inside a silence that was saved first"
    );
    assert!(w.outbox().is_empty());
    assert_eq!(
        w.spy.policy_loads.load(Ordering::SeqCst),
        0,
        "no separate read of the policy"
    );
}

#[test]
fn a_policy_saved_after_the_rows_were_read_makes_the_commit_a_conflict_and_the_decision_is_made_again()
 {
    let w = world(0);
    w.save(&to_channel(), 0);
    let silence = silenced(to_channel(), POLICY_T0 - 10, POLICY_T0 + 3_600);
    *w.spy.save_after_slice.lock().unwrap() = Some((silence, 1));
    let done = w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert_eq!(
        sends(&done),
        0,
        "the decision under the old policy was not committed"
    );
    assert!(w.outbox().is_empty());
    assert_eq!(w.spy.slices.load(Ordering::SeqCst), 2, "read again once");
    assert_eq!(w.spy.policy_loads.load(Ordering::SeqCst), 0);
}

#[test]
fn without_a_policy_saved_in_between_the_same_event_pages() {
    let w = world(0);
    w.save(&to_channel(), 0);
    let done = w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert_eq!(sends(&done), 1, "the control of the two tests above");
}

#[test]
fn a_tick_decides_under_the_policy_of_the_rows_it_read() {
    let w = world(0);
    w.save(&escalating(), 0);
    w.settle();
    w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    w.clock.advance_seconds(150);
    let silence = silenced(escalating(), POLICY_T0 + 100, POLICY_T0 + 3_600);
    *w.spy.save_after_slice.lock().unwrap() = Some((silence, 1));
    let done = block_on(w.eval.tick(w.cluster)).unwrap();
    assert_eq!(
        sends(&done),
        0,
        "the escalation that fell due is held by the policy saved meanwhile"
    );
    assert_eq!(w.kinds(), vec![NoticeKind::Alert]);
    assert_eq!(w.spy.policy_loads.load(Ordering::SeqCst), 0);
}

#[test]
fn a_legacy_event_does_not_read_the_policy() {
    let w = world(0);
    let rule = RulePolicy::Legacy {
        cooldown_secs: 60,
        target: Target::Selection(id(50)),
    };
    let k = key(w.cluster, 10, "d");
    let done = block_on(w.eval.on_event(w.cluster, &rule, breach_of(&k, &[]))).unwrap();
    assert_eq!(done.notices, 1);
    assert_eq!(w.spy.policy_loads.load(Ordering::SeqCst), 0);
}

fn notice(opened_at: Secs) -> Notice {
    Notice {
        kind: NoticeKind::Alert,
        keys: vec![key(id(1), 10, "d")],
        severity: Severity::Warning,
        target: Target::Channel(id(11)),
        route: None,
        step: 0,
        opened_at,
    }
}

/// The state version of the cluster in the store.
fn version_of(w: &World, cluster: Uuid) -> i64 {
    let request = SliceRequest {
        now: 0,
        keys: Vec::new(),
        due: false,
        due_limit: 1,
        allow_full: false,
        policy: false,
    };
    block_on(w.store.load_slice(cluster, &request))
        .unwrap()
        .version
}

/// `rows` decisions and `rows` sent notices, all logged and sent at `at`, in one commit.
pub(crate) fn expire(w: &World, rows: usize, at: Secs) {
    expire_rows(w, w.cluster, (rows, rows), at);
}

/// `(decisions, sent notices)` rows of `cluster`, all logged and sent at `at`, in one commit.
pub(crate) fn expire_rows(w: &World, cluster: Uuid, rows: (usize, usize), at: Secs) {
    let mut change = StateChange::empty(version_of(w, cluster), at);
    let what = Decision::Record {
        key: key(cluster, 10, "d"),
        what: Recorded::Resolved,
    };
    for n in 0..rows.0 {
        let decision = what.clone();
        change.log.push(NewLogEntry {
            at,
            word: "resolved".to_string(),
            alert: format!("a{n}"),
            decision,
        });
    }
    for n in 0..rows.1 {
        let identity = format!("{at}-{n}");
        change.outbox.push(NewOutbox {
            identity,
            notice: notice(at),
        });
    }
    block_on(w.store.commit(cluster, change)).unwrap();
    let waiting = block_on(w.store.pending_outbox(cluster, usize::MAX)).unwrap();
    let ids: Vec<i64> = waiting.iter().map(|e| e.id).collect();
    block_on(w.store.mark_outbox_sent(cluster, &ids, at)).unwrap();
}

pub(crate) fn rows_left(w: &World) -> (usize, usize) {
    let log = block_on(w.store.decision_log(w.cluster, usize::MAX)).unwrap();
    let pending = block_on(w.store.pending_outbox(w.cluster, usize::MAX)).unwrap();
    assert!(pending.is_empty(), "every seeded notice is marked sent");
    (log.len(), w.store.outbox_len(w.cluster))
}

pub(crate) const LONG_AGO: Secs = POLICY_T0 - 40 * 86_400;

#[test]
fn a_pass_over_two_clusters_adds_up_what_the_retention_removed_in_each() {
    let w = world(0);
    let other = block_on(w.store.cluster());
    expire_rows(&w, w.cluster, (7_000, 300), LONG_AGO);
    expire_rows(&w, other, (2_000, 40), LONG_AGO);
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(summary.ticked, 2);
    let expected = Pruned {
        decisions: 9_000,
        outbox: 340,
    };
    assert_eq!(summary.pruned, expected);
}

#[test]
fn a_backlog_of_one_kind_is_drained_whichever_kind_it_is_and_at_exactly_a_batch() {
    let cases = [
        (10_000, 0),
        (0, 10_000),
        (12_000, 0),
        (0, 12_000),
        (12_000, 100),
        (100, 12_000),
        (5_000, 5_000),
    ];
    for (decisions, sent) in cases {
        let w = world(0);
        expire_rows(&w, w.cluster, (decisions, sent), LONG_AGO);
        let summary = block_on(w.eval.tick_due(10)).unwrap();
        assert_eq!(summary.retention_unfinished, 0, "{decisions} and {sent}");
        assert_eq!(
            rows_left(&w),
            (0, 0),
            "{decisions} decisions and {sent} notices"
        );
    }
}

#[test]
fn twelve_thousand_expired_rows_are_gone_after_one_full_tick() {
    let w = world(0);
    expire(&w, 12_000, LONG_AGO);
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!((summary.ticked, summary.failed), (1, 0));
    assert_eq!(
        summary.pruned,
        Pruned {
            decisions: 12_000,
            outbox: 12_000
        }
    );
    assert_eq!(
        (summary.retention_failed, summary.retention_unfinished),
        (0, 0)
    );
    assert_eq!(
        w.spy.prunes.load(Ordering::SeqCst),
        3,
        "5 000, 5 000 and 2 000 then a short batch"
    );
    assert_eq!(rows_left(&w), (0, 0));
}

#[test]
fn a_backlog_beyond_the_budget_of_a_tick_goes_on_at_the_next_pass_not_a_day_later() {
    let w = world(0);
    let rows = 2 * PRUNE_MAX_ROUNDS * PRUNE_BATCH + 20_000;
    expire(&w, rows, LONG_AGO);
    let first = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(
        first.pruned.decisions,
        (PRUNE_MAX_ROUNDS * PRUNE_BATCH) as u64
    );
    assert_eq!((first.retention_failed, first.retention_unfinished), (0, 1));
    assert_eq!(w.spy.prunes.load(Ordering::SeqCst), PRUNE_MAX_ROUNDS);
    assert_eq!(rows_left(&w).0, rows - PRUNE_MAX_ROUNDS * PRUNE_BATCH);
    the_next_passes_finish_the_backlog(&w);
}

fn the_next_passes_finish_the_backlog(w: &World) {
    w.clock.advance_seconds(RETENTION_RETRY_SECS - 1);
    assert_eq!(
        block_on(w.eval.tick_due(10)).unwrap().ticked,
        0,
        "not before the retry delay"
    );
    w.clock.advance_seconds(1);
    let second = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(second.retention_unfinished, 1);
    w.clock.advance_seconds(RETENTION_RETRY_SECS);
    let third = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!((third.retention_failed, third.retention_unfinished), (0, 0));
    assert_eq!(rows_left(w), (0, 0), "three ticks, the last one finished");
    w.clock.advance_seconds(RETENTION_RETRY_SECS);
    assert_eq!(
        block_on(w.eval.tick_due(10)).unwrap().ticked,
        0,
        "a finished pass is a day away"
    );
}

#[test]
fn a_cluster_that_logs_more_than_a_batch_a_day_does_not_grow_without_bound() {
    let w = world(0);
    let per_day = 6_000;
    let mut most = 0;
    for day in 0..45 {
        let now = POLICY_T0 + day * 86_400;
        expire(&w, per_day, now);
        w.clock.advance_seconds(86_401);
        block_on(w.eval.tick_due(10)).unwrap();
        let log = block_on(w.store.decision_log(w.cluster, usize::MAX)).unwrap();
        let bound = w.clock_now() - 30 * 86_400;
        assert!(
            log.iter().all(|entry| entry.at >= bound),
            "day {day}: an expired decision is left"
        );
        most = most.max(log.len());
    }
    assert!(
        most <= 31 * per_day,
        "{most} decisions kept for 30 days of {per_day}"
    );
}

impl World {
    pub(crate) fn clock_now(&self) -> Secs {
        vezha_domain::datetime::unix_secs(crate::clock::Clock::now(self.clock.as_ref()))
    }
}

#[test]
fn a_failing_prune_is_shown_and_the_full_tick_is_kept_and_asked_again_soon() {
    let w = world(0);
    expire(&w, 100, LONG_AGO);
    w.spy.fail_prune.store(true, Ordering::SeqCst);
    let done = block_on(w.eval.tick(w.cluster)).unwrap();
    assert!(done.committed, "the full tick itself was committed");
    let retention = done.retention.expect("a full tick reports its retention");
    assert_eq!(retention.error, Some(RepoError::Timeout));
    assert!(retention.unfinished);
    assert_eq!(rows_left(&w), (100, 100), "nothing was removed");
    let soon = w.clock_now() + RETENTION_RETRY_SECS;
    let before = block_on(w.store.due_clusters(soon - 1, 10)).unwrap();
    assert!(!before.contains(&w.cluster));
    assert!(
        block_on(w.store.due_clusters(soon, 10))
            .unwrap()
            .contains(&w.cluster)
    );
}

#[test]
fn a_pass_counts_the_retention_that_failed_and_the_next_pass_finishes_it() {
    let w = world(0);
    expire(&w, 100, LONG_AGO);
    w.spy.fail_prune.store(true, Ordering::SeqCst);
    let first = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(
        (
            first.ticked,
            first.retention_failed,
            first.retention_unfinished
        ),
        (1, 1, 1)
    );
    w.spy.fail_prune.store(false, Ordering::SeqCst);
    w.clock.advance_seconds(RETENTION_RETRY_SECS);
    let second = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(
        (second.retention_failed, second.retention_unfinished),
        (0, 0)
    );
    assert_eq!(second.pruned.decisions, 100);
    assert_eq!(rows_left(&w), (0, 0));
}

#[test]
fn only_a_full_tick_reports_a_retention() {
    let w = world(0);
    w.save(&to_channel(), 0);
    let first = block_on(w.eval.tick(w.cluster)).unwrap();
    assert!(
        first.retention.is_some(),
        "a saved policy asks for a full tick"
    );
    w.clock.advance_seconds(5);
    let plain = block_on(w.eval.tick(w.cluster)).unwrap();
    assert!(plain.retention.is_none());
    let event = w.event(breach_of(&key(w.cluster, 10, "d"), &[])).unwrap();
    assert!(event.retention.is_none());
}

#[test]
fn the_retention_budget_is_pinned_as_numbers() {
    assert_eq!((PRUNE_BATCH, PRUNE_MAX_ROUNDS), (5_000, 10));
    assert_eq!(RETENTION_RETRY_SECS, 300);
    assert_eq!(crate::policy_backoff::DEFAULT_BASE_MS, 100);
    assert_eq!(crate::policy_backoff::DEFAULT_CAP_MS, 2_000);
}

fn hostile_key(cluster: Uuid) -> AlertKey {
    key(cluster, 10, "x\0y")
}

#[test]
fn a_nul_in_a_key_or_a_label_is_stored_cleaned_and_found_again_by_the_clear() {
    let w = world(0);
    w.save(&to_channel(), 0);
    let dirty = hostile_key(w.cluster);
    let labels = [("h\0", "a\0b")];
    let opened = w.event(breach_of(&dirty, &labels)).unwrap();
    assert_eq!(opened.notices, 1);
    let stored = w.full_slice();
    let names: Vec<&String> = stored.alerts.keys().collect();
    assert_eq!(names.len(), 1);
    assert!(!names[0].contains('\0'), "{:?}", names[0]);
    assert!(stored.alerts.values().all(|row| {
        row.value
            .labels
            .iter()
            .all(|(n, v)| !n.contains('\0') && !v.contains('\0'))
    }));
    let cleared = w.event(Event::Clear(dirty)).unwrap();
    assert_eq!(
        cleared.notices, 1,
        "the clear finds the alert the breach stored"
    );
    assert!(w.full_slice().alerts.is_empty());
}

#[test]
fn a_long_dimension_is_stored_under_a_short_key_and_two_long_ones_stay_two_alerts() {
    let w = world(0);
    w.save(&to_channel(), 0);
    let (one, two) = ("d".repeat(5_000), format!("{}e", "d".repeat(5_000)));
    for dim in [&one, &two] {
        let long = key(w.cluster, 10, dim);
        assert_eq!(w.event(breach_of(&long, &[])).unwrap().notices, 1);
    }
    let stored = w.full_slice();
    assert_eq!(stored.alerts.len(), 2);
    assert!(
        stored.alerts.keys().all(|name| name.len() < 2_000),
        "the store refuses 2 000 bytes"
    );
    assert_eq!(w.kinds(), vec![NoticeKind::Alert, NoticeKind::Alert]);
}

#[test]
fn an_acknowledgement_of_a_cleaned_alert_finds_it() {
    let w = world(0);
    w.save(&escalating(), 0);
    w.settle();
    let dirty = hostile_key(w.cluster);
    w.event(breach_of(&dirty, &[])).unwrap();
    let by = vezha_domain::notification_policy::AckSource::User(id(77));
    let acked = w.event(Event::Ack { key: dirty, by }).unwrap();
    assert!(
        acked.committed,
        "the acknowledgement reached the stored alert"
    );
    w.clock.advance_seconds(500);
    block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(
        w.kinds(),
        vec![NoticeKind::Alert],
        "an acknowledged alert does not escalate"
    );
}

#[test]
fn an_event_of_another_cluster_is_still_refused_after_cleaning() {
    let w = world(0);
    let other = block_on(w.store.cluster());
    let foreign = hostile_key(other);
    let refused = w.event(breach_of(&foreign, &[]));
    assert_eq!(refused, Err(PolicyError::WrongCluster));
}

fn backoff_over(jitter: Arc<ScriptedJitter>) -> (Backoff, Arc<RecordingPause>) {
    let pause = Arc::new(RecordingPause::default());
    (Backoff::new(pause.clone(), jitter), pause)
}

#[test]
fn the_ceiling_doubles_from_the_base_up_to_the_cap_and_never_overflows() {
    let (backoff, _) = backoff_over(Arc::new(ScriptedJitter::always(0)));
    let ceilings: Vec<u64> = (0..9).map(|retry| backoff.ceiling_ms(retry)).collect();
    assert_eq!(
        ceilings,
        vec![100, 200, 400, 800, 1_600, 2_000, 2_000, 2_000, 2_000]
    );
    for retry in [63, 64, 65, 1_000, usize::MAX] {
        assert_eq!(backoff.ceiling_ms(retry), 2_000, "retry {retry}");
    }
    let tight = Backoff::none().with_bounds(300, 100);
    assert_eq!(tight.ceiling_ms(0), 100, "a base above the cap is the cap");
    let huge = Backoff::none().with_bounds(u64::MAX, u64::MAX);
    assert_eq!(
        (huge.ceiling_ms(0), huge.ceiling_ms(5)),
        (u64::MAX, u64::MAX)
    );
    assert_eq!(Backoff::none().with_bounds(0, 0).ceiling_ms(3), 0);
}

#[test]
fn the_draw_is_asked_below_the_ceiling_plus_one_and_clamped_to_the_ceiling() {
    let jitter = Arc::new(ScriptedJitter::new(vec![0, 3, u64::MAX]));
    let (backoff, pause) = backoff_over(jitter.clone());
    let backoff = backoff.with_bounds(5, 200);
    let delays: Vec<u64> = (0..3).map(|retry| backoff.delay_ms(retry)).collect();
    assert_eq!(
        delays,
        vec![0, 3, 20],
        "the third draw is far above its ceiling of 20"
    );
    assert_eq!(
        jitter.bounds(),
        vec![6, 11, 21],
        "a draw is inclusive of the ceiling"
    );
    assert!(pause.delays().is_empty(), "delay_ms sleeps nothing");
}

#[test]
fn waiting_sleeps_the_delay_and_a_delay_of_zero_is_not_slept() {
    let (backoff, pause) = backoff_over(Arc::new(ScriptedJitter::new(vec![0, 7])));
    block_on(backoff.wait(0));
    block_on(backoff.wait(1));
    assert_eq!(pause.millis(), vec![7]);
    let nothing = Backoff::none();
    block_on(nothing.wait(10));
    assert_eq!(nothing.delay_ms(10), 0);
}

#[test]
fn the_durations_the_double_records_are_whole_milliseconds() {
    let pause = RecordingPause::default();
    block_on(crate::policy_backoff::Pause::pause(
        &pause,
        Duration::from_millis(7),
    ));
    assert_eq!(pause.delays(), vec![Duration::from_millis(7)]);
    assert_eq!(pause.millis(), vec![7]);
}
