//! The policy evaluator over the in-memory store (VEZHA-208 S9b): what an alert event does end to end, tick first,
//! the legacy policy beside the routed one, a conflict that is read again, a pass over the due clusters and the daily
//! full tick.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::notification_policy::{
    Alert, AlertKey, EscalationStep, Event, NoticeKind, PolicyIssue, PolicySet, Role, Route, Secs,
    Severity, Silence, Target,
};

use crate::policy_backoff::Backoff;
use crate::policy_eval::{MAX_ATTEMPTS, PolicyError, PolicyEvaluator, RulePolicy};
use crate::policy_repo::{
    CommitOutcome, LoggedDecision, NotificationPolicyRepo, OutboxEntry, PruneBatch, SaveOutcome,
    SliceRequest, StateChange, StateSlice, StoredPolicy,
};
use crate::repo::RepoError;
use crate::testing::{InMemoryPolicyStore, ManualClock, POLICY_T0, PolicyFixture, block_on};

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

struct World {
    clock: Arc<ManualClock>,
    store: Arc<InMemoryPolicyStore>,
    eval: PolicyEvaluator,
    cluster: Uuid,
}

fn world() -> World {
    let clock = Arc::new(ManualClock::at_unix(POLICY_T0));
    let store = Arc::new(InMemoryPolicyStore::new());
    let cluster = block_on(store.cluster());
    let eval = PolicyEvaluator::new(store.clone(), clock.clone(), Backoff::none());
    World {
        clock,
        store,
        eval,
        cluster,
    }
}

impl World {
    fn key(&self, rule: u128, dim: &str) -> AlertKey {
        AlertKey {
            cluster: self.cluster,
            server: id(2),
            rule: id(rule),
            dim: dim.to_string(),
        }
    }

    fn breach(&self, key: &AlertKey) -> Event {
        Event::Breach(Alert {
            key: key.clone(),
            severity: Severity::Critical,
            labels: BTreeMap::new(),
            flapping: false,
        })
    }

    fn save(&self, policy: &PolicySet) {
        let saved = block_on(
            self.eval
                .save_policy(self.cluster, policy, self.policy_version()),
        );
        assert!(matches!(saved, Ok(SaveOutcome::Saved { .. })), "{saved:?}");
    }

    /// Saves the policy and lets the full tick that a saved policy asks for run, so that what a test does next is
    /// decided by the wake-ups of the rows and not by a full tick that is still pending (which loads everything).
    fn save_and_settle(&self, policy: &PolicySet) {
        self.save(policy);
        let ticked = block_on(self.eval.tick_due(10)).unwrap();
        assert_eq!(ticked.ticked, 1, "the full tick of a saved policy");
    }

    fn policy_version(&self) -> i64 {
        block_on(self.store.load_policy(self.cluster))
            .unwrap()
            .version
    }

    fn event(&self, rule: &RulePolicy, event: Event) -> crate::policy_eval::Evaluated {
        block_on(self.eval.on_event(self.cluster, rule, event)).expect("an evaluation")
    }

    fn outbox(&self) -> Vec<OutboxEntry> {
        block_on(self.store.pending_outbox(self.cluster, 10_000)).unwrap()
    }

    fn version(&self) -> i64 {
        let request = SliceRequest {
            now: 0,
            keys: Vec::new(),
            due: false,
            due_limit: 1,
            allow_full: false,
            policy: false,
        };
        block_on(self.store.load_slice(self.cluster, &request))
            .unwrap()
            .version
    }

    fn slice_of(&self, keys: Vec<AlertKey>) -> StateSlice {
        let request = SliceRequest {
            now: POLICY_T0 + 10_000_000,
            keys,
            due: false,
            due_limit: 1,
            allow_full: true,
            policy: false,
        };
        block_on(self.store.load_slice(self.cluster, &request)).unwrap()
    }

    fn kinds(&self) -> Vec<NoticeKind> {
        self.outbox()
            .iter()
            .map(|entry| entry.notice.kind)
            .collect()
    }
}

fn escalating() -> PolicySet {
    let mut route = Route::new(id(1), vec![Target::Channel(id(11))]);
    route.steps = vec![EscalationStep {
        delay_secs: 120,
        targets: vec![Target::Role(Role::Admin)],
    }];
    PolicySet::routed(vec![route])
}

fn legacy(cooldown_secs: i32) -> RulePolicy {
    RulePolicy::Legacy {
        cooldown_secs,
        target: Target::Selection(id(50)),
    }
}

fn silence(start: Secs, end: Secs) -> Silence {
    Silence {
        id: id(7),
        creator: id(9),
        created_at: 0,
        comment: String::new(),
        scope: Default::default(),
        start,
        end,
        recurrence: None,
    }
}

#[test]
fn a_breach_commits_the_state_the_notice_and_the_log_together() {
    let w = world();
    w.save(&escalating());
    let k = w.key(10, "d");
    let done = w.event(&RulePolicy::Routed, w.breach(&k));
    assert!(done.committed);
    assert_eq!(done.notices, 1);
    assert_eq!(w.kinds(), vec![NoticeKind::Alert]);
    let slice = w.slice_of(vec![k.clone()]);
    assert!(slice.alerts.contains_key(&k.dedupe_key()));
    assert_eq!(slice.alerts[&k.dedupe_key()].wake_at, Some(POLICY_T0 + 120));
    let log = block_on(w.store.decision_log(w.cluster, 10)).unwrap();
    assert_eq!(
        log.iter().map(|e| e.word.as_str()).collect::<Vec<_>>(),
        vec!["opened"]
    );
}

#[test]
fn a_feed_that_repeats_a_breach_or_a_clear_writes_nothing() {
    let w = world();
    w.save(&escalating());
    let k = w.key(10, "d");
    w.event(&RulePolicy::Routed, w.breach(&k));
    let before = w.version();
    for _ in 0..5 {
        w.clock.advance_seconds(10);
        let again = w.event(&RulePolicy::Routed, w.breach(&k));
        assert!(!again.committed && again.decisions.is_empty());
    }
    assert_eq!(w.version(), before, "no write, no version bump");
    let nothing = w.event(&RulePolicy::Routed, Event::Clear(w.key(99, "x")));
    assert!(!nothing.committed);
    assert_eq!(w.version(), before);
}

#[test]
fn an_acknowledgement_after_a_step_fell_due_does_not_cancel_the_page() {
    let w = world();
    w.save(&escalating());
    let k = w.key(10, "d");
    w.event(&RulePolicy::Routed, w.breach(&k));
    w.clock.advance_seconds(150);
    let ack = Event::Ack {
        key: k.clone(),
        by: vezha_domain::notification_policy::AckSource::User(id(77)),
    };
    let done = w.event(&RulePolicy::Routed, ack);
    assert_eq!(w.kinds(), vec![NoticeKind::Alert, NoticeKind::Escalation]);
    assert_eq!(done.notices, 1);
    let slice = w.slice_of(vec![k.clone()]);
    assert!(slice.alerts[&k.dedupe_key()].value.acked.is_some());
}

#[test]
fn a_clear_inside_a_silence_is_held_and_the_scheduler_sends_it_when_the_silence_ends() {
    let w = world();
    let mut policy = escalating();
    policy
        .silences
        .push(silence(POLICY_T0 + 50, POLICY_T0 + 1_000));
    w.save_and_settle(&policy);
    let k = w.key(10, "d");
    w.event(&RulePolicy::Routed, w.breach(&k));
    w.clock.advance_seconds(100);
    w.event(&RulePolicy::Routed, Event::Clear(k.clone()));
    assert_eq!(w.kinds(), vec![NoticeKind::Alert], "the clear is held");
    let held = block_on(w.store.decision_log(w.cluster, 10)).unwrap();
    assert!(held.iter().any(|e| e.word == "suppressed"));
    w.clock.advance_seconds(899);
    let early = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(early.notices, 0, "a second early");
    w.clock.advance_seconds(1);
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!((summary.ticked, summary.failed, summary.notices), (1, 0, 1));
    assert_eq!(w.kinds(), vec![NoticeKind::Alert, NoticeKind::Clear]);
    let again = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(again.notices, 0, "it goes out once");
}

#[test]
fn the_legacy_policy_decides_as_the_evaluator_does_today_and_keeps_its_own_rows() {
    let w = world();
    let rule = legacy(300);
    let k = w.key(10, "d");
    assert_eq!(w.event(&rule, w.breach(&k)).notices, 1);
    w.clock.advance_seconds(100);
    assert!(!w.event(&rule, w.breach(&k)).committed, "inside the window");
    w.clock.advance_seconds(201);
    let second = w.event(&rule, w.breach(&k));
    assert_eq!(second.notices, 1, "a new incident after the window");
    w.clock.advance_seconds(301);
    let cleared = w.event(&rule, Event::Clear(k.clone()));
    assert_eq!(cleared.notices, 2, "one resolved notice per open incident");
    let kinds = [
        NoticeKind::Alert,
        NoticeKind::Alert,
        NoticeKind::Clear,
        NoticeKind::Clear,
    ];
    assert_eq!(w.kinds(), kinds);
    let slice = w.slice_of(vec![k]);
    assert!(slice.alerts.is_empty() && slice.groups.is_empty());
    assert_eq!(slice.legacy.len(), 1);
}

#[test]
fn a_legacy_group_closes_without_a_notice() {
    let w = world();
    let rule = RulePolicy::LegacyGroup {
        cooldown_secs: 60,
        target: Target::Selection(id(51)),
    };
    let k = w.key(20, "");
    w.event(&rule, w.breach(&k));
    w.clock.advance_seconds(61);
    let cleared = w.event(&rule, Event::Clear(k));
    assert_eq!(cleared.notices, 0);
    assert_eq!(w.kinds(), vec![NoticeKind::Alert]);
}

#[test]
fn a_legacy_event_never_pages_for_the_routed_alerts_that_are_due() {
    let w = world();
    w.save_and_settle(&escalating());
    let routed = w.key(10, "d");
    w.event(&RulePolicy::Routed, w.breach(&routed));
    w.clock.advance_seconds(500);
    let rule = legacy(60);
    let done = w.event(&rule, w.breach(&w.key(30, "x")));
    assert_eq!(done.notices, 1);
    assert_eq!(
        w.wake_of(&routed),
        Some(POLICY_T0 + 120),
        "its wake-up is not touched"
    );
    assert_eq!(
        w.kinds(),
        vec![NoticeKind::Alert, NoticeKind::Alert],
        "the due escalation waits for a routed evaluation"
    );
    let tick = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(tick.notices, 1);
    assert!(w.kinds().contains(&NoticeKind::Escalation));
}

/// A store that makes the evaluator's commit lose to another writer a number of times.
struct Interfering {
    inner: Arc<InMemoryPolicyStore>,
    losses: AtomicUsize,
    slices: AtomicUsize,
    failing_cluster: Mutex<Option<Uuid>>,
}

impl Interfering {
    fn new(inner: Arc<InMemoryPolicyStore>, losses: usize) -> Self {
        Interfering {
            inner,
            losses: AtomicUsize::new(losses),
            slices: AtomicUsize::new(0),
            failing_cluster: Mutex::new(None),
        }
    }
}

#[async_trait]
impl NotificationPolicyRepo for Interfering {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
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
        if *self.failing_cluster.lock().unwrap() == Some(cluster) {
            return Err(RepoError::Timeout);
        }
        self.slices.fetch_add(1, Ordering::SeqCst);
        let slice = self.inner.load_slice(cluster, request).await?;
        let take = self
            .losses
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if take {
            let rival = StateChange::empty(slice.version, request.now);
            self.inner.commit(cluster, rival).await?;
        }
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
        self.inner
            .prune(cluster, decisions_before, sent_before, limit)
            .await
    }
}

fn evaluator_over(w: &World, losses: usize) -> (PolicyEvaluator, Arc<Interfering>) {
    let store = Arc::new(Interfering::new(w.store.clone(), losses));
    (
        PolicyEvaluator::new(store.clone(), w.clock.clone(), Backoff::none()),
        store,
    )
}

#[test]
fn a_commit_that_loses_to_another_writer_is_decided_again_and_the_notice_is_sent_once() {
    let w = world();
    w.save(&escalating());
    let (eval, store) = evaluator_over(&w, 2);
    let k = w.key(10, "d");
    let done = block_on(eval.on_event(w.cluster, &RulePolicy::Routed, w.breach(&k))).unwrap();
    assert!(done.committed);
    assert_eq!(
        store.slices.load(Ordering::SeqCst),
        3,
        "read again after each loss"
    );
    assert_eq!(
        w.kinds(),
        vec![NoticeKind::Alert],
        "one notice, not one per attempt"
    );
    let log = block_on(w.store.decision_log(w.cluster, 10)).unwrap();
    assert_eq!(log.len(), 1);
}

#[test]
fn a_cluster_that_loses_every_time_is_busy_and_writes_nothing() {
    let w = world();
    w.save(&escalating());
    let (eval, store) = evaluator_over(&w, usize::MAX);
    let k = w.key(10, "d");
    let busy = block_on(eval.on_event(w.cluster, &RulePolicy::Routed, w.breach(&k)));
    assert_eq!(busy, Err(PolicyError::Busy));
    assert_eq!(store.slices.load(Ordering::SeqCst), MAX_ATTEMPTS);
    assert!(w.outbox().is_empty());
    assert!(
        block_on(w.store.decision_log(w.cluster, 10))
            .unwrap()
            .is_empty()
    );
    assert!(w.slice_of(vec![k]).alerts.is_empty());
}

#[test]
fn an_event_of_another_cluster_is_refused_before_anything_is_read() {
    let w = world();
    let other = block_on(w.store.cluster());
    let foreign = AlertKey {
        cluster: other,
        server: id(2),
        rule: id(10),
        dim: "d".to_string(),
    };
    for event in [w.breach(&foreign), Event::Clear(foreign.clone())] {
        let refused = block_on(w.eval.on_event(w.cluster, &RulePolicy::Routed, event));
        assert_eq!(refused, Err(PolicyError::WrongCluster));
    }
    assert_eq!(w.version(), 0);
    assert!(w.outbox().is_empty());
    assert_eq!(
        block_on(w.store.pending_outbox(other, 10)).unwrap(),
        Vec::new()
    );
}

/// Pinned as numbers: a test built from the constant cannot tell that the constant moved.
#[test]
fn the_constants_of_the_store_and_the_evaluator_are_pinned_as_numbers() {
    assert_eq!(crate::policy_repo::FULL_TICK_PERIOD_SECS, 86_400);
    assert_eq!(crate::policy_repo::LEGACY_RETENTION_SECS, 604_800);
    assert_eq!(crate::policy_repo::DEFAULT_DUE_LIMIT, 500);
    assert_eq!(MAX_ATTEMPTS, 5);
    assert_eq!(crate::policy_eval::MAX_TICK_ROUNDS, 20);
    assert_eq!(crate::policy_eval::DECISION_RETENTION_SECS, 2_592_000);
    assert_eq!(crate::policy_eval::SENT_RETENTION_SECS, 604_800);
    assert_eq!(crate::policy_eval::PRUNE_BATCH, 5_000);
}

#[test]
fn a_store_failure_is_the_callers_error() {
    let w = world();
    w.store.fail_with(Some(RepoError::Timeout));
    let failed = block_on(w.eval.on_event(
        w.cluster,
        &RulePolicy::Routed,
        w.breach(&w.key(10, "d")),
    ));
    assert_eq!(failed, Err(PolicyError::Repo(RepoError::Timeout)));
}

/// Saves the escalating policy in `cluster` and opens one alert there.
fn cluster_with_an_open_alert(w: &World, cluster: Uuid) {
    let saved = block_on(w.eval.save_policy(cluster, &escalating(), 0)).unwrap();
    assert_eq!(saved, SaveOutcome::Saved { version: 1 });
    let key = AlertKey {
        cluster,
        server: id(2),
        rule: id(10),
        dim: "d".to_string(),
    };
    let event = w.breach(&key);
    block_on(w.eval.on_event(cluster, &RulePolicy::Routed, event)).unwrap();
}

#[test]
fn a_pass_over_the_due_clusters_goes_on_past_one_that_fails() {
    let w = world();
    let other = block_on(w.store.cluster());
    cluster_with_an_open_alert(&w, w.cluster);
    cluster_with_an_open_alert(&w, other);
    w.clock.advance_seconds(200);
    let (eval, store) = evaluator_over(&w, 0);
    *store.failing_cluster.lock().unwrap() = Some(other);
    let summary = block_on(eval.tick_due(10)).unwrap();
    assert_eq!((summary.ticked, summary.failed, summary.notices), (1, 1, 1));
    let sent = block_on(w.store.pending_outbox(w.cluster, 10)).unwrap();
    assert_eq!(sent.len(), 2, "the healthy cluster was ticked");
    let untouched = block_on(w.store.pending_outbox(other, 10)).unwrap();
    assert_eq!(
        untouched.len(),
        1,
        "the failing one waits for the next pass"
    );
}

#[test]
fn more_due_rows_than_a_slice_holds_are_ticked_in_rounds() {
    let w = world();
    w.save_and_settle(&escalating());
    for n in 0..620u128 {
        let k = w.key(1_000 + n, "d");
        w.event(&RulePolicy::Routed, w.breach(&k));
    }
    assert_eq!(w.outbox().len(), 620);
    w.clock.advance_seconds(121);
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!((summary.ticked, summary.failed), (1, 0));
    assert_eq!(summary.notices, 620, "every escalation went out");
    assert_eq!(w.outbox().len(), 1_240);
    assert_eq!(block_on(w.eval.tick_due(10)).unwrap().notices, 0);
}

#[test]
fn a_saved_policy_is_validated_and_versioned() {
    let w = world();
    let mut bad = escalating();
    bad.routes[0].recipients.clear();
    bad.routes[0].steps.clear();
    let refused = block_on(w.eval.save_policy(w.cluster, &bad, 0));
    let issues = vec![PolicyIssue::RouteNotifiesNobody(id(1))];
    assert_eq!(refused, Err(PolicyError::Invalid(issues)));
    assert_eq!(w.policy_version(), 0, "nothing was stored");
    w.save(&escalating());
    let stale = block_on(w.eval.save_policy(w.cluster, &escalating(), 0)).unwrap();
    assert_eq!(stale, SaveOutcome::Stale { current: 1 });
}

impl World {
    fn wake_of(&self, key: &AlertKey) -> Option<Secs> {
        self.slice_of(vec![key.clone()]).alerts[&key.dedupe_key()].wake_at
    }
}

#[test]
fn a_saved_policy_asks_for_a_full_tick_that_recomputes_the_wake_ups() {
    let w = world();
    w.save(&escalating());
    let k = w.key(10, "d");
    w.event(&RulePolicy::Routed, w.breach(&k));
    block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(w.wake_of(&k), Some(POLICY_T0 + 120));
    let mut with_silence = escalating();
    with_silence
        .silences
        .push(silence(POLICY_T0 + 10, POLICY_T0 + 5_000));
    let saved = block_on(w.eval.save_policy(w.cluster, &with_silence, 1)).unwrap();
    assert_eq!(saved, SaveOutcome::Saved { version: 2 });
    w.clock.advance_seconds(1);
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!((summary.ticked, summary.notices), (1, 0));
    assert_eq!(
        w.wake_of(&k),
        Some(POLICY_T0 + 120),
        "the silence holds the step only when it comes"
    );
    w.clock.advance_seconds(200);
    let held = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(held.notices, 0, "the escalation is held by the new silence");
    assert_eq!(w.wake_of(&k), Some(POLICY_T0 + 5_000));
}

#[test]
fn the_daily_full_tick_prunes_the_legacy_incidents_the_log_and_the_sent_notices() {
    let w = world();
    let rule = legacy(60);
    let k = w.key(10, "d");
    w.event(&rule, w.breach(&k));
    w.clock.advance_seconds(100);
    w.event(&rule, Event::Clear(k.clone()));
    let ids: Vec<i64> = w.outbox().iter().map(|e| e.id).collect();
    block_on(w.store.mark_outbox_sent(w.cluster, &ids, POLICY_T0 + 100)).unwrap();
    assert_eq!(w.slice_of(vec![k.clone()]).legacy.len(), 1);
    w.clock.advance_seconds(9 * 86_400);
    assert_eq!(block_on(w.eval.tick_due(10)).unwrap().ticked, 1);
    let forgotten = w.slice_of(vec![k]).legacy.is_empty();
    assert!(
        forgotten,
        "an incident that ended over a week ago is forgotten"
    );
    let left = block_on(w.store.prune(w.cluster, i64::MAX, i64::MAX, 100)).unwrap();
    assert_eq!(
        left.removed.outbox, 0,
        "the full tick had pruned the sent notices already"
    );
}
