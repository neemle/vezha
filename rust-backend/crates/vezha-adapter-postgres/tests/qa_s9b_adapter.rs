//! VEZHA-208 S9b QA and S9b-2: facts about the adapter that need a real database and are not about contention: the
//! policy that is saved around the read of the rows of one evaluation (F-3), the retention backlog (F-2), hostile text
//! (F-5), the isolation of clusters, the cost of a commit in a large cluster (F-8), the locks of the migration.
//! Database tier. Since S9b-2 the tests that reproduced the open defects assert what the documentation promises.
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use common::NEEDS_DATABASE;
use common::favorites_db::{FavoritesDb, baseline_schema_sql, url_for_database};
use common::policy_db::{alert_row, policy_store, world};
use common::qa_s9b::{Setup, akey, alert_rows, breach, chan, count, id};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::SaveOutcome;
use vezha_application::testing::{POLICY_T0, PolicyFixture};
use vezha_application::{Backoff, PolicyError, PolicyEvaluator, PruneBatch, RepoError, RulePolicy};
use vezha_application::{CommitOutcome, LoggedDecision, NotificationPolicyRepo, OutboxEntry};
use vezha_application::{RowWrite, SliceRequest, StateChange, StateSlice, StoredPolicy};
use vezha_domain::notification_policy::{Alert, AlertKey, Decision, Event, HeldClear, Notified};
use vezha_domain::notification_policy::{PolicySet, Route};
use vezha_domain::notification_policy::{Scope, Secs, Severity, Silence};

const RUNBOOK_SQL: &str = include_str!(
    "../migrations/business/00000000000007_notification_policy_s9b2_cluster_wake_index/up.sql"
);

/// A store that saves a policy right BEFORE the evaluator's read of the rows (`before_slice`) or right AFTER it
/// (`after_slice`), and counts the reads of the policy by itself (the evaluator makes none: the policy comes with the
/// rows).
struct RaceRepo {
    inner: Arc<dyn NotificationPolicyRepo>,
    before_slice: tokio::sync::Mutex<Option<(PolicySet, i64)>>,
    after_slice: tokio::sync::Mutex<Option<(PolicySet, i64)>>,
    policy_reads: std::sync::atomic::AtomicUsize,
}

impl RaceRepo {
    fn over(inner: Arc<dyn NotificationPolicyRepo>) -> Self {
        let hook = || tokio::sync::Mutex::new(None);
        RaceRepo {
            inner,
            before_slice: hook(),
            after_slice: hook(),
            policy_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    async fn run(
        hook: &tokio::sync::Mutex<Option<(PolicySet, i64)>>,
        inner: &Arc<dyn NotificationPolicyRepo>,
        cluster: Uuid,
        now: Secs,
    ) -> Result<(), RepoError> {
        let taken = hook.lock().await.take();
        if let Some((policy, version)) = taken {
            inner.save_policy(cluster, &policy, version, now).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl NotificationPolicyRepo for RaceRepo {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
        self.policy_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.load_policy(cluster).await
    }
    async fn save_policy(
        &self,
        c: Uuid,
        p: &PolicySet,
        v: i64,
        now: Secs,
    ) -> Result<SaveOutcome, RepoError> {
        self.inner.save_policy(c, p, v, now).await
    }
    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, RepoError> {
        Self::run(&self.before_slice, &self.inner, cluster, request.now).await?;
        let slice = self.inner.load_slice(cluster, request).await?;
        Self::run(&self.after_slice, &self.inner, cluster, request.now).await?;
        Ok(slice)
    }
    async fn commit(&self, cluster: Uuid, change: StateChange) -> Result<CommitOutcome, RepoError> {
        self.inner.commit(cluster, change).await
    }
    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError> {
        self.inner.due_clusters(now, limit).await
    }
    async fn pending_outbox(&self, c: Uuid, limit: usize) -> Result<Vec<OutboxEntry>, RepoError> {
        self.inner.pending_outbox(c, limit).await
    }
    async fn mark_outbox_sent(&self, c: Uuid, ids: &[i64], now: Secs) -> Result<u64, RepoError> {
        self.inner.mark_outbox_sent(c, ids, now).await
    }
    async fn decision_log(&self, c: Uuid, limit: usize) -> Result<Vec<LoggedDecision>, RepoError> {
        self.inner.decision_log(c, limit).await
    }
    async fn prune(
        &self,
        c: Uuid,
        decisions: Secs,
        sent: Secs,
        limit: usize,
    ) -> Result<PruneBatch, RepoError> {
        self.inner.prune(c, decisions, sent, limit).await
    }
}

fn silence_all(at: Secs) -> Silence {
    Silence {
        id: id(5000),
        creator: id(9),
        created_at: at,
        comment: String::new(),
        scope: Scope::default(),
        start: at - 10,
        end: at + 3_600,
        recurrence: None,
    }
}

/// Where the silence is saved, relative to the evaluator's read of the rows (and the policy that comes with them).
#[derive(Clone, Copy, Debug)]
enum Moment {
    BeforeTheRead,
    AfterTheRead,
    Never,
}

/// What an alert that opens while a silence is saved at `moment` did: the notices that went out, the stored policy
/// afterwards and the number of reads of the policy by itself.
async fn open_during_a_save(s: &Setup, moment: Moment) -> (usize, StoredPolicy, usize) {
    let store: Arc<dyn NotificationPolicyRepo> = policy_store(&s.db, 4);
    let mut silenced = store.load_policy(s.cluster).await.unwrap().policy;
    silenced.silences.push(silence_all(POLICY_T0));
    let racing = Arc::new(RaceRepo::over(store.clone()));
    let hook = match moment {
        Moment::BeforeTheRead => Some(&racing.before_slice),
        Moment::AfterTheRead => Some(&racing.after_slice),
        Moment::Never => None,
    };
    if let Some(hook) = hook {
        *hook.lock().await = Some((silenced, 1));
    }
    let eval = PolicyEvaluator::new(racing.clone(), s.clock.clone(), Backoff::none());
    let event = breach(&akey(s.cluster, 1));
    let done = eval
        .on_event(s.cluster, &RulePolicy::Routed, event)
        .await
        .unwrap();
    let sent = done
        .decisions
        .iter()
        .filter(|d| matches!(d, Decision::Send(_)))
        .count();
    let reads = racing
        .policy_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    (sent, store.load_policy(s.cluster).await.unwrap(), reads)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_policy_saved_before_the_rows_are_read_is_the_policy_of_the_decision() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let (sent, stored, reads) = open_during_a_save(&s, Moment::BeforeTheRead).await;
    assert_eq!(stored.policy.silences.len(), 1, "the silence was saved");
    assert_eq!(stored.version, 2);
    assert_eq!(
        sent, 0,
        "a page went out inside a silence saved before the alert opened"
    );
    assert_eq!(
        reads, 0,
        "the policy comes with the rows, not by a read of its own"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_policy_saved_after_the_rows_were_read_makes_the_commit_a_conflict_and_nothing_pages() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let (sent, stored, reads) = open_during_a_save(&s, Moment::AfterTheRead).await;
    assert_eq!(stored.policy.silences.len(), 1);
    assert_eq!(sent, 0, "the decision under the old policy was committed");
    assert_eq!(reads, 0);
    let pending = count(&s.db, "SELECT count(*) FROM notification_policy_outbox").await;
    assert_eq!(pending, 0, "no notice in the outbox either");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_policy_saved_around_the_read_the_same_alert_pages() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let (sent, stored, _) = open_during_a_save(&s, Moment::Never).await;
    assert_eq!(
        (sent, stored.policy.silences.len()),
        (1, 0),
        "the control of the two tests above"
    );
}

/// `rows` decisions logged and `rows` notices sent, all at `at`; the outbox rows take the state versions after `base`.
async fn rows_at(s: &Setup, rows: i64, at: i64, base: i64) {
    let mut conn = s.db.connection().await;
    let cluster = s.cluster;
    let log = "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision)";
    let outbox = "INSERT INTO notification_policy_outbox \
                  (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at)";
    conn.batch_execute(&format!(
        "{log} SELECT '{cluster}', {at}, 'opened', 'x', '{{}}'::jsonb FROM generate_series(1, {rows}) g; \
         {outbox} SELECT '{cluster}', {base} + g, 0, 'i{base}-' || g, '{{}}'::jsonb, {at}, {at} \
         FROM generate_series(1, {rows}) g;"
    ))
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twelve_thousand_expired_rows_of_each_kind_are_gone_after_the_first_daily_full_tick() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    rows_at(&s, 12_000, POLICY_T0 - 40 * 86_400, 1_000).await;
    for day in 1..=3i64 {
        s.clock.advance_seconds(86_400 + 1);
        let summary = s.eval.tick_due(10).await.unwrap();
        assert_eq!(summary.retention_failed, 0);
        assert_eq!(expired_left(&s, day).await, (0, 0), "day {day}");
        if day == 1 {
            assert_eq!(summary.pruned.decisions, 12_000);
            assert_eq!(summary.pruned.outbox, 12_000);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_backlog_beyond_the_budget_of_a_tick_is_finished_by_the_passes_five_minutes_apart() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    rows_at(&s, 130_000, POLICY_T0 - 40 * 86_400, 1_000).await;
    s.clock.advance_seconds(86_400 + 1);
    s.eval.tick_due(10).await.unwrap();
    assert_eq!(
        expired_left(&s, 1).await,
        (80_000, 80_000),
        "50 000 of each kind per tick"
    );
    s.clock.advance_seconds(299);
    assert_eq!(
        s.eval.tick_due(10).await.unwrap().ticked,
        0,
        "not before five minutes"
    );
    s.clock.advance_seconds(1);
    s.eval.tick_due(10).await.unwrap();
    assert_eq!(expired_left(&s, 1).await, (30_000, 30_000));
    the_last_pass_finishes_and_the_next_full_tick_is_a_day_away(&s).await;
}

async fn the_last_pass_finishes_and_the_next_full_tick_is_a_day_away(s: &Setup) {
    s.clock.advance_seconds(300);
    let last = s.eval.tick_due(10).await.unwrap();
    assert_eq!((last.retention_failed, last.retention_unfinished), (0, 0));
    assert_eq!(expired_left(s, 1).await, (0, 0), "caught up in three ticks");
    s.clock.advance_seconds(300);
    assert_eq!(
        s.eval.tick_due(10).await.unwrap().ticked,
        0,
        "and a day to the next full tick"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_that_logs_more_than_five_thousand_decisions_a_day_does_not_grow_without_bound() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let (per_day, mut now, mut most) = (6_000, POLICY_T0, (0, 0));
    for day in 0..40i64 {
        rows_at(&s, per_day, now, 1_000 + day * per_day).await;
        s.clock.advance_seconds(86_401);
        now += 86_401;
        s.eval.tick_due(10).await.unwrap();
        let (expired, sent) = (
            log_before(&s, now - 30 * 86_400).await,
            sent_total(&s).await,
        );
        assert_eq!(expired, 0, "day {day}: expired decisions left");
        let total = count(&s.db, "SELECT count(*) FROM notification_policy_log").await;
        most = (most.0.max(total), most.1.max(sent));
    }
    assert!(
        most.0 <= 31 * per_day,
        "{} decisions kept for 30 days of {per_day}",
        most.0
    );
    assert!(
        most.1 <= 8 * per_day,
        "{} sent notices kept for 7 days of {per_day}",
        most.1
    );
}

async fn log_before(s: &Setup, bound: i64) -> i64 {
    let log = "SELECT count(*) FROM notification_policy_log";
    count(&s.db, &format!("{log} WHERE logged_at < {bound}")).await
}

async fn sent_total(s: &Setup) -> i64 {
    let sent = "SELECT count(*) FROM notification_policy_outbox WHERE sent_at IS NOT NULL";
    count(&s.db, sent).await
}

/// The expired log rows and the sent notices still there after the full tick of `day`.
async fn expired_left(s: &Setup, day: i64) -> (i64, i64) {
    let expired = log_before(s, POLICY_T0 + day * 86_400 - 30 * 86_400).await;
    (expired, sent_total(s).await)
}

type Case = (&'static str, AlertKey, BTreeMap<String, String>);

fn label(name: &str, value: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(name.to_string(), value.to_string())])
}

fn nul_cases(cluster: Uuid) -> Vec<Case> {
    let nul_dim = AlertKey {
        dim: "x\u{0}y".to_string(),
        ..akey(cluster, 3)
    };
    vec![
        (
            "NUL in a label value",
            akey(cluster, 1),
            label("host", "a\u{0}b"),
        ),
        (
            "NUL in a label name",
            akey(cluster, 2),
            label("h\u{0}", "v"),
        ),
        ("NUL in the dimension", nul_dim, BTreeMap::new()),
    ]
}

fn size_and_quote_cases(cluster: Uuid) -> Vec<Case> {
    let long_dim = AlertKey {
        dim: "d".repeat(2_001),
        ..akey(cluster, 4)
    };
    let quoted = "\u{FFFD}\u{10FFFF}\"\\'; DROP TABLE x;--";
    vec![
        ("2 001 byte dimension", long_dim, BTreeMap::new()),
        (
            "4 096 byte label value",
            akey(cluster, 5),
            label("host", &"é".repeat(2_048)),
        ),
        ("quotes and SQL", akey(cluster, 6), label("host", quoted)),
    ]
}

fn hostile_cases(cluster: Uuid) -> Vec<Case> {
    let mut cases = nul_cases(cluster);
    cases.extend(size_and_quote_cases(cluster));
    cases
}

async fn try_event(
    eval: &PolicyEvaluator,
    cluster: Uuid,
    key: AlertKey,
    labels: BTreeMap<String, String>,
) -> Result<vezha_application::Evaluated, PolicyError> {
    let event = Event::Breach(Alert {
        key,
        severity: Severity::Warning,
        labels,
        flapping: false,
    });
    eval.on_event(cluster, &RulePolicy::Routed, event).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn hostile_text_in_a_key_or_a_label_is_stored_cleaned_and_cleared_by_the_same_key() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let cases = hostile_cases(s.cluster);
    for (name, key, labels) in cases.clone() {
        let done = try_event(&s.eval, s.cluster, key, labels).await;
        assert_eq!(
            done.unwrap_or_else(|e| panic!("{name}: {e:?}")).notices,
            1,
            "{name}"
        );
    }
    assert_eq!(
        alert_rows(&s.db).await,
        cases.len() as i64,
        "every hostile alert was stored"
    );
    let longest = count(
        &s.db,
        "SELECT max(octet_length(row_key)) FROM notification_policy_rows",
    )
    .await;
    assert!(longest <= 2_000, "the longest row key is {longest} bytes");
    the_clear_of_each_reaches_its_row_and_the_cluster_is_not_poisoned(&s, cases).await;
}

async fn the_clear_of_each_reaches_its_row_and_the_cluster_is_not_poisoned(
    s: &Setup,
    cases: Vec<Case>,
) {
    for (name, key, _) in cases {
        let cleared = s
            .eval
            .on_event(s.cluster, &RulePolicy::Routed, Event::Clear(key))
            .await;
        assert_eq!(
            cleared.unwrap_or_else(|e| panic!("{name}: {e:?}")).notices,
            1,
            "{name}"
        );
    }
    assert_eq!(
        alert_rows(&s.db).await,
        0,
        "the clear of each reached the row its breach stored"
    );
    a_normal_alert_still_works_and_the_scheduler_does_not_fail(s).await;
}

async fn a_normal_alert_still_works_and_the_scheduler_does_not_fail(s: &Setup) {
    let normal = breach(&akey(s.cluster, 99));
    let sane = s
        .eval
        .on_event(s.cluster, &RulePolicy::Routed, normal)
        .await;
    assert_eq!(sane.expect("a normal alert still works").notices, 1);
    assert_eq!(
        s.eval.tick_due(10).await.unwrap().failed,
        0,
        "no hostile row made the scheduler fail"
    );
    let tables = "SELECT count(*) FROM pg_tables WHERE tablename = 'x'";
    assert_eq!(count(&s.db, tables).await, 0);
}

async fn open_in(
    s: &Setup,
    cluster: Uuid,
    key: &AlertKey,
) -> Result<vezha_application::Evaluated, PolicyError> {
    s.eval
        .on_event(cluster, &RulePolicy::Routed, breach(key))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clusters_do_not_see_each_other_through_any_call() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let (a, b) = (s.cluster, s.fixture.cluster().await);
    let policy = PolicySet::routed(vec![Route::new(id(1000), vec![chan(1)])]);
    s.eval.save_policy(b, &policy, 0).await.unwrap();
    s.eval.tick_due(10).await.unwrap();
    let key_a = akey(a, 1);
    open_in(&s, a, &key_a).await.unwrap();
    let foreign = open_in(&s, b, &key_a).await;
    assert!(
        matches!(foreign, Err(PolicyError::WrongCluster)),
        "{foreign:?}"
    );
    let store = policy_store(&s.db, 4);
    let ask = SliceRequest {
        now: POLICY_T0 + 10_000,
        keys: vec![key_a.clone()],
        due: true,
        due_limit: 100,
        allow_full: true,
        policy: false,
    };
    let slice_b = store.load_slice(b, &ask).await.unwrap();
    assert!(slice_b.alerts.is_empty() && slice_b.groups.is_empty());
    other_cluster_calls_find_nothing(&store, a, b).await;
    a_row_stored_under_b_with_a_key_of_a_is_not_read_for_a(&s, &store, b, &key_a, &ask).await;
}

async fn other_cluster_calls_find_nothing(
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    a: Uuid,
    b: Uuid,
) {
    let pending_a = store.pending_outbox(a, 10).await.unwrap();
    assert_eq!(pending_a.len(), 1);
    let ids: Vec<i64> = pending_a.iter().map(|e| e.id).collect();
    assert_eq!(
        store.mark_outbox_sent(b, &ids, POLICY_T0).await.unwrap(),
        0,
        "another cluster's notices"
    );
    assert_eq!(store.pending_outbox(a, 10).await.unwrap().len(), 1);
    assert!(store.pending_outbox(b, 10).await.unwrap().is_empty());
    assert!(store.decision_log(b, 10).await.unwrap().is_empty());
    let pruned = store.prune(b, i64::MAX, i64::MAX, 1_000).await.unwrap();
    assert_eq!((pruned.removed.decisions, pruned.removed.outbox), (0, 0));
    assert!(!pruned.more);
    assert_eq!(store.decision_log(a, 10).await.unwrap().len(), 1);
}

async fn a_row_stored_under_b_with_a_key_of_a_is_not_read_for_a(
    s: &Setup,
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    b: Uuid,
    key_a: &AlertKey,
    ask: &SliceRequest,
) {
    let mut conn = s.db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_rows (cluster_id, family, row_key, body, wake_at) \
         VALUES ('{b}', 'alert', '{}', '{{\"v\":1,\"body\":{{}}}}'::jsonb, 1)",
        key_a.dedupe_key()
    ))
    .await
    .unwrap();
    let slice_a = store
        .load_slice(s.cluster, ask)
        .await
        .expect("A's rows only");
    assert_eq!(slice_a.alerts.len(), 1);
}

fn a_held_clear(cluster: Uuid) -> HeldClear {
    HeldClear {
        key: akey(cluster, 1),
        labels: BTreeMap::new(),
        severity: Severity::Warning,
        opened_at: POLICY_T0,
        held_at: POLICY_T0 + 1,
        targets: vec![Notified {
            route: id(1000),
            target: chan(1),
        }],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_held_clear_that_is_due_at_the_second_of_the_read_is_in_the_slice() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let store = policy_store(&db, 2);
    let mut change = StateChange::empty(0, POLICY_T0);
    let key = akey(cluster, 1).dedupe_key();
    let held = RowWrite {
        key,
        value: a_held_clear(cluster),
        wake_at: Some(POLICY_T0 + 500),
    };
    change.held_clears.upsert.push(held);
    assert!(matches!(
        store.commit(cluster, change).await,
        Ok(CommitOutcome::Committed { .. })
    ));
    let seen = (
        held_clears_at(&store, cluster, 499).await,
        held_clears_at(&store, cluster, 500).await,
    );
    assert_eq!(seen, (0, 1), "due at its own second, not a second before");
}

async fn held_clears_at(
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    after: Secs,
) -> usize {
    let now = POLICY_T0 + after;
    let ask = SliceRequest {
        now,
        keys: Vec::new(),
        due: true,
        due_limit: 10,
        allow_full: false,
        policy: false,
    };
    store
        .load_slice(cluster, &ask)
        .await
        .unwrap()
        .held_clears
        .len()
}

async fn a_cluster_with_two_times(db: &FavoritesDb, cluster: Uuid, wake: i64, full_tick: i64) {
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version, next_wakeup) \
         VALUES ('{cluster}', {full_tick}, 0, {wake})"
    ))
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_due_by_two_clocks_is_ordered_by_the_earlier_one() {
    let _ = NEEDS_DATABASE;
    let (db, fixture, a) = world().await;
    let b = fixture.cluster().await;
    a_cluster_with_two_times(&db, a, 100, 10).await;
    a_cluster_with_two_times(&db, b, 50, 60).await;
    let store = policy_store(&db, 2);
    let first = store.due_clusters(2_000, 1).await.unwrap();
    assert_eq!(
        first,
        vec![a],
        "a: min(100, 10) = 10 is earlier than b: min(50, 60) = 50 (the later of each pair would put b first)"
    );
    assert_eq!(store.due_clusters(2_000, 10).await.unwrap(), vec![a, b]);
}

/// The milliseconds 30 commits of one alert each take, sorted.
async fn one_alert_commits(
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
) -> Vec<u128> {
    one_alert_commits_from(store, cluster, 0).await
}

/// The same for the 30 commits that start at the cluster's state version `first`.
async fn one_alert_commits_from(
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    first: u128,
) -> Vec<u128> {
    let mut times = Vec::new();
    for n in first..first + 30 {
        let mut change = StateChange::empty(n as i64, POLICY_T0 + 5);
        let far = Some(POLICY_T0 + 100_000_000);
        change
            .alerts
            .upsert
            .push(alert_row(cluster, 1_000 + n, POLICY_T0, far));
        let started = std::time::Instant::now();
        let done = store.commit(cluster, change).await;
        assert!(
            matches!(done, Ok(CommitOutcome::Committed { .. })),
            "{done:?}"
        );
        times.push(started.elapsed().as_millis());
    }
    times.sort_unstable();
    times
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_refresh_of_the_wakeup_is_an_index_probe_and_was_a_scan_without_the_index() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let store = policy_store(&db, 4);
    let rows: i64 = std::env::var("QA_S9B_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150_000);
    seed_rows(&db, cluster, rows).await;
    let with = one_alert_commits(&store, cluster).await;
    let plan_with = refresh_plan(&db, cluster).await;
    eprintln!(
        "WITH THE INDEX at {rows} rows: median {} ms, max {} ms\n{plan_with}",
        with[15], with[29]
    );
    assert!(
        plan_with.contains("idx_notification_policy_rows_cluster_wake"),
        "{plan_with}"
    );
    assert!(!plan_with.contains("Seq Scan"), "{plan_with}");
    without_the_index_it_is_a_scan(&db, &store, cluster, rows).await;
}

async fn without_the_index_it_is_a_scan(
    db: &FavoritesDb,
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    rows: i64,
) {
    let mut conn = db.connection().await;
    conn.batch_execute("DROP INDEX idx_notification_policy_rows_cluster_wake")
        .await
        .unwrap();
    let plan_without = refresh_plan(db, cluster).await;
    let without = one_alert_commits_from(store, cluster, 30).await;
    eprintln!(
        "WITHOUT at {rows} rows: median {} ms, max {} ms\n{plan_without}",
        without[15], without[29]
    );
    assert!(
        plan_without.contains("Seq Scan"),
        "the scan the index removes: {plan_without}"
    );
    the_owner_run_script_builds_the_index_back(db, cluster).await;
}

/// The owner-run script, as it is, on a table that holds the rows: the index is valid and the refresh is a probe again.
async fn the_owner_run_script_builds_the_index_back(db: &FavoritesDb, cluster: Uuid) {
    let mut conn = db.connection().await;
    conn.batch_execute(RUNBOOK_SQL).await.expect("the runbook");
    let plan = refresh_plan(db, cluster).await;
    assert!(
        plan.contains("idx_notification_policy_rows_cluster_wake"),
        "{plan}"
    );
    assert!(!plan.contains("Seq Scan"), "{plan}");
    let valid = "SELECT count(*) FROM pg_index WHERE indisvalid \
                 AND indexrelid = 'idx_notification_policy_rows_cluster_wake'::regclass";
    assert_eq!(count(db, valid).await, 1, "a valid index");
}

/// The plan (with timings) of the statement every commit runs to refresh the cluster's `next_wakeup`.
async fn refresh_plan(db: &FavoritesDb, cluster: Uuid) -> String {
    let query = format!(
        "SELECT min(wake_at) FROM notification_policy_rows WHERE cluster_id = ''{cluster}''"
    );
    common::policy_db::text_of(db, &format!("SELECT qa_explain('{query}') AS text")).await
}

async fn seed_rows(db: &FavoritesDb, cluster: Uuid, rows: i64) {
    let t0 = POLICY_T0;
    let mut conn = db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version, next_wakeup) \
         VALUES ('{cluster}', {}, 0, {t0}); \
         INSERT INTO notification_policy_rows (cluster_id, family, row_key, body, wake_at) \
         SELECT '{cluster}', 'alert', 'k' || g, '{{\"v\":1,\"body\":{{}}}}'::jsonb, {t0} + g \
         FROM generate_series(1, {rows}) g; ANALYZE notification_policy_rows; \
         CREATE FUNCTION qa_explain(q text) RETURNS text LANGUAGE plpgsql AS $$ DECLARE r record; o text := ''; BEGIN \
         FOR r IN EXECUTE 'EXPLAIN (ANALYZE, BUFFERS) ' || q LOOP o := o || r.\"QUERY PLAN\" || E'\\n'; END LOOP; \
         RETURN o; END $$;",
        t0 + 86_400
    ))
    .await
    .unwrap();
}

#[derive(QueryableByName)]
struct Lock {
    #[diesel(sql_type = Text)]
    mode: String,
}

async fn locks_on_clusters(conn: &mut AsyncPgConnection) -> Vec<String> {
    let sql = "SELECT mode FROM pg_locks WHERE relation = 'clusters'::regclass AND pid = pg_backend_pid() \
               AND granted ORDER BY mode";
    let rows: Vec<Lock> = diesel::sql_query(sql).load(conn).await.unwrap();
    rows.into_iter().map(|row| row.mode).collect()
}

/// The S9b block of the baseline text, and the baseline without it.
fn the_block() -> (String, String) {
    let sql = baseline_schema_sql();
    let start = sql
        .find("-- VEZHA-208 S9b: the NOTIFICATION POLICY STORE")
        .expect("block");
    let marker = "ON notification_policy_log (cluster_id, logged_at, id);\n";
    let end = sql.rfind(marker).expect("end") + marker.len();
    (
        sql[start..end].to_string(),
        format!("{}{}", &sql[..start], &sql[end..]),
    )
}

async fn locks_of_a_run(conn: &mut AsyncPgConnection, block: &str) -> Vec<String> {
    conn.batch_execute("BEGIN").await.unwrap();
    conn.batch_execute(block).await.unwrap();
    let held = locks_on_clusters(conn).await;
    conn.batch_execute("COMMIT").await.unwrap();
    held
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_migration_block_locks_what_it_says_it_does_not() {
    let _ = NEEDS_DATABASE;
    let (block, before) = the_block();
    let admin = common::database_url();
    let name = format!("vezha_qas9b_{}", Uuid::new_v4().simple());
    let mut adm = AsyncPgConnection::establish(&admin).await.unwrap();
    adm.batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .unwrap();
    let url = url_for_database(&admin, &name);
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    conn.batch_execute(&before).await.unwrap();
    let first = locks_of_a_run(&mut conn, &block).await;
    let second = locks_of_a_run(&mut conn, &block).await;
    eprintln!("MIGRATION LOCKS on `clusters`: first run {first:?}; second run {second:?}");
    assert!(
        second.iter().all(|mode| mode == "AccessShareLock"),
        "a re-run takes no write-blocking lock: {second:?}"
    );
    adm.batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await
        .unwrap();
}
