//! VEZHA-208 S9b QA: facts about the adapter that need a real database and are not about contention: the policy that
//! is saved between two reads of one evaluation, the retention backlog, hostile text, the isolation of clusters, the
//! cost of a commit in a large cluster, the locks of the migration. Database tier.
//!
//! The tests that reproduce a DEFECT (`QA_S9B_DEFECTS=1`) print what they found either way and assert the behaviour
//! the documentation promises only when that variable is set.
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use common::NEEDS_DATABASE;
use common::favorites_db::{FavoritesDb, baseline_schema_sql, url_for_database};
use common::policy_db::{alert_row, policy_store, world};
use common::qa_s9b::{Setup, akey, breach, chan, count, defects_wanted, id};
use diesel::QueryableByName;
use diesel::sql_types::Text;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{POLICY_T0, PolicyFixture};
use vezha_application::{CommitOutcome, LoggedDecision, NotificationPolicyRepo, OutboxEntry};
use vezha_application::{PolicyError, PolicyEvaluator, Pruned, RepoError, RulePolicy, SaveOutcome};
use vezha_application::{RowWrite, SliceRequest, StateChange, StateSlice, StoredPolicy};
use vezha_domain::notification_policy::{Alert, AlertKey, Decision, Event, HeldClear, Notified};
use vezha_domain::notification_policy::{PolicySet, Route};
use vezha_domain::notification_policy::{Scope, Secs, Severity, Silence};

/// An evaluator that saves `policy` at `version` between its read of the policy and its read of the rows.
struct RaceRepo {
    inner: Arc<dyn NotificationPolicyRepo>,
    before_slice: tokio::sync::Mutex<Option<(PolicySet, i64)>>,
}

#[async_trait]
impl NotificationPolicyRepo for RaceRepo {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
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
        let hook = self.before_slice.lock().await.take();
        if let Some((policy, version)) = hook {
            self.inner
                .save_policy(cluster, &policy, version, request.now)
                .await?;
        }
        self.inner.load_slice(cluster, request).await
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
    ) -> Result<Pruned, RepoError> {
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

/// An alert opens while a silence is saved between the evaluator's read of the policy and its read of the rows; the
/// notices that went out and the stored policy afterwards.
async fn open_during_a_save(s: &Setup) -> (usize, StoredPolicy) {
    let store: Arc<dyn NotificationPolicyRepo> = policy_store(&s.db, 4);
    let mut silenced = store.load_policy(s.cluster).await.unwrap().policy;
    silenced.silences.push(silence_all(POLICY_T0));
    let hook = tokio::sync::Mutex::new(Some((silenced, 1)));
    let racing = Arc::new(RaceRepo {
        inner: store.clone(),
        before_slice: hook,
    });
    let eval = PolicyEvaluator::new(racing, s.clock.clone());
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
    (sent, store.load_policy(s.cluster).await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_policy_saved_between_the_policy_read_and_the_slice_read_is_not_applied_to_the_decision()
{
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    let (sent, stored) = open_during_a_save(&s).await;
    let silences = stored.policy.silences.len();
    eprintln!(
        "POLICY RACE: stored version {} holds {silences} silence(s); the evaluation sent {sent} notice(s)",
        stored.version
    );
    if defects_wanted() {
        assert_eq!(
            sent, 0,
            "a page went out inside a silence that was saved before the alert opened"
        );
    }
}

async fn expired_rows(s: &Setup, old: i64) {
    let mut conn = s.db.connection().await;
    let (cluster, rows) = (s.cluster, 12_000);
    let log = "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision)";
    let outbox = "INSERT INTO notification_policy_outbox \
                  (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at)";
    conn.batch_execute(&format!(
        "{log} SELECT '{cluster}', {old} + g, 'opened', 'x', '{{}}'::jsonb FROM generate_series(1, {rows}) g; \
         {outbox} SELECT '{cluster}', 1000 + g, 0, 'i' || g, '{{}}'::jsonb, {old} + g, {old} + g \
         FROM generate_series(1, {rows}) g;"
    ))
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_decision_log_older_than_its_retention_is_removed_by_the_daily_tick_even_when_it_is_large()
 {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    expired_rows(&s, POLICY_T0 - 40 * 86_400).await;
    let mut left = Vec::new();
    for day in 1..=3i64 {
        s.clock.advance_seconds(86_400 + 1);
        s.eval.tick_due(10).await.unwrap();
        left.push((day, expired_left(&s, day).await));
    }
    eprintln!(
        "PRUNE BACKLOG: 12 000 expired of each kind; after each daily full tick (day, (log, sent)): {left:?}"
    );
    if defects_wanted() {
        assert_eq!(
            left[0].1,
            (0, 0),
            "the first daily tick leaves expired rows behind"
        );
    }
}

/// The expired log rows and the sent notices still there after the full tick of `day`.
async fn expired_left(s: &Setup, day: i64) -> (i64, i64) {
    let log = "SELECT count(*) FROM notification_policy_log";
    let bound = POLICY_T0 + day * 86_400 - 30 * 86_400;
    let expired = count(&s.db, &format!("{log} WHERE logged_at < {bound}")).await;
    let sent = "SELECT count(*) FROM notification_policy_outbox WHERE sent_at IS NOT NULL";
    (expired, count(&s.db, sent).await)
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
) -> String {
    let event = Event::Breach(Alert {
        key,
        severity: Severity::Warning,
        labels,
        flapping: false,
    });
    match eval.on_event(cluster, &RulePolicy::Routed, event).await {
        Ok(done) => format!("ok, {} notice(s)", done.notices),
        Err(error) => format!("{error:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn hostile_text_in_a_key_or_a_label_is_stored_or_refused_without_poisoning_the_cluster() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, Route::new(id(1000), vec![chan(1)])).await;
    for (name, key, labels) in hostile_cases(s.cluster) {
        eprintln!(
            "HOSTILE: {name}: {}",
            try_event(&s.eval, s.cluster, key, labels).await
        );
    }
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
    assert_eq!((pruned.decisions, pruned.outbox), (0, 0));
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
    let mut times = Vec::new();
    for n in 0..30u128 {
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
async fn the_cost_of_a_small_commit_in_a_large_cluster_is_measured() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let store = policy_store(&db, 4);
    let rows: i64 = std::env::var("QA_S9B_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150_000);
    seed_rows(&db, cluster, rows).await;
    let times = one_alert_commits(&store, cluster).await;
    eprintln!(
        "COMMIT COST at {rows} rows: 30 one-alert commits, median {} ms, max {} ms",
        times[15], times[29]
    );
    let query = format!(
        "SELECT min(wake_at) FROM notification_policy_rows WHERE cluster_id = ''{cluster}''"
    );
    let plan =
        common::policy_db::text_of(&db, &format!("SELECT qa_explain('{query}') AS text")).await;
    eprintln!("PLAN of the next_wakeup refresh:\n{plan}");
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
