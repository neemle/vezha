//! VEZHA-208 S9b QA: the evaluator on the real tables under contention and killed connections. Database tier. Every
//! database is the test's own; no assertion reads a counter that another test or the server also moves (only rows of
//! the test's own database and counts of what the test itself issued).
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::policy_db::{alert_row, policy_store, world};
use common::qa_s9b::{Counters, Setup, akey, alert_rows, apply, breach, chan, count, id, race};
use common::qa_s9b::{log_rows, outbox_of_kind, real_backoff, until_ok};
use diesel::QueryableByName;
use diesel::sql_types::BigInt;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vezha_application::testing::{ManualClock, POLICY_T0};
use vezha_application::{
    Backoff, CommitOutcome, NotificationPolicyRepo, PolicyEvaluator, RowWrite,
};
use vezha_application::{SaveOutcome, SliceRequest, StateChange};
use vezha_domain::notification_policy::{AckSource, EscalationStep, Event, GroupState};
use vezha_domain::notification_policy::{PolicySet, Route};

const OUTBOX: &str = "SELECT count(*) FROM notification_policy_outbox";

fn two_recipients() -> Route {
    Route::new(id(1000), vec![chan(1), chan(2)])
}

fn one_step(delay_secs: i64, target: u128) -> EscalationStep {
    EscalationStep {
        delay_secs,
        targets: vec![chan(target)],
    }
}

/// 24 evaluators apply the same event at once.
async fn same_event_from_many(s: &Setup, counters: &Arc<Counters>, event: Event) {
    race(24, |_| {
        let (eval, counters, cluster) = (s.eval.clone(), counters.clone(), s.cluster);
        let event = event.clone();
        async move { apply(&eval, &counters, cluster, event).await }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_event_from_many_evaluators_is_applied_exactly_once() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(8, two_recipients()).await;
    let counters = Arc::new(Counters::default());
    let rounds = 12usize;
    for round in 0..rounds {
        let key = akey(s.cluster, round);
        same_event_from_many(&s, &counters, breach(&key)).await;
        same_event_from_many(&s, &counters, Event::Clear(key)).await;
    }
    eprintln!(
        "CONCURRENT SAME EVENT: 24 evaluators x {} events: Busy {}",
        rounds * 2,
        counters.busy()
    );
    applied_once_each(&s, rounds as i64).await;
}

async fn applied_once_each(s: &Setup, alerts: i64) {
    let distinct = "SELECT count(DISTINCT identity) FROM notification_policy_outbox";
    let (alert, clear) = (
        outbox_of_kind(&s.db, "Alert").await,
        outbox_of_kind(&s.db, "Clear").await,
    );
    assert_eq!((alert, clear), (alerts * 2, alerts * 2));
    let (total, unique) = (count(&s.db, OUTBOX).await, count(&s.db, distinct).await);
    assert_eq!(unique, total, "no identity twice");
    assert_eq!(alert_rows(&s.db).await, 0);
    let (opened, resolved) = (
        log_rows(&s.db, "opened").await,
        log_rows(&s.db, "resolved").await,
    );
    assert_eq!((opened, resolved), (alerts, alerts));
}

async fn one_writer(s: &Setup, counters: &Counters, first: usize, per_task: usize) {
    for n in 0..per_task {
        let key = akey(s.cluster, first + n);
        apply(&s.eval, counters, s.cluster, breach(&key)).await;
        if n % 3 == 0 {
            let ack = Event::Ack {
                key: key.clone(),
                by: AckSource::User(id(7)),
            };
            apply(&s.eval, counters, s.cluster, ack).await;
        }
        apply(&s.eval, counters, s.cluster, Event::Clear(key)).await;
    }
}

/// 16 evaluators on one cluster, 12 alerts each (breach, an acknowledgement for a third of them, clear), every caller
/// repeating a `Busy` answer as the contract says; the number of `Busy` answers. Nothing may be lost or sent twice.
async fn sixteen_writers_on_one_cluster(backoff: Backoff) -> usize {
    let mut route = Route::new(id(1000), vec![chan(1)]);
    route.steps = vec![one_step(60, 2)];
    let s = Arc::new(Setup::with_backoff(6, route, backoff).await);
    let counters = Arc::new(Counters::default());
    let (writers, per_task) = (16usize, 12usize);
    race(writers, |task| {
        let (s, counters) = (s.clone(), counters.clone());
        async move { one_writer(&s, &counters, task * per_task, per_task).await }
    })
    .await;
    let alerts = (writers * per_task) as i64;
    assert_eq!(
        count(&s.db, OUTBOX).await,
        alerts * 2,
        "one alert notice and one clear notice per alert"
    );
    assert_eq!(outbox_of_kind(&s.db, "Clear").await, alerts);
    assert_eq!(alert_rows(&s.db).await, 0);
    counters.busy()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn many_alerts_of_one_cluster_from_many_evaluators_lose_nothing() {
    let _ = NEEDS_DATABASE;
    let busy = sixteen_writers_on_one_cluster(real_backoff(0x5eed)).await;
    eprintln!("CONCURRENT MANY ALERTS: 16 evaluators x 12 alerts, with backoff, Busy {busy}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_jittered_backoff_cuts_the_busy_answers_of_sixteen_writers_on_one_cluster() {
    let _ = NEEDS_DATABASE;
    let without = sixteen_writers_on_one_cluster(Backoff::none()).await;
    let with = sixteen_writers_on_one_cluster(real_backoff(0xbac0)).await;
    eprintln!(
        "BUSY under 16 writers on one cluster: without backoff {without}, with backoff {with}"
    );
    assert!(
        with < without,
        "backoff: {with} Busy, none: {without}: the backoff must cut the answers (a ratio of the two counts depends on \
         the speed of the machine and is not asserted, S9b-2 QA F-14)"
    );
}

/// Kills the connections of the database that are busy, at random, until `stop`.
async fn chaos(db_url: String, stop: Arc<AtomicBool>, kills: Arc<AtomicUsize>) {
    #[derive(QueryableByName)]
    struct Killed {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let mut conn = AsyncPgConnection::establish(&db_url).await.unwrap();
    let sql = "SELECT count(*)::bigint AS n FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
               WHERE datname = current_database() AND pid <> pg_backend_pid() AND state <> 'idle' \
               AND random() < 0.4) s";
    while !stop.load(Ordering::Relaxed) {
        let killed: Vec<Killed> = diesel::sql_query(sql)
            .load(&mut conn)
            .await
            .unwrap_or_default();
        kills.fetch_add(
            killed.first().map_or(0, |k| k.n as usize),
            Ordering::Relaxed,
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn open_and_close(s: &Setup, counters: &Counters, first: usize, count: usize) {
    for n in first..first + count {
        let key = akey(s.cluster, n);
        apply(&s.eval, counters, s.cluster, breach(&key)).await;
        apply(&s.eval, counters, s.cluster, Event::Clear(key)).await;
    }
}

async fn nothing_lost_nothing_twice(s: &Setup, alerts: i64) {
    let (a, e, c) = (
        outbox_of_kind(&s.db, "Alert").await,
        outbox_of_kind(&s.db, "Escalation").await,
        outbox_of_kind(&s.db, "Clear").await,
    );
    assert_eq!(a, alerts * 2, "alert notices: one per recipient per alert");
    assert_eq!(e, alerts, "the zero-delay escalation step, once per alert");
    assert_eq!(
        c,
        alerts * 3,
        "clear notices: every target that was told, once"
    );
    assert_eq!(alert_rows(&s.db).await, 0);
    let places = "SELECT count(DISTINCT (cluster_id, state_version, ordinal)) FROM notification_policy_outbox";
    assert_eq!(count(&s.db, OUTBOX).await, count(&s.db, places).await);
    let opened = log_rows(&s.db, "opened").await;
    assert_eq!(
        (opened, log_rows(&s.db, "resolved").await),
        (alerts, alerts),
        "a log row per state change"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn connections_killed_in_the_middle_of_commits_lose_nothing_and_send_nothing_twice() {
    let _ = NEEDS_DATABASE;
    let mut route = two_recipients();
    route.steps = vec![one_step(0, 3)];
    let s = Arc::new(Setup::with_route(8, route).await);
    let (stop, kills) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let killer = tokio::spawn(chaos(s.db.url().to_string(), stop.clone(), kills.clone()));
    let counters = Arc::new(Counters::default());
    race(8, |task| {
        let (s, counters) = (s.clone(), counters.clone());
        async move { open_and_close(&s, &counters, task * 15, 15).await }
    })
    .await;
    stop.store(true, Ordering::Relaxed);
    killer.await.unwrap();
    let killed = kills.load(Ordering::Relaxed);
    eprintln!(
        "KILLED CONNECTIONS: {killed} backends, {} errors retried, Busy {}",
        counters.errors(),
        counters.busy()
    );
    assert!(
        killed > 0,
        "the chaos killed nothing: the test proves nothing"
    );
    nothing_lost_nothing_twice(&s, 120).await;
}

async fn racing_ticks(s: &Setup, counters: &Arc<Counters>) {
    race(12, |_| {
        let (eval, counters, cluster) = (s.eval.clone(), counters.clone(), s.cluster);
        async move {
            until_ok(&counters, 100, || eval.tick(cluster)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_step_that_falls_due_is_sent_once_by_racing_schedulers() {
    let _ = NEEDS_DATABASE;
    let mut route = Route::new(id(1000), vec![chan(1)]);
    route.steps = vec![one_step(20, 2), one_step(20, 3)];
    let s = Setup::with_route(8, route).await;
    let counters = Arc::new(Counters::default());
    for n in 0..10 {
        apply(&s.eval, &counters, s.cluster, breach(&akey(s.cluster, n))).await;
    }
    for step in 1..=2i64 {
        s.clock.advance_seconds(21);
        racing_ticks(&s, &counters).await;
        let sent = outbox_of_kind(&s.db, "Escalation").await;
        assert_eq!(
            sent,
            10 * step,
            "after step {step}: one escalation notice per alert per step"
        );
    }
}

type Saved = tokio::task::JoinHandle<Result<SaveOutcome, vezha_application::PolicyError>>;

fn saves_of(eval: &PolicyEvaluator, cluster: Uuid, version: i64) -> Vec<Saved> {
    let policy = PolicySet::routed(vec![Route::new(id(1000), vec![chan(1)])]);
    (0..16)
        .map(|_| {
            let (eval, policy) = (eval.clone(), policy.clone());
            tokio::spawn(async move { eval.save_policy(cluster, &policy, version).await })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn racing_saves_of_a_policy_have_one_winner_per_version() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let clock = Arc::new(ManualClock::at_unix(POLICY_T0));
    let eval = PolicyEvaluator::new(policy_store(&db, 8), clock, real_backoff(0xfeed));
    for version in 0..6i64 {
        let mut saved = 0;
        for task in saves_of(&eval, cluster, version) {
            match task.await.unwrap() {
                Ok(SaveOutcome::Saved { version: v }) => {
                    saved += 1;
                    assert_eq!(v, version + 1);
                }
                Ok(SaveOutcome::Stale { current }) => assert_eq!(current, version + 1),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(saved, 1, "version {version}: exactly one save wins");
    }
}

async fn random_events(s: &Setup, counters: &Counters, task: u64) {
    let mut seed = task * 7919 + 17;
    for _ in 0..60 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let key = akey(s.cluster, ((seed >> 33) % 3) as usize);
        let by = AckSource::User(id(7));
        let event = match (seed >> 40) % 3 {
            0 => breach(&key),
            1 => Event::Clear(key),
            _ => Event::Ack { key, by },
        };
        apply(&s.eval, counters, s.cluster, event).await;
    }
}

/// The SQL of what one alert's episodes should add up to.
struct EpisodeSql {
    opened: String,
    resolved: String,
    alert_notices: String,
    clear_notices: String,
    open_row: String,
}

fn episode_sql(cluster: Uuid, n: usize) -> EpisodeSql {
    let (alert, rule) = (akey(cluster, n).dedupe_key(), akey(cluster, n).rule);
    let log = |word: &str| {
        format!(
            "SELECT count(*) FROM notification_policy_log WHERE word = '{word}' AND alert = '{alert}'"
        )
    };
    let sent = |kind: &str| {
        let by_kind = format!("{OUTBOX} WHERE notice->'body'->>'kind' = '{kind}'");
        format!("{by_kind} AND (notice->'body'->'keys'->0->>'rule') = '{rule}'")
    };
    let rows = "SELECT count(*) FROM notification_policy_rows WHERE family = 'alert'";
    EpisodeSql {
        opened: log("opened"),
        resolved: log("resolved"),
        alert_notices: sent("Alert"),
        clear_notices: sent("Clear"),
        open_row: format!("{rows} AND row_key = '{alert}'"),
    }
}

async fn episode_adds_up(s: &Setup, n: usize) {
    let sql = episode_sql(s.cluster, n);
    let (opened, resolved) = (
        count(&s.db, &sql.opened).await,
        count(&s.db, &sql.resolved).await,
    );
    assert_eq!(
        count(&s.db, &sql.alert_notices).await,
        opened,
        "alert {n}: one alert notice per open"
    );
    assert_eq!(
        count(&s.db, &sql.clear_notices).await,
        resolved,
        "alert {n}: one clear notice per close"
    );
    assert_eq!(
        opened - resolved,
        count(&s.db, &sql.open_row).await,
        "alert {n}: opens minus closes is open"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn racing_breaches_clears_and_acks_leave_a_history_that_adds_up() {
    let _ = NEEDS_DATABASE;
    let s = Arc::new(Setup::with_route(8, Route::new(id(1000), vec![chan(1)])).await);
    let counters = Arc::new(Counters::default());
    race(8, |task| {
        let (s, counters) = (s.clone(), counters.clone());
        async move { random_events(&s, &counters, task as u64).await }
    })
    .await;
    for n in 0..3 {
        episode_adds_up(&s, n).await;
    }
}

fn many_rows(cluster: Uuid, t0: i64, rows: u128) -> (StateChange, Vec<String>) {
    let mut change = StateChange::empty(0, t0);
    let mut members = Vec::new();
    for n in 1..=rows {
        let row = alert_row(cluster, n, t0, Some(t0 + 10));
        members.push(row.key.clone());
        let flaps = RowWrite {
            key: row.key.clone(),
            value: vec![t0 - 5, t0 - 1],
            wake_at: None,
        };
        change.flaps.upsert.push(flaps);
        change.alerts.upsert.push(row);
    }
    let group = GroupState {
        route: id(1000),
        opened_at: t0,
        flush_at: t0 + 10,
        members: members.clone(),
    };
    change.groups.upsert.push(RowWrite {
        key: "g".to_string(),
        value: group,
        wake_at: Some(t0 + 10),
    });
    (change, members)
}

fn committed_as(outcome: Result<CommitOutcome, vezha_application::RepoError>, version: i64) {
    assert_eq!(outcome, Ok(CommitOutcome::Committed { version }));
}

async fn a_due_group_brings_every_member(
    store: &Arc<vezha_adapter_postgres::PgNotificationPolicy>,
    cluster: Uuid,
    rows: usize,
) {
    let ask = SliceRequest {
        now: POLICY_T0 + 20,
        keys: Vec::new(),
        due: true,
        due_limit: 100,
        allow_full: false,
        policy: false,
    };
    let due_group = store.load_slice(cluster, &ask).await.unwrap();
    assert_eq!(
        due_group.alerts.len(),
        rows,
        "the members of a due group, whatever the limit"
    );
    assert_eq!(
        due_group.flaps.len(),
        rows,
        "the flap histories of every loaded alert"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn statements_that_are_chunked_at_a_thousand_keys_lose_no_row() {
    let _ = NEEDS_DATABASE;
    let (db, _fixture, cluster) = world().await;
    let store = policy_store(&db, 4);
    let (t0, rows) = (POLICY_T0, 2_500u128);
    let (change, members) = many_rows(cluster, t0, rows);
    committed_as(store.commit(cluster, change).await, 1);
    let flaps = "SELECT count(*) FROM notification_policy_rows WHERE family = 'flap'";
    assert_eq!(
        (alert_rows(&db).await, count(&db, flaps).await),
        (rows as i64, rows as i64)
    );
    a_due_group_brings_every_member(&store, cluster, rows as usize).await;
    let mut gone = StateChange::empty(1, t0 + 30);
    gone.alerts.delete = members.clone();
    gone.flaps.delete = members;
    gone.groups.delete = vec!["g".to_string()];
    committed_as(store.commit(cluster, gone).await, 2);
    assert_eq!(
        count(&db, "SELECT count(*) FROM notification_policy_rows").await,
        0
    );
    let wake = "SELECT coalesce(next_wakeup, -1) FROM notification_policy_clusters";
    assert_eq!(count(&db, wake).await, -1);
}
