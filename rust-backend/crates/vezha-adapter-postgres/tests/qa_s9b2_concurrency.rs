//! VEZHA-208 S9b-2 QA: the policy read with the rows (F-3) attacked with a policy saved WHILE the rows are being read
//! and with saves, events, ticks and silences at once, and the capacity of the backoff (F-7) over pools of 2, 6 and 16
//! connections and 16 and 64 writers. Database tier; every database is the test's own.
mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::policy_db::text_of;
use common::qa_s9b::{Setup, akey, alert_rows, apply, breach, chan, count, id, race, real_backoff};
use diesel_async::SimpleAsyncConnection;
use uuid::Uuid;
use vezha_application::testing::POLICY_T0;
use vezha_application::{Backoff, PolicyError, PolicyEvaluator, RulePolicy, SaveOutcome};
use vezha_domain::notification_policy::{
    AckSource, Event, PolicyIssue, PolicySet, Route, Scope, Secs, Silence,
};

fn route() -> Route {
    Route::new(id(1000), vec![chan(1)])
}

fn silence_all(at: Secs) -> Silence {
    Silence {
        id: id(5000),
        creator: id(9),
        created_at: at,
        comment: String::new(),
        scope: Scope::default(),
        start: at - 10,
        end: at + 10 * 365 * 86_400,
        recurrence: None,
    }
}

fn silent() -> PolicySet {
    let mut policy = PolicySet::routed(vec![route()]);
    policy.silences.push(silence_all(POLICY_T0));
    policy
}

fn open() -> PolicySet {
    PolicySet::routed(vec![route()])
}

/// Polls until a statement of the test's database waits for a lock (the read of the rows that the test blocked).
async fn until_a_statement_waits(s: &Setup) {
    let sql = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'";
    for _ in 0..150 {
        if count(&s.db, sql).await > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no statement ever waited for the lock");
}

/// One breach whose read of the rows is held at the lock of the rows table; `save` says whether a silence is saved
/// on a second connection before the lock is released. The notices the breach put in the outbox.
async fn breach_while_the_rows_are_locked(save: Option<PolicySet>) -> i64 {
    let s = Setup::with_route(4, route()).await;
    let mut locker = s.db.connection().await;
    locker
        .batch_execute("BEGIN; LOCK TABLE notification_policy_rows IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let (eval, cluster) = (s.eval.clone(), s.cluster);
    let event = tokio::spawn(async move {
        let key = akey(cluster, 1);
        eval.on_event(cluster, &RulePolicy::Routed, breach(&key))
            .await
    });
    until_a_statement_waits(&s).await;
    if let Some(policy) = save {
        let saved = s.eval.save_policy(s.cluster, &policy, 1).await.unwrap();
        assert_eq!(saved, SaveOutcome::Saved { version: 2 });
    }
    locker.batch_execute("COMMIT").await.unwrap();
    event
        .await
        .unwrap()
        .expect("the event is answered after the retry");
    count(&s.db, "SELECT count(*) FROM notification_policy_outbox").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_policy_saved_while_the_rows_are_being_read_is_a_conflict_and_the_old_policy_pages_nobody()
 {
    let _ = NEEDS_DATABASE;
    assert_eq!(
        breach_while_the_rows_are_locked(None).await,
        1,
        "the control: the alert pages"
    );
    let paged = breach_while_the_rows_are_locked(Some(silent())).await;
    assert_eq!(
        paged, 0,
        "a silence saved after the snapshot and before the commit holds the page"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_policy_saved_while_the_rows_are_being_read_that_opens_a_route_pages_once_under_the_new_one()
 {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    s.eval.save_policy(s.cluster, &silent(), 1).await.unwrap();
    let mut locker = s.db.connection().await;
    locker
        .batch_execute("BEGIN; LOCK TABLE notification_policy_rows IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let (eval, cluster) = (s.eval.clone(), s.cluster);
    let event = tokio::spawn(async move {
        eval.on_event(cluster, &RulePolicy::Routed, breach(&akey(cluster, 1)))
            .await
    });
    until_a_statement_waits(&s).await;
    s.eval.save_policy(s.cluster, &open(), 2).await.unwrap();
    locker.batch_execute("COMMIT").await.unwrap();
    event.await.unwrap().expect("answered");
    let held = "SELECT count(*) FROM notification_policy_outbox";
    assert_eq!(
        count(&s.db, held).await,
        1,
        "the held alert goes out under the policy that opened the route"
    );
}

const HISTORY: &str = "CREATE TABLE qa_hist (n BIGSERIAL PRIMARY KEY, state_version BIGINT, policy_version BIGINT); \
    CREATE FUNCTION qa_h() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    INSERT INTO qa_hist (state_version, policy_version) VALUES (NEW.state_version, NEW.policy_version); \
    RETURN NEW; END $$; \
    CREATE TRIGGER qa_h AFTER INSERT OR UPDATE ON notification_policy_clusters \
    FOR EACH ROW EXECUTE FUNCTION qa_h();";

async fn install_history(s: &Setup) {
    let mut conn = s.db.connection().await;
    conn.batch_execute(&format!(
        "{HISTORY} INSERT INTO qa_hist (state_version, policy_version) \
         SELECT state_version, policy_version FROM notification_policy_clusters WHERE cluster_id = '{}'",
        s.cluster
    ))
    .await
    .unwrap();
}

/// Saves the silent and the open policy in turn, `times` times; the policy versions that are silent.
async fn saver(eval: PolicyEvaluator, cluster: Uuid, times: usize) -> BTreeSet<i64> {
    let (mut expected, mut silent_versions) = (1i64, BTreeSet::new());
    for turn in 0..times {
        let want_silent = turn % 2 == 0;
        let policy = if want_silent { silent() } else { open() };
        loop {
            match eval.save_policy(cluster, &policy, expected).await.unwrap() {
                SaveOutcome::Saved { version } => {
                    expected = version;
                    if want_silent {
                        silent_versions.insert(version);
                    }
                    break;
                }
                SaveOutcome::Stale { current } => expected = current,
            }
        }
        tokio::time::sleep(Duration::from_millis(2 + (turn as u64 % 5))).await;
    }
    silent_versions
}

async fn events(s: &Setup, task: usize) {
    let counters = common::qa_s9b::Counters::default();
    for n in 0..8 {
        let key = akey(s.cluster, task * 100 + n);
        apply(&s.eval, &counters, s.cluster, breach(&key)).await;
        let ack = Event::Ack {
            key: key.clone(),
            by: AckSource::User(id(7)),
        };
        apply(&s.eval, &counters, s.cluster, ack).await;
        apply(&s.eval, &counters, s.cluster, Event::Clear(key)).await;
    }
}

/// The notices committed at a state version whose predecessor held a silent policy.
async fn notices_under_a_silence(s: &Setup, silent_versions: &BTreeSet<i64>) -> (i64, i64) {
    let list: Vec<String> = silent_versions.iter().map(|v| v.to_string()).collect();
    let silent_list = if list.is_empty() {
        "-1".to_string()
    } else {
        list.join(",")
    };
    let under = format!(
        "SELECT count(*) FROM notification_policy_outbox o JOIN \
         (SELECT state_version, max(policy_version) pv FROM qa_hist GROUP BY state_version) h \
         ON h.state_version = o.state_version - 1 WHERE h.pv IN ({silent_list})"
    );
    let moved = "SELECT count(*) FROM notification_policy_outbox o JOIN qa_hist a ON a.state_version = o.state_version \
                 JOIN qa_hist b ON b.state_version = o.state_version - 1 WHERE a.policy_version <> b.policy_version";
    (count(&s.db, &under).await, count(&s.db, moved).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn no_notice_is_committed_under_a_policy_other_than_the_one_in_force_when_saves_events_and_ticks_race()
 {
    let _ = NEEDS_DATABASE;
    let s = Arc::new(Setup::with_backoff(8, route(), real_backoff(0xfeed)).await);
    install_history(&s).await;
    let silent_versions = the_storm(&s).await;
    let (under_silence, across) = notices_under_a_silence(&s, &silent_versions).await;
    let total = count(&s.db, "SELECT count(*) FROM notification_policy_outbox").await;
    eprintln!("ISOLATION STORM: {total} notices, {under_silence} under a silence");
    let moved = "a notice under a silence, or a commit that moved the policy";
    assert_eq!((under_silence, across), (0, 0), "{moved}");
    assert!(
        total > 0 && !silent_versions.is_empty(),
        "paged and silenced"
    );
    assert_eq!(alert_rows(&s.db).await, 0, "every alert cleared");
}

/// Saves, ticks and the events of six writers at once; the policy versions that were silent.
async fn the_storm(s: &Arc<Setup>) -> BTreeSet<i64> {
    let saves = tokio::spawn(saver(s.eval.clone(), s.cluster, 40));
    let eval = s.eval.clone();
    let ticks = tokio::spawn(async move {
        for _ in 0..40 {
            eval.tick_due(5).await.unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    });
    race(6, |task| {
        let s = s.clone();
        async move { events(&s, task).await }
    })
    .await;
    ticks.await.unwrap();
    saves.await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nul_in_the_text_of_a_saved_policy_is_an_error_that_stores_nothing() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(2, route()).await;
    let mut policy = open();
    let mut silence = silence_all(POLICY_T0);
    silence.comment = "a\0b".to_string();
    policy.silences.push(silence);
    let saved = s.eval.save_policy(s.cluster, &policy, 1).await;
    let issues = vec![PolicyIssue::NulInText(id(5000))];
    assert_eq!(
        saved,
        Err(PolicyError::Invalid(issues)),
        "S9b-3 (S9b-2 QA F-13): a validation error that names the silence, not an opaque database error"
    );
    let stored = text_of(
        &s.db,
        "SELECT (policy_version)::text AS text FROM notification_policy_clusters LIMIT 1",
    )
    .await;
    assert_eq!(stored, "1", "nothing was stored");
    let mut clean = open();
    clean.silences.push(silence_all(POLICY_T0));
    let again = s.eval.save_policy(s.cluster, &clean, 1).await;
    assert!(matches!(again, Ok(SaveOutcome::Saved { .. })), "{again:?}");
}

/// What the writers of one run saw.
#[derive(Default)]
struct Stats {
    busy: AtomicUsize,
    other: AtomicUsize,
    worst_tries: AtomicUsize,
    worst_ms: AtomicU64,
}

/// One cell of the Busy table.
struct Cell {
    busy: usize,
    other: usize,
    worst_tries: usize,
    worst_ms: u64,
    run_ms: u128,
}

impl std::fmt::Display for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Busy {:>4} other errors {:>3} worst call {:>3} tries {:>6} ms, run {:>6} ms",
            self.busy, self.other, self.worst_tries, self.worst_ms, self.run_ms
        )
    }
}

impl Stats {
    fn note(&self, tries: usize, started: Instant) {
        self.worst_tries.fetch_max(tries, Ordering::Relaxed);
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.worst_ms.fetch_max(ms, Ordering::Relaxed);
    }

    fn cell(&self, run_ms: u128) -> Cell {
        Cell {
            busy: self.busy.load(Ordering::Relaxed),
            other: self.other.load(Ordering::Relaxed),
            worst_tries: self.worst_tries.load(Ordering::Relaxed),
            worst_ms: self.worst_ms.load(Ordering::Relaxed),
            run_ms,
        }
    }
}

/// Repeats the call as the contract says; a call that is still unanswered after 400 attempts is an unbounded loop.
async fn call(stats: &Stats, eval: &PolicyEvaluator, cluster: Uuid, event: Event) {
    let started = Instant::now();
    for tries in 1..=400usize {
        let rule = RulePolicy::Routed;
        match eval.on_event(cluster, &rule, event.clone()).await {
            Ok(_) => return stats.note(tries, started),
            Err(PolicyError::Busy) => {
                stats.busy.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                stats.other.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        }
    }
    panic!("an event unanswered after 400 attempts");
}

async fn writer(s: &Setup, stats: &Stats, first: usize, alerts: usize) {
    for n in first..first + alerts {
        let key = akey(s.cluster, n);
        call(stats, &s.eval, s.cluster, breach(&key)).await;
        call(stats, &s.eval, s.cluster, Event::Clear(key)).await;
    }
}

/// One cell of the Busy table: `writers` evaluators on one cluster over a pool of `pool` connections.
async fn busy_cell(pool: usize, writers: usize, backoff: Backoff) -> Cell {
    let s = Arc::new(Setup::with_backoff(pool, route(), backoff).await);
    let stats = Arc::new(Stats::default());
    let (alerts, started) = (3usize, Instant::now());
    race(writers, |task| {
        let (s, stats) = (s.clone(), stats.clone());
        async move { writer(&s, &stats, task * alerts, alerts).await }
    })
    .await;
    let outbox = count(&s.db, "SELECT count(*) FROM notification_policy_outbox").await;
    let notices = (writers * alerts * 2) as i64;
    assert_eq!(
        outbox, notices,
        "pool {pool}, {writers} writers: an alert and a clear notice each"
    );
    assert_eq!(alert_rows(&s.db).await, 0);
    stats.cell(started.elapsed().as_millis())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_busy_table_for_pools_of_2_6_and_16_and_16_and_64_writers_loses_nothing_and_ends() {
    let _ = NEEDS_DATABASE;
    let mut worst_tries = 0;
    for pool in [2usize, 6, 16] {
        for writers in [16usize, 64] {
            let cell = busy_cell(pool, writers, real_backoff(0xb05 + pool as u64)).await;
            eprintln!("BUSY TABLE pool {pool:>2} writers {writers:>2}: {cell}");
            worst_tries = worst_tries.max(cell.worst_tries);
        }
    }
    assert!(worst_tries < 400, "every call was answered: {worst_tries}");
}

/// 24 evaluators apply the same event at once.
async fn same_event_from_many(s: &Arc<Setup>, event: Event) {
    let counters = Arc::new(common::qa_s9b::Counters::default());
    race(24, |_| {
        let (s, counters, event) = (s.clone(), counters.clone(), event.clone());
        async move { apply(&s.eval, &counters, s.cluster, event).await }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_backoff_one_event_from_24_evaluators_is_still_applied_exactly_once() {
    let _ = NEEDS_DATABASE;
    let two = Route::new(id(1000), vec![chan(1), chan(2)]);
    let s = Arc::new(Setup::with_backoff(8, two, Backoff::none()).await);
    let rounds = 8usize;
    for round in 0..rounds {
        let key = akey(s.cluster, round);
        same_event_from_many(&s, breach(&key)).await;
        same_event_from_many(&s, Event::Clear(key)).await;
    }
    let total = count(&s.db, "SELECT count(*) FROM notification_policy_outbox").await;
    let distinct = "SELECT count(DISTINCT identity) FROM notification_policy_outbox";
    assert_eq!(
        total,
        rounds as i64 * 4,
        "two alert and two clear notices per alert"
    );
    assert_eq!(count(&s.db, distinct).await, total, "no identity twice");
    assert_eq!(alert_rows(&s.db).await, 0);
}
