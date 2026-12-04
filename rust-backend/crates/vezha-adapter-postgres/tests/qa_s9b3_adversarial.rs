//! VEZHA-208 S9b-3 QA: the prune that takes its rows with `FOR UPDATE SKIP LOCKED` (F-12), the retention failure streak
//! stored on the cluster (F-17) and the column that carries it, attacked on the real tables: eight pruners on one
//! backlog, the boundaries of `more`, a holder and a pruner that die, pruners against a cluster delete, the streak
//! across evaluators, `i32::MAX` and a populated table. Database tier; every database is the test's own and no
//! assertion reads a counter that another test or the server moves.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::policy_db::{policy_store, text_of};
use common::qa_s9b::{Setup, chan, count, id, real_backoff};
use diesel_async::{AsyncPgConnection, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::PgNotificationPolicy;
use vezha_application::policy_repo::retention_retry_secs;
use vezha_application::testing::{POLICY_T0, PolicyFixture};
use vezha_application::{NotificationPolicyRepo, PolicyEvaluator, RepoError, TickSummary};
use vezha_domain::notification_policy::Route;

const DAY: i64 = 86_400;
const OLD: i64 = POLICY_T0 - 40 * DAY;
const LOG: &str = "notification_policy_log";
const OUTBOX: &str = "notification_policy_outbox";

fn route() -> Route {
    Route::new(id(1000), vec![chan(1)])
}

/// `logs` decisions and `sent` sent notices for `cluster`, every one with a time of its own (`OLD + 1 ..= OLD + n`).
async fn seed(s: &Setup, cluster: Uuid, logs: i64, sent: i64) {
    let mut conn = s.db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO {LOG} (cluster_id, logged_at, word, alert, decision) \
         SELECT '{cluster}', {OLD} + g, 'opened', 'x', '{{}}'::jsonb FROM generate_series(1, {logs}) g; \
         INSERT INTO {OUTBOX} (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at) \
         SELECT '{cluster}', 1000 + g, 0, 'i' || g, '{{}}'::jsonb, {OLD} + g, {OLD} + g \
         FROM generate_series(1, {sent}) g;"
    ))
    .await
    .unwrap();
}

async fn left(s: &Setup, cluster: Uuid) -> (i64, i64) {
    let log = format!("SELECT count(*) FROM {LOG} WHERE cluster_id = '{cluster}'");
    let outbox = format!("SELECT count(*) FROM {OUTBOX} WHERE cluster_id = '{cluster}'");
    (count(&s.db, &log).await, count(&s.db, &outbox).await)
}

#[derive(Default, Debug)]
struct Drained {
    decisions: u64,
    outbox: u64,
    calls: usize,
    errors: Vec<RepoError>,
}

/// What one evaluator does: prune batches of `limit` until a batch says there is no more.
async fn drain(store: Arc<PgNotificationPolicy>, cluster: Uuid, limit: usize) -> Drained {
    let mut done = Drained::default();
    loop {
        done.calls += 1;
        match store.prune(cluster, i64::MAX, i64::MAX, limit).await {
            Ok(batch) => {
                done.decisions += batch.removed.decisions;
                done.outbox += batch.removed.outbox;
                if !batch.more {
                    return done;
                }
            }
            Err(error) => {
                done.errors.push(error);
                return done;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_pruners_on_one_backlog_remove_every_row_exactly_once_and_none_fails() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 43_000, 21_000).await;
    let store = policy_store(&s.db, 12);
    let tasks: Vec<_> = (0..8)
        .map(|_| tokio::spawn(drain(store.clone(), s.cluster, 2_000)))
        .collect();
    let mut total = Drained::default();
    for task in tasks {
        let one = task.await.unwrap();
        eprintln!("PRUNER: {one:?}");
        total.decisions += one.decisions;
        total.outbox += one.outbox;
        total.errors.extend(one.errors);
    }
    assert!(total.errors.is_empty(), "{:?}", total.errors);
    assert_eq!(
        (total.decisions, total.outbox),
        (43_000, 21_000),
        "each row is removed by exactly one pruner"
    );
    assert_eq!(left(&s, s.cluster).await, (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn more_is_true_for_a_batch_that_selected_exactly_the_limit_and_false_one_short() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let store = policy_store(&s.db, 2);
    let limit = 500usize;
    for (logs, sent, want) in boundary_cases() {
        let cluster = s.fixture.cluster().await;
        seed(&s, cluster, logs, sent).await;
        let mut got = Vec::new();
        for _ in 0..want.len() {
            got.push(prune_once(&store, cluster, limit).await);
        }
        let said = format!("{logs} decisions and {sent} notices, limit {limit}");
        assert_eq!(got, want, "{said}");
        assert_eq!(left(&s, cluster).await, (0, 0));
    }
}

type Call = (u64, u64, bool);

/// (decisions, notices, what each call answers) around the batch of 500.
fn boundary_cases() -> Vec<(i64, i64, Vec<Call>)> {
    vec![
        (499, 0, vec![(499, 0, false)]),
        (500, 0, vec![(500, 0, true), (0, 0, false)]),
        (501, 0, vec![(500, 0, true), (1, 0, false)]),
        (
            1_000,
            0,
            vec![(500, 0, true), (500, 0, true), (0, 0, false)],
        ),
        (0, 500, vec![(0, 500, true), (0, 0, false)]),
        (499, 500, vec![(499, 500, true), (0, 0, false)]),
        (500, 499, vec![(500, 499, true), (0, 0, false)]),
        (499, 499, vec![(499, 499, false)]),
    ]
}

/// One prune call as (decisions removed, notices removed, more).
async fn prune_once(store: &PgNotificationPolicy, cluster: Uuid, limit: usize) -> Call {
    let batch = store
        .prune(cluster, i64::MAX, i64::MAX, limit)
        .await
        .unwrap();
    (batch.removed.decisions, batch.removed.outbox, batch.more)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limits_zero_one_and_the_largest_are_answered_without_a_panic_or_an_error() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 5, 5).await;
    let store = policy_store(&s.db, 2);
    assert_eq!(prune_once(&store, s.cluster, 0).await, (0, 0, false));
    assert_eq!(prune_once(&store, s.cluster, 1).await, (1, 1, true));
    assert_eq!(
        prune_once(&store, s.cluster, usize::MAX).await,
        (4, 4, false)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn retention_is_per_kind_strict_and_never_takes_a_notice_that_waits() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let c = s.cluster;
    let (log_bound, sent_bound) = (POLICY_T0 - 30 * DAY, POLICY_T0 - 7 * DAY);
    seed_ages(&s, log_bound, sent_bound).await;
    let store = policy_store(&s.db, 2);
    let batch = store.prune(c, log_bound, sent_bound, 100).await.unwrap();
    assert_eq!(
        (batch.removed.decisions, batch.removed.outbox, batch.more),
        (1, 1, false)
    );
    let words = format!(
        "SELECT string_agg(word, ',' ORDER BY word) AS text FROM {LOG} WHERE cluster_id = '{c}'"
    );
    assert_eq!(text_of(&s.db, &words).await, "between,edge,new");
    let ids = format!(
        "SELECT string_agg(identity, ',' ORDER BY identity) AS text FROM {OUTBOX} WHERE cluster_id = '{c}'"
    );
    assert_eq!(
        text_of(&s.db, &ids).await,
        "sent-edge,sent-new,waits-ancient"
    );
}

/// Decisions just either side of the log bound and notices just either side of the sent bound, and one notice that
/// waits (never sent) with an ancient time.
async fn seed_ages(s: &Setup, log_bound: i64, sent_bound: i64) {
    let c = s.cluster;
    let logs = [
        (log_bound - 1, "old"),
        (log_bound, "edge"),
        (sent_bound - 1, "between"),
        (POLICY_T0, "new"),
    ];
    let notices = [
        ("sent-old", Some(sent_bound - 1)),
        ("sent-edge", Some(sent_bound)),
        ("sent-new", Some(POLICY_T0)),
        ("waits-ancient", None),
    ];
    let mut sql = String::new();
    for (at, word) in logs {
        sql += &format!(
            "INSERT INTO {LOG} (cluster_id, logged_at, word, alert, decision) \
             VALUES ('{c}', {at}, '{word}', 'x', '{{}}'); "
        );
    }
    for (n, (identity, sent)) in notices.into_iter().enumerate() {
        sql += &notice_sql(c, 1001 + n, identity, sent);
    }
    s.db.connection().await.batch_execute(&sql).await.unwrap();
}

/// One outbox row; `sent` is the time it was sent, `None` for a notice that waits.
fn notice_sql(cluster: Uuid, version: usize, identity: &str, sent: Option<i64>) -> String {
    let sent = sent.map_or("NULL".to_string(), |at| at.to_string());
    format!(
        "INSERT INTO {OUTBOX} (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at) \
         VALUES ('{cluster}', {version}, 0, '{identity}', '{{}}', 1, {sent}); "
    )
}

#[derive(diesel::QueryableByName)]
struct Text1 {
    #[diesel(sql_type = diesel::sql_types::Text)]
    text: String,
}

async fn text_on(conn: &mut AsyncPgConnection, sql: &str) -> String {
    use diesel_async::RunQueryDsl;
    let rows: Vec<Text1> = diesel::sql_query(sql).load(conn).await.expect(sql);
    rows.into_iter().next().map(|r| r.text).unwrap_or_default()
}

/// A connection with an open transaction that holds the oldest 5 000 decisions and notices, and its backend pid.
async fn hold_the_oldest_5000_of_each_kind(s: &Setup) -> (AsyncPgConnection, String) {
    let mut holder = s.db.connection().await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM {LOG} WHERE cluster_id = '{c}' ORDER BY logged_at, id LIMIT 5000 FOR UPDATE; \
             SELECT id FROM {OUTBOX} WHERE cluster_id = '{c}' ORDER BY sent_at, id LIMIT 5000 FOR UPDATE",
            c = s.cluster
        ))
        .await
        .unwrap();
    let pid = text_on(&mut holder, "SELECT pg_backend_pid()::text AS text").await;
    (holder, pid)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evaluator_that_dies_holding_a_batch_leaves_it_to_the_next_prune() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 12_000, 12_000).await;
    let (_holder, pid) = hold_the_oldest_5000_of_each_kind(&s).await;
    let store = policy_store(&s.db, 2);
    assert_eq!(
        prune_once(&store, s.cluster, 5_000).await,
        (5_000, 5_000, true)
    );
    let kill = format!("SELECT pg_terminate_backend({pid})::text AS text");
    assert_eq!(text_of(&s.db, &kill).await, "true");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = prune_once(&store, s.cluster, 5_000).await;
    assert_eq!(
        (second.0, second.1),
        (5_000, 5_000),
        "the rows the dead holder had taken are taken by the next prune"
    );
    assert_eq!(left(&s, s.cluster).await, (2_000, 2_000));
}

/// CHARACTERISATION of a residual (QA F-21, low), not a requirement: a pass judges "no more" by the rows it could TAKE.
/// Rows a peer holds are skipped; if that peer then dies (rolls back) instead of deleting them, the pass has ended as
/// finished, the next full tick is a day away, and the expired rows wait for it. Bounded by one day, and only on a
/// peer that died holding a batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rows_held_by_a_peer_that_then_rolls_back_wait_for_the_next_full_tick_a_day_away() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 8_000, 0).await;
    let mut holder = s.db.connection().await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM {LOG} WHERE cluster_id = '{}' ORDER BY logged_at, id LIMIT 3000 FOR UPDATE",
            s.cluster
        ))
        .await
        .unwrap();
    s.clock.advance_seconds(DAY + 1);
    let summary = s.eval.tick_due(10).await.unwrap();
    holder.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(
        (summary.retention_failed, summary.retention_unfinished),
        (0, 0)
    );
    assert_eq!(
        left(&s, s.cluster).await,
        (3_000, 0),
        "the rows the dead peer held are still there"
    );
    assert_eq!(
        next_tick_in(&s).await,
        DAY,
        "and are left to the next full tick, a day away"
    );
}

const SLOW: &str = "CREATE FUNCTION qa_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    PERFORM pg_sleep(0.01); RETURN OLD; END $$; \
    CREATE TRIGGER qa_slow BEFORE DELETE ON notification_policy_log FOR EACH ROW EXECUTE FUNCTION qa_slow();";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pruner_killed_in_the_middle_of_its_delete_removes_nothing_and_releases_its_rows() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 3_000, 3_000).await;
    let mut conn = s.db.connection().await;
    conn.batch_execute(SLOW).await.unwrap();
    let store = policy_store(&s.db, 2);
    let cluster = s.cluster;
    let pruning = tokio::spawn({
        let store = store.clone();
        async move { store.prune(cluster, i64::MAX, i64::MAX, 3_000).await }
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(kill_the_deleting_backends(&s).await, "1");
    let answered = pruning.await.unwrap();
    assert!(answered.is_err(), "{answered:?}");
    assert_eq!(left(&s, cluster).await, (3_000, 3_000), "nothing removed");
    let drop = "DROP TRIGGER qa_slow ON notification_policy_log";
    conn.batch_execute(drop).await.unwrap();
    let again = prune_once(&store, cluster, 3_000).await;
    assert_eq!((again.0, again.1), (3_000, 3_000));
}

/// Ends every backend of the test's database that is running a delete on the log; how many were ended.
async fn kill_the_deleting_backends(s: &Setup) -> String {
    let kill = "SELECT count(pg_terminate_backend(pid))::text AS text FROM pg_stat_activity \
                WHERE datname = current_database() AND query LIKE 'DELETE FROM%notification_policy_log%'";
    text_of(&s.db, kill).await
}

/// Pruners against the application's cluster delete (the foreign keys cascade into the same tables): no deadlock,
/// no lock timeout, no error at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pruners_against_a_cluster_delete_never_deadlock() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let store = policy_store(&s.db, 12);
    let mut errors = Vec::new();
    for round in 0..12u64 {
        let cluster = s.fixture.cluster().await;
        seed(&s, cluster, 6_000, 6_000).await;
        let tasks: Vec<_> = (0..4)
            .map(|_| tokio::spawn(drain(store.clone(), cluster, 500)))
            .collect();
        tokio::time::sleep(Duration::from_millis(round * 15)).await;
        s.fixture.remove_cluster(cluster).await;
        for task in tasks {
            errors.extend(task.await.unwrap().errors);
        }
    }
    eprintln!(
        "PRUNERS AGAINST A CLUSTER DELETE: {} errors: {errors:?}",
        errors.len()
    );
    assert!(errors.is_empty(), "{errors:?}");
}

const POISON: &str = "CREATE FUNCTION qa_poison() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    IF OLD.word = 'poison' THEN RAISE EXCEPTION 'qa poison'; END IF; RETURN OLD; END $$; \
    CREATE TRIGGER qa_poison BEFORE DELETE ON notification_policy_log FOR EACH ROW EXECUTE FUNCTION qa_poison();";

async fn poisoned(s: &Setup) -> AsyncPgConnection {
    let mut conn = s.db.connection().await;
    seed(s, s.cluster, 100, 0).await;
    conn.batch_execute(&format!(
        "INSERT INTO {LOG} (cluster_id, logged_at, word, alert, decision) \
         VALUES ('{}', {}, 'poison', 'x', '{{}}'::jsonb); {POISON}",
        s.cluster,
        OLD + 10
    ))
    .await
    .unwrap();
    conn
}

async fn streak_column(s: &Setup) -> i64 {
    let sql = format!(
        "SELECT retention_failures::text AS text FROM notification_policy_clusters WHERE cluster_id = '{}'",
        s.cluster
    );
    text_of(&s.db, &sql).await.parse().expect("a number")
}

async fn next_tick_in(s: &Setup) -> i64 {
    let now = vezha_domain::datetime::unix_secs(vezha_application::Clock::now(&*s.clock));
    let sql = format!(
        "SELECT (full_tick_at - {now})::text AS text FROM notification_policy_clusters WHERE cluster_id = '{}'",
        s.cluster
    );
    text_of(&s.db, &sql).await.parse().expect("a number")
}

fn streaks(summary: &TickSummary) -> Vec<u32> {
    summary.retention_errors.iter().map(|f| f.streak).collect()
}

fn a_second_evaluator(s: &Setup) -> PolicyEvaluator {
    PolicyEvaluator::new(policy_store(&s.db, 4), s.clock.clone(), real_backoff(7))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_streak_survives_a_restart_and_a_replica_and_a_clean_pass_resets_it() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let mut conn = poisoned(&s).await;
    s.clock.advance_seconds(DAY + 1);
    assert_eq!(streaks(&s.eval.tick_due(10).await.unwrap()), [1]);
    assert_eq!(next_tick_in(&s).await, 300);
    s.clock.advance_seconds(300);
    assert_eq!(streaks(&s.eval.tick_due(10).await.unwrap()), [2]);
    assert_eq!(next_tick_in(&s).await, 600);
    let restarted = a_second_evaluator(&s);
    s.clock.advance_seconds(600);
    assert_eq!(
        streaks(&restarted.tick_due(10).await.unwrap()),
        [3],
        "read back from the table"
    );
    assert_eq!(
        (streak_column(&s).await, next_tick_in(&s).await),
        (3, 1_200)
    );
    conn.batch_execute("DROP TRIGGER qa_poison ON notification_policy_log")
        .await
        .unwrap();
    s.clock.advance_seconds(1_200);
    let clean = restarted.tick_due(10).await.unwrap();
    assert_eq!((clean.retention_failed, clean.retention_unfinished), (0, 0));
    assert_eq!((streak_column(&s).await, next_tick_in(&s).await), (0, DAY));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_streak_at_the_largest_integer_saturates_in_the_column_and_costs_a_day() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let _conn = poisoned(&s).await;
    let sql = format!(
        "UPDATE notification_policy_clusters SET retention_failures = 2147483647 WHERE cluster_id = '{}'",
        s.cluster
    );
    s.db.connection().await.batch_execute(&sql).await.unwrap();
    s.clock.advance_seconds(DAY + 1);
    let summary = s.eval.tick_due(10).await.unwrap();
    assert_eq!(
        (summary.retention_failed, summary.failed),
        (1, 0),
        "the commit did not fail"
    );
    assert_eq!(streaks(&summary), [2_147_483_648]);
    assert_eq!(
        (streak_column(&s).await, next_tick_in(&s).await),
        (2_147_483_647, DAY)
    );
    s.clock.advance_seconds(DAY);
    let again = s.eval.tick_due(10).await.unwrap();
    assert_eq!((again.retention_failed, again.failed), (1, 0));
    assert_eq!(
        (streak_column(&s).await, next_tick_in(&s).await),
        (2_147_483_647, DAY)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_cluster_takes_its_streak_with_it() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let mut conn = poisoned(&s).await;
    s.clock.advance_seconds(DAY + 1);
    s.eval.tick_due(10).await.unwrap();
    assert_eq!(streak_column(&s).await, 1);
    conn.batch_execute("DROP TRIGGER qa_poison ON notification_policy_log")
        .await
        .unwrap();
    s.fixture.remove_cluster(s.cluster).await;
    let sql = format!(
        "SELECT count(*)::text AS text FROM notification_policy_clusters WHERE cluster_id = '{}'",
        s.cluster
    );
    assert_eq!(text_of(&s.db, &sql).await, "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_replicas_failing_the_same_pass_leave_a_streak_and_a_delay_that_agree() {
    let _ = NEEDS_DATABASE;
    for round in 0..6 {
        let s = Setup::with_route(4, route()).await;
        let _conn = poisoned(&s).await;
        let other = a_second_evaluator(&s);
        s.clock.advance_seconds(DAY + 1);
        let (a, b) = tokio::join!(s.eval.tick_due(10), other.tick_due(10));
        let (a, b) = (a.unwrap(), b.unwrap());
        let column = streak_column(&s).await;
        let delay = next_tick_in(&s).await;
        eprintln!(
            "REPLICAS round {round}: {:?} {:?} column {column} delay {delay}",
            streaks(&a),
            streaks(&b)
        );
        assert!((1..=2).contains(&column), "round {round}: streak {column}");
        let want = retention_retry_secs(u32::try_from(column).unwrap());
        assert_eq!(delay, want, "round {round}: the delay is the streak's");
    }
}

fn the_block() -> String {
    let sql = common::favorites_db::baseline_schema_sql();
    let start = sql
        .find("-- VEZHA-208 S9b: the NOTIFICATION POLICY STORE")
        .expect("block");
    let marker = "ON notification_policy_log (cluster_id, logged_at, id);\n";
    let end = sql.rfind(marker).expect("end") + marker.len();
    sql[start..end].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_column_is_added_to_a_populated_table_without_a_rewrite_and_a_rerun_locks_nothing_exclusive()
 {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let mut conn = s.db.connection().await;
    a_populated_table_without_the_column(&mut conn).await;
    let node = "SELECT relfilenode::text AS text FROM pg_class WHERE relname = 'notification_policy_clusters'";
    let before = text_on(&mut conn, node).await;
    let started = std::time::Instant::now();
    conn.batch_execute(&the_block()).await.unwrap();
    let took = started.elapsed();
    let after = text_on(&mut conn, node).await;
    eprintln!("COLUMN ADDED to 300 001 rows in {took:?}; relfilenode {before} -> {after}");
    assert_eq!(before, after, "the table was rewritten");
    let zero = "SELECT count(*)::text AS text FROM notification_policy_clusters WHERE retention_failures = 0";
    assert_eq!(text_on(&mut conn, zero).await, "300001");
    an_s9b2_binary_names_no_such_column(&mut conn, s.cluster).await;
    let held = exclusive_locks_of_a_rerun(&mut conn).await;
    assert_eq!(held, "", "a re-run holds an exclusive-class lock: {held}");
}

/// 300 000 more rows (foreign keys off for the session) in `notification_policy_clusters`, and the column dropped.
async fn a_populated_table_without_the_column(conn: &mut AsyncPgConnection) {
    conn.batch_execute(
        "SET session_replication_role = replica; \
         INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version) \
         SELECT gen_random_uuid(), 100 + g, 3 FROM generate_series(1, 300000) g; \
         ALTER TABLE notification_policy_clusters DROP COLUMN retention_failures; \
         ANALYZE notification_policy_clusters",
    )
    .await
    .unwrap();
}

/// The insert and the update an S9b-2 binary makes name no `retention_failures`: the streak stays at its default.
async fn an_s9b2_binary_names_no_such_column(conn: &mut AsyncPgConnection, cluster: Uuid) {
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_clusters (cluster_id, full_tick_at, state_version) \
         VALUES ('{}', 5, 0); \
         UPDATE notification_policy_clusters SET full_tick_at = 9, state_version = state_version + 1 \
         WHERE cluster_id = '{cluster}'",
        Uuid::new_v4()
    ))
    .await
    .unwrap();
    let streaks = "SELECT string_agg(DISTINCT retention_failures::text, ',') AS text \
                   FROM notification_policy_clusters";
    assert_eq!(text_on(conn, streaks).await, "0");
}

/// The exclusive-class locks (`%Exclusive%`) one more run of the block holds on the tables of the policy store.
async fn exclusive_locks_of_a_rerun(conn: &mut AsyncPgConnection) -> String {
    conn.batch_execute("BEGIN").await.unwrap();
    conn.batch_execute(&the_block()).await.unwrap();
    let modes = "SELECT coalesce(string_agg(DISTINCT mode, ',' ORDER BY mode), '') AS text FROM pg_locks \
                 WHERE pid = pg_backend_pid() AND granted AND locktype = 'relation' \
                 AND relation::regclass::text LIKE 'notification_policy_%' AND mode LIKE '%Exclusive%'";
    let held = text_on(conn, modes).await;
    conn.batch_execute("ROLLBACK").await.unwrap();
    held
}
