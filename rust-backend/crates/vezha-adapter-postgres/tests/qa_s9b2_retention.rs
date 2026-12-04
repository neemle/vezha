//! VEZHA-208 S9b-2 QA: the retention pass (F-2) attacked on the real tables: a batch that fails in the middle of a
//! pass, a batch that outruns the statement timeout, two evaluators ticking one cluster at once, several clusters in
//! one pass and the backlog sizes around the batch and the budget. Database tier; every database is the test's own and
//! no assertion reads a counter that another test or the server moves.
mod common;

use common::NEEDS_DATABASE;
use common::policy_db::{policy_store, text_of};
use common::qa_s9b::{Setup, chan, count, id};
use diesel_async::{AsyncPgConnection, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::testing::{POLICY_T0, PolicyFixture};
use vezha_application::{
    Backoff, NotificationPolicyRepo, PolicyEvaluator, Pruned, SaveOutcome, TickSummary,
};
use vezha_domain::notification_policy::{PolicySet, Route};

const DAY: i64 = 86_400;
const OLD: i64 = POLICY_T0 - 40 * DAY;

fn route() -> Route {
    Route::new(id(1000), vec![chan(1)])
}

/// `rows` decisions logged and `rows` notices sent at `at` for `cluster`; the outbox rows take versions after `base`.
async fn seed(s: &Setup, cluster: Uuid, rows: i64, at: (i64, i64)) {
    let mut conn = s.db.connection().await;
    let (log, outbox) = (
        "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision)",
        "INSERT INTO notification_policy_outbox \
         (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at)",
    );
    conn.batch_execute(&format!(
        "{log} SELECT '{cluster}', {}, 'opened', 'x', '{{}}'::jsonb FROM generate_series(1, {rows}) g; \
         {outbox} SELECT '{cluster}', 1000 + g, 0, 'i' || g, '{{}}'::jsonb, {}, {} \
         FROM generate_series(1, {rows}) g;",
        at.0, at.1, at.1
    ))
    .await
    .unwrap();
}

async fn expired_left(s: &Setup, cluster: Uuid) -> (i64, i64) {
    let bound = s.clock_secs() - 30 * DAY;
    let sent = s.clock_secs() - 7 * DAY;
    let log = format!(
        "SELECT count(*) FROM notification_policy_log WHERE cluster_id = '{cluster}' AND logged_at < {bound}"
    );
    let outbox = format!(
        "SELECT count(*) FROM notification_policy_outbox \
         WHERE cluster_id = '{cluster}' AND sent_at IS NOT NULL AND sent_at < {sent}"
    );
    (count(&s.db, &log).await, count(&s.db, &outbox).await)
}

async fn next_full_tick_in(s: &Setup, cluster: Uuid) -> i64 {
    let sql = format!(
        "SELECT (full_tick_at - {})::text AS text FROM notification_policy_clusters WHERE cluster_id = '{cluster}'",
        s.clock_secs()
    );
    text_of(&s.db, &sql).await.parse().expect("a number")
}

trait ClockSecs {
    fn clock_secs(&self) -> i64;
}

impl ClockSecs for Setup {
    fn clock_secs(&self) -> i64 {
        vezha_domain::datetime::unix_secs(vezha_application::Clock::now(&*self.clock))
    }
}

const POISON: &str = "CREATE FUNCTION qa_poison() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    IF OLD.word = 'poison' THEN RAISE EXCEPTION 'qa poison'; END IF; RETURN OLD; END $$; \
    CREATE TRIGGER qa_poison BEFORE DELETE ON notification_policy_log FOR EACH ROW EXECUTE FUNCTION qa_poison();";

const SLOW: &str = "CREATE FUNCTION qa_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    PERFORM pg_sleep(0.01); RETURN OLD; END $$; \
    CREATE TRIGGER qa_slow BEFORE DELETE ON notification_policy_log FOR EACH ROW EXECUTE FUNCTION qa_slow();";

fn flags(summary: &TickSummary) -> (usize, usize) {
    (summary.retention_failed, summary.retention_unfinished)
}

async fn plant_poison(s: &Setup, conn: &mut AsyncPgConnection) {
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision) \
         VALUES ('{}', {}, 'poison', 'x', '{{}}'::jsonb); {POISON}",
        s.cluster,
        OLD + 10
    ))
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_batch_that_fails_in_the_middle_of_a_pass_is_shown_keeps_the_rest_and_the_next_pass_finishes()
 {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 12_000, (OLD, OLD)).await;
    let mut conn = s.db.connection().await;
    plant_poison(&s, &mut conn).await;
    s.clock.advance_seconds(DAY + 1);
    let summary = s.eval.tick_due(10).await.unwrap();
    assert_eq!(flags(&summary), (1, 1));
    let removed = Pruned {
        decisions: 10_000,
        outbox: 10_000,
    };
    assert_eq!(
        summary.pruned, removed,
        "two batches went, the third failed"
    );
    assert_eq!(expired_left(&s, s.cluster).await, (2_001, 2_000));
    assert_eq!(next_full_tick_in(&s, s.cluster).await, 300, "five minutes");
    assert_eq!(
        streaks(&summary),
        [(1, true)],
        "S9b-3: the first failure of a streak, with its text"
    );
    assert!(!summary.retention_errors[0].error.is_empty());
    the_poison_is_still_there_and_the_second_failure_waits_twice_as_long(&s).await;
    the_poison_goes_and_the_next_pass_removes_the_rest(&s, conn).await;
}

/// (streak, starts a streak) of every failure a pass reports.
fn streaks(summary: &TickSummary) -> Vec<(u32, bool)> {
    let failures = summary.retention_errors.iter();
    failures
        .map(|failure| (failure.streak, failure.starts_a_streak()))
        .collect()
}

/// S9b-3 (S9b-2 QA F-17): a retention that keeps failing is asked again after 5 minutes, then 10, and so on.
async fn the_poison_is_still_there_and_the_second_failure_waits_twice_as_long(s: &Setup) {
    s.clock.advance_seconds(300);
    let second = s.eval.tick_due(10).await.unwrap();
    assert_eq!(flags(&second), (1, 1));
    assert_eq!(
        streaks(&second),
        [(2, false)],
        "the second of the streak is no new line"
    );
    assert_eq!(next_full_tick_in(s, s.cluster).await, 600, "ten minutes");
    assert_eq!(expired_left(s, s.cluster).await, (2_001, 2_000));
}

async fn the_poison_goes_and_the_next_pass_removes_the_rest(
    s: &Setup,
    mut conn: AsyncPgConnection,
) {
    s.clock.advance_seconds(599);
    let early = s.eval.tick_due(10).await.unwrap();
    assert_eq!(early.ticked, 0, "not before ten minutes");
    let drop = "DROP TRIGGER qa_poison ON notification_policy_log";
    conn.batch_execute(drop).await.unwrap();
    s.clock.advance_seconds(1);
    let summary = s.eval.tick_due(10).await.unwrap();
    assert_eq!(flags(&summary), (0, 0));
    assert_eq!(expired_left(s, s.cluster).await, (0, 0));
    assert_eq!(
        next_full_tick_in(s, s.cluster).await,
        DAY,
        "a day to the next"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_batch_slower_than_the_statement_timeout_is_an_error_of_the_pass_and_not_a_hang() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed(&s, s.cluster, 5_000, (OLD, OLD)).await;
    let mut conn = s.db.connection().await;
    conn.batch_execute(SLOW).await.unwrap();
    s.clock.advance_seconds(DAY + 1);
    let summary = s.eval.tick_due(10).await.unwrap();
    assert_eq!(
        flags(&summary),
        (1, 1),
        "the statement timeout ended the batch (the rows alone would have taken 50 s and succeeded)"
    );
    assert_eq!(summary.pruned, Pruned::default());
    let left = expired_left(&s, s.cluster).await;
    assert_eq!(left, (5_000, 5_000), "a timed-out batch removes nothing");
    assert_eq!(next_full_tick_in(&s, s.cluster).await, 300);
    the_pool_is_healthy_after_the_timeout(&s, conn).await;
}

async fn the_pool_is_healthy_after_the_timeout(s: &Setup, mut conn: AsyncPgConnection) {
    conn.batch_execute("DROP TRIGGER qa_slow ON notification_policy_log")
        .await
        .unwrap();
    s.clock.advance_seconds(300);
    let again = s.eval.tick_due(10).await.unwrap();
    assert_eq!(again.retention_failed, 0, "the pool is healthy after it");
    assert_eq!(expired_left(s, s.cluster).await, (0, 0));
}

/// A cluster with a stored (empty) policy whose full tick is due now, and `rows` expired rows of each kind.
async fn due_cluster_with(s: &Setup, eval: &PolicyEvaluator, rows: i64) -> Uuid {
    let cluster = s.fixture.cluster().await;
    let saved = eval
        .save_policy(cluster, &PolicySet::routed(Vec::new()), 0)
        .await
        .unwrap();
    assert!(matches!(saved, SaveOutcome::Saved { .. }));
    seed(s, cluster, rows, (OLD, OLD)).await;
    cluster
}

/// Due clusters with 12 000, 60 000 and 3 000 expired rows of each kind, and seven fresh decisions in each.
async fn three_clusters(s: &Setup) -> Vec<Uuid> {
    let mut clusters = Vec::new();
    for rows in [12_000, 60_000, 3_000] {
        clusters.push(due_cluster_with(s, &s.eval, rows).await);
    }
    let ids: Vec<String> = clusters.iter().map(|c| format!("'{c}'")).collect();
    let mut conn = s.db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision) \
         SELECT c, {POLICY_T0}, 'opened', 'x', '{{}}'::jsonb \
         FROM unnest(ARRAY[{}]::uuid[]) c, generate_series(1, 7)",
        ids.join(",")
    ))
    .await
    .unwrap();
    clusters
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clusters_of_one_pass_have_a_budget_each_and_do_not_touch_each_other() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let clusters = three_clusters(&s).await;
    let summary = s.eval.tick_due(10).await.unwrap();
    let removed = 12_000 + 50_000 + 3_000;
    let all = Pruned {
        decisions: removed,
        outbox: removed,
    };
    assert_eq!(summary.pruned, all);
    assert_eq!(summary.retention_unfinished, 1, "only the big one ran out");
    let mut left = Vec::new();
    for cluster in &clusters {
        left.push(expired_left(&s, *cluster).await);
    }
    assert_eq!(left, [(0, 0), (10_000, 10_000), (0, 0)]);
    the_fresh_rows_are_untouched_and_the_big_cluster_finishes(&s, clusters[1]).await;
}

async fn the_fresh_rows_are_untouched_and_the_big_cluster_finishes(s: &Setup, big: Uuid) {
    let kept =
        format!("SELECT count(*) FROM notification_policy_log WHERE logged_at = {POLICY_T0}");
    assert_eq!(
        count(&s.db, &kept).await,
        21,
        "the fresh rows of every cluster"
    );
    s.clock.advance_seconds(300);
    let second = s.eval.tick_due(10).await.unwrap();
    assert_eq!((second.ticked, second.retention_unfinished), (1, 0));
    assert_eq!(expired_left(s, big).await, (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_backlog_sizes_around_the_batch_and_the_budget_leave_what_the_numbers_say() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    let sizes = [1, 4_999, 5_000, 5_001, 49_999, 50_000, 50_001];
    for rows in sizes {
        let cluster = due_cluster_with(&s, &s.eval, rows).await;
        let evaluated = s.eval.tick(cluster).await.unwrap();
        let retention = evaluated
            .retention
            .expect("a full tick reports its retention");
        let want_left = (rows - 50_000).max(0);
        assert_eq!(
            retention.pruned.decisions as i64,
            rows.min(50_000),
            "{rows}"
        );
        assert_eq!(
            expired_left(&s, cluster).await,
            (want_left, want_left),
            "{rows}"
        );
        assert_eq!(
            retention.unfinished,
            rows >= 50_000,
            "{rows}: a budget used up exactly is unfinished too"
        );
        let soon = if rows >= 50_000 { 300 } else { DAY };
        assert_eq!(next_full_tick_in(&s, cluster).await, soon, "{rows}");
    }
}

/// Two evaluators over stores of their own tick `cluster` at the same moment: the retention the cluster has left.
async fn two_tick_at_once(s: &Setup, cluster: Uuid) -> (i64, i64, i64) {
    let second = PolicyEvaluator::new(policy_store(&s.db, 4), s.clock.clone(), Backoff::none());
    let (a, b) = tokio::join!(s.eval.tick(cluster), second.tick(cluster));
    a.expect("first tick");
    b.expect("second tick");
    let left = expired_left(s, cluster).await;
    (left.0, left.1, next_full_tick_in(s, cluster).await)
}

/// Ticks `cluster` at the moment its next full tick says, until nothing expired is left; how many ticks it took (at
/// most `cap`).
async fn ticks_until_clean(s: &Setup, cluster: Uuid, cap: usize) -> Option<usize> {
    for tick in 1..=cap {
        let wait = next_full_tick_in(s, cluster).await;
        s.clock.advance_seconds(wait.max(0));
        s.eval.tick(cluster).await.expect("a tick");
        if expired_left(s, cluster).await == (0, 0) {
            return Some(tick);
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_evaluators_ticking_a_backlog_at_once_delete_nothing_fresh_and_the_backlog_still_converges()
 {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    for rows in [60_000, 130_000] {
        for round in 0..4 {
            two_evaluators_on_a_backlog(&s, rows, round).await;
        }
    }
}

/// S9b-3 (S9b-2 QA F-12): two evaluators that tick one cluster at the same moment take DIFFERENT rows (`FOR UPDATE SKIP
/// LOCKED`), so together they remove what both budgets hold (`min(rows, 100 000)` of each kind), and a pass that left
/// rows is never taken for finished: the cluster is due again in 300 s whoever's commit won.
async fn two_evaluators_on_a_backlog(s: &Setup, rows: i64, round: usize) {
    let cluster = due_cluster_with(s, &s.eval, rows).await;
    let (log_left, sent_left, next) = two_tick_at_once(s, cluster).await;
    let want_left = (rows - 2 * 50_000).max(0);
    let said = format!(
        "{rows} rows, round {round}: left ({log_left}, {sent_left}), next full tick in {next} s"
    );
    assert_eq!((log_left, sent_left), (want_left, want_left), "{said}");
    if want_left > 0 {
        assert_eq!(next, 300, "{said}: the mark of an unfinished pass was lost");
    } else {
        assert!(next == 300 || next == DAY, "{said}");
    }
    let took = ticks_until_clean(s, cluster, 2).await;
    assert!(
        took.is_some(),
        "{said}: still there after two more full ticks"
    );
}

/// S9b-3 (S9b-2 QA F-12): a prune skips the rows another prune holds and takes the NEXT ones, at once. Another
/// connection holds (open transaction, `FOR UPDATE`) the oldest 5 000 decisions and the oldest 5 000 notices; a
/// prune of batches of 5 000 must answer without waiting for them, remove the 5 000 after each and say there may be
/// more. A plain `FOR UPDATE` would wait for the holder (and end in the lock timeout), a select with no lock would
/// take the held rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_prune_skips_the_rows_another_call_holds_and_takes_the_next_ones_without_waiting() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed_spread(&s, s.cluster, 12_000).await;
    let mut holder = hold_the_oldest_5000_of_each_kind(&s).await;
    let store = policy_store(&s.db, 2);
    let asked = store.prune(s.cluster, i64::MAX, i64::MAX, 5_000);
    let batch = tokio::time::timeout(std::time::Duration::from_secs(60), asked)
        .await
        .expect("the prune waited for the rows another call holds")
        .unwrap();
    let removed = (batch.removed.decisions, batch.removed.outbox, batch.more);
    assert_eq!(removed, (5_000, 5_000, true), "the next 5 000 of each kind");
    the_held_rows_stayed(&s).await;
    holder.batch_execute("COMMIT").await.unwrap();
    let after = store
        .prune(s.cluster, i64::MAX, i64::MAX, 5_000)
        .await
        .unwrap();
    let again = (after.removed.decisions, after.removed.outbox, after.more);
    assert_eq!(again, (5_000, 5_000, true), "the rows that were held");
}

/// A connection with an open transaction that holds the oldest 5 000 decisions and the oldest 5 000 sent notices.
async fn hold_the_oldest_5000_of_each_kind(s: &Setup) -> AsyncPgConnection {
    let mut holder = s.db.connection().await;
    let (log, outbox) = ("notification_policy_log", "notification_policy_outbox");
    let c = s.cluster;
    holder
        .batch_execute(&format!(
            "BEGIN; \
             SELECT id FROM {log} WHERE cluster_id = '{c}' ORDER BY logged_at, id LIMIT 5000 FOR UPDATE; \
             SELECT id FROM {outbox} WHERE cluster_id = '{c}' ORDER BY sent_at, id LIMIT 5000 FOR UPDATE"
        ))
        .await
        .unwrap();
    holder
}

async fn the_held_rows_stayed(s: &Setup) {
    let log = "SELECT min(logged_at) FROM notification_policy_log";
    let sent = "SELECT min(sent_at) FROM notification_policy_outbox";
    assert_eq!(count(&s.db, log).await, OLD + 1, "the held rows stayed");
    assert_eq!(count(&s.db, sent).await, OLD + 1, "the held notices stayed");
    let left = "SELECT count(*) FROM notification_policy_log";
    assert_eq!(count(&s.db, left).await, 7_000);
    let kept = "SELECT count(*) FROM notification_policy_outbox";
    assert_eq!(count(&s.db, kept).await, 7_000);
}

/// `rows` decisions and `rows` sent notices for `cluster`, every one with a time of its own (`OLD + 1 ..= OLD + rows`).
async fn seed_spread(s: &Setup, cluster: Uuid, rows: i64) {
    let mut conn = s.db.connection().await;
    conn.batch_execute(&format!(
        "INSERT INTO notification_policy_log (cluster_id, logged_at, word, alert, decision) \
         SELECT '{cluster}', {OLD} + g, 'opened', 'x', '{{}}'::jsonb FROM generate_series(1, {rows}) g; \
         INSERT INTO notification_policy_outbox \
         (cluster_id, state_version, ordinal, identity, notice, created_at, sent_at) \
         SELECT '{cluster}', 1000 + g, 0, 'i' || g, '{{}}'::jsonb, {OLD} + g, {OLD} + g \
         FROM generate_series(1, {rows}) g;"
    ))
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pass_that_runs_out_of_budget_has_removed_the_oldest_rows_and_keeps_the_newest() {
    let _ = NEEDS_DATABASE;
    let s = Setup::with_route(4, route()).await;
    seed_spread(&s, s.cluster, 60_000).await;
    s.clock.advance_seconds(DAY + 1);
    s.eval.tick(s.cluster).await.unwrap();
    let oldest_log = "SELECT min(logged_at) FROM notification_policy_log";
    let oldest_sent = "SELECT min(sent_at) FROM notification_policy_outbox";
    assert_eq!(
        count(&s.db, oldest_log).await,
        OLD + 50_001,
        "the log keeps the newest 10 000"
    );
    assert_eq!(
        count(&s.db, oldest_sent).await,
        OLD + 50_001,
        "the outbox keeps the newest 10 000"
    );
}
