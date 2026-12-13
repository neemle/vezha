//! The S9b-2 QA findings S9b-3 fixes in the evaluator, over the in-memory store and scripted prune answers, with a
//! manual clock and no sleep: F-12 (a prune batch is judged by the rows it SELECTED, not by the rows it removed), F-17
//! (a retention that keeps failing backs off to a day, and is one line of the log per streak), F-16 (the failure
//! reaches the caller of `tick_due` as bounded text) and F-13 (a NUL in the text of a policy is a validation error).

use std::sync::atomic::Ordering;

use uuid::Uuid;
use vezha_domain::notification_policy::{PolicyIssue, PolicySet, Scope, Silence};

use crate::policy_eval::{
    MAX_ERROR_TEXT_CHARS, MAX_REPORTED_FAILURES, PRUNE_BATCH, PRUNE_MAX_ROUNDS, PolicyError,
};
use crate::policy_repo::{
    NotificationPolicyRepo, PruneBatch, Pruned, RETENTION_RETRY_MAX_SECS, RETENTION_RETRY_SECS,
    retention_retry_secs,
};
use crate::policy_s9b2_tests::{LONG_AGO, World, expire, id, rows_left, to_channel, world};
use crate::repo::RepoError;
use crate::testing::{PolicyFixture, block_on};

fn batch(decisions: u64, outbox: u64, more: bool) -> Result<PruneBatch, RepoError> {
    Ok(PruneBatch {
        removed: Pruned { decisions, outbox },
        more,
    })
}

fn script(w: &World, answers: Vec<Result<PruneBatch, RepoError>>) {
    let mut queue = w.spy.prune_script.lock().unwrap();
    queue.extend(answers);
}

fn scripted_left(w: &World) -> usize {
    w.spy.prune_script.lock().unwrap().len()
}

fn prunes(w: &World) -> usize {
    w.spy.prunes.load(Ordering::SeqCst)
}

fn is_due(w: &World, at: i64) -> bool {
    block_on(w.store.due_clusters(at, 100))
        .unwrap()
        .contains(&w.cluster)
}

/// The full tick of the world's cluster, due now (a saved policy asks for it).
fn due_tick(w: &World) -> crate::policy_eval::Evaluated {
    w.save(&to_channel(), 0);
    block_on(w.eval.tick(w.cluster)).unwrap()
}

#[test]
fn the_retry_delay_is_five_minutes_then_doubles_with_every_failure_up_to_a_day() {
    let want = [
        300, 300, 600, 1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 76_800, 86_400, 86_400,
    ];
    for (failures, secs) in want.iter().enumerate() {
        let got = retention_retry_secs(failures as u32);
        assert_eq!(got, *secs, "after {failures} failures in a row");
    }
    for huge in [17, 64, 1_000, u32::MAX] {
        assert_eq!(retention_retry_secs(huge), 86_400, "{huge}");
    }
    assert_eq!(RETENTION_RETRY_MAX_SECS, 86_400);
    assert_eq!(RETENTION_RETRY_SECS, retention_retry_secs(0));
    let steps: Vec<i64> = (0..40).map(retention_retry_secs).collect();
    assert!(steps.windows(2).all(|pair| pair[0] <= pair[1]), "{steps:?}");
}

#[test]
fn a_batch_is_judged_by_the_rows_it_selected_and_not_by_the_rows_it_removed() {
    let w = world(0);
    script(
        &w,
        vec![batch(0, 0, true), batch(0, 0, true), batch(0, 0, false)],
    );
    let retention = due_tick(&w).retention.expect("a full tick");
    assert_eq!(
        prunes(&w),
        3,
        "a batch that removed nothing, because another evaluator took its rows, is not the end"
    );
    assert!(!retention.unfinished);
    assert_eq!(retention.error, None);
    assert_eq!(retention.failures, 0);
}

#[test]
fn a_batch_that_removed_a_full_count_but_selected_no_more_is_the_end() {
    let w = world(0);
    let full = PRUNE_BATCH as u64;
    script(&w, vec![batch(full, full, false), batch(1, 1, false)]);
    let retention = due_tick(&w).retention.expect("a full tick");
    assert_eq!(
        prunes(&w),
        1,
        "the count of removed rows is not the criterion"
    );
    assert_eq!(
        retention.pruned,
        Pruned {
            decisions: full,
            outbox: full
        }
    );
    assert!(!retention.unfinished);
    assert_eq!(
        scripted_left(&w),
        1,
        "the second answer was never asked for"
    );
}

#[test]
fn a_pass_whose_every_batch_says_more_uses_its_budget_and_is_asked_again_in_five_minutes() {
    let w = world(0);
    let mut answers: Vec<_> = (0..PRUNE_MAX_ROUNDS).map(|_| batch(1, 0, true)).collect();
    answers.push(batch(0, 0, false));
    script(&w, answers);
    let retention = due_tick(&w).retention.expect("a full tick");
    assert_eq!(prunes(&w), PRUNE_MAX_ROUNDS);
    assert_eq!(scripted_left(&w), 1, "no batch beyond the budget");
    assert!(retention.unfinished);
    assert_eq!(retention.failures, 0, "a budget that ran out is no failure");
    assert_eq!(retention.pruned.decisions, PRUNE_MAX_ROUNDS as u64);
    let soon = w.clock_now() + RETENTION_RETRY_SECS;
    assert!(!is_due(&w, soon - 1));
    assert!(is_due(&w, soon));
}

#[test]
fn a_batch_that_says_more_on_either_kind_alone_goes_on() {
    for (decisions, outbox) in [(5_000, 0), (0, 5_000), (3, 2)] {
        let w = world(0);
        script(&w, vec![batch(decisions, outbox, true), batch(0, 0, false)]);
        due_tick(&w);
        assert_eq!(prunes(&w), 2, "{decisions} and {outbox}");
    }
}

fn fail_every_prune(w: &World) {
    w.spy.fail_prune.store(true, Ordering::SeqCst);
}

#[test]
fn a_retention_that_keeps_failing_backs_off_to_a_day_and_is_one_log_line_per_streak() {
    let w = world(0);
    expire(&w, 100, LONG_AGO);
    fail_every_prune(&w);
    let waits = [
        300, 600, 1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 76_800, 86_400, 86_400,
    ];
    for (n, wait) in waits.iter().enumerate() {
        the_nth_failure_of_a_streak_waits(&w, n as u32 + 1, *wait);
        w.clock.advance_seconds(*wait);
    }
    assert_eq!(
        rows_left(&w),
        (100, 100),
        "nothing was removed while it failed"
    );
    the_streak_ends_with_a_pass_that_works_and_the_next_failure_starts_another(&w);
}

/// One pass of the world while every prune fails: it is the `nth` failure of the streak, listed once, and the cluster
/// is due again after exactly `wait` seconds.
fn the_nth_failure_of_a_streak_waits(w: &World, nth: u32, wait: i64) {
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!((summary.ticked, summary.failed), (1, 0), "failure {nth}");
    assert_eq!(summary.retention_failed, 1);
    let [failure] = summary.retention_errors.as_slice() else {
        panic!("one failure is listed: {:?}", summary.retention_errors);
    };
    assert_eq!(failure.streak, nth);
    assert_eq!(failure.cluster, w.cluster);
    assert_eq!(
        failure.starts_a_streak(),
        nth == 1,
        "only the first is a new line"
    );
    let due_at = w.clock_now() + wait;
    assert!(!is_due(w, due_at - 1), "failure {nth}: not before {wait} s");
    assert!(is_due(w, due_at), "failure {nth}: due after {wait} s");
}

fn the_streak_ends_with_a_pass_that_works_and_the_next_failure_starts_another(w: &World) {
    w.spy.fail_prune.store(false, Ordering::SeqCst);
    let healed = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(
        (healed.retention_failed, healed.retention_unfinished),
        (0, 0)
    );
    assert!(healed.retention_errors.is_empty());
    assert_eq!(rows_left(w), (0, 0));
    let day = w.clock_now() + 86_400;
    assert!(
        !is_due(w, day - 1) && is_due(w, day),
        "a clean pass is a day away"
    );
    expire(w, 10, LONG_AGO);
    w.clock.advance_seconds(86_400);
    fail_every_prune(w);
    let again = block_on(w.eval.tick_due(10)).unwrap();
    let [failure] = again.retention_errors.as_slice() else {
        panic!("one failure: {:?}", again.retention_errors);
    };
    assert_eq!(failure.streak, 1, "a new streak");
    assert!(failure.starts_a_streak());
    assert!(is_due(w, w.clock_now() + RETENTION_RETRY_SECS));
    assert!(!is_due(w, w.clock_now() + RETENTION_RETRY_SECS - 1));
}

#[test]
fn a_pass_that_only_ran_out_of_budget_ends_a_streak_of_failures() {
    let w = world(0);
    expire(&w, 100, LONG_AGO);
    fail_every_prune(&w);
    let first = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(first.retention_errors.len(), 1);
    w.spy.fail_prune.store(false, Ordering::SeqCst);
    script(
        &w,
        (0..PRUNE_MAX_ROUNDS).map(|_| batch(1, 0, true)).collect(),
    );
    w.clock.advance_seconds(RETENTION_RETRY_SECS);
    let budget = block_on(w.eval.tick_due(10)).unwrap();
    assert_eq!(
        (budget.retention_failed, budget.retention_unfinished),
        (0, 1)
    );
    fail_every_prune(&w);
    w.clock.advance_seconds(RETENTION_RETRY_SECS);
    let next = block_on(w.eval.tick_due(10)).unwrap();
    let streak = next.retention_errors.first().map(|failure| failure.streak);
    assert_eq!(
        streak,
        Some(1),
        "the pass in between did not fail: a new streak"
    );
}

#[test]
fn the_first_failure_of_a_standalone_prune_is_the_first_of_a_streak() {
    let w = world(0);
    fail_every_prune(&w);
    let retention = block_on(w.eval.prune(w.cluster));
    assert_eq!(retention.failures, 1);
    assert_eq!(retention.error, Some(RepoError::Timeout));
    assert!(retention.unfinished);
}

#[test]
fn the_text_of_a_failure_is_bounded_and_holds_no_control_character() {
    let long = RepoError::Internal("line one\n\tline two\r\u{0}\u{7f} ".repeat(60));
    let wide = RepoError::Internal("\u{e9}\u{4e2d}\u{1F4A5}".repeat(200));
    let cases = [(long, true), (wide, false), (RepoError::Timeout, false)];
    for (error, text_has_controls) in cases {
        let w = world(0);
        expire(&w, 1, LONG_AGO);
        script(&w, vec![Err(error.clone())]);
        let summary = block_on(w.eval.tick_due(10)).unwrap();
        let text = summary.retention_errors[0].error.clone();
        let chars = text.chars().count();
        assert!(chars <= MAX_ERROR_TEXT_CHARS, "{chars} characters");
        assert!(!text.chars().any(char::is_control), "{text:?}");
        let shown = error.to_string();
        if shown.chars().count() <= MAX_ERROR_TEXT_CHARS && !text_has_controls {
            assert_eq!(text, shown, "a short clean text is shown as it is");
        } else {
            assert_eq!(
                chars, MAX_ERROR_TEXT_CHARS,
                "a long text is cut at the bound"
            );
        }
    }
}

#[test]
fn a_failure_names_the_cluster_and_says_what_the_port_said() {
    let w = world(0);
    expire(&w, 1, LONG_AGO);
    fail_every_prune(&w);
    let summary = block_on(w.eval.tick_due(10)).unwrap();
    let [failure] = summary.retention_errors.as_slice() else {
        panic!("one failure: {:?}", summary.retention_errors);
    };
    assert_eq!(failure.cluster, w.cluster);
    assert_eq!(
        failure.error,
        "the database gave up on the statement (timeout)"
    );
}

#[test]
fn a_summary_lists_the_first_failures_and_counts_all_of_them() {
    let w = world(0);
    let total = MAX_REPORTED_FAILURES + 4;
    let mut clusters: Vec<Uuid> = Vec::new();
    for _ in 0..total {
        let cluster = block_on(w.store.cluster());
        block_on(
            w.store
                .save_policy(cluster, &to_channel(), 0, w.clock_now()),
        )
        .unwrap();
        clusters.push(cluster);
    }
    fail_every_prune(&w);
    let summary = block_on(w.eval.tick_due(100)).unwrap();
    assert_eq!((summary.ticked, summary.failed), (total, 0));
    assert_eq!(summary.retention_failed, total);
    assert_eq!(summary.retention_errors.len(), MAX_REPORTED_FAILURES);
    let mut named: Vec<Uuid> = summary.retention_errors.iter().map(|f| f.cluster).collect();
    named.sort();
    named.dedup();
    assert_eq!(
        named.len(),
        MAX_REPORTED_FAILURES,
        "each failure is another cluster"
    );
    assert!(named.iter().all(|cluster| clusters.contains(cluster)));
}

fn silenced_with(comment: &str) -> PolicySet {
    let mut policy = to_channel();
    policy.silences.push(Silence {
        id: id(7),
        creator: id(9),
        created_at: 0,
        comment: comment.to_string(),
        scope: Scope::default(),
        start: 0,
        end: 10,
        recurrence: None,
    });
    policy
}

#[test]
fn a_policy_with_a_nul_in_its_text_is_refused_and_nothing_is_stored() {
    let w = world(0);
    let saved = block_on(w.eval.save_policy(w.cluster, &silenced_with("a\0b"), 0));
    assert_eq!(
        saved,
        Err(PolicyError::Invalid(vec![PolicyIssue::NulInText(id(7))]))
    );
    let stored = block_on(w.store.load_policy(w.cluster)).unwrap();
    assert_eq!(stored.version, 0, "nothing was stored");
    w.save(&silenced_with("a b"), 0);
}
