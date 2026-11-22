//! VEZHA-115 (A): sequence 0 is a restart marker of the window, and a restart is INDETERMINATE
//! (VEZHA-133): it never fires an incident on the stale samples and never closes one. The window
//! logic itself is in `tests.rs` (`window_continues` and the Redis stub cases); these two cases run
//! the whole evaluation against a database.
//!
//! A child module of the evaluator tests (shares `world()`, `RedisStub`, `evaluate`).

use super::dev133::{CPU, age, closed, nothing_was_resolved, open};
use super::*;

/// One message of the standalone `cpu.total` metric with sequence `seq`, session `session-1`.
async fn send(
    w: &World,
    redis: &mut redis::aio::ConnectionManager,
    rules: &[AlertRule],
    seq: u64,
    value: f64,
) {
    let telemetry = w.telemetry("server_id", seq, &[("cpu.total", &[], value)]);
    evaluate(&w.biz, &w.met, redis, &w.client, &telemetry, rules)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_restart_of_the_counter_keeps_the_incident_open_until_the_new_window_is_warm() {
    // The metric recovered (5) at the moment the counter restarts (seq 0 after 1..3): the
    // restarted window holds one, then two samples, so nothing is resolved; the third sample of
    // the new run (seq 2) evaluates the clear metric and closes the incident.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let rules = vec![rule];
    let stub = RedisStub::start().await;
    let mut redis = redis_connection(&stub).await;
    for seq in 1..=3 {
        send(&w, &mut redis, &rules, seq, CPU.2).await;
    }
    assert_eq!(open(&w).await, 1, "the incident of the breaching rule");
    age(&w).await;

    send(&w, &mut redis, &rules, 0, 5.0).await;
    nothing_was_resolved(&w, "seq 0: the window restarted").await;
    send(&w, &mut redis, &rules, 1, 5.0).await;
    nothing_was_resolved(&w, "seq 1: two samples").await;
    send(&w, &mut redis, &rules, 2, 5.0).await;
    assert_eq!(
        closed(&w).await,
        1,
        "three samples of the new run: evaluated and clear"
    );
    assert_eq!(open(&w).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stream_that_keeps_sending_sequence_zero_is_never_evaluated() {
    // Before, the third message of such a stream had a warm window of duplicates and opened an
    // incident; and a recovery after it would have closed it. Now every message restarts the
    // window: nothing opens and nothing closes.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let rules = vec![rule];
    let stub = RedisStub::start().await;
    let mut redis = redis_connection(&stub).await;
    for _ in 0..6 {
        send(&w, &mut redis, &rules, 0, CPU.2).await;
    }
    assert_eq!(
        open(&w).await,
        0,
        "no incident from samples that cannot be told apart"
    );
    nothing_was_resolved(&w, "a stream stuck on seq 0").await;
}
