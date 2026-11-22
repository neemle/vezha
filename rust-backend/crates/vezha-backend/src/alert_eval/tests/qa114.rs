//! VEZHA-114 QA: the cross-process half of the rule-cache invalidation. The API announces a rule or
//! group write on `vezha.alert_rules.changed` (the cluster id as text); an evaluator that runs as
//! its own process (`MODE=alert-evaluator`, `stack/stack.yml`) subscribes and drops that cluster's
//! cached rules. Plain tests on the in-process NATS stub: no database, no sleeps (the polls wait
//! for a condition, as `alert_pipeline::wait_until` does).
//!
//! A child module of the evaluator tests.

use crate::alert_eval::rule_cache::{RuleCache, global as global_cache, rules_through};
use crate::alert_eval::{RULES_CHANGED_SUBJECT, announce_rules_changed, watch_rule_changes};
use crate::alert_pipeline::wait_until;
use crate::datetime;
use crate::nats_stub::NatsStub;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;

/// Seeds `cache` with an (empty) entry of `cluster`, counting the loads.
async fn seed(cache: &RuleCache, cluster: Uuid, loads: &AtomicUsize) {
    rules_through(cache, cluster, datetime::now, || async {
        loads.fetch_add(1, Ordering::SeqCst);
        Ok::<_, ()>(Vec::new())
    })
    .await
    .unwrap();
}

#[test]
fn the_subject_is_in_the_style_of_the_existing_ones() {
    assert_eq!(RULES_CHANGED_SUBJECT, "vezha.alert_rules.changed");
}

#[tokio::test]
async fn without_nats_the_announcement_is_the_local_invalidation_only() {
    // in-memory runs and tests: `None` must not fail, and the process-wide entry still goes
    let cluster = Uuid::new_v4();
    let loads = AtomicUsize::new(0);
    seed(global_cache(), cluster, &loads).await;
    seed(global_cache(), cluster, &loads).await;
    assert_eq!(loads.load(Ordering::SeqCst), 1, "served from the cache");
    announce_rules_changed(None, cluster).await;
    seed(global_cache(), cluster, &loads).await;
    assert_eq!(
        loads.load(Ordering::SeqCst),
        2,
        "reloaded after the announcement"
    );
}

#[tokio::test]
async fn an_announcement_publishes_the_cluster_id_once_on_the_subject() {
    let stub = NatsStub::start().await;
    let client = async_nats::connect(stub.url()).await.unwrap();
    let cluster = Uuid::new_v4();
    announce_rules_changed(Some(&client), cluster).await;
    wait_until("the announcement to reach the server", || {
        !stub.published_on(RULES_CHANGED_SUBJECT).is_empty()
    })
    .await;
    let sent = stub.published_on(RULES_CHANGED_SUBJECT);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].text(), cluster.to_string());
}

#[tokio::test]
async fn an_announcement_of_another_process_drops_that_cluster_and_only_that_cluster() {
    let stub = NatsStub::start().await;
    // the evaluator's side: its own client and cache, the watcher the run loop starts
    let evaluator = async_nats::connect(stub.url()).await.unwrap();
    let cache = Arc::new(RuleCache::new());
    let for_watcher = cache.clone();
    let _watcher = watch_rule_changes(evaluator, move |cluster| for_watcher.invalidate(cluster));
    wait_until("the watcher to subscribe", || {
        stub.subscriptions()
            .iter()
            .any(|s| s == RULES_CHANGED_SUBJECT)
    })
    .await;

    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let loads = AtomicUsize::new(0);
    seed(&cache, a, &loads).await;
    seed(&cache, b, &loads).await;
    assert_eq!(cache.clusters().len(), 2);

    // the API's side: another client of the same server
    let api = async_nats::connect(stub.url()).await.unwrap();
    announce_rules_changed(Some(&api), a).await;
    wait_until("the evaluator to drop A", || cache.clusters() == [b]).await;

    // a payload that is not a cluster id is ignored, the next valid one still works
    stub.inject(RULES_CHANGED_SUBJECT, b"not a cluster id");
    stub.inject(RULES_CHANGED_SUBJECT, b.to_string().as_bytes());
    wait_until("the evaluator to drop B", || cache.clusters().is_empty()).await;
}

#[tokio::test]
async fn dropping_the_watcher_ends_its_task() {
    let stub = NatsStub::start().await;
    let evaluator = async_nats::connect(stub.url()).await.unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    let watcher = watch_rule_changes(evaluator, move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    wait_until("the watcher to subscribe", || {
        stub.subscriptions()
            .iter()
            .any(|s| s == RULES_CHANGED_SUBJECT)
    })
    .await;
    stub.inject(RULES_CHANGED_SUBJECT, Uuid::new_v4().to_string().as_bytes());
    wait_until("the first message", || hits.load(Ordering::SeqCst) == 1).await;
    drop(watcher);
    wait_until("the subscription to go", || {
        !stub
            .subscriptions()
            .iter()
            .any(|s| s == RULES_CHANGED_SUBJECT)
    })
    .await;
}
