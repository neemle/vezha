//! VEZHA-114 STEP 0: the two defects of the evaluator's rule cache, proven on the tip
//! (single slot keyed by cluster, 30 s TTL). Deterministic: the cache entry is aged by setting
//! its fetch time, no test sleeps; a "load" is observed as a change made in the database
//! between two calls becoming visible (a served entry would not show it).
//!
//! A child module of the evaluator tests (shares `world()`).

use super::*;

/// A rule of `cluster` straight into the database (the `World` helper only seeds its own cluster).
async fn insert_rule(w: &World, cluster: Uuid, metric_key: &str) -> Uuid {
    let id = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled,
                 warn_threshold, crit_enabled, crit_threshold, cooldown_seconds)
             VALUES ($1,$2,$3,$4,'Above',true,80,false,0,300)",
            &[&id, &w.id("owner_user_id"), &cluster, &metric_key],
        )
        .await
        .unwrap();
    id
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn step0_a_rule_edit_a_deletion_and_a_disable_are_not_seen_until_the_ttl_expires() {
    let w = world().await;
    let cluster = w.id("cluster_id");
    let edited = insert_rule(&w, cluster, "cpu.total").await;
    let deleted = insert_rule(&w, cluster, "mem.used_pct").await;
    let disabled = insert_rule(&w, cluster, "net.rx").await;
    let mut cache = None;
    assert_eq!(load_rules_cached(&w.biz, cluster, &mut cache).await.len(), 3);

    w.biz
        .batch_execute(&format!(
            "UPDATE alert_rules SET warn_threshold = 10 WHERE id = '{edited}';
             DELETE FROM alert_rules WHERE id = '{deleted}';
             UPDATE alert_rules SET warn_enabled = false WHERE id = '{disabled}';"
        ))
        .await
        .unwrap();

    // 1 s later (inside the TTL): DEFECT A, the evaluator still holds the three old rules
    let stale = load_rules_cached(&w.biz, cluster, &mut cache).await;
    assert_eq!(stale.len(), 3, "the deleted rule is still evaluated");
    let old_edit = stale.iter().find(|r| r.id == edited).unwrap();
    assert_eq!(old_edit.warn_threshold, 80, "the edited threshold is not seen");
    assert!(stale.iter().any(|r| r.id == disabled && r.warn_enabled));

    // only the expiry of the TTL brings the edits in
    if let Some((_, fetched_at, _)) = cache.as_mut() {
        *fetched_at = minus_millis(datetime::now(), 30_500);
    }
    let fresh = load_rules_cached(&w.biz, cluster, &mut cache).await;
    assert_eq!(fresh.len(), 2);
    assert_eq!(
        fresh.iter().find(|r| r.id == edited).unwrap().warn_threshold,
        10
    );
    assert!(fresh.iter().any(|r| r.id == disabled && !r.warn_enabled));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn step0_alternating_two_clusters_reloads_from_the_database_on_every_switch() {
    let w = world().await;
    let (a, b) = (w.id("cluster_id"), w.id("other_cluster_id"));
    insert_rule(&w, a, "cpu.total").await;
    insert_rule(&w, b, "cpu.total").await;
    let mut cache = None;
    assert_eq!(load_rules_cached(&w.biz, a, &mut cache).await.len(), 1); // load 1: A
    assert_eq!(load_rules_cached(&w.biz, b, &mut cache).await.len(), 1); // load 2: B evicts A

    // a rule added to A is seen at once on coming back (a third load of A within a second): the
    // slot of A was taken by B although the entry of A was one second old
    insert_rule(&w, a, "mem.used_pct").await;
    assert_eq!(
        load_rules_cached(&w.biz, a, &mut cache).await.len(),
        2,
        "load 3: A reloaded because B took the slot"
    );
    insert_rule(&w, b, "mem.used_pct").await;
    assert_eq!(
        load_rules_cached(&w.biz, b, &mut cache).await.len(),
        2,
        "load 4: B reloaded because A took the slot"
    );
    // a plain repeat of the same cluster is the only thing served from the cache
    insert_rule(&w, b, "net.rx").await;
    assert_eq!(load_rules_cached(&w.biz, b, &mut cache).await.len(), 2);
}
