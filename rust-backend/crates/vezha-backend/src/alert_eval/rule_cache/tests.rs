//! VEZHA-114: the rule cache without a database. An injected clock (a `Cell` the test moves) and a
//! loader that counts its calls: no sleeps, no real time. The cases against a database and the
//! real routes are in `alert_eval/tests/dev114.rs`.

use super::*;
use crate::datetime::test_support::minus_millis;
use futures_util::FutureExt;
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};

fn rule(cluster: Uuid, metric_key: &str) -> EvaluatorRule {
    EvaluatorRule {
        id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        cluster_id: cluster,
        metric_key: metric_key.to_string(),
        dimension_filter_json: None,
        comparator: "Above".to_string(),
        warn_enabled: true,
        warn_threshold: 80,
        crit_enabled: false,
        crit_threshold: 0,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
    }
}

/// A clock the test moves, and a count of the loads.
struct Probe {
    base: Timestamp,
    elapsed_ms: Cell<i64>,
    loads: AtomicUsize,
    /// what the "database" holds, per cluster
    db: RefCell<HashMap<Uuid, Vec<EvaluatorRule>>>,
}

impl Probe {
    fn new() -> Self {
        Probe {
            base: datetime::now(),
            elapsed_ms: Cell::new(0),
            loads: AtomicUsize::new(0),
            db: RefCell::new(HashMap::new()),
        }
    }

    fn at(&self, ms: i64) {
        self.elapsed_ms.set(ms);
    }

    fn now(&self) -> Timestamp {
        minus_millis(self.base, -self.elapsed_ms.get())
    }

    fn set_rules(&self, cluster: Uuid, keys: &[&str]) {
        let rules = keys.iter().map(|key| rule(cluster, key)).collect();
        self.db.borrow_mut().insert(cluster, rules);
    }

    fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    /// The rules of `cluster` through `cache`: what `load_rules_cached` does with a counting loader.
    async fn get(&self, cache: &RuleCache, cluster: Uuid) -> Vec<EvaluatorRule> {
        rules_through(
            cache,
            cluster,
            || self.now(),
            || async {
                self.loads.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(self.db.borrow().get(&cluster).cloned().unwrap_or_default())
            },
        )
        .await
        .unwrap()
    }
}

fn keys(rules: &[EvaluatorRule]) -> Vec<&str> {
    rules.iter().map(|r| r.metric_key.as_str()).collect()
}

#[tokio::test]
async fn two_clusters_alternating_cost_one_load_each() {
    let cache = RuleCache::new();
    let p = Probe::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    p.set_rules(a, &["cpu.total"]);
    p.set_rules(b, &["mem.used_pct"]);
    for round in 0..5 {
        p.at(round * 1_000);
        assert_eq!(keys(&p.get(&cache, a).await), ["cpu.total"]);
        assert_eq!(keys(&p.get(&cache, b).await), ["mem.used_pct"]);
    }
    assert_eq!(p.loads(), 2, "A, B, A, B ... is two loads, not ten");
}

#[tokio::test]
async fn an_entry_is_served_for_thirty_seconds_and_reloaded_from_the_thirtieth() {
    let cache = RuleCache::new();
    let p = Probe::new();
    let a = Uuid::new_v4();
    p.set_rules(a, &["cpu.total"]);
    p.get(&cache, a).await;
    p.set_rules(a, &["cpu.total", "mem.used_pct"]);

    p.at(29_999);
    assert_eq!(p.get(&cache, a).await.len(), 1, "29.999 s: served");
    assert_eq!(p.loads(), 1);
    p.at(30_000);
    assert_eq!(
        p.get(&cache, a).await.len(),
        2,
        "30 s: reloaded, the edit is in"
    );
    assert_eq!(p.loads(), 2);
    // the reload restarted the entry's age
    p.at(59_999);
    p.get(&cache, a).await;
    assert_eq!(p.loads(), 2);
}

#[tokio::test]
async fn an_entry_stamped_in_the_future_is_not_served() {
    // the clock stepped back: the TTL stays an upper bound
    let cache = RuleCache::new();
    let p = Probe::new();
    let a = Uuid::new_v4();
    p.at(100_000);
    p.get(&cache, a).await;
    p.at(10_000);
    p.get(&cache, a).await;
    assert_eq!(p.loads(), 2);
}

#[tokio::test]
async fn after_the_clock_stepped_back_the_cluster_is_cached_again_by_the_next_load() {
    // VEZHA-114 QA: the entry stamped in the future is not served, and it must not block the
    // install of the load that replaces it (before: every read reloaded until the clock caught up)
    let cache = RuleCache::new();
    let p = Probe::new();
    let a = Uuid::new_v4();
    p.set_rules(a, &["cpu.total"]);
    p.at(100_000);
    p.get(&cache, a).await;
    p.at(10_000);
    p.get(&cache, a).await;
    assert_eq!(p.loads(), 2, "the future-stamped entry is not served");
    p.at(10_500);
    p.get(&cache, a).await;
    p.at(39_999);
    p.get(&cache, a).await;
    assert_eq!(
        p.loads(),
        2,
        "the reload was installed: served from the cache again"
    );
    p.at(40_000);
    p.get(&cache, a).await;
    assert_eq!(p.loads(), 3, "and it expires 30 s after its own fetch");
}

#[tokio::test]
async fn invalidating_a_cluster_reloads_it_at_once_and_leaves_the_others_cached() {
    let cache = RuleCache::new();
    let p = Probe::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    p.set_rules(a, &["cpu.total"]);
    p.set_rules(b, &["cpu.total"]);
    p.get(&cache, a).await;
    p.get(&cache, b).await;
    assert_eq!(p.loads(), 2);

    p.set_rules(a, &["cpu.total", "net.rx"]);
    p.set_rules(b, &["cpu.total", "net.rx"]);
    cache.invalidate(a);
    p.at(1);
    assert_eq!(
        p.get(&cache, a).await.len(),
        2,
        "A: the edit is seen at once"
    );
    assert_eq!(p.get(&cache, b).await.len(), 1, "B: still the cached entry");
    assert_eq!(p.loads(), 3, "one more load: A only");
}

#[tokio::test]
async fn at_the_bound_the_entry_with_the_oldest_fetch_goes() {
    let cache = RuleCache::with_max_clusters(3);
    let p = Probe::new();
    let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
    for (i, id) in ids.iter().enumerate().take(3) {
        p.at(i as i64 * 1_000);
        p.get(&cache, *id).await;
    }
    // reading the first one again is a hit and does NOT refresh it: oldest FETCH goes, not least recently used
    p.at(3_000);
    p.get(&cache, ids[0]).await;
    assert_eq!(p.loads(), 3);

    p.at(4_000);
    p.get(&cache, ids[3]).await;
    let mut held = vec![ids[1], ids[2], ids[3]];
    held.sort();
    assert_eq!(cache.clusters(), held, "ids[0] was fetched first: it went");

    p.at(5_000);
    p.get(&cache, ids[4]).await;
    let mut held = vec![ids[2], ids[3], ids[4]];
    held.sort();
    assert_eq!(cache.clusters(), held, "then ids[1]");
    assert_eq!(cache.clusters().len(), 3, "never above the bound");
}

#[tokio::test]
async fn at_the_bound_the_entries_past_their_ttl_go_first() {
    let cache = RuleCache::with_max_clusters(3);
    let p = Probe::new();
    let ids: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
    p.at(0);
    p.get(&cache, ids[0]).await;
    p.at(1_000);
    p.get(&cache, ids[1]).await;
    p.at(25_000);
    p.get(&cache, ids[2]).await;

    // 40 s: ids[0] and ids[1] are past the TTL, both go; ids[2] stays although the map was full
    p.at(40_000);
    p.get(&cache, ids[3]).await;
    let mut held = vec![ids[2], ids[3]];
    held.sort();
    assert_eq!(cache.clusters(), held);
}

#[tokio::test]
async fn a_cluster_already_held_is_replaced_in_place_at_the_bound() {
    let cache = RuleCache::with_max_clusters(2);
    let p = Probe::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    p.get(&cache, a).await;
    p.at(1_000);
    p.get(&cache, b).await;
    p.at(31_000); // both expired: A is reloaded; B must not be evicted by that
    p.get(&cache, a).await;
    assert_eq!(cache.clusters().len(), 2);
    assert!(cache.clusters().contains(&b));
}

#[tokio::test]
async fn a_load_that_raced_with_an_invalidation_is_returned_but_not_installed() {
    // the read began before the write: it may hold the pre-write rules, which must not be cached
    let cache = RuleCache::new();
    let now = datetime::now();
    let a = Uuid::new_v4();
    let loads = AtomicUsize::new(0);
    let load = || async {
        loads.fetch_add(1, Ordering::SeqCst);
        // the writer's handler runs while this load is in flight
        cache.invalidate(a);
        Ok::<_, ()>(vec![rule(a, "pre-write")])
    };
    let got = rules_through(&cache, a, || now, load).await.unwrap();
    assert_eq!(
        keys(&got),
        ["pre-write"],
        "the caller of the racing load gets its answer"
    );
    assert!(cache.clusters().is_empty(), "but the cache did not keep it");

    rules_through(
        &cache,
        a,
        || now,
        || async {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(vec![rule(a, "post-write")])
        },
    )
    .await
    .unwrap();
    assert_eq!(loads.load(Ordering::SeqCst), 2, "the next read loads again");
    assert_eq!(cache.clusters(), [a]);
}

#[tokio::test]
async fn an_invalidation_of_another_cluster_does_not_block_the_install_of_a_load_in_flight() {
    // the ticket of a load is voided by the invalidation of ITS cluster only
    let cache = RuleCache::new();
    let now = datetime::now();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    rules_through(
        &cache,
        a,
        || now,
        || async {
            cache.invalidate(b);
            Ok::<_, ()>(vec![rule(a, "cpu.total")])
        },
    )
    .await
    .unwrap();
    assert_eq!(cache.clusters(), [a]);
}

#[tokio::test]
async fn two_concurrent_reloads_of_one_cluster_leave_one_whole_entry_and_the_newer_load_wins() {
    let cache = RuleCache::new();
    let p = Probe::new();
    let a = Uuid::new_v4();
    let (release_old, wait_old) = tokio::sync::oneshot::channel::<()>();

    // the OLD load starts at t=0 and is held back; the NEW load starts at t=1 s and finishes first
    p.at(0);
    let old = rules_through(
        &cache,
        a,
        || p.now(),
        || async {
            wait_old.await.ok();
            Ok::<_, ()>(vec![rule(a, "old")])
        },
    );
    let mut old = Box::pin(old);
    // poll the old load once so that it is past its lookup and parked inside the loader
    assert!(old.as_mut().now_or_never().is_none());

    p.at(1_000);
    let new = rules_through(
        &cache,
        a,
        || p.now(),
        || async { Ok::<_, ()>(vec![rule(a, "new")]) },
    )
    .await
    .unwrap();
    assert_eq!(keys(&new), ["new"]);

    release_old.send(()).unwrap();
    let old = old.await.unwrap();
    assert_eq!(keys(&old), ["old"], "the old load answers its own caller");

    // the cache holds the newer entry whole: the older load did not overwrite it
    p.at(1_001);
    assert_eq!(keys(&p.get(&cache, a).await), ["new"]);
    assert_eq!(p.loads(), 0, "served from the cache, no load");
    assert_eq!(cache.clusters(), [a]);
}

#[tokio::test]
async fn a_dropped_a_failed_and_a_finished_load_leave_no_ticket_behind() {
    let cache = RuleCache::new();
    let now = datetime::now();
    let a = Uuid::new_v4();
    // dropped while in flight
    let (_hold, wait) = tokio::sync::oneshot::channel::<()>();
    let mut parked = Box::pin(rules_through(
        &cache,
        a,
        || now,
        || async {
            wait.await.ok();
            Ok::<_, ()>(Vec::new())
        },
    ));
    assert!(parked.as_mut().now_or_never().is_none());
    assert_eq!(cache.lock().inflight.len(), 1);
    drop(parked);
    assert!(cache.lock().inflight.is_empty());
    // failed
    let _ = rules_through(
        &cache,
        a,
        || now,
        || async { Err::<Vec<EvaluatorRule>, _>(()) },
    )
    .await;
    assert!(cache.lock().inflight.is_empty());
    // finished
    rules_through(&cache, a, || now, || async { Ok::<_, ()>(Vec::new()) })
        .await
        .unwrap();
    assert!(cache.lock().inflight.is_empty());
}

#[tokio::test]
async fn a_failed_load_is_an_error_and_caches_nothing() {
    let cache = RuleCache::new();
    let now = datetime::now();
    let a = Uuid::new_v4();
    let failed: Result<Vec<EvaluatorRule>, &str> =
        rules_through(&cache, a, || now, || async { Err("database down") }).await;
    assert_eq!(failed.err(), Some("database down"));
    assert!(cache.clusters().is_empty());
}

#[test]
fn the_lock_is_not_held_across_an_await() {
    // a std MutexGuard is not Send: if rules_through kept one across the loader's await, this
    // future could not be spawned on the multi-threaded runtime and this would not compile
    fn assert_send<T: Send>(_: &T) {}
    let cache = RuleCache::new();
    let a = Uuid::new_v4();
    let fut = rules_through(&cache, a, datetime::now, || async {
        tokio::task::yield_now().await;
        Ok::<_, ()>(Vec::new())
    });
    assert_send(&fut);
}
