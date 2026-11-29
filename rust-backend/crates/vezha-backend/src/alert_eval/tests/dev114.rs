//! VEZHA-114: the evaluator's rule cache is a bounded map per cluster that the write handlers of
//! alert rules and groups invalidate (the TTL stays the upper bound). Against a database; the
//! cases that need none (bound, eviction, TTL on an injected clock, the race of a load with an
//! invalidation) are in `rule_cache/tests.rs`.
//!
//! STEP 0 of the ticket (the same two defects proven on the tip, before this change) is the commit
//! "VEZHA-114 STEP 0": `step0_a_rule_edit_a_deletion_and_a_disable_are_not_seen_until_the_ttl_expires`
//! and `step0_alternating_two_clusters_reloads_from_the_database_on_every_switch`, which passed on
//! the tip because they asserted the defective behaviour.
//!
//! No sleeps: the TTL cases inject their clock, the route cases read through the cache of the
//! process (`load_rules_cached`, the one the evaluator uses and the handlers invalidate) and look
//! at what it returns and at which clusters it holds. Every case has its own cluster ids, so the
//! cache of the process is shared safely between tests.
//!
//! A child module of the evaluator tests (shares `world()`).

use super::dev133::open;
use super::*;
use crate::alert_eval::rule_cache::{RuleCache, global as global_cache, rules_through};
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::AuthFixture;
use serde_json::{Value, json};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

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

// ---------------------------------------------------------------------------------------------
// the loader of the evaluator (`load_rules`) behind a cache of its own, an injected clock and a count
// ---------------------------------------------------------------------------------------------

struct Counted<'a> {
    w: &'a World,
    cache: RuleCache,
    clock: Cell<i64>,
    base: datetime::Timestamp,
    loads: AtomicUsize,
}

impl<'a> Counted<'a> {
    fn new(w: &'a World) -> Self {
        Counted {
            w,
            cache: RuleCache::new(),
            clock: Cell::new(0),
            base: datetime::now(),
            loads: AtomicUsize::new(0),
        }
    }

    fn at(&self, ms: i64) {
        self.clock.set(ms);
    }

    fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    async fn get(&self, cluster: Uuid) -> Vec<EvaluatorRule> {
        rules_through(
            &self.cache,
            cluster,
            || minus_millis(self.base, -self.clock.get()),
            || {
                self.loads.fetch_add(1, Ordering::SeqCst);
                load_rules(&self.w.biz, cluster)
            },
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_clusters_alternating_cost_one_database_load_each() {
    let w = world().await;
    let (a, b) = (w.id("cluster_id"), w.id("other_cluster_id"));
    insert_rule(&w, a, "cpu.total").await;
    insert_rule(&w, b, "mem.used_pct").await;
    let c = Counted::new(&w);
    for round in 0..4 {
        c.at(round * 1_000);
        assert_eq!(c.get(a).await.len(), 1);
        assert_eq!(c.get(b).await.len(), 1);
    }
    assert_eq!(c.loads(), 2, "A, B, A, B, A, B, A, B: one load per cluster");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_edit_that_bypasses_the_hook_is_seen_when_the_ttl_expires_and_not_before() {
    // the other-node case: a write this node's cache was not told about; the TTL is the bound
    let w = world().await;
    let a = w.id("cluster_id");
    let edited = insert_rule(&w, a, "cpu.total").await;
    let deleted = insert_rule(&w, a, "mem.used_pct").await;
    let c = Counted::new(&w);
    assert_eq!(c.get(a).await.len(), 2);

    w.biz
        .batch_execute(&format!(
            "UPDATE alert_rules SET warn_threshold = 10 WHERE id = '{edited}';
             DELETE FROM alert_rules WHERE id = '{deleted}';"
        ))
        .await
        .unwrap();
    c.at(29_999);
    let stale = c.get(a).await;
    assert_eq!(stale.len(), 2, "29.999 s: still the old two");
    assert_eq!(c.loads(), 1);
    c.at(30_000);
    let fresh = c.get(a).await;
    assert_eq!(fresh.len(), 1, "30 s: the deletion is in");
    assert_eq!(fresh[0].warn_threshold, 10, "and the edit");
    assert_eq!(c.loads(), 2);
}

// ---------------------------------------------------------------------------------------------
// the real routes and the cache of the process
// ---------------------------------------------------------------------------------------------

struct Routes {
    app: TestApp,
    biz: tokio_postgres::Client,
    biz_pool: PgPool,
    token: String,
    cluster: Uuid,
}

async fn routes() -> Routes {
    let db = TestDb::create().await.expect("a test database");
    let fx = AuthFixture::seed(&db).await;
    let biz = connect_postgres(db.url(), "rule-cache-routes")
        .await
        .expect("connect to the test database");
    let biz_pool = PgPool::new(db.url(), "rule-cache-routes-pool")
        .await
        .expect("a pool on the test database");
    let app = TestApp::with_database(db).await;
    let token = app.stub.mint(&fx.owner.token_spec());
    Routes {
        app,
        biz,
        biz_pool,
        token,
        cluster: fx.cluster_id,
    }
}

impl Routes {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut request = TestRequest::new(method, path)
            .client_ip(&next_client_ip())
            .bearer(&self.token);
        if let Some(body) = body {
            request = request.json_body(&body.to_string());
        }
        let response = self.app.fetch(request).await;
        let json = if response.text().is_empty() {
            Value::Null
        } else {
            response.json()
        };
        (response.status.as_u16(), json)
    }

    async fn expect(&self, status: u16, method: &str, path: &str, body: Option<Value>) -> Value {
        let (got, json) = self.call(method, path, body).await;
        assert_eq!(got, status, "{method} {path}: {json}");
        json
    }

    fn rules_path(cluster: Uuid) -> String {
        format!("/api/clusters/{cluster}/alert-rules")
    }

    fn rule_path(cluster: Uuid, rule: &str) -> String {
        format!("/api/clusters/{cluster}/alert-rules/{rule}")
    }

    fn groups_path(cluster: Uuid) -> String {
        format!("/api/clusters/{cluster}/alert-rule-groups")
    }

    async fn create_rule(&self, cluster: Uuid, extra: &[(&str, Value)]) -> String {
        let mut body = json!({
            "clusterId": "ignored",
            "metricKey": "cpu.total",
            "comparator": "Above",
            "warnEnabled": true,
            "warnThreshold": 70,
            "critEnabled": false,
        });
        for (key, value) in extra {
            body[*key] = value.clone();
        }
        let created = self
            .expect(201, "POST", &Self::rules_path(cluster), Some(body))
            .await;
        created["id"].as_str().unwrap().to_string()
    }

    /// What the evaluator of this process sees now (and caches).
    async fn seen(&self, cluster: Uuid) -> Vec<EvaluatorRule> {
        load_rules_cached(&self.biz_pool, cluster).await
    }

    fn cached(cluster: Uuid) -> bool {
        global_cache().clusters().contains(&cluster)
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_created_edited_disabled_enabled_and_deleted_through_the_routes_is_seen_at_once() {
    let r = routes().await;
    let cluster = r.cluster;
    // the evaluator has the (empty) rule list of the cluster cached
    assert!(r.seen(cluster).await.is_empty());
    assert!(Routes::cached(cluster));

    // create
    let rule = r.create_rule(cluster, &[]).await;
    let seen = r.seen(cluster).await;
    assert_eq!(seen.len(), 1, "a new rule is evaluated at once");
    assert_eq!(seen[0].warn_threshold, 70);
    assert!(Routes::cached(cluster), "and the new list is cached again");

    // edit
    let path = Routes::rule_path(cluster, &rule);
    r.expect(200, "PUT", &path, Some(json!({"warnThreshold": 60})))
        .await;
    assert_eq!(r.seen(cluster).await[0].warn_threshold, 60, "edit");

    // disable (the crit level takes over so the rule stays valid)
    r.expect(
        200,
        "PUT",
        &path,
        Some(json!({"warnEnabled": false, "critEnabled": true, "critThreshold": 90})),
    )
    .await;
    let seen = r.seen(cluster).await;
    assert!(!seen[0].warn_enabled && seen[0].crit_enabled, "disable");
    assert_eq!(seen[0].crit_threshold, 90);

    // enable
    r.expect(
        200,
        "PUT",
        &path,
        Some(json!({"warnEnabled": true, "warnThreshold": 60, "critEnabled": false})),
    )
    .await;
    let seen = r.seen(cluster).await;
    assert!(seen[0].warn_enabled && !seen[0].crit_enabled, "enable");

    // delete
    r.expect(204, "DELETE", &path, None).await;
    assert!(
        r.seen(cluster).await.is_empty(),
        "a deleted rule is gone at once"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_created_updated_and_deleted_through_the_routes_invalidates_its_cluster() {
    let r = routes().await;
    let cluster = r.cluster;

    // create
    r.seen(cluster).await;
    assert!(Routes::cached(cluster));
    let group = r
        .expect(
            201,
            "POST",
            &Routes::groups_path(cluster),
            Some(json!({"clusterId": "ignored", "name": "g", "cooldownSeconds": 300})),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        !Routes::cached(cluster),
        "a group create drops the entry of its cluster"
    );

    // update
    r.seen(cluster).await;
    assert!(Routes::cached(cluster));
    let group_path = format!("{}/{group}", Routes::groups_path(cluster));
    r.expect(200, "PUT", &group_path, Some(json!({"name": "renamed"})))
        .await;
    assert!(!Routes::cached(cluster), "a group update drops it");

    // delete: the rules of the group are detached, and the evaluator sees that at once
    r.create_rule(cluster, &[("groupId", json!(group))]).await;
    assert_eq!(
        r.seen(cluster).await[0].group_id.map(|g| g.to_string()),
        Some(group.clone())
    );
    r.expect(204, "DELETE", &group_path, None).await;
    assert_eq!(
        r.seen(cluster).await[0].group_id,
        None,
        "the rule is no longer in the deleted group"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_write_invalidates_only_its_own_cluster() {
    let r = routes().await;
    let (a, b) = (r.cluster, Uuid::new_v4());
    r.biz
        .execute(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds)
             SELECT $1, owner_id, 'cluster-b', 120 FROM clusters WHERE id = $2",
            &[&b, &a],
        )
        .await
        .unwrap();
    let rule_b = r.create_rule(b, &[]).await;
    assert_eq!(r.seen(a).await.len(), 0);
    assert_eq!(r.seen(b).await.len(), 1);
    assert!(Routes::cached(a) && Routes::cached(b));

    // a write to A: A is dropped, B is not
    let rule_a = r.create_rule(a, &[]).await;
    assert!(!Routes::cached(a));
    assert!(Routes::cached(b), "the entry of B survives a write to A");
    assert_eq!(r.seen(a).await.len(), 1);

    // B is really served from the cache: an edit that bypasses the hook is not seen on B
    r.biz
        .execute(
            "UPDATE alert_rules SET warn_threshold = 11 WHERE id::text = $1",
            &[&rule_b],
        )
        .await
        .unwrap();
    assert_eq!(r.seen(b).await[0].warn_threshold, 70);

    // the rule path of the route names its own cluster: a delete through A's path of A's rule
    // drops A, and B stays
    r.expect(204, "DELETE", &Routes::rule_path(a, &rule_a), None)
        .await;
    assert!(!Routes::cached(a));
    assert!(Routes::cached(b));
    assert!(r.seen(a).await.is_empty());
}

// ---------------------------------------------------------------------------------------------
// the evaluator itself
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_evaluator_uses_an_edited_rule_at_once_after_the_hook_and_not_before() {
    let w = world().await;
    let cluster = w.id("cluster_id");
    let rule = insert_rule(&w, cluster, "cpu.total").await; // warn above 80
    w.channels().await;
    let windows = ClusterWindows::new();
    // one message of 60 % CPU, evaluated against the rules the cache gives now
    async fn step(
        w: &World,
        windows: &ClusterWindows,
        cluster: Uuid,
        seq: u64,
    ) -> Vec<EvaluatorRule> {
        let rules = load_rules_cached(&w.biz_pool, cluster).await;
        let telemetry = w.telemetry("server_id", seq, &[("cpu.total", &[], 60.0)]);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            windows,
            &w.client,
            &telemetry,
            &rules,
        )
        .await
        .unwrap();
        rules
    }

    // 60 against a threshold of 80: nothing opens
    for seq in 1..=3 {
        step(&w, &windows, cluster, seq).await;
    }
    assert_eq!(open(&w).await, 0);

    // the threshold is lowered to 50 behind the cache's back: still the old rule
    w.biz
        .execute(
            "UPDATE alert_rules SET warn_threshold = 50 WHERE id = $1",
            &[&rule],
        )
        .await
        .unwrap();
    let rules = step(&w, &windows, cluster, 4).await;
    assert_eq!(rules[0].warn_threshold, 80, "no hook yet: the cached rule");
    assert_eq!(open(&w).await, 0);

    // the hook the write handlers call: the very next evaluation uses the new threshold
    invalidate_cached_rules(cluster);
    let rules = step(&w, &windows, cluster, 5).await;
    assert_eq!(rules[0].warn_threshold, 50);
    assert_eq!(open(&w).await, 1, "60 is above the new threshold of 50");
}
