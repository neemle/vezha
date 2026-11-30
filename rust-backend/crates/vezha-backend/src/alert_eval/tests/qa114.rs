//! VEZHA-114 QA: the cross-process half of the rule-cache invalidation. The API announces a rule or
//! group write on `vezha.alert_rules.changed` (the cluster id as text); an evaluator that runs as
//! its own process (`MODE=alert-evaluator`, `stack/stack.yml`) subscribes and drops that cluster's
//! cached rules. Plain tests on the in-process NATS stub: no database, no sleeps (the polls wait
//! for a condition, as `alert_pipeline::wait_until` does).
//!
//! A child module of the evaluator tests.

use crate::alert_eval::rule_cache::{RuleCache, global as global_cache, rules_through};
use crate::alert_eval::{announce_rules_changed, watch_rule_changes};
use crate::alert_pipeline::wait_until;
use crate::datetime;
use crate::nats_stub::NatsStub;
use crate::nats_stub::RULES_CHANGED_SUBJECT;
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
    announce_rules_changed(Some(&crate::nats_stub::bus_of(&client)), cluster).await;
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
    let _watcher = watch_rule_changes(crate::nats_stub::bus_of(&evaluator), move |cluster| {
        for_watcher.invalidate(cluster)
    });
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
    announce_rules_changed(Some(&crate::nats_stub::bus_of(&api)), a).await;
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
    let watcher = watch_rule_changes(crate::nats_stub::bus_of(&evaluator), move |_| {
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

// ---------------------------------------------------------------------------------------------
// the census guard: every writer of the rule set announces it
// ---------------------------------------------------------------------------------------------

/// The statements that change what `load_rules` returns for a cluster (rules, the groups the rules
/// point at, and the cluster whose delete cascades to both).
const WRITERS: [&str; 7] = [
    "INSERT INTO alert_rules",
    "UPDATE alert_rules SET",
    "DELETE FROM alert_rules",
    "INSERT INTO alert_rule_groups",
    "UPDATE alert_rule_groups",
    "DELETE FROM alert_rule_groups",
    "DELETE FROM clusters",
];

/// Since VEZHA-106 the statements of the rule, group and favourite writes are top-level `const`s
/// (and the rule update's SET list is built by `alert_rule_update_sql`), so a handler no longer
/// holds the writer text itself: it holds the name of its statement. A function that uses one of
/// these names writes as surely as one that holds the SQL.
const WRITER_STATEMENTS: [&str; 7] = [
    // the cluster delete (VEZHA-68: one statement with the cluster's join code)
    "DELETE_CLUSTER_SQL",
    "CREATE_ALERT_RULE_SQL",
    "alert_rule_update_sql(",
    "DELETE_ALERT_RULE_SQL",
    "CREATE_ALERT_RULE_GROUP_SQL",
    "UPDATE_ALERT_RULE_GROUP_SQL",
    "DELETE_ALERT_RULE_GROUP_SQL",
];

/// The item that builds the update statement of a rule: it holds the writer text but only builds
/// it; the handler that runs it is the writer.
const STATEMENT_BUILDERS: [&str; 1] = ["fn alert_rule_update_sql("];

fn is_fn_start(line: &str) -> bool {
    // a `const` / `static` at column 0 starts an item too, so that the text of a statement
    // constant is not counted into the function above it
    [
        "async fn ",
        "fn ",
        "pub(crate) async fn ",
        "pub(crate) fn ",
        "pub async fn ",
        "pub fn ",
        "const ",
        "static ",
    ]
    .iter()
    .any(|start| line.starts_with(start))
}

#[test]
fn every_function_of_main_that_writes_rules_groups_or_a_cluster_announces_the_change() {
    // a new writer (VEZHA-121, VEZHA-135 routes, ...) that forgets the hook leaves the evaluator on
    // stale rules for up to the TTL; this names the function
    let source = crate::source_corpus::MAIN;
    let mut functions: Vec<(&str, String)> = Vec::new();
    for line in source.lines() {
        if is_fn_start(line) {
            functions.push((line, String::new()));
        }
        if let Some((_, body)) = functions.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    let mut writers = 0;
    for (head, body) in &functions {
        if head.starts_with("const ")
            || head.starts_with("static ")
            || STATEMENT_BUILDERS.iter().any(|b| head.contains(b))
        {
            continue;
        }
        let writes = WRITERS.iter().any(|w| body.contains(w))
            || WRITER_STATEMENTS.iter().any(|w| body.contains(w));
        if !writes || head.contains("fn test") {
            continue;
        }
        writers += 1;
        assert!(
            body.contains("announce_rules_changed("),
            "{head}: writes alert rules, groups or clusters and does not announce the change"
        );
        assert!(
            !body.contains("invalidate_cached_rules("),
            "{head}: the handlers call announce_rules_changed (local invalidation and NATS), not the bare hook"
        );
    }
    // create / update / delete of a rule, of a group, and the cluster delete
    assert_eq!(writers, 7, "the census of the writers in main.rs changed");
}

#[test]
fn no_other_source_file_writes_rules_or_groups() {
    // the evaluator and the helpers only read; the fixtures and the tests seed rows on purpose
    fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.to_string_lossy().replace('\\', "/");
            if path.is_dir() {
                walk(&path, found);
            } else if name.ends_with(".rs")
                && !name.ends_with("/main.rs")
                // VEZHA-37: the modules the main.rs split moves the handlers into are `main.rs` here (the
                // census of the writers above reads them through the source corpus)
                && ![
                    "/src/app_state.rs",
                    "/src/compat.rs",
                    "/src/bootstrap/",
                    "/src/http/",
                    "/src/integration/",
                    "/src/mcp/",
                ]
                .iter()
                .any(|part| name.contains(part))
                && !name.contains("test")
                && !name.contains("fixture")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                if WRITERS
                    .iter()
                    .filter(|w| !w.contains("clusters"))
                    .any(|w| text.contains(w))
                {
                    found.push(name);
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(
        found.is_empty(),
        "these files write alert rules or groups outside main.rs and the hook: {found:?}"
    );
}
