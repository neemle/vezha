//! VEZHA-33 T-ALERT QA: what the dev's `t_alert` does not reach.
//!
//! * cancel safety at EVERY poll of a firing and of a closing (not at the two points the dev
//!   picked): after the future is dropped the pool has its place back, no session is left in a
//!   transaction, no advisory lock is held, the next caller of the pool gets a connection with NO
//!   transaction open on it, an incident is never stored without its first event (or closed without
//!   its closing event), and nothing is announced that was not stored. The point of the
//!   cancellation is whatever the poll count reaches; every outcome that keeps these invariants is
//!   legitimate (the cancelled commit may or may not have landed), so no test here depends on a
//!   sleep to order two things;
//! * the cooldown under 8 concurrent evaluators (separate pools), rule and group: exactly one
//!   incident, one event, one `incident.started` and one set of requests per round;
//! * a lock that cannot be had in the five seconds: what the evaluator does then;
//! * a rule with 100 channels (the order, the count, no connection held);
//! * a persistently failing event write: no state leaks over many messages;
//! * the evaluator against pools that are saturated.
//!
//! A child module of the evaluator tests.

use super::dev111::{age_all, group_of_two, open_incidents};
use super::*;
use crate::pg_pool::PoolConfig;
use crate::tx_fault_harness::plant_failure;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

async fn pool_of(url: &str, label: &str, places: usize) -> PgPool {
    PgPool::with_config(url, label, PoolConfig::new(places))
        .await
        .expect("a pool")
}

/// Polls `fut` once with the real waker; `true` when it has completed.
async fn poll_once<F: Future<Output = ()>>(fut: &mut Pin<Box<F>>) -> bool {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_ready())).await
}

/// Sessions of the test database that are not idle (active, or idle in a transaction), other than
/// the asking one.
async fn busy_sessions(w: &World) -> i64 {
    w.count(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
         AND pid <> pg_backend_pid() AND state <> 'idle' AND backend_type = 'client backend'",
    )
    .await
}

async fn advisory_locks(w: &World) -> i64 {
    w.count(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .await
}

/// Waits (bounded, 15 s: an abandoned backend finishes its statement before it notices the closed
/// socket, and a starved runner can take seconds for that) until no other session is busy and no
/// advisory lock is held; `true` when it got there. A connection that went back to its pool with a
/// transaction open would keep both.
async fn settled(w: &World) -> bool {
    for _ in 0..750 {
        if busy_sessions(w).await == 0 && advisory_locks(w).await == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// What the other sessions of the test database are doing (for the message of a failed `settled`).
async fn diagnose(w: &World) -> String {
    let rows = w
        .biz
        .query(
            "SELECT pid, state, wait_event_type, wait_event, left(query, 80) AS q, \
                    (now() - state_change)::text AS since \
             FROM pg_stat_activity WHERE datname = current_database() \
             AND pid <> pg_backend_pid() AND backend_type = 'client backend' AND state <> 'idle'",
            &[],
        )
        .await
        .unwrap();
    let mut text = format!(
        "advisory locks: {}; busy sessions:",
        advisory_locks(w).await
    );
    for r in rows {
        text.push_str(&format!(
            "\n  pid {} state {:?} wait {:?}/{:?} for {:?} query {:?}",
            r.get::<_, i32>("pid"),
            r.get::<_, Option<String>>("state"),
            r.get::<_, Option<String>>("wait_event_type"),
            r.get::<_, Option<String>>("wait_event"),
            r.get::<_, Option<String>>("since"),
            r.get::<_, Option<String>>("q"),
        ));
    }
    text
}

/// The caller after a cancellation: a connection from the pool in a clean state (no transaction
/// open).
async fn assert_pool_is_clean(pool: &PgPool, what: &str) {
    assert_eq!(pool.stats().in_use, 0, "{what}: the place is given back");
    let conn = tokio::time::timeout(Duration::from_secs(5), pool.get())
        .await
        .unwrap_or_else(|_| panic!("{what}: the pool did not hand a connection out"))
        .expect("a connection");
    // SAVEPOINT is refused outside a transaction block: an Ok means a transaction is open
    let clean = conn.batch_execute("SAVEPOINT qa_probe").await.is_err();
    assert!(
        clean,
        "{what}: the pool handed out a connection with a transaction open on it"
    );
}

async fn reset(w: &World) {
    w.biz
        .batch_execute(
            "DELETE FROM incident_metric_snapshots; DELETE FROM incident_events; \
             DELETE FROM incidents;",
        )
        .await
        .unwrap();
}

/// How many iterations ended with an incident stored whose announcement was lost to the
/// cancellation (the commit had landed, the publish had not run): printed, not asserted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_firing_cancelled_after_any_number_of_polls_leaves_nothing_behind() {
    let w = world().await;
    w.channels().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    w.samples(&[
        (web, "cpu.total", 91.0, 100.0),
        (web, "cpu.total", 99.0, 10.0),
    ])
    .await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let met = pool_of(w._metrics.url(), "qa-t-alert-met", 1).await;
    let mut lost_announcements = 0;
    let mut stored_by_cancelled = 0;
    let mut cancelled_runs = 0;

    for (mode, max_polls) in [("yield", 6000_usize), ("sleep-1ms", 160)] {
        let mut completed_at = None;
        for k in (0..=max_polls).filter(|k| *k < 60 || mode != "yield" || k % 13 == 0) {
            reset(&w).await;
            let started_before = started_count(&w).await;
            let mut fut = Box::pin(fire_incident(
                &biz,
                &met,
                &w.bus,
                &rule,
                web,
                cluster,
                Severity::Crit,
                97.0,
                "default",
            ));
            let mut done = false;
            for _ in 0..k {
                if poll_once(&mut fut).await {
                    done = true;
                    break;
                }
                if mode == "yield" {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            drop(fut);
            let what = format!("{mode}, cancelled after {k} polls (completed: {done})");
            assert_eq!(biz.stats().in_use, 0, "{what}: business place");
            assert_eq!(met.stats().in_use, 0, "{what}: metrics place");
            let calm = settled(&w).await;
            assert!(
                calm,
                "{what}: a session is left busy or an advisory lock is held: {}",
                diagnose(&w).await
            );
            assert_pool_is_clean(&biz, &what).await;
            assert_pool_is_clean(&met, &what).await;

            let incidents = w.count("SELECT count(*) FROM incidents").await;
            let events = w.count("SELECT count(*) FROM incident_events").await;
            assert!(incidents <= 1, "{what}: {incidents} incidents");
            assert_eq!(events, incidents, "{what}: an incident without its event");
            let started = started_count(&w).await - started_before;
            assert!(
                started <= incidents as usize,
                "{what}: announced {started} but stored {incidents}"
            );
            if !done {
                cancelled_runs += 1;
                if incidents == 1 {
                    stored_by_cancelled += 1;
                    if started == 0 {
                        lost_announcements += 1;
                    }
                }
            }

            // the next message: one incident in all, announced once when the cancelled one did not
            // store it, and the cooldown holds when it did
            fire_incident(
                &biz,
                &met,
                &w.bus,
                &rule,
                web,
                cluster,
                Severity::Crit,
                97.0,
                "default",
            )
            .await;
            assert_eq!(
                w.count("SELECT count(*) FROM incidents").await,
                1,
                "{what}: the retry"
            );
            assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 1);
            if incidents == 0 {
                assert_eq!(started_count(&w).await - started_before, 1, "{what}");
            }
            if done {
                completed_at = Some(k);
                break;
            }
        }
        assert!(
            completed_at.is_some(),
            "{mode}: the firing never completed within {max_polls} polls; raise the bound"
        );
    }
    eprintln!(
        "QA T-ALERT cancel sweep: {cancelled_runs} cancelled runs, {stored_by_cancelled} had \
         committed, {lost_announcements} of those lost their announcement"
    );
}

async fn started_count(w: &World) -> usize {
    w.published("vezha.incident.started").await.len()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_closing_cancelled_after_any_number_of_polls_is_all_or_nothing() {
    let w = world().await;
    w.channels().await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    w.samples(&[(web, "cpu.total", 5.0, 10.0)]).await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let met = pool_of(w._metrics.url(), "qa-t-alert-met", 1).await;
    let mut clear = Verdicts::default();
    clear.record(rule.id, "default", false);
    let telemetry = w.telemetry("server_id", 2, &[]);
    for (mode, max_polls) in [("yield", 20000_usize), ("sleep-1ms", 200)] {
        let mut completed = false;
        for k in (0..=max_polls).filter(|k| *k < 60 || mode != "yield" || k % 13 == 0) {
            reset(&w).await;
            fire_incident(
                &biz,
                &met,
                &w.bus,
                &rule,
                web,
                cluster,
                Severity::Crit,
                97.0,
                "default",
            )
            .await;
            age_all(&w, 400).await;
            assert_eq!(open_incidents(&w).await, 1);
            let resolved_before = w.published("vezha.incident.resolved").await.len();
            let mut fut = Box::pin(resolve_stale_incidents(
                &biz, &met, &w.bus, &telemetry, &clear,
            ));
            let mut done = false;
            for _ in 0..k {
                if poll_once(&mut fut).await {
                    done = true;
                    break;
                }
                if mode == "yield" {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            drop(fut);
            let what = format!("{mode}, cancelled after {k} polls (completed: {done})");
            assert!(settled(&w).await, "{what}: a session left busy or a lock");
            assert_pool_is_clean(&biz, &what).await;
            assert_pool_is_clean(&met, &what).await;
            let open = open_incidents(&w).await;
            let closing_events = w
                .count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
                .await;
            assert_eq!(
                closing_events,
                1 - open,
                "{what}: closed without the event, or an event of an open incident"
            );
            let resolved = w.published("vezha.incident.resolved").await.len() - resolved_before;
            assert!(
                resolved as i64 <= 1 - open,
                "{what}: announced a closing that was not stored"
            );
            // the next message closes what is still open, and only once
            resolve_stale_incidents(&biz, &met, &w.bus, &telemetry, &clear).await;
            assert_eq!(open_incidents(&w).await, 0, "{what}");
            assert_eq!(
                w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
                    .await,
                1,
                "{what}"
            );
            if done {
                completed = true;
                break;
            }
        }
        assert!(completed, "{mode}: raise the bound");
    }
}

// ---------------------------------------------------------------------------------------------
// the cooldown under concurrent evaluators
// ---------------------------------------------------------------------------------------------

const REPLICAS: usize = 8;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_eight_evaluators_open_one_incident_per_round_for_a_rule() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));
    let mut pools = Vec::new();
    for n in 0..REPLICAS {
        pools.push((
            pool_of(w._db.url(), &format!("qa-replica-biz-{n}"), 1).await,
            pool_of(w._metrics.url(), &format!("qa-replica-met-{n}"), 1).await,
        ));
    }
    for round in 0..12 {
        reset(&w).await;
        let started_before = started_count(&w).await;
        let requests_before = w.published("vezha.notification.request").await.len();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(REPLICAS));
        let mut tasks = Vec::new();
        for (biz, met) in &pools {
            let (biz, met, nats, rule, barrier) = (
                biz.clone(),
                met.clone(),
                w.bus.clone(),
                rule.clone(),
                barrier.clone(),
            );
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                fire_incident(
                    &biz,
                    &met,
                    &nats,
                    &rule,
                    web,
                    cluster,
                    Severity::Warn,
                    90.0,
                    "default",
                )
                .await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "round {round}: one incident for one cooldown window"
        );
        assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 1);
        assert_eq!(started_count(&w).await - started_before, 1, "round {round}");
        assert_eq!(
            w.published("vezha.notification.request").await.len() - requests_before,
            2,
            "round {round}: one set of requests (two verified channels)"
        );
    }
    for (biz, met) in &pools {
        assert_eq!((biz.stats().in_use, met.stats().in_use), (0, 0));
    }
    assert!(settled(&w).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_eight_evaluators_open_one_incident_per_round_for_a_group() {
    let w = world().await;
    let (_, rules) = group_of_two(&w, 300).await;
    let mut pools = Vec::new();
    for n in 0..REPLICAS {
        pools.push((
            pool_of(w._db.url(), &format!("qa-replica-biz-{n}"), 1).await,
            pool_of(w._metrics.url(), &format!("qa-replica-met-{n}"), 1).await,
        ));
    }
    for round in 0..12 {
        reset(&w).await;
        let started_before = started_count(&w).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(REPLICAS));
        let mut tasks = Vec::new();
        for (biz, met) in &pools {
            let (biz, met, nats, rules, barrier) = (
                biz.clone(),
                met.clone(),
                w.bus.clone(),
                rules.clone(),
                barrier.clone(),
            );
            let telemetry = w.telemetry("server_id", 1, &[]);
            tasks.push(tokio::spawn(async move {
                let mut triggers = HashMap::new();
                triggers.insert(rules[0].id, trigger(&rules[0], Severity::Crit, 99.0));
                triggers.insert(rules[1].id, trigger(&rules[1], Severity::Warn, 85.0));
                barrier.wait().await;
                evaluate_groups(&biz, &met, &nats, &rules, &triggers, &telemetry).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "round {round}"
        );
        assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 1);
        assert_eq!(started_count(&w).await - started_before, 1, "round {round}");
    }
    assert!(settled(&w).await);
}

/// A rule and a group of the same server are different keys and are not serialised on each other:
/// both open, under the same 8-way race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_cooldown_keys_of_a_rule_and_a_group_do_not_block_each_other() {
    let w = world().await;
    let (_, rules) = group_of_two(&w, 300).await;
    let standalone = w.rule("load.1m", "Above", Some(2), None, 300, None).await;
    let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));
    let mut tasks = Vec::new();
    for n in 0..4 {
        let biz = pool_of(w._db.url(), &format!("qa-mix-biz-{n}"), 2).await;
        let met = pool_of(w._metrics.url(), &format!("qa-mix-met-{n}"), 2).await;
        let (nats, rules, standalone) = (w.bus.clone(), rules.clone(), standalone.clone());
        let telemetry = w.telemetry("server_id", 1, &[]);
        tasks.push(tokio::spawn(async move {
            let mut triggers = HashMap::new();
            triggers.insert(rules[0].id, trigger(&rules[0], Severity::Crit, 99.0));
            triggers.insert(rules[1].id, trigger(&rules[1], Severity::Warn, 85.0));
            tokio::join!(
                evaluate_groups(&biz, &met, &nats, &rules, &triggers, &telemetry),
                fire_incident(
                    &biz,
                    &met,
                    &nats,
                    &standalone,
                    web,
                    cluster,
                    Severity::Warn,
                    5.0,
                    "default",
                )
            );
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
    assert!(settled(&w).await);
}

/// The lock of the key is held by somebody else (here a session lock, the way a holder that is not
/// the evaluator takes it) for longer than the five seconds the evaluator waits. What happens then
/// is NOT a skip of the firing: the evaluator goes on without the lock and opens the incident (a
/// duplicate is possible, a missed alert never), and says nothing about it (`lock_cooldown` has no
/// log line). This pins the outcome so a change of it is a decision.
/// The order of a lost race, forced and not timed: the evaluator has passed its first cooldown
/// check and sits in its transaction waiting for the lock of the key (a session holds it); while it
/// waits, another replica's incident of the same key is committed; when the lock is let go the check
/// UNDER the lock sees that incident, the evaluator opens nothing, announces nothing, and its
/// connection goes back to the pool clean (rolled back, not closed: the same backend serves the next
/// caller).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_check_under_the_lock_decides_when_another_replica_committed_first() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));
    let name = cooldown_lock_name(
        cluster,
        web,
        &CooldownKey::Rule {
            rule_id: rule.id,
            dim_hash: "default",
        },
    );
    let holder = connect_postgres(w._db.url(), "qa-holder").await.unwrap();
    let held: bool = holder
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    assert!(held);
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let pid_before: i32 = {
        let conn = biz.get().await.unwrap();
        conn.query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0)
    };
    let task = {
        let (biz, met, nats, rule) = (biz.clone(), w.met_pool.clone(), w.bus.clone(), rule.clone());
        tokio::spawn(async move {
            fire_incident(
                &biz,
                &met,
                &nats,
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
        })
    };
    // in the transaction, in the try-lock loop: its statements name the lock function
    crate::alert_pipeline::wait_for(
        "the evaluator to wait for the lock inside its transaction",
        || async {
            w.count(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
             AND pid <> pg_backend_pid() AND query LIKE '%pg_try_advisory_xact_lock%'",
            )
            .await
                == 1
        },
    )
    .await;
    assert!(!task.is_finished());
    // the other replica wins: its incident of the same key is committed
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, \
                started_at, metadata_json, alert_key, last_notified_at) \
             VALUES (gen_random_uuid(), $1, $2, 'the other replica', 'MetricAlert', 'Warning', \
                false, NOW(), $3, $4, NOW())",
            &[
                &cluster,
                &web,
                &format!(r#"{{"rule_id":"{}","dim_hash":"default"}}"#, rule.id),
                &rule_alert_key(rule.id, "default"),
            ],
        )
        .await
        .unwrap();
    holder
        .query_one(
            "SELECT pg_advisory_unlock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the evaluator ends once the lock is let go")
        .unwrap();
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "the check under the lock saw the other replica's incident"
    );
    assert_eq!(w.count("SELECT count(*) FROM incident_events").await, 0);
    assert_eq!(started_count(&w).await, 0);
    assert_eq!(w.published("vezha.notification.request").await.len(), 0);
    let conn = biz.get().await.unwrap();
    let pid_after: i32 = conn
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        pid_after, pid_before,
        "a lost race rolls back and gives the connection back; it does not close it"
    );
    drop(conn);
    assert!(settled(&w).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_lock_not_had_in_five_seconds_still_opens_the_incident() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let name = cooldown_lock_name(
        w.id("cluster_id"),
        w.id("server_id"),
        &CooldownKey::Rule {
            rule_id: rule.id,
            dim_hash: "default",
        },
    );
    let holder = connect_postgres(w._db.url(), "qa-holder").await.unwrap();
    let held: bool = holder
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    assert!(held);
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let started = std::time::Instant::now();
    fire_incident(
        &biz,
        &w.met_pool,
        &w.bus,
        &rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    assert!(
        started.elapsed() >= COOLDOWN_LOCK_WAIT,
        "the evaluator waited for the whole bound ({:?})",
        started.elapsed()
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "after the bound the incident is opened without the lock"
    );
    assert_eq!(started_count(&w).await, 1);
    assert_eq!(biz.stats().in_use, 0);
    // NOTE pinned: `NOW()` is the START of the transaction, so the incident's `started_at` (and the
    // instant its cooldown is counted from) is the time of the BEGIN, the whole lock wait earlier
    // than the commit (before VEZHA-33 it was the time of the insert statement)
    assert!(
        w.count(
            "SELECT count(*) FROM incidents WHERE started_at < clock_timestamp() - interval '4 seconds'"
        )
        .await
            == 1,
        "started_at is the start of the transaction, the lock wait earlier"
    );
    // the holder's lock is still the holder's
    let still_held: bool = w
        .biz
        .query_one(
            "SELECT NOT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    assert!(still_held);
}

// ---------------------------------------------------------------------------------------------
// notifications
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_rule_with_a_hundred_channels_requests_each_once_after_the_event() {
    let w = world().await;
    w.biz
        .execute(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified) \
             SELECT gen_random_uuid(), $1, 'Email', \
                    json_build_object('email', 'ch' || g || '@vezha.test')::text, true \
             FROM generate_series(1, 100) AS g",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let met = pool_of(w._metrics.url(), "qa-t-alert-met", 1).await;
    fire_incident(
        &biz,
        &met,
        &w.bus,
        &rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    let all = w.published("vezha.").await;
    let subjects: Vec<&str> = all.iter().map(|p| p.subject.as_str()).collect();
    assert_eq!(subjects[0], "vezha.incident.started", "announced first");
    assert!(
        subjects[1..]
            .iter()
            .all(|s| *s == "vezha.notification.request"),
        "{subjects:?}"
    );
    let mut addresses: Vec<String> = all[1..]
        .iter()
        .map(|p| p.json()["config_json"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(addresses.len(), 100);
    addresses.sort();
    addresses.dedup();
    assert_eq!(addresses.len(), 100, "each channel exactly once");
    assert_eq!((biz.stats().in_use, met.stats().in_use), (0, 0));
}

// ---------------------------------------------------------------------------------------------
// failures that persist, pools that are full
// ---------------------------------------------------------------------------------------------

/// The declared change, over many messages: while the event cannot be written no incident is
/// stored, each message tries again (a rolled-back attempt each), and nothing is left over: no
/// lock, no session, no place held; once the failure is gone the next message opens it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_persistent_event_failure_costs_a_rolled_back_attempt_per_message_and_leaks_nothing() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let planted = plant_failure(&w.biz, "incident_events", "INSERT").await;
    for _ in 0..40 {
        fire_incident(
            &biz,
            &w.met_pool,
            &w.bus,
            &rule,
            w.id("server_id"),
            w.id("cluster_id"),
            Severity::Warn,
            90.0,
            "default",
        )
        .await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert_eq!(started_count(&w).await, 0);
    assert_eq!(w.published("vezha.notification.request").await.len(), 0);
    assert!(settled(&w).await);
    assert_eq!(biz.stats().in_use, 0);
    planted.remove(&w.biz).await;
    fire_incident(
        &biz,
        &w.met_pool,
        &w.bus,
        &rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(started_count(&w).await, 1);
}

/// An incident that cannot be closed stays open and is retried by every message; the other
/// incidents of the server are still closed (one that fails does not stop the loop's `continue`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_incident_that_cannot_be_closed_stays_open_and_does_not_stop_the_others() {
    let w = world().await;
    w.channels().await;
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mem = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let web = w.id("server_id");
    let cluster = w.id("cluster_id");
    for rule in [&cpu, &mem] {
        fire_incident(
            &w.biz_pool,
            &w.met_pool,
            &w.bus,
            rule,
            web,
            cluster,
            Severity::Warn,
            90.0,
            "default",
        )
        .await;
    }
    age_all(&w, 400).await;
    assert_eq!(open_incidents(&w).await, 2);
    // the closing of ONE of them fails: a trigger on the incident row of the cpu rule
    w.biz
        .batch_execute(&format!(
            "CREATE FUNCTION qa_no_close() RETURNS trigger LANGUAGE plpgsql AS $b$ BEGIN \
               IF NEW.metadata_json LIKE '%{}%' THEN RAISE EXCEPTION 'planted failure'; END IF; \
               RETURN NEW; END $b$; \
             CREATE TRIGGER qa_no_close BEFORE UPDATE ON incidents \
               FOR EACH ROW EXECUTE FUNCTION qa_no_close();",
            cpu.id
        ))
        .await
        .unwrap();
    let mut clear = Verdicts::default();
    clear.record(cpu.id, "default", false);
    clear.record(mem.id, "default", false);
    let telemetry = w.telemetry("server_id", 2, &[]);
    for _ in 0..5 {
        resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &clear).await;
    }
    assert_eq!(
        open_incidents(&w).await,
        1,
        "the incident that cannot be closed stays open; the other one is closed"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
            .await,
        1
    );
    assert_eq!(w.published("vezha.incident.resolved").await.len(), 1);
    assert!(settled(&w).await);
    w.biz
        .batch_execute("DROP TRIGGER qa_no_close ON incidents; DROP FUNCTION qa_no_close();")
        .await
        .unwrap();
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &clear).await;
    assert_eq!(
        open_incidents(&w).await,
        0,
        "closed once the failure is gone"
    );
}

/// The evaluator against pools that are full: every step ends at the pool's acquire bound (no
/// hang), skips, and after the holders let go the same pools serve it again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_evaluator_against_saturated_pools_ends_at_the_bound_and_recovers() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1)
        .await
        .with_acquire_limit(Duration::from_millis(400));
    let met = pool_of(w._metrics.url(), "qa-t-alert-met", 1)
        .await
        .with_acquire_limit(Duration::from_millis(400));
    let holding_biz = biz.get().await.unwrap();
    let holding_met = met.get().await.unwrap();
    let windows = ClusterWindows::new();
    let rules = vec![rule.clone()];
    let started = std::time::Instant::now();
    for seq in 1..=4u64 {
        let telemetry = w.telemetry("server_id", seq, &[("cpu.total", &[], 99.0)]);
        tokio::time::timeout(
            Duration::from_secs(30),
            evaluate(&biz, &met, &windows, &w.bus, &telemetry, &rules),
        )
        .await
        .expect("a saturated pool does not hang the evaluator")
        .unwrap();
    }
    eprintln!(
        "QA T-ALERT saturated: 4 messages in {:?}",
        started.elapsed()
    );
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert_eq!(started_count(&w).await, 0);
    drop(holding_biz);
    drop(holding_met);
    for seq in 5..=8u64 {
        let telemetry = w.telemetry("server_id", seq, &[("cpu.total", &[], 99.0)]);
        evaluate(&biz, &met, &windows, &w.bus, &telemetry, &rules)
            .await
            .unwrap();
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!((biz.stats().in_use, met.stats().in_use), (0, 0));
    assert!(settled(&w).await);
}

// ---------------------------------------------------------------------------------------------
// the two source-pinned rules, as behaviour (the mutants M7 and M10 were killed by the plain pin only)
// ---------------------------------------------------------------------------------------------

/// A NATS client whose server answers the handshake and then never reads again (as in `t_alert`).
async fn stalled_nats() -> (async_nats::Client, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let info = format!(
            "INFO {{\"server_id\":\"STALLED\",\"server_name\":\"stalled\",\"version\":\"2.10.20\",\
             \"proto\":1,\"go\":\"go1.22\",\"host\":\"127.0.0.1\",\"port\":{port},\"headers\":true,\
             \"max_payload\":1048576,\"client_id\":1,\"client_ip\":\"127.0.0.1\"}}\r\n"
        );
        socket.write_all(info.as_bytes()).await.expect("INFO");
        let mut seen = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !seen.windows(6).any(|window| window == b"PING\r\n") {
            let n = socket.read(&mut buffer).await.expect("handshake");
            assert!(n > 0, "the client went away during the handshake");
            seen.extend_from_slice(&buffer[..n]);
        }
        socket.write_all(b"PONG\r\n").await.expect("PONG");
        std::future::pending::<()>().await;
    });
    let client = async_nats::connect(format!("127.0.0.1:{port}"))
        .await
        .expect("connect to the stalled server");
    (client, server)
}

async fn fill_until_a_publish_blocks(client: &async_nats::Client) {
    let payload = bytes::Bytes::from(vec![b'x'; 256 * 1024]);
    for _ in 0..20_000 {
        let publish = client.publish("fill", payload.clone());
        if !matches!(
            tokio::time::timeout(Duration::from_millis(400), publish).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
    panic!("a publish never blocked");
}

/// The notification step parked in a publish holds no connection. The order is forced: the only place
/// of the pool is held by the test, the step queues for it (`waiters == 1`), the test lets go, the
/// step (first in line) takes the place, reads the channels and parks in the blocked publish; a
/// caller that asks for a connection AFTER it must be served, and the step must still be parked.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_notification_step_parked_in_a_publish_holds_no_connection() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1).await;
    let (stalled, _server) = stalled_nats().await;
    fill_until_a_publish_blocks(&stalled).await;
    let held = biz.get().await.expect("the only place");
    let step = {
        let (biz, nats, rule) = (biz.clone(), stalled.clone(), rule.clone());
        tokio::spawn(async move {
            send_notification_requests(
                &biz,
                &crate::nats_stub::bus_of(&nats),
                &NotifyTo::rule(&rule),
                "subject",
                "body",
            )
            .await;
        })
    };
    crate::alert_pipeline::wait_for("the step to queue for the place", || async {
        biz.stats().waiters == 1
    })
    .await;
    drop(held);
    let served = tokio::time::timeout(Duration::from_secs(5), biz.get())
        .await
        .expect("a step parked in a publish holds the connection of its lookups")
        .expect("a connection");
    drop(served);
    assert!(
        !step.is_finished(),
        "the step is parked in the blocked publish"
    );
    step.abort();
}

/// The sample copy waits for the BUSINESS pool holding no METRICS connection (the other order of the
/// same rule as `a_step_that_waits_for_the_metrics_pool_holds_no_business_connection`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_copy_that_waits_for_the_business_pool_holds_no_metrics_connection() {
    let w = world().await;
    let web = w.id("server_id");
    w.samples(&[(web, "cpu.total", 91.0, 100.0)]).await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1)
        .await
        .with_acquire_limit(Duration::from_millis(1500));
    let met = pool_of(w._metrics.url(), "qa-t-alert-met", 1).await;
    let held = biz.get().await.expect("the only business place");
    let copy = {
        let (biz, met) = (biz.clone(), met.clone());
        let incident = Uuid::new_v4();
        tokio::spawn(async move {
            copy_metric_snapshots(&biz, &met, incident, web, "cpu.total", 300).await;
        })
    };
    crate::alert_pipeline::wait_for("the copy to wait for the business pool", || async {
        biz.stats().waiters == 1
    })
    .await;
    assert_eq!(
        met.stats().in_use,
        0,
        "the copy holds no metrics connection while it waits for the business pool"
    );
    let conn = tokio::time::timeout(Duration::from_secs(1), met.get())
        .await
        .expect("the metrics pool is free for others")
        .expect("a metrics connection");
    drop(conn);
    tokio::time::timeout(Duration::from_secs(10), copy)
        .await
        .expect("the copy ends at the acquire bound")
        .unwrap();
    drop(held);
}

/// A group incident is closed only when its condition is ESTABLISHED: with no connection to read its
/// rules (the pool is full and its acquire bound runs out) it stays open, and with a connection and no
/// rule left of the group it may close (the mutant M11 answered "clear" on no connection).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_group_incident_whose_rules_cannot_be_read_stays_open() {
    let w = world().await;
    let biz = pool_of(w._db.url(), "qa-t-alert-biz", 1)
        .await
        .with_acquire_limit(Duration::from_millis(300));
    let group = GroupIncidentRef {
        group_id: Uuid::new_v4(),
        rule_ids: vec![Uuid::new_v4()],
        metric_keys: vec!["cpu.total".to_string()],
    };
    let verdicts = Verdicts::default();
    let held = biz.get().await.expect("the only place");
    // (E-INC-3, QF-7, 701.1: `group_condition_is_clear` returned a bool; `group_condition_state` says WHY it is clear,
    // and the same two answers are `StillMet` and not `StillMet`)
    assert!(
        group_condition_state(&biz, &group, &verdicts).await == GroupState::StillMet,
        "no connection: nothing is established, the incident stays open"
    );
    drop(held);
    assert!(
        group_condition_state(&biz, &group, &verdicts).await == GroupState::RulesGone,
        "no rule of the group is left: the condition is empty and the incident may close"
    );
}
