//! VEZHA-208 E-INC: ONE open incident per alert condition, a persisting breach notifies the SAME incident again after
//! the cooldown (`last_notified_at`, `repeat_count`, an `AlertRepeated` event) and the incident closes on recovery; an
//! agent that has not been seen for its cluster's offline threshold has its own incident (`offline_pass`, a
//! `Connectivity` incident with the key `agent-offline`), under the same rule.
//!
//! Before this change a breach that went on opened a NEW incident every cooldown and left the old ones open (506
//! incidents, 301 open, in 56 minutes from 6 rules: finding 3 of the local-stack run), and a killed agent was offline
//! for minutes with no incident (finding 12). Database tier; the time is the database's `NOW()` for the cooldown (a
//! test backdates the stored times, it never waits) and an ARGUMENT for the offline pass (`now`), so no test depends
//! on how long it ran. No test asserts on a process-global counter.
//!
//! A child module of the evaluator tests (shares `world()`, `Feed`, the fixture).

use super::dev133::{CPU, Feed, auto_resolved_events, closed, open, resolved_notices};
use super::*;

const IGNORE: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

async fn fire(w: &World, rule: &EvaluatorRule, severity: Severity, avg: f64) {
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        rule,
        w.id("server_id"),
        w.id("cluster_id"),
        severity,
        avg,
        "default",
    )
    .await;
}

/// Everything an open incident has been told about itself so far, as the tests read it.
async fn incident_rows(w: &World) -> Vec<(String, String, i32, bool, bool)> {
    w.biz
        .query(
            "SELECT alert_key, severity, repeat_count, ended_at IS NULL AS open,
                    last_notified_at IS NOT NULL AS notified
             FROM incidents ORDER BY started_at, id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.get::<_, Option<String>>("alert_key").unwrap_or_default(),
                r.get("severity"),
                r.get("repeat_count"),
                r.get("open"),
                r.get("notified"),
            )
        })
        .collect()
}

async fn events_of(w: &World, kind: &str) -> i64 {
    w.biz
        .query_one(
            "SELECT count(*) FROM incident_events WHERE event_type = $1",
            &[&kind],
        )
        .await
        .unwrap()
        .get(0)
}

/// The subjects of the notification requests published so far, in order.
async fn subjects(w: &World) -> Vec<String> {
    w.published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["subject"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Moves the open incidents' last notice (and start) `secs` further into the past: a cooldown that has run, without
/// waiting for it.
async fn backdate(w: &World, secs: i32) {
    w.biz
        .execute(
            "UPDATE incidents SET started_at = started_at - make_interval(secs => $1),
                    last_notified_at = last_notified_at - make_interval(secs => $1)
             WHERE ended_at IS NULL",
            &[&f64::from(secs)],
        )
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// A persisting breach: one incident, notified again after each cooldown
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_persisting_breach_opens_one_incident_and_notifies_it_again_after_each_cooldown() {
    let _ = IGNORE;
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;

    fire(&w, &rule, Severity::Crit, 97.25).await;
    assert_eq!(
        incident_rows(&w).await,
        [(
            format!("rule:{}:default", rule.id),
            "Critical".to_string(),
            0,
            true,
            true
        )]
    );
    assert_eq!(w.published("vezha.incident.started").await.len(), 1);
    assert_eq!(
        subjects(&w).await.len(),
        2,
        "the owner's two verified channels"
    );

    // inside the cooldown: the same breach, again and again, changes nothing at all
    backdate(&w, 200).await;
    for _ in 0..5 {
        fire(&w, &rule, Severity::Crit, 98.0).await;
    }
    assert_eq!(incident_rows(&w).await.len(), 1);
    assert_eq!(events_of(&w, "AlertRepeated").await, 0);
    assert_eq!(subjects(&w).await.len(), 2, "no notice inside the cooldown");

    // past it: the SAME incident notifies again, the counter moves, nothing new is opened or announced as started
    backdate(&w, 150).await;
    fire(&w, &rule, Severity::Crit, 99.5).await;
    assert_eq!(
        incident_rows(&w).await,
        [(
            format!("rule:{}:default", rule.id),
            "Critical".to_string(),
            1,
            true,
            true
        )]
    );
    assert_eq!(events_of(&w, "AlertRepeated").await, 1);
    assert_eq!(
        w.published("vezha.incident.started").await.len(),
        1,
        "a repeat is not a new incident"
    );
    let all = subjects(&w).await;
    assert_eq!(
        all.len(),
        4,
        "two more notices, one per verified channel: {all:?}"
    );
    assert!(
        all[2..]
            .iter()
            .all(|s| s == "Alert: cpu.total Critical threshold (repeat 1)")
    );
    let message: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AlertRepeated'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        message,
        "Still breaching: avg=99.50, threshold=95; notified again (repeat 1, severity Critical)"
    );

    // and again: the counter counts
    for expected in [2, 3] {
        backdate(&w, 301).await;
        fire(&w, &rule, Severity::Crit, 99.5).await;
        let rows = incident_rows(&w).await;
        assert_eq!(rows.len(), 1, "still ONE incident");
        assert_eq!(rows[0].2, expected);
    }
    assert_eq!(open(&w).await, 1);
    assert_eq!(closed(&w).await, 0);
    assert_eq!(events_of(&w, "AlertTriggered").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_window_of_a_repeat_is_the_cooldown_of_the_rule_and_at_least_sixty_seconds() {
    let w = world().await;
    let short = w.rule("cpu.total", "Above", Some(80), None, 10, None).await;
    fire(&w, &short, Severity::Warn, 90.0).await;
    // 10 s is raised to 60 s: at 59 s nothing, at 61 s a repeat
    backdate(&w, 50).await;
    fire(&w, &short, Severity::Warn, 90.0).await;
    assert_eq!(incident_rows(&w).await[0].2, 0);
    backdate(&w, 11).await;
    fire(&w, &short, Severity::Warn, 90.0).await;
    assert_eq!(incident_rows(&w).await[0].2, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_that_closed_is_followed_by_a_new_one_on_the_next_breach() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[CPU]).await;
    assert_eq!((open(&w).await, closed(&w).await), (1, 0));

    // the breach goes on past the cooldown: still the one incident (the evaluation notifies it again)
    backdate(&w, 400).await;
    agent.send_n(3, &[CPU]).await;
    assert_eq!(
        (open(&w).await, closed(&w).await),
        (1, 0),
        "no second incident"
    );
    assert_eq!(incident_rows(&w).await[0].2, 1, "one repeat");

    // recovery closes it (the cooldown is long past), with the resolved event, once
    let low: super::dev133::Point = ("cpu.total", &[], 0.0);
    agent.send_n(6, &[low]).await;
    assert_eq!((open(&w).await, closed(&w).await), (0, 1));
    assert_eq!(auto_resolved_events(&w).await, 1);
    assert_eq!(resolved_notices(&w).await, 2, "one per verified channel");
    agent.send_n(3, &[low]).await;
    assert_eq!(
        auto_resolved_events(&w).await,
        1,
        "a second clear closes nothing again"
    );

    // the breach comes back: a NEW incident, again exactly one open
    agent.send_n(10, &[CPU]).await;
    assert_eq!((open(&w).await, closed(&w).await), (1, 1));
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        2,
        "the history has both"
    );
    assert_eq!(w.published("vezha.incident.started").await.len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_is_closed_once_whatever_the_number_of_evaluators_that_find_it_clear() {
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 90.0).await;
    let id: Uuid = w
        .biz
        .query_one("SELECT id FROM incidents", &[])
        .await
        .unwrap()
        .get(0);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = w.biz_pool.clone();
        tasks.push(tokio::spawn(async move {
            close_incident(&pool, id, "recovered").await
        }));
    }
    let mut closed_by = 0;
    for task in tasks {
        closed_by += usize::from(task.await.unwrap());
    }
    assert_eq!(closed_by, 1, "exactly one evaluator closed it");
    assert_eq!(auto_resolved_events(&w).await, 1, "and one event says so");
    assert!(
        !close_incident(&w.biz_pool, id, "again").await,
        "a closed incident closes no more"
    );
    assert_eq!(auto_resolved_events(&w).await, 1);
}

// ---------------------------------------------------------------------------
// Severity: an escalation is announced at once (E-INC-2, F-1), never lowered, and every notice carries the stored one
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_warning_that_becomes_critical_is_announced_at_once_and_every_notice_carries_the_stored_severity()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    let title: String = w
        .biz
        .query_one("SELECT title FROM incidents", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(title, "cpu.total Warning threshold breached");

    fire(&w, &rule, Severity::Crit, 97.0).await;
    let rows = incident_rows(&w).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].1.as_str(), rows[0].2),
        ("Critical", 1),
        "raised, and the announcement counts as a notice"
    );
    let title: String = w
        .biz
        .query_one("SELECT title FROM incidents", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(title, "cpu.total Critical threshold breached");
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    // announced at once, to both channels, long before the cooldown of 300 s
    let all = subjects(&w).await;
    assert_eq!(
        all.len(),
        4,
        "the raise tells the owner on both channels: {all:?}"
    );
    assert!(
        all[2..]
            .iter()
            .all(|s| s == "Alert: cpu.total Critical threshold (severity raised, repeat 1)"),
        "{all:?}"
    );

    // it never goes down again, and a breach of the lower severity tells nobody inside the window
    fire(&w, &rule, Severity::Warn, 85.0).await;
    assert_eq!(incident_rows(&w).await[0].1, "Critical");
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    assert_eq!(subjects(&w).await.len(), 4);

    // the notice at the cooldown carries the STORED (highest) severity, not the one this breach observes (F-5)
    backdate(&w, 301).await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    let all = subjects(&w).await;
    assert_eq!(all.len(), 6);
    assert!(
        all[4..]
            .iter()
            .all(|s| s == "Alert: cpu.total Critical threshold (repeat 2)"),
        "{all:?}"
    );
    let bodies: Vec<String> = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["body"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(
        bodies[4].contains("still breaching, avg=85.00, threshold=80 (repeat 2)"),
        "{}",
        bodies[4]
    );
    assert_eq!(incident_rows(&w).await[0].1, "Critical");
}

// ---------------------------------------------------------------------------
// Acknowledged: open, quiet
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_acknowledged_incident_stays_open_and_is_not_notified_again() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    backdate(&w, 5000).await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    assert_eq!(incident_rows(&w).await[0].2, 0, "nobody is told again");
    assert_eq!(subjects(&w).await.len(), 2);
    assert_eq!(open(&w).await, 1);
}

// ---------------------------------------------------------------------------
// The identity of the condition: rule, dimension, group
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_rules_and_two_dimensions_are_four_conditions_each_with_one_open_incident() {
    let w = world().await;
    let a = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let b = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    for dim in ["default", "d1", "d2"] {
        for _ in 0..3 {
            fire_incident(
                &w.biz_pool,
                &w.met_pool,
                &w.bus,
                &a,
                w.id("server_id"),
                w.id("cluster_id"),
                Severity::Warn,
                90.0,
                dim,
            )
            .await;
        }
    }
    for _ in 0..3 {
        fire(&w, &b, Severity::Warn, 90.0).await;
    }
    let rows = incident_rows(&w).await;
    assert_eq!(rows.len(), 4, "{rows:?}");
    let mut keys: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 4);
    // each is repeated on its own
    backdate(&w, 301).await;
    fire(&w, &b, Severity::Warn, 90.0).await;
    let after = incident_rows(&w).await;
    assert_eq!(
        after.iter().filter(|r| r.2 == 1).count(),
        1,
        "only the rule that was breached again"
    );
    assert_eq!(open(&w).await, 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_has_one_open_incident_and_notifies_it_again_after_the_cooldown_of_the_group() {
    let w = world().await;
    w.channels().await;
    let (group_id, rules) = super::dev111::group_of_two(&w, 300).await;
    for _ in 0..4 {
        super::dev111::fire_groups(&w, &rules).await;
    }
    let rows = incident_rows(&w).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, format!("group:{group_id}"));
    assert_eq!(events_of(&w, "GroupAlertTriggered").await, 1);

    backdate(&w, 301).await;
    for _ in 0..4 {
        super::dev111::fire_groups(&w, &rules).await;
    }
    let rows = incident_rows(&w).await;
    assert_eq!(rows.len(), 1, "still one group incident: {rows:?}");
    assert_eq!(rows[0].2, 1);
    let all = subjects(&w).await;
    assert!(
        all.iter()
            .any(|s| s.starts_with("Alert Group:") && s.ends_with("(repeat 1)")),
        "{all:?}"
    );
    assert_eq!(w.published("vezha.incident.started").await.len(), 1);
}

// ---------------------------------------------------------------------------
// Two evaluators at once: exactly one open incident
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_evaluators_of_one_breach_open_exactly_one_incident_and_announce_it_once() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    for round in 0..3 {
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let (biz, met, bus, rule) = (
                w.biz_pool.clone(),
                w.met_pool.clone(),
                w.bus.clone(),
                rule.clone(),
            );
            let (server, cluster) = (w.id("server_id"), w.id("cluster_id"));
            tasks.push(tokio::spawn(async move {
                fire_incident(
                    &biz,
                    &met,
                    &bus,
                    &rule,
                    server,
                    cluster,
                    Severity::Crit,
                    97.0,
                    "default",
                )
                .await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(open(&w).await, 1, "round {round}");
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "round {round}"
        );
        assert_eq!(events_of(&w, "AlertTriggered").await, 1, "round {round}");
        backdate(&w, 301).await;
    }
    // the first round opened it, the two others repeated it, once each, whatever the number of racers
    assert_eq!(w.published("vezha.incident.started").await.len(), 1);
    assert_eq!(incident_rows(&w).await[0].2, 2);
    assert_eq!(events_of(&w, "AlertRepeated").await, 2);
    assert_eq!(
        subjects(&w).await.len(),
        6,
        "three notices times two channels"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_unique_index_alone_refuses_a_second_open_incident_of_a_key_even_without_the_lock() {
    let w = world().await;
    let cluster = w.id("cluster_id");
    let server = w.id("server_id");
    let insert = "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, alert_key)
                  VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false, NOW(), 'rule:x:default')";
    w.biz
        .execute(insert, &[&Uuid::new_v4(), &cluster, &server])
        .await
        .unwrap();
    let second = w
        .biz
        .execute(insert, &[&Uuid::new_v4(), &cluster, &server])
        .await;
    let error = second.expect_err("a second open incident of one key is refused");
    assert_eq!(error.code().map(|c| c.code()), Some("23505"));
    // another server, another key, a closed one and a row without a key are all free
    w.biz
        .execute(insert, &[&Uuid::new_v4(), &cluster, &w.id("db_server_id")])
        .await
        .unwrap();
    w.biz
        .execute(
            "UPDATE incidents SET ended_at = NOW() WHERE server_id = $1",
            &[&server],
        )
        .await
        .unwrap();
    w.biz
        .execute(insert, &[&Uuid::new_v4(), &cluster, &server])
        .await
        .unwrap();
    for _ in 0..2 {
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at)
                 VALUES (gen_random_uuid(), $1, $2, 'legacy', 'MetricAlert', 'Warning', false, NOW())",
                &[&cluster, &server],
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_loser_of_the_insert_race_announces_nothing_and_leaves_the_winners_incident_alone() {
    // two transactions insert the same key without the advisory lock: the second waits for the first's commit and then
    // gets no row (`ON CONFLICT DO NOTHING`): `insert_incident` answers `None`, so no event, no notice, no started
    // event
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let key = rule_alert_key(rule.id, "default");
    let lock_name = "vezha:test:no-lock".to_string();
    let condition = |title: &'static str| Condition {
        cluster_id: w.id("cluster_id"),
        server_id: w.id("server_id"),
        key: &key,
        kind: METRIC_ALERT_TYPE,
        is_global: false,
        lock_name: &lock_name,
        title,
        severity: Severity::Warn,
        metadata: "{}",
        threshold: None,
        opened: ("AlertTriggered", "opened"),
        detail: "d",
        cooldown_secs: 300,
    };
    let mut first = w.biz_pool.get().await.unwrap();
    let mut second = w.biz_pool.get().await.unwrap();
    let tx1 = first.begin().await.unwrap();
    let tx2 = second.begin().await.unwrap();
    assert!(insert_incident(&*tx1, &condition("winner")).await.is_some());
    // the loser's insert waits on the winner's uncommitted row; the winner commits meanwhile (whichever of the two
    // runs first, the answer is the same: the key is taken)
    let loser = condition("loser");
    let (lost, ()) = tokio::join!(insert_incident(&*tx2, &loser), async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        tx1.commit().await.unwrap();
    });
    assert!(lost.is_none(), "the key already has its open incident");
    let _ = tx2.rollback().await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL AND title = 'winner'")
            .await,
        1
    );
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(
        events_of(&w, "AlertTriggered").await,
        1,
        "the loser stored no event"
    );
}

// ---------------------------------------------------------------------------
// The agent offline condition
// ---------------------------------------------------------------------------

/// The fixture's web server last seen at `seen` (the database's text of a `Timestamp`), the cluster's threshold
/// `threshold`.
async fn seen_at(w: &World, seen: Timestamp, threshold: i32) {
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1, platform_paused = false WHERE id = $2",
            &[&seen, &w.id("server_id")],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = $1 WHERE id = $2",
            &[&threshold, &w.id("cluster_id")],
        )
        .await
        .unwrap();
}

/// The offline pass of the world's evaluator at `now`, its judgement CONFIRMED (two sightings 30 s apart, F-3; see
/// `World::offline_confirmed`): these tests are about the lifecycle of the incident, the hysteresis has its own tests.
async fn pass(w: &World, now: Timestamp) {
    w.offline_confirmed(now).await;
}

async fn offline_incidents(w: &World) -> Vec<(bool, bool, String, bool, String)> {
    w.biz
        .query(
            "SELECT ended_at IS NULL AS open, is_global, type, server_id = $1 AS web, alert_key
             FROM incidents WHERE alert_key = 'agent-offline' ORDER BY started_at, id",
            &[&w.id("server_id")],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.get("open"),
                r.get("is_global"),
                r.get("type"),
                r.get("web"),
                r.get("alert_key"),
            )
        })
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_offline_for_the_threshold_opens_one_incident_and_it_closes_when_the_agent_returns()
 {
    let w = world().await;
    w.channels().await;
    let seen = datetime::now();
    seen_at(&w, seen, 120).await;

    // one second short of the threshold: nothing
    pass(&w, datetime::plus_seconds(seen, 119)).await;
    assert!(offline_incidents(&w).await.is_empty());

    // at the threshold: ONE incident, global, of the type the API has always listed, with its event and its notices
    pass(&w, datetime::plus_seconds(seen, 120)).await;
    assert_eq!(
        offline_incidents(&w).await,
        [(
            true,
            true,
            "Connectivity".to_string(),
            true,
            "agent-offline".to_string()
        )]
    );
    assert_eq!(events_of(&w, "AgentOffline").await, 1);
    let started = w.published("vezha.incident.started").await;
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].json()["metric_key"], "agent.offline");
    assert_eq!(started[0].json()["severity"], "Critical");
    assert_eq!(
        subjects(&w).await,
        ["Alert: agent offline", "Alert: agent offline"]
    );
    let body: String = w.published("vezha.notification.request").await[0].json()["body"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        body.starts_with(
            "Server web-01: No heartbeat from the agent for 120 s (offline after 120 s)"
        ),
        "{body}"
    );

    // the passes that follow, whatever the silence, open nothing and say nothing
    for extra in [121, 130, 600, 3599] {
        pass(&w, datetime::plus_seconds(seen, extra)).await;
    }
    assert_eq!(offline_incidents(&w).await.len(), 1);
    assert_eq!(subjects(&w).await.len(), 2);

    // the agent returns: closed, with the resolved event, the NATS message and the notice
    let back = datetime::plus_seconds(seen, 700);
    seen_at(&w, back, 120).await;
    pass(&w, datetime::plus_seconds(back, 10)).await;
    assert_eq!(
        offline_incidents(&w).await,
        [(
            false,
            true,
            "Connectivity".to_string(),
            true,
            "agent-offline".to_string()
        )]
    );
    assert_eq!(auto_resolved_events(&w).await, 1);
    assert_eq!(w.published("vezha.incident.resolved").await.len(), 1);
    assert_eq!(resolved_notices(&w).await, 2);
    let message: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(message, "The agent is back online");
    // a pass that finds it online again does nothing more
    pass(&w, datetime::plus_seconds(back, 20)).await;
    assert_eq!(auto_resolved_events(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_flaps_never_has_two_open_incidents_and_each_outage_is_its_own() {
    let w = world().await;
    w.channels().await;
    let mut seen = datetime::now();
    for outage in 1..=4 {
        seen_at(&w, seen, 120).await;
        pass(&w, datetime::plus_seconds(seen, 30)).await;
        assert_eq!(open(&w).await, 0, "online at outage {outage}");
        let dead = datetime::plus_seconds(seen, 200);
        pass(&w, dead).await;
        pass(&w, dead).await;
        assert_eq!(open(&w).await, 1, "offline at outage {outage}");
        assert_eq!(w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL AND alert_key = 'agent-offline'").await, 1);
        seen = datetime::plus_seconds(seen, 1000);
    }
    seen_at(&w, seen, 120).await;
    pass(&w, datetime::plus_seconds(seen, 5)).await;
    assert_eq!(open(&w).await, 0);
    let all = offline_incidents(&w).await;
    assert_eq!(
        all.len(),
        4,
        "four outages, four incidents, all closed: {all:?}"
    );
    assert!(all.iter().all(|r| !r.0));
    assert_eq!(events_of(&w, "AgentOffline").await, 4);
    assert_eq!(auto_resolved_events(&w).await, 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_server_a_server_never_seen_and_a_small_threshold_are_judged_by_the_one_definition()
 {
    let w = world().await;
    let seen = datetime::now();
    // never seen: not offline however late it is
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = NULL WHERE id = $1",
            &[&w.id("server_id")],
        )
        .await
        .unwrap();
    pass(&w, datetime::plus_seconds(seen, 1_000_000)).await;
    assert!(offline_incidents(&w).await.is_empty());

    // paused by the platform: not offline
    seen_at(&w, seen, 120).await;
    w.biz
        .execute(
            "UPDATE servers SET platform_paused = true WHERE id = $1",
            &[&w.id("server_id")],
        )
        .await
        .unwrap();
    pass(&w, datetime::plus_seconds(seen, 10_000)).await;
    assert!(offline_incidents(&w).await.is_empty());

    // a threshold of 5 s is 60 s for alerting
    seen_at(&w, seen, 5).await;
    pass(&w, datetime::plus_seconds(seen, 59)).await;
    assert!(offline_incidents(&w).await.is_empty());
    pass(&w, datetime::plus_seconds(seen, 60)).await;
    assert_eq!(offline_incidents(&w).await.len(), 1);

    // an open incident of a server that is then paused closes
    w.biz
        .execute(
            "UPDATE servers SET platform_paused = true WHERE id = $1",
            &[&w.id("server_id")],
        )
        .await
        .unwrap();
    pass(&w, datetime::plus_seconds(seen, 61)).await;
    assert_eq!(open(&w).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_stays_offline_is_reminded_hourly_and_an_acknowledged_one_is_not() {
    let w = world().await;
    w.channels().await;
    let seen = datetime::now();
    seen_at(&w, seen, 120).await;
    pass(&w, datetime::plus_seconds(seen, 200)).await;
    assert_eq!(subjects(&w).await.len(), 2);

    // a pass at ANY later time, with the stored notice younger than an hour (the database's clock), adds nothing
    pass(&w, datetime::plus_seconds(seen, 100_000)).await;
    assert_eq!(subjects(&w).await.len(), 2);
    assert_eq!(incident_rows(&w).await[0].2, 0);

    // the notice an hour old: the same incident is reminded, with its repeat number
    backdate(&w, 3601).await;
    pass(&w, datetime::plus_seconds(seen, 100_000)).await;
    let all = subjects(&w).await;
    assert_eq!(all.len(), 4, "{all:?}");
    assert!(
        all[2..]
            .iter()
            .all(|s| s == "Alert: agent offline (repeat 1)")
    );
    assert_eq!(offline_incidents(&w).await.len(), 1);
    assert_eq!(incident_rows(&w).await[0].2, 1);
    assert_eq!(
        w.published("vezha.incident.started").await.len(),
        1,
        "a reminder is not a start"
    );

    // acknowledged: quiet for good
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    backdate(&w, 7200).await;
    pass(&w, datetime::plus_seconds(seen, 100_000)).await;
    assert_eq!(subjects(&w).await.len(), 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_offline_passes_open_exactly_one_incident() {
    let w = world().await;
    w.channels().await;
    let seen = datetime::now();
    seen_at(&w, seen, 120).await;
    let now = datetime::plus_seconds(seen, 500);
    // eight evaluators, each with its own memory of the passes: all have seen the agent stale once, then all take the
    // confirming pass at the same moment
    let mut watches = Vec::new();
    for _ in 0..8 {
        let mut watch = OfflineWatch::new(0);
        offline_pass(&w.biz_pool, &w.bus, now, &mut watch).await;
        watches.push(watch);
    }
    assert!(
        offline_incidents(&w).await.is_empty(),
        "a first sighting opens nothing"
    );
    let later = datetime::plus_seconds(now, 30);
    let mut tasks = Vec::new();
    for mut watch in watches {
        let (pool, bus) = (w.biz_pool.clone(), w.bus.clone());
        tasks.push(tokio::spawn(async move {
            offline_pass(&pool, &bus, later, &mut watch).await
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(offline_incidents(&w).await.len(), 1);
    assert_eq!(events_of(&w, "AgentOffline").await, 1);
    assert_eq!(w.published("vezha.incident.started").await.len(), 1);
    assert_eq!(subjects(&w).await.len(), 2, "told once, per channel");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_offline_scan_agrees_with_the_one_rule_at_the_edges_of_the_second() {
    // the scan SQL is a prefilter of `is_agent_offline`; around the threshold, with a last-seen that has a fraction
    // of a second, the database may leave a row for the next pass but must never return one the rule calls online as
    // offline
    let w = world().await;
    let base = datetime::now();
    for fraction_ms in [0_i64, 1, 499, 500, 501, 999] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents")
            .await
            .unwrap();
        let seen = datetime::plus_seconds(base, 0);
        seen_at(&w, seen, 120).await;
        w.biz
            .execute(
                "UPDATE servers SET last_seen_at = date_trunc('second', last_seen_at) + make_interval(secs => $1)
                 WHERE id = $2",
                &[&(fraction_ms as f64 / 1000.0), &w.id("server_id")],
            )
            .await
            .unwrap();
        let stored: Timestamp = w
            .biz
            .query_one(
                "SELECT last_seen_at FROM servers WHERE id = $1",
                &[&w.id("server_id")],
            )
            .await
            .unwrap()
            .get(0);
        let seen_secs = datetime::unix_secs(stored);
        for offset in 118..=122 {
            let now = datetime::plus_seconds(stored, offset);
            w.biz
                .batch_execute("DELETE FROM incident_events; DELETE FROM incidents")
                .await
                .unwrap();
            pass(&w, now).await;
            let by_the_rule = vezha_domain::alerting_incident::is_agent_offline(
                Some(seen_secs),
                datetime::unix_secs(now),
                120,
                false,
            );
            let opened = !offline_incidents(&w).await.is_empty();
            assert!(
                !opened || by_the_rule,
                "fraction {fraction_ms} ms, offset {offset}: opened an incident for an agent the rule calls online"
            );
            assert_eq!(
                opened,
                offset >= 120,
                "fraction {fraction_ms} ms, offset {offset} (whole-second offsets from the stored instant)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The failure of a statement says why (finding 13)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_incident_statement_logs_the_sqlstate_and_a_bounded_message_and_leaves_nothing_behind()
 {
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    // the event table is gone: the first event cannot be stored, so the whole opening rolls back
    w.biz
        .execute(
            "ALTER TABLE incident_events RENAME TO incident_events_gone",
            &[],
        )
        .await
        .unwrap();
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    fire(&w, &rule, Severity::Warn, 90.0).await;
    let text = log.text();
    assert!(
        text.contains("[0x00050002] failed to store an incident event"),
        "{text}"
    );
    assert!(
        text.contains("sqlstate=42P01"),
        "the SQLSTATE of the missing relation: {text}"
    );
    assert!(text.contains("incident_events"), "{text}");
    assert!(
        !text.contains("db error"),
        "the driver's bare text is not the whole line: {text}"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        0,
        "no incident without its event"
    );
    assert!(w.published("vezha.incident.started").await.is_empty());
}
