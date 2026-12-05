//! VEZHA-208 E-INC, QA attack tests (rulebook 701.4: positive, negative and hostile cases) on top of the developer's
//! `einc.rs`. Database tier. Same rules as there: the cooldown tests move the stored times back and never wait, the
//! offline pass takes `now` as an argument, and no test asserts on a process-global counter.
//!
//! Two kinds of test live here. The ATTACKS that hold (a storm of racers, a close that races repeats, a hostile
//! table of legacy rows) assert the invariant. The CHARACTERISATIONS (named `qa_pin_...`) pin what the code does TODAY
//! where QA judges that behaviour a finding (see `## VEZHA-208 E-INC QA and TL review` in rust-backend/TESTING.md): each
//! says in a comment what it pins and which finding it belongs to, so that a fix has to change the test on purpose.
//!
//! A child module of the evaluator tests (shares `world()`, the fixture and the production functions).

use super::*;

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

async fn subjects(w: &World) -> Vec<String> {
    w.published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["subject"].as_str().unwrap_or_default().to_string())
        .collect()
}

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

async fn open_count(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
        .await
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

// ---------------------------------------------------------------------------
// The one-open rule under a storm
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sixty_four_racers_of_one_breach_keep_one_open_incident_and_the_counter_equals_the_events()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    for round in 0..5 {
        let mut tasks = Vec::new();
        for i in 0..64 {
            let (biz, met, bus, rule) = (
                w.biz_pool.clone(),
                w.met_pool.clone(),
                w.bus.clone(),
                rule.clone(),
            );
            let (server, cluster) = (w.id("server_id"), w.id("cluster_id"));
            // a mix of severities: the raise and the repeat race each other too
            let severity = if i % 3 == 0 {
                Severity::Crit
            } else {
                Severity::Warn
            };
            tasks.push(tokio::spawn(async move {
                fire_incident(
                    &biz, &met, &bus, &rule, server, cluster, severity, 91.0, "default",
                )
                .await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(open_count(&w).await, 1, "round {round}");
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "round {round}"
        );
        assert_eq!(events_of(&w, "AlertTriggered").await, 1, "round {round}");
        backdate(&w, 301).await;
    }
    // the counter of the incident is exactly the number of its `AlertRepeated` events: no lost update, no double count
    let repeats: i32 = w
        .biz
        .query_one("SELECT repeat_count FROM incidents", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(repeats, 4);
    assert_eq!(events_of(&w, "AlertRepeated").await, i64::from(repeats));
    assert_eq!(w.published("vezha.incident.started").await.len(), 1);
    // five notices (one opening, four repeats) times the owner's two verified channels, never more
    assert_eq!(subjects(&w).await.len(), 10);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_close_that_races_the_repeats_never_leaves_two_open_incidents_nor_a_repeat_of_a_closed_one()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    for round in 0..4 {
        backdate(&w, 301).await;
        let mut tasks = Vec::new();
        for _ in 0..16 {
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
        // the closers: the very function the auto-resolve and the offline pass use
        for _ in 0..8 {
            let biz = w.biz_pool.clone();
            let id: Option<uuid::Uuid> = w
                .biz
                .query_opt("SELECT id FROM incidents WHERE ended_at IS NULL", &[])
                .await
                .unwrap()
                .map(|r| r.get(0));
            if let Some(id) = id {
                tasks.push(tokio::spawn(async move {
                    close_incident(&biz, id, "QA close").await;
                }));
            }
        }
        for task in tasks {
            task.await.unwrap();
        }
        let open = open_count(&w).await;
        assert!(open <= 1, "round {round}: {open} open incidents");
        // exactly one closer won each incident: one `AutoResolved` event per closed incident, never two
        let closed = w
            .count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
            .await;
        assert_eq!(events_of(&w, "AutoResolved").await, closed, "round {round}");
        // a repeat of a closed incident is impossible: the counter of every incident is its events
        let drift = w
            .count(
                "SELECT count(*) FROM incidents i WHERE i.repeat_count <>
                   (SELECT count(*) FROM incident_events e WHERE e.incident_id = i.id AND e.event_type = 'AlertRepeated')",
            )
            .await;
        assert_eq!(drift, 0, "round {round}: a counter that is not its events");
        if open == 0 {
            fire(&w, &rule, Severity::Crit, 97.0).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Severity, acknowledgement and the policy engine's reading of them
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_critical_breach_of_an_acknowledged_warning_is_stored_and_never_notified() {
    // QA finding F-1 (medium). The policy engine's escalation (`engine.rs::upgrade`) CLEARS the acknowledgement and
    // builds its chains again, so the raised alert is told at once. The evaluator raises the stored severity quietly
    // and, because the incident is acknowledged, never notifies it again: the people who acknowledged a WARNING are
    // never told that it is CRITICAL now. This test pins today's behaviour.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    let told = subjects(&w).await.len();
    fire(&w, &rule, Severity::Crit, 99.0).await;
    backdate(&w, 100_000).await;
    for _ in 0..3 {
        fire(&w, &rule, Severity::Crit, 99.0).await;
    }
    let (severity, acked, repeats): (String, bool, i32) = {
        let r = w
            .biz
            .query_one(
                "SELECT severity, acknowledged_at IS NOT NULL, repeat_count FROM incidents",
                &[],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(severity, "Critical", "stored");
    assert!(acked, "the acknowledgement survives the raise");
    assert_eq!(repeats, 0);
    assert_eq!(subjects(&w).await.len(), told, "nobody is told, ever");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_raise_waits_for_the_whole_cooldown_before_anyone_hears_of_it() {
    // QA finding F-1 (the same engine reading, the unacknowledged half): a warning that becomes critical one second
    // after the start is told only at the end of the cooldown (here 3600 s), where the engine would tell it at once.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 3600, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    let told = subjects(&w).await.len();
    fire(&w, &rule, Severity::Crit, 99.0).await;
    backdate(&w, 3500).await;
    fire(&w, &rule, Severity::Crit, 99.0).await;
    assert_eq!(
        subjects(&w).await.len(),
        told,
        "100 s before the end of the cooldown the critical breach is still unannounced"
    );
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
}

// ---------------------------------------------------------------------------
// Legacy rows
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_every_migrated_open_incident_is_told_again_at_its_first_breach_after_the_upgrade() {
    // QA finding F-6 (low): the migration leaves `last_notified_at` NULL on a survivor that had no duplicate, and the
    // evaluator reads the age from `started_at` then: every open incident that is older than its cooldown is "due" at
    // the very first breach message after the upgrade. N old open incidents are N notices at once (here 6 rules x the
    // owner's two verified channels = 12), not one each cooldown later.
    let w = world().await;
    w.channels().await;
    let mut rules = Vec::new();
    for i in 0..6 {
        let rule = w
            .rule(
                &format!("cpu.core{i}"),
                "Above",
                Some(80),
                Some(95),
                300,
                None,
            )
            .await;
        let metadata = format!(
            r#"{{"rule_id":"{}","metric_key":"cpu.core{i}","avg_value":90.0,"threshold":80,"dim_hash":"default"}}"#,
            rule.id
        );
        let key = vezha_domain::alerting_incident::legacy_alert_key("MetricAlert", Some(&metadata));
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                        started_at, metadata_json, alert_key)
                 VALUES (gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false,
                         NOW() - interval '2 days', $3, $4)",
                &[&w.id("cluster_id"), &w.id("server_id"), &metadata, &key],
            )
            .await
            .unwrap();
        rules.push(rule);
    }
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 85.0).await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 6);
    assert_eq!(
        w.count("SELECT COALESCE(sum(repeat_count), 0)::BIGINT FROM incidents")
            .await,
        6
    );
    assert_eq!(subjects(&w).await.len(), 12);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_damaged_group_incident_and_a_keyless_legacy_row_never_hold_a_new_group_incident() {
    // The path the developer's `rows_with_unreadable_metadata_in_the_window...` used to run against the database
    // (`in_cooldown`, gone) now ends in a check of `incident_holds_cooldown`, which the evaluator does not call. This
    // is that path on the real evaluator: a row with damaged metadata has no key, is not constrained, and the group
    // opens its own incident next to it.
    let w = world().await;
    w.channels().await;
    for metadata in [Some(r#"{"group_id":"#), Some("garbage"), None] {
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                        metadata_json)
                 VALUES (gen_random_uuid(), $1, $2, 'damaged', 'MetricAlert', 'Warning', false, NOW(), $3)",
                &[&w.id("cluster_id"), &w.id("server_id"), &metadata],
            )
            .await
            .unwrap();
    }
    let (_group, rules) = super::dev111::group_of_two(&w, 300).await;
    super::dev111::fire_groups(&w, &rules).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 4);
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key LIKE 'group:%'")
            .await,
        1
    );
    super::dev111::fire_groups(&w, &rules).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 4);
}

// ---------------------------------------------------------------------------
// The offline pass
// ---------------------------------------------------------------------------

/// `n` more servers in the fixture's cluster, all last seen at `seen`.
async fn more_servers(w: &World, n: usize, seen: Timestamp) -> Vec<uuid::Uuid> {
    let mut ids = Vec::new();
    for i in 0..n {
        let id = uuid::Uuid::new_v4();
        w.biz
            .execute(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode,
                                      last_seen_at)
                 VALUES ($1, $2, $3, $3, 'linux', '', false, 'Active', $4)",
                &[&id, &w.id("cluster_id"), &format!("qa-{i:03}"), &seen],
            )
            .await
            .unwrap();
        ids.push(id);
    }
    ids
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_stale_presence_column_opens_an_incident_and_two_notices_for_every_server_at_once()
{
    // QA finding F-3 (medium): there is no hysteresis. What the pass reads is `servers.last_seen_at`; after a database
    // outage longer than the cluster's threshold (or a stack that restarted as a whole and whose agents are not back
    // yet) EVERY row is stale for up to one presence refresh (30 s), the pass runs every 15 s, and each server becomes
    // an incident and a notice on every verified channel of the owner, then a `Resolved` notice each when the next
    // refresh lands. 40 servers x 2 channels = 80 notices, then 80 more.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    let stale = datetime::plus_seconds(now, -600);
    let _ids = more_servers(&w, 39, stale).await;
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id = $2",
            &[&stale, &w.id("server_id")],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = 120 WHERE id = $1",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    offline_pass(&w.biz_pool, &w.bus, now).await;
    assert_eq!(open_count(&w).await, 40, "an incident per server");
    assert_eq!(subjects(&w).await.len(), 80, "two notices per server");
    // the next presence refresh of every stream lands: all of them close, with a notice each
    w.biz
        .execute("UPDATE servers SET last_seen_at = $1", &[&now])
        .await
        .unwrap();
    offline_pass(&w.biz_pool, &w.bus, datetime::plus_seconds(now, 15)).await;
    assert_eq!(open_count(&w).await, 0);
    assert_eq!(subjects(&w).await.len(), 160);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_raising_the_threshold_or_pausing_the_server_closes_the_incident_as_the_agent_is_back_online()
 {
    // QA finding F-7 (low): the incident closes on `servers.platform_paused` and on a raised threshold with the event
    // text "The agent is back online" and the notice "Resolved: agent offline ... the agent is back online", while the
    // agent is exactly as silent as before. The CLOSE is right (the condition is gone); the WORDS are not.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    let seen = datetime::plus_seconds(now, -200);
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1, platform_paused = false WHERE id = $2",
            &[&seen, &w.id("server_id")],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = 120 WHERE id = $1",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    offline_pass(&w.biz_pool, &w.bus, now).await;
    assert_eq!(open_count(&w).await, 1);
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = 600 WHERE id = $1",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    offline_pass(&w.biz_pool, &w.bus, datetime::plus_seconds(now, 15)).await;
    assert_eq!(open_count(&w).await, 0);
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
    // and lowered again: the SAME silence is a new incident (the old one stays closed)
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = 120 WHERE id = $1",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    offline_pass(&w.biz_pool, &w.bus, datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_offline_pass_survives_hostile_rows_a_future_last_seen_a_zero_threshold_and_a_deleted_owner()
 {
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    // a last_seen in the far future is online, whatever the threshold
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id = $2",
            &[
                &datetime::plus_seconds(now, 86_400 * 365),
                &w.id("server_id"),
            ],
        )
        .await
        .unwrap();
    // a threshold of 0 and a negative one are the 60 s floor, not "always offline"
    for threshold in [0, -5] {
        w.biz
            .execute(
                "UPDATE clusters SET offline_threshold_seconds = $1 WHERE id = $2",
                &[&threshold, &w.id("cluster_id")],
            )
            .await
            .unwrap();
        offline_pass(&w.biz_pool, &w.bus, now).await;
        assert_eq!(
            open_count(&w).await,
            0,
            "threshold {threshold}, future seen"
        );
    }
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id = $2",
            &[&datetime::plus_seconds(now, -59), &w.id("server_id")],
        )
        .await
        .unwrap();
    offline_pass(&w.biz_pool, &w.bus, now).await;
    assert_eq!(
        open_count(&w).await,
        0,
        "59 s of silence under a threshold of -5"
    );
    offline_pass(&w.biz_pool, &w.bus, datetime::plus_seconds(now, 1)).await;
    assert_eq!(open_count(&w).await, 1, "60 s of silence: the floor");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_counter_at_its_maximum_and_a_clock_that_stepped_back_leave_the_incident_whole_and_quiet()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    let told = subjects(&w).await.len();
    // the counter at the largest integer: the next repeat cannot be stored (22003), so nothing is announced, the
    // incident stays open and untouched, and the failure is logged with its SQLSTATE
    w.biz
        .execute("UPDATE incidents SET repeat_count = 2147483647", &[])
        .await
        .unwrap();
    backdate(&w, 301).await;
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    fire(&w, &rule, Severity::Crit, 97.0).await;
    assert!(log.text().contains("sqlstate=22003"), "{}", log.text());
    assert_eq!(
        subjects(&w).await.len(),
        told,
        "no notice for a repeat that was not stored"
    );
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(
        events_of(&w, "AlertRepeated").await,
        0,
        "no event without the counter"
    );
    // the database's clock stepped back an hour: the last notice is in the future, the age is negative, the incident is
    // quiet until the clock has caught up (as the old window was), and never opens a second incident
    w.biz
        .execute(
            "UPDATE incidents SET repeat_count = 0, last_notified_at = NOW() + interval '1 hour'",
            &[],
        )
        .await
        .unwrap();
    for _ in 0..3 {
        fire(&w, &rule, Severity::Crit, 97.0).await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(subjects(&w).await.len(), told);
}
