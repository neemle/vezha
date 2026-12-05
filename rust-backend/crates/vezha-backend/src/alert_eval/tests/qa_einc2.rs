//! VEZHA-208 E-INC-2, QA attack tests on the escalation, the missing index and the offline guards (rulebook 701.4).
//! Database tier. Same rules as `qa_einc.rs`: the cooldowns are moved back with an `UPDATE`, the offline pass takes
//! `now`
//! as an argument, no test asserts on a process-global counter. The tests named `qa_pin_` pin what the code does TODAY
//! where QA judges it a finding or a note (`## VEZHA-208 E-INC-2 QA and TL review` in rust-backend/TESTING.md).

use super::qa_einc::{backdate, cluster_of, events_of, fire, open_count, subjects};
use super::*;

async fn requests(w: &World) -> Vec<serde_json::Value> {
    w.published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json())
        .collect()
}

async fn the_incident(w: &World) -> (String, bool, bool, i32, f64) {
    let r = w
        .biz
        .query_one(
            "SELECT severity, acknowledged_at IS NOT NULL, acknowledged_by IS NOT NULL, repeat_count,
                    EXTRACT(EPOCH FROM (NOW() - last_notified_at))::DOUBLE PRECISION
             FROM incidents WHERE ended_at IS NULL",
            &[],
        )
        .await
        .unwrap();
    (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_acknowledged_warning_that_becomes_critical_reaches_every_channel_and_stays_critical()
{
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 600, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    let opened = requests(&w).await;
    assert_eq!(opened.len(), 2, "the verified email and the Telegram chat");
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    // acknowledged and inside the window: a Warning breach tells nobody
    fire(&w, &rule, Severity::Warn, 86.0).await;
    assert_eq!(requests(&w).await.len(), 2);
    // the breach turns Critical: the acknowledgement is cleared, `last_notified_at` restarts, the repeat is counted
    fire(&w, &rule, Severity::Crit, 97.0).await;
    let all = requests(&w).await;
    assert_eq!(all.len(), 4, "the announcement reaches both channels");
    let raised = &all[2..];
    let mut kinds: Vec<&str> = raised
        .iter()
        .map(|r| r["channel_type"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    let mut first: Vec<&str> = opened
        .iter()
        .map(|r| r["channel_type"].as_str().unwrap())
        .collect();
    first.sort_unstable();
    assert_eq!(kinds, first, "the same channels as the opening notice");
    for r in raised {
        assert_eq!(r["user_id"], opened[0]["user_id"]);
        assert_eq!(
            r["subject"],
            "Alert: cpu.total Critical threshold (severity raised, repeat 1)"
        );
        assert!(r["config_json"].as_str().is_some_and(|c| !c.is_empty()));
    }
    let (severity, acked, by, repeats, since) = the_incident(&w).await;
    assert_eq!(
        (severity.as_str(), acked, by, repeats),
        ("Critical", false, false, 1)
    );
    assert!(since < 30.0, "last_notified_at restarted: {since}");
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    // the same Critical breach again: quiet
    fire(&w, &rule, Severity::Crit, 98.0).await;
    assert_eq!(requests(&w).await.len(), 4);
    // a person acknowledges the Critical: quiet for good, a de-escalated breach neither lowers it nor tells anybody
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    fire(&w, &rule, Severity::Warn, 85.0).await;
    backdate(&w, 3_000).await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    fire(&w, &rule, Severity::Crit, 99.0).await;
    assert_eq!(
        requests(&w).await.len(),
        4,
        "acknowledged: quiet at the cooldown"
    );
    let (severity, acked, _, repeats, _) = the_incident(&w).await;
    assert_eq!((severity.as_str(), acked, repeats), ("Critical", true, 1));
    assert_eq!(
        events_of(&w, "SeverityRaised").await,
        1,
        "a raise happens once"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_flapping_between_warning_and_critical_in_one_window_is_two_notices_not_a_storm() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    for step in 0..120 {
        let severity = if step % 2 == 0 {
            Severity::Warn
        } else {
            Severity::Crit
        };
        fire(&w, &rule, severity, 90.0).await;
    }
    // one opening, one raise, times two channels: nothing else, however long it flaps
    assert_eq!(subjects(&w).await.len(), 4);
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    assert_eq!(events_of(&w, "AlertRepeated").await, 0);
    // the bound across episodes is the window of the incident: the incident must live its whole cooldown (60 s at
    // least)
    // before the auto-resolve may close it, so a key makes at most opening + raise + resolved per window
    for cycle in 0..6 {
        super::dev111::age_all(&w, 400).await;
        super::dev111::resolve_with(&w, &[(&rule, false)]).await;
        assert_eq!(open_count(&w).await, 0, "cycle {cycle}");
        fire(&w, &rule, Severity::Warn, 85.0).await;
        fire(&w, &rule, Severity::Crit, 97.0).await;
        fire(&w, &rule, Severity::Warn, 85.0).await;
    }
    // 4 (the first episode) + 6 x (resolved 2 + opening 2 + raise 2)
    assert_eq!(subjects(&w).await.len(), 4 + 6 * 6);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_raise_that_races_an_acknowledgement_a_close_and_many_evaluators_leaves_one_consistent_incident()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    for round in 0..8 {
        fire(&w, &rule, Severity::Warn, 85.0).await;
        let id: uuid::Uuid = w
            .biz
            .query_one("SELECT id FROM incidents WHERE ended_at IS NULL", &[])
            .await
            .unwrap()
            .get(0);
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
        // an acknowledgement as the HTTP handler writes it, racing the raise
        let (client, owner) = (w.biz_pool.clone(), w.id("owner_user_id"));
        tasks.push(tokio::spawn(async move {
            if let Ok(conn) = client.get().await {
                let _ = conn
                    .execute(
                        "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $2
                         WHERE id = $1 AND ended_at IS NULL AND acknowledged_at IS NULL",
                        &[&id, &owner],
                    )
                    .await;
            }
        }));
        // a close, racing the raise
        if round % 2 == 0 {
            let biz = w.biz_pool.clone();
            tasks.push(tokio::spawn(async move {
                close_incident(&biz, id, "QA close").await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(open_count(&w).await <= 1, "round {round}");
        let raises = events_of(&w, "SeverityRaised").await;
        assert!(
            raises <= i64::from(round) + 1,
            "at most one raise per episode: {raises} after round {round}"
        );
        let drift = w
            .count(
                "SELECT count(*) FROM incidents i WHERE i.repeat_count <>
                   (SELECT count(*) FROM incident_events e WHERE e.incident_id = i.id
                      AND e.event_type IN ('AlertRepeated', 'SeverityRaised'))",
            )
            .await;
        assert_eq!(drift, 0, "round {round}: a counter that is not its events");
        // (the closer of the test writes an `AutoResolved` event; the cleanup below does not: so "at most one")
        let twice = w
            .count(
                "SELECT count(*) FROM (SELECT incident_id FROM incident_events WHERE event_type = 'AutoResolved'
                   GROUP BY incident_id HAVING count(*) > 1) z",
            )
            .await;
        assert_eq!(twice, 0, "round {round}: an incident closed twice");
        // a raise whose notice went out is exactly a SeverityRaised event: two channels each
        let told = subjects(&w)
            .await
            .iter()
            .filter(|s| s.contains("severity raised"))
            .count() as i64;
        assert_eq!(
            told,
            2 * raises,
            "round {round}: every raise announced once on both channels"
        );
        // the incident that is still open has the stored severity Critical or is quiet Warning (the raise lost the race
        // to the close), never an acknowledgement ON TOP of a raise that came after it
        if open_count(&w).await == 1 {
            let (severity, _, _, _, _) = the_incident(&w).await;
            assert_eq!(severity, "Critical", "round {round}");
        }
        // the next round starts from nothing: close what is left
        w.biz
            .execute(
                "UPDATE incidents SET ended_at = NOW() WHERE ended_at IS NULL",
                &[],
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_without_the_one_open_index_three_hundred_concurrent_openers_still_hold_one_incident() {
    // the start-up refuses to build the index above 10 000 open incidents (F-2): what keeps ONE open incident then is
    // the
    // evaluator's advisory lock and the check under it
    let w = world().await;
    w.channels().await;
    w.biz
        .batch_execute("DROP INDEX IF EXISTS idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    assert_eq!(
        w.count(
            "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        0
    );
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let started = std::time::Instant::now();
    let mut tasks = Vec::new();
    for i in 0..300 {
        let (biz, met, bus, rule) = (
            w.biz_pool.clone(),
            w.met_pool.clone(),
            w.bus.clone(),
            rule.clone(),
        );
        let (server, cluster) = (w.id("server_id"), w.id("cluster_id"));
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
    println!(
        "QA: 300 concurrent openers without the index took {:?}",
        started.elapsed()
    );
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(events_of(&w, "AlertTriggered").await, 1);
    // the same for the offline pass of eight evaluators at once, after the confirmations
    let now = datetime::now();
    let _ = cluster_of(&w, 4, 4, 600, now).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (biz, bus) = (w.biz_pool.clone(), w.bus.clone());
        tasks.push(tokio::spawn(async move {
            let mut watch = OfflineWatch::new(0);
            // two confirmed passes by a private watch: the first sighting, then 30 s later
            offline_pass(&biz, &bus, now, &mut watch).await;
            offline_pass(&biz, &bus, datetime::plus_seconds(now, 30), &mut watch).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let connectivity = w
        .count("SELECT count(*) FROM incidents WHERE type = 'Connectivity' AND ended_at IS NULL")
        .await;
    let servers = w
        .count("SELECT count(DISTINCT server_id) FROM incidents WHERE type = 'Connectivity'")
        .await;
    assert_eq!(
        connectivity, servers,
        "one open offline incident per server, index or not"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_cluster_whose_silent_servers_are_mostly_paused_is_judged_by_the_servers_that_can_be_judged()
 {
    // 40 servers, 30 silent: 24 of them paused by the platform. The paused ones are neither stale nor in the total: 6
    // silent
    // active servers of 16 judged is over the floor of 5, a mass flip, held; if the paused were counted the limit
    // would be
    // 10 and the six would open at once
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    let ids = cluster_of(&w, 40, 30, 600, now).await;
    w.biz
        .execute(
            "UPDATE servers SET platform_paused = true WHERE id = ANY($1)",
            &[&ids.iter().take(24).copied().collect::<Vec<_>>()],
        )
        .await
        .unwrap();
    for offset in [0, 15, 30, 45, 100, 149] {
        w.offline_once(datetime::plus_seconds(now, offset)).await;
    }
    assert_eq!(open_count(&w).await, 0, "held inside the grace");
    w.offline_once(datetime::plus_seconds(now, 151)).await;
    assert_eq!(
        open_count(&w).await,
        6,
        "a real outage of six is reported after the grace"
    );
    assert!(subjects(&w).await.len() == 12);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_critical_incident_whose_critical_threshold_was_edited_after_the_raise_says_returned()
 {
    // NOTE (low, wording): the incident opened as a Warning at 80 (the metadata keeps it), was raised to Critical at
    // 95.
    // The rule is then edited twice: the Warning alert is switched off and the Critical threshold moved to 99. The
    // words
    // compare the opening threshold with BOTH of today's thresholds (the disabled Warning one is still 80), so they say
    // "returned to normal range" although the Critical threshold of this incident was edited.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("UPDATE alert_rules SET warn_enabled = false; UPDATE alert_rules SET crit_threshold = 99")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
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
    assert_eq!(message, "Metric returned to normal range", "pinned");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_deleted_rule_closes_its_incident_with_the_words_of_a_returned_metric() {
    // NOTE (low, the same family as F-7): the rule is deleted, the incident closes as an orphan after the grace of
    // 300 s
    // and says "returned to normal range" although the metric was never judged
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("DELETE FROM alert_rules")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[]).await;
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
    assert_eq!(message, "Metric returned to normal range", "pinned");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_rule_edited_twice_names_the_edit_and_an_edit_back_reads_as_returned() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("UPDATE alert_rules SET warn_threshold = 70; UPDATE alert_rules SET warn_threshold = 90")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
    let message: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(message.contains("was 80"), "{message}");
    // edited and edited back: as it was
    fire(&w, &rule, Severity::Warn, 85.0).await;
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("UPDATE alert_rules SET warn_threshold = 60; UPDATE alert_rules SET warn_threshold = 80")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
    let last: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved' ORDER BY created_at DESC LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(last, "Metric returned to normal range");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_refused_start_up_leaves_the_old_incidents_keyless_so_the_evaluator_tells_each_one_again_as_new()
 {
    // NOTE (medium-low): above 10 000 open incidents the start-up block keys nothing, so the F-6 protection (a last
    // notice
    // of NOW on every migrated open incident) does not apply either. The evaluator sees no keyed incident for a
    // condition
    // whose OLD incident is still open and opens a NEW one with a NEW notice: every still-breaching condition of the
    // previous release is announced again at the first message after the deploy. The collapse then keeps the OLD
    // (oldest) incident and closes the new one as `Superseded`.
    let w = world().await;
    w.channels().await;
    let mut rules = Vec::new();
    for i in 0..4 {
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
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                        metadata_json)
                 VALUES (gen_random_uuid(), $1, $2, 'old', 'MetricAlert', 'Warning', false,
                         NOW() - interval '2 days', $3)",
                &[&w.id("cluster_id"), &w.id("server_id"), &metadata],
            )
            .await
            .unwrap();
        rules.push(rule);
    }
    // padding: other open incidents, so that the count passes the threshold (10 001 open in all)
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at)
             SELECT gen_random_uuid(), $1, NULL, 'pad', 'Maintenance', 'Warning', false, NOW()
             FROM generate_series(1, 9997)",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    w.biz
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .unwrap();
    assert_eq!(
        w.count(
            "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        0,
        "refused: no index"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NOT NULL")
            .await,
        0,
        "nothing keyed"
    );
    // the first messages after the deploy: the old incidents are open and keyless; each condition opens its own new one
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 85.0).await;
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE type = 'MetricAlert' AND ended_at IS NULL")
            .await,
        8,
        "pinned: 4 old + 4 new, two open incidents per condition"
    );
    assert_eq!(
        subjects(&w).await.len(),
        8,
        "pinned: 4 new incidents x 2 channels told as NEW"
    );
    // the collapse (here the start-up form, once the padding is closed): the old incident survives
    w.biz
        .batch_execute("UPDATE incidents SET ended_at = NOW() WHERE title = 'pad'")
        .await
        .unwrap();
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .unwrap();
    assert_eq!(open_count(&w).await, 4);
    let survivors = w
        .count("SELECT count(*) FROM incidents WHERE ended_at IS NULL AND title = 'old' AND repeat_count = 1")
        .await;
    assert_eq!(
        survivors, 4,
        "the OLD incident survives and counts the new one as its repeat"
    );
    assert_eq!(events_of(&w, "Superseded").await, 4);
}
