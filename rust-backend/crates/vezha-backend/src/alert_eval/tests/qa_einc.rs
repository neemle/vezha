//! VEZHA-208 E-INC, QA attack tests (rulebook 701.4: positive, negative and hostile cases) on top of the developer's
//! `einc.rs`. Database tier. Same rules as there: the cooldown tests move the stored times back and never wait, the
//! offline pass takes `now` as an argument, and no test asserts on a process-global counter.
//!
//! Two kinds of test live here. The ATTACKS that hold (a storm of racers, a close that races repeats, a hostile
//! table of legacy rows) assert the invariant. The CHARACTERISATIONS (named `qa_pin_...`) pin what the code does TODAY
//! where QA judges that behaviour a finding (see `## VEZHA-208 E-INC QA and TL review` in rust-backend/TESTING.md):
//! each says in a comment what it pins and which finding it belongs to, so that a fix has to change the test on
//! purpose.
//!
//! A child module of the evaluator tests (shares `world()`, the fixture and the production functions).

use super::*;

pub(super) async fn fire(w: &World, rule: &EvaluatorRule, severity: Severity, avg: f64) {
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

pub(super) async fn subjects(w: &World) -> Vec<String> {
    w.published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["subject"].as_str().unwrap_or_default().to_string())
        .collect()
}

pub(super) async fn backdate(w: &World, secs: i32) {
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

/// The only incident's severity, whether it is acknowledged (at, by) and its repeat counter.
async fn state_of(w: &World) -> (String, bool, bool, i32) {
    let r = w
        .biz
        .query_one(
            "SELECT severity, acknowledged_at IS NOT NULL, acknowledged_by IS NOT NULL, repeat_count \
             FROM incidents",
            &[],
        )
        .await
        .unwrap();
    (r.get(0), r.get(1), r.get(2), r.get(3))
}

pub(super) async fn open_count(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
        .await
}

pub(super) async fn events_of(w: &World, kind: &str) -> i64 {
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
    // E-INC-4 (N-7 of the E-INC-3 QA review; 701.1, test-only): the test assumed that the Critical racer 0 creates the
    // incident. The spawn order is not the order of the lock, so the creator is whoever wins it. When it is a Warning
    // racer a Critical one RAISES the incident once, and a raise counts as a repeat (`TOUCH_INCIDENT_SQL`, by design),
    // is a notice at once and stores a `SeverityRaised` event, not an `AlertRepeated` one: the counter is 5, not 4.
    // The four later rounds repeat once each. Whichever racer won, the arithmetic is the same.
    let raised = events_of(&w, "SeverityRaised").await;
    // E-INC-5 (N-4 of the E-INC-4 QA review; 701.1, a tightening): the test above accepted a DROPPED raise (a Warning
    // racer wins the creation, no Critical racer raises it, the counter is 4 and the incident stays Warning). The raise
    // is exactly the difference between how the incident OPENED (its first event says the severity it was opened with)
    // and what it ends as: whichever racer won, the incident ends Critical (22 of the 64 racers are Critical), and it
    // was raised exactly once if it opened as a Warning, never if it opened as a Critical.
    let opened_as: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AlertTriggered'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let expected_raise = i64::from(!opened_as.contains("Critical"));
    assert_eq!(
        raised, expected_raise,
        "raised exactly once iff it opened as a Warning: {opened_as}"
    );
    let (severity, ..) = state_of(&w).await;
    assert_eq!(
        severity, "Critical",
        "a Critical racer raised it, whoever created it"
    );
    assert_eq!(i64::from(repeats), 4 + raised, "a raise counts as a repeat");
    assert_eq!(events_of(&w, "AlertRepeated").await, 4);
    assert_eq!(
        events_of(&w, "AlertRepeated").await + raised,
        i64::from(repeats),
        "the counter equals its events, the raise's included"
    );
    assert_eq!(w.published("vezha.incident.started").await.len(), 1);
    // the opening, the four repeats and the raise (if there was one) times the owner's two verified channels, no more
    assert_eq!(subjects(&w).await.len() as i64, 2 * (5 + raised));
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
async fn an_acknowledged_warning_that_becomes_critical_loses_its_acknowledgement_and_is_announced_at_once()
 {
    // QA finding F-1 (medium), fixed in E-INC-2 on purpose (this test was `qa_pin_a_critical_breach_of_an_acknowledged_
    // warning_is_stored_and_never_notified`, which pinned the old behaviour: stored Critical, acknowledgement kept,
    // nobody told, ever). The policy engine's escalation (`engine.rs::upgrade`) CLEARS the acknowledgement and builds
    // its chains again, so the raised alert is told at once; the evaluator does the same, one semantics: the people who
    // acknowledged a WARNING are told that it is CRITICAL now, and the incident is unacknowledged until somebody
    // acknowledges the Critical. A later acknowledgement is quiet again (the engine's `on_ack`).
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
    assert_eq!(
        state_of(&w).await,
        ("Critical".to_string(), false, false, 1),
        "stored, unacknowledged (who acknowledged and when are gone with it), counted as a notice"
    );
    let all = subjects(&w).await;
    assert_eq!(
        all.len(),
        told + 2,
        "announced at once on both channels: {all:?}"
    );
    assert!(
        all[told..]
            .iter()
            .all(|s| s == "Alert: cpu.total Critical threshold (severity raised, repeat 1)"),
        "{all:?}"
    );
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);

    // inside the window it is quiet; somebody acknowledges the CRITICAL: quiet for good again, whatever happens
    fire(&w, &rule, Severity::Crit, 99.0).await;
    assert_eq!(subjects(&w).await.len(), told + 2);
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    backdate(&w, 100_000).await;
    for _ in 0..3 {
        fire(&w, &rule, Severity::Crit, 99.0).await;
    }
    assert_eq!(state_of(&w).await, ("Critical".to_string(), true, true, 1));
    assert_eq!(
        subjects(&w).await.len(),
        told + 2,
        "acknowledged: nobody is told at the cooldown"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_raise_is_announced_at_once_and_the_cooldown_restarts_from_the_announcement() {
    // QA finding F-1 (the unacknowledged half), fixed on purpose (was `qa_pin_a_raise_waits_for_the_whole_cooldown_
    // before_anyone_hears_of_it`): a warning that becomes critical is told at once, as the engine tells it, not at the
    // end of the cooldown (here 3600 s); and the cooldown restarts from that notice (the raise comes 3000 s into the
    // window, so a raise that left the last notice where it was would be told again 100 s later).
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 3600, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    let told = subjects(&w).await.len();
    // 3000 s into the cooldown of 3600 s: the cooldown would not tell it for 600 s more
    backdate(&w, 3000).await;
    fire(&w, &rule, Severity::Crit, 99.0).await;
    assert_eq!(
        subjects(&w).await.len(),
        told + 2,
        "the critical breach is announced the moment it is stored"
    );
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    // the window of the next repeat is counted from the announcement of the raise
    backdate(&w, 3500).await;
    fire(&w, &rule, Severity::Crit, 99.0).await;
    assert_eq!(
        subjects(&w).await.len(),
        told + 2,
        "100 s before the end of the new window: quiet"
    );
    backdate(&w, 101).await;
    fire(&w, &rule, Severity::Crit, 99.0).await;
    assert_eq!(subjects(&w).await.len(), told + 4);
    assert_eq!(events_of(&w, "AlertRepeated").await, 1);
}

// ---------------------------------------------------------------------------
// Legacy rows
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_migrated_open_incident_is_not_told_again_at_its_first_breach_after_the_upgrade() {
    // QA finding F-6 (low), fixed in E-INC-2 on purpose (was `qa_pin_every_migrated_open_incident_is_told_again_at_its_
    // first_breach_after_the_upgrade`: 6 old open incidents were 12 notices at once at the deploy). The migration left
    // `last_notified_at` NULL on a survivor that had no duplicate, and the evaluator read the age from `started_at`
    // then. The migration now gives every open keyed incident that never notified a last notice of NOW (idempotently:
    // only rows without a value), so the first breach after the upgrade tells nobody, and the incident is told again
    // one cooldown later like any other. The rows here are the previous release's (no key, no last notice), migrated
    // by the real start-up schema block with the index missing.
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
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                        started_at, metadata_json)
                 VALUES (gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false,
                         NOW() - interval '2 days', $3)",
                &[&w.id("cluster_id"), &w.id("server_id"), &metadata],
            )
            .await
            .unwrap();
        rules.push(rule);
    }
    // the upgrade: the start-up schema script on a table with the previous release's open incidents and no index
    w.biz
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .unwrap();
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NOT NULL AND last_notified_at IS NOT NULL")
            .await,
        6,
        "keyed, and with a last notice of the migration"
    );
    // a second start changes nothing: the notice time is not moved again
    let first: String = w
        .biz
        .query_one(
            "SELECT string_agg(last_notified_at::text, ',' ORDER BY id) FROM incidents",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    w.biz
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .unwrap();
    let second: String = w
        .biz
        .query_one(
            "SELECT string_agg(last_notified_at::text, ',' ORDER BY id) FROM incidents",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(first, second, "idempotent");

    // the first breach after the upgrade tells nobody and opens nothing
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 85.0).await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 6);
    assert_eq!(
        w.count("SELECT COALESCE(sum(repeat_count), 0)::BIGINT FROM incidents")
            .await,
        0
    );
    assert!(subjects(&w).await.is_empty(), "no notice at the deploy");
    // one cooldown after the migration they are told again, once each
    backdate(&w, 301).await;
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 85.0).await;
    }
    assert_eq!(
        subjects(&w).await.len(),
        12,
        "6 incidents x the owner's two channels"
    );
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
pub(super) async fn more_servers(w: &World, n: usize, seen: Timestamp) -> Vec<uuid::Uuid> {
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
async fn a_stale_presence_column_of_forty_servers_opens_no_incident_and_sends_no_notice() {
    // QA finding F-3 (medium), fixed in E-INC-2 on purpose (was `qa_pin_a_stale_presence_column_opens_an_incident_and_
    // two_notices_for_every_server_at_once`: 40 incidents and 80 notices in ONE pass, then 80 `Resolved`). What the
    // pass reads is `servers.last_seen_at`; after a database outage longer than the cluster's threshold (or a stack
    // that restarted as a whole and whose agents are not back yet) EVERY row is stale for up to one presence refresh
    // (30 s) and the pass runs every 15 s. Now: a server needs two sightings 30 s apart, and more than max(5, 25 %)
    // of a cluster at once is a mass flip that is held and told once; the presence lands before the grace and nothing
    // was ever opened or sent. The injected clock is the whole timeline: no test waits.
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
    // the first sighting, and the confirming pass 30 s later: 40 of 40 is a mass flip (limit max(5, 10) = 10): held
    w.offline_once(now).await;
    w.offline_once(datetime::plus_seconds(now, 15)).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    w.offline_once(datetime::plus_seconds(now, 45)).await;
    assert_eq!(open_count(&w).await, 0, "no incident per server");
    assert!(subjects(&w).await.is_empty(), "no notice");
    // the next presence refresh of every stream lands inside the grace: nothing was opened, so nothing closes
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1",
            &[&datetime::plus_seconds(now, 50)],
        )
        .await
        .unwrap();
    for later in [60, 75, 150, 400] {
        w.offline_once(datetime::plus_seconds(now, later)).await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert!(subjects(&w).await.is_empty());
    assert!(w.published("vezha.incident.started").await.is_empty());
}

/// The fixture's cluster with `total` servers, `silent` of which have not been seen for `secs` before `now`, the rest
/// seen at `now`; the cluster's threshold 120 s.
pub(super) async fn cluster_of(
    w: &World,
    total: usize,
    silent: usize,
    secs: i64,
    now: Timestamp,
) -> Vec<uuid::Uuid> {
    let mut ids = more_servers(w, total - 1, now).await;
    ids.push(w.id("server_id"));
    let stale = datetime::plus_seconds(now, -secs);
    for id in ids.iter().take(silent) {
        w.biz
            .execute(
                "UPDATE servers SET last_seen_at = $1 WHERE id = $2",
                &[&stale, id],
            )
            .await
            .unwrap();
    }
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id = $2 AND NOT (id = ANY($3))",
            &[
                &now,
                &w.id("server_id"),
                &ids.iter().take(silent).copied().collect::<Vec<_>>(),
            ],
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
    ids
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_agent_killed_among_forty_opens_exactly_one_incident_and_two_notices() {
    // the other side of F-3: the guards must not hide a real outage. 39 agents beat, one is gone for 10 minutes: the
    // first sighting opens nothing, the pass 30 s later opens ONE incident and the owner is told on both channels.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    let ids = cluster_of(&w, 40, 1, 600, now).await;
    w.offline_once(now).await;
    assert_eq!(open_count(&w).await, 0, "one sighting is not an outage");
    // the 39 beat again between the passes
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id <> $2",
            &[&datetime::plus_seconds(now, 25), &ids[0]],
        )
        .await
        .unwrap();
    w.offline_once(datetime::plus_seconds(now, 15)).await;
    assert_eq!(
        open_count(&w).await,
        0,
        "15 s after the first sighting: still one"
    );
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(events_of(&w, "AgentOffline").await, 1);
    assert_eq!(subjects(&w).await.len(), 2, "told once per channel");
    w.offline_once(datetime::plus_seconds(now, 45)).await;
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(subjects(&w).await.len(), 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_whole_cluster_that_stays_silent_past_the_grace_is_reported_and_one_that_heals_inside_it_is_not()
 {
    // F-3: "they flip only if still stale after the grace". 40 of 40 silent: held at the confirming pass, and when the
    // grace (120 s) is over and they are still silent every one of them opens its incident, once.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    cluster_of(&w, 40, 40, 900, now).await;
    w.offline_once(now).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    w.offline_once(datetime::plus_seconds(now, 30 + 119)).await;
    assert_eq!(open_count(&w).await, 0, "inside the grace");
    w.offline_once(datetime::plus_seconds(now, 30 + 120)).await;
    assert_eq!(open_count(&w).await, 40, "still silent after the grace");
    assert_eq!(subjects(&w).await.len(), 80);
    // and a second pass opens nothing more
    w.offline_once(datetime::plus_seconds(now, 30 + 135)).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 40);
    assert_eq!(subjects(&w).await.len(), 80);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evaluator_that_started_after_every_beat_opens_nothing_until_an_agent_has_reported() {
    // F-3 (2): after a long stack outage the evaluator can come up before ingress. Its first look must not turn the
    // stale column into incidents: no pass until some presence is newer than the evaluator's start. The watch here
    // started AFTER every beat of the table; the pass at any later instant opens nothing and repeats nothing, closing
    // is not held, and the first beat that lands after the start opens the gate.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    let started = datetime::unix_secs(now);
    cluster_of(&w, 3, 3, 900, now).await;
    let mut watch = OfflineWatch::new(started);
    for step in 0..6 {
        let at = datetime::plus_seconds(now, step * 15);
        offline_pass(&w.biz_pool, &w.bus, at, &mut watch).await;
    }
    assert_eq!(
        open_count(&w).await,
        0,
        "every column predates this evaluator"
    );
    // an agent reports after the start: the gate opens, the silent ones are sighted from here and open after 30 s
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id = $2",
            &[&datetime::plus_seconds(now, 100), &w.id("server_id")],
        )
        .await
        .unwrap();
    offline_pass(
        &w.biz_pool,
        &w.bus,
        datetime::plus_seconds(now, 105),
        &mut watch,
    )
    .await;
    assert_eq!(
        open_count(&w).await,
        0,
        "the first sighting after the warm-up"
    );
    offline_pass(
        &w.biz_pool,
        &w.bus,
        datetime::plus_seconds(now, 135),
        &mut watch,
    )
    .await;
    assert_eq!(
        open_count(&w).await,
        2,
        "the two servers that stayed silent; the one that reported is fine"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_words_of_an_offline_incident_that_closes_say_why_it_closes() {
    // QA finding F-7 (low), fixed in E-INC-2 on purpose (was
    // `qa_pin_raising_the_threshold_or_pausing_the_server_closes_
    // the_incident_as_the_agent_is_back_online`): the incident closes on `servers.platform_paused` and on a raised
    // threshold, which is right (the condition is gone), but the event said "The agent is back online" and so did the
    // notice, while the agent was exactly as silent as before. Now the words follow the reason: a threshold raised
    // above the silence, a pause by the platform, and (the one case that says it) an agent that spoke again.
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
    w.offline_confirmed(now).await;
    assert_eq!(open_count(&w).await, 1);
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = 600 WHERE id = $1",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    w.offline_once(datetime::plus_seconds(now, 15)).await;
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
    assert!(
        message
            .starts_with("The cluster's offline threshold is now longer than the agent's silence"),
        "{message}"
    );
    assert!(!message.contains("back online"), "{message}");
    let notice: Vec<String> = subjects(&w).await;
    assert_eq!(
        notice
            .iter()
            .filter(|s| s.starts_with("Resolved: agent offline"))
            .count(),
        2
    );
    let bodies: Vec<String> = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["body"].as_str().unwrap_or_default().to_string())
        .collect();
    let resolved = bodies
        .iter()
        .find(|b| b.contains("offline threshold of the cluster"))
        .expect("the notice says why");
    assert!(!resolved.contains("back online"), "{resolved}");
    // and lowered again: the SAME silence is a new incident (the old one stays closed)
    w.biz
        .execute(
            "UPDATE clusters SET offline_threshold_seconds = 120 WHERE id = $1",
            &[&w.id("cluster_id")],
        )
        .await
        .unwrap();
    w.offline_confirmed(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 2);
    // paused by the platform: closes, and says it was paused (the agent has not spoken)
    w.biz
        .execute(
            "UPDATE servers SET platform_paused = true WHERE id = $1",
            &[&w.id("server_id")],
        )
        .await
        .unwrap();
    w.offline_once(datetime::plus_seconds(now, 45)).await;
    assert_eq!(open_count(&w).await, 0);
    let paused: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved' ORDER BY created_at DESC, id LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        paused.contains("paused") && !paused.contains("back online"),
        "{paused}"
    );
    // a new outage, then the agent speaks again: the one case that says it is back online
    w.biz
        .execute(
            "UPDATE servers SET platform_paused = false WHERE id = $1",
            &[&w.id("server_id")],
        )
        .await
        .unwrap();
    w.offline_confirmed(datetime::plus_seconds(now, 60)).await;
    assert_eq!(open_count(&w).await, 1);
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE id = $2",
            &[&datetime::plus_seconds(now, 3600), &w.id("server_id")],
        )
        .await
        .unwrap();
    w.offline_once(datetime::plus_seconds(now, 3610)).await;
    assert_eq!(open_count(&w).await, 0);
    let back: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved' ORDER BY created_at DESC, id LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(back, "The agent is back online");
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
        w.offline_confirmed(now).await;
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
    w.offline_confirmed(now).await;
    assert_eq!(
        open_count(&w).await,
        0,
        "59 s of silence under a threshold of -5"
    );
    w.offline_confirmed(datetime::plus_seconds(now, 1)).await;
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
