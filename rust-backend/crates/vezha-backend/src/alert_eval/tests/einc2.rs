//! VEZHA-208 E-INC-2: the follow-ups of the E-INC QA review that need a database. An escalation of a GROUP incident is
//! announced at once like a rule's (F-1, F-5), the closing words of a metric incident follow the reason (F-7: the rule
//! was edited, its alert of the severity was switched off), the offline pass's guards are wired to the database (F-3:
//! the size of the cluster, the facts of the scan, a reminder during the warm-up, a failed scan). The tests of the
//! escalation, the migration, the hysteresis and the closing words of an OFFLINE incident are with the tests they
//! replace (`einc.rs`, `qa_einc.rs`, the adapter's `incident_one_open_schema.rs`). Database tier. A child module of the
//! evaluator tests; no test waits: the clock of the offline pass is an argument and the cooldowns are moved back with
//! an `UPDATE`.

use super::qa_einc::{backdate, cluster_of, events_of, fire, open_count, subjects};
use super::*;

// ---------------------------------------------------------------------------
// A group's escalation (F-1, F-5)
// ---------------------------------------------------------------------------

/// The group fires on a message that breaches both rules at the severities given.
async fn fire_group_at(w: &World, rules: &[EvaluatorRule], cpu: Severity, mem: Severity) {
    let mut triggers = HashMap::new();
    triggers.insert(rules[0].id, trigger(&rules[0], cpu, 99.0));
    triggers.insert(rules[1].id, trigger(&rules[1], mem, 85.0));
    let telemetry = w.telemetry("server_id", 1, &[]);
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        rules,
        &triggers,
        &telemetry,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_whose_worst_breach_becomes_critical_is_announced_at_once_and_unacknowledged() {
    let w = world().await;
    w.channels().await;
    let (_, rules) = super::dev111::group_of_two(&w, 600).await;
    fire_group_at(&w, &rules, Severity::Warn, Severity::Warn).await;
    assert_eq!(open_count(&w).await, 1);
    let told = subjects(&w).await.len();
    w.biz
        .execute(
            "UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $1",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    // a quiet breach of the same severity tells nobody inside the window, acknowledged or not
    fire_group_at(&w, &rules, Severity::Warn, Severity::Warn).await;
    assert_eq!(subjects(&w).await.len(), told);
    // the worst breach is critical now: stored at once, the acknowledgement is gone, and the owner is told at once
    fire_group_at(&w, &rules, Severity::Crit, Severity::Warn).await;
    let all = subjects(&w).await;
    assert_eq!(all.len(), told + 2, "{all:?}");
    assert!(
        all[told..]
            .iter()
            .all(|s| s == "Alert Group: cpu and memory (severity raised, repeat 1)"),
        "{all:?}"
    );
    let (severity, acked): (String, bool) = {
        let row = w
            .biz
            .query_one(
                "SELECT severity, acknowledged_at IS NOT NULL FROM incidents",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!((severity.as_str(), acked), ("Critical", false));
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    // later notices carry the stored severity, whatever the message observes (F-5)
    backdate(&w, 601).await;
    fire_group_at(&w, &rules, Severity::Warn, Severity::Warn).await;
    let bodies: Vec<String> = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["body"].as_str().unwrap_or_default().to_string())
        .collect();
    let last = bodies.last().expect("a notice");
    assert!(last.contains("still met (Critical), repeat 2"), "{last}");
}

// ---------------------------------------------------------------------------
// The words of a metric incident that closes (F-7)
// ---------------------------------------------------------------------------

/// A rule with a Warning incident open on the fixture's server, aged past its window, and the rule edited by `edit`;
/// the message that resolves it finds the series clear. Returns the message of the `AutoResolved` event and the body
/// of the `Resolved` notice.
async fn resolved_after(edit: &str) -> (String, String) {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    super::dev111::age_all(&w, 1000).await;
    if !edit.is_empty() {
        w.biz.batch_execute(edit).await.unwrap();
    }
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
    assert_eq!(open_count(&w).await, 0, "resolved");
    let message: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let body = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["body"].as_str().unwrap_or_default().to_string())
        .find(|b| b.contains("cpu.total") && !b.contains("still breaching") && !b.contains("avg="))
        .expect("the resolved notice");
    (message, body)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_metric_incident_whose_rule_is_unchanged_still_closes_as_returned_to_normal_range() {
    let (message, body) = resolved_after("").await;
    assert_eq!(message, "Metric returned to normal range");
    assert!(
        body.starts_with("Server web-01: cpu.total returned to normal range"),
        "{body}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_metric_incident_whose_threshold_was_edited_does_not_say_the_metric_returned() {
    let (message, body) =
        resolved_after("UPDATE alert_rules SET warn_threshold = 90, crit_threshold = 99").await;
    assert!(
        message.contains("threshold was changed (it was 80 when the incident opened)"),
        "{message}"
    );
    assert!(!message.contains("returned to normal range"), "{message}");
    assert!(
        body.contains("within the rule's current threshold"),
        "{body}"
    );
    assert!(!body.contains("returned to normal range"), "{body}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_metric_incident_whose_alert_was_switched_off_says_so() {
    let (message, body) = resolved_after("UPDATE alert_rules SET warn_enabled = false").await;
    assert_eq!(message, "The Warning alert of the rule was disabled");
    assert!(
        body.contains("the Warning alert of the rule was disabled"),
        "{body}"
    );
    assert!(!body.contains("returned to normal range"), "{body}");
}

// ---------------------------------------------------------------------------
// The guards of the offline pass, as the database feeds them (F-3)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_mass_flip_limit_follows_the_size_of_the_cluster_the_database_reports() {
    // ten of forty are the limit (max(5, 25 %)): they open; six of six are more than the floor of five: held. A scan
    // that reported the wrong cluster size (one, or forty for the small cluster) would hold the first or open the
    // second.
    let now = datetime::now();
    let big = world().await;
    big.channels().await;
    cluster_of(&big, 40, 10, 900, now).await;
    big.offline_once(now).await;
    big.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&big).await, 10, "10 of 40 are within the limit");

    let small = world().await;
    small.channels().await;
    cluster_of(&small, 6, 6, 900, now).await;
    small.offline_once(now).await;
    small.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&small).await, 0, "6 of 6 are a mass flip: held");
    small
        .offline_once(datetime::plus_seconds(now, 30 + 120))
        .await;
    assert_eq!(
        open_count(&small).await,
        6,
        "and reported when still silent after the grace"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reminder_that_falls_due_during_the_warm_up_is_not_sent() {
    // the gate holds REPEATS too, not only the opening: an incident that is open, a reminder that is due, and an
    // evaluator that has seen no presence since it started says nothing; once a beat has landed it does
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    cluster_of(&w, 1, 1, 900, now).await;
    w.offline_confirmed(now).await;
    assert_eq!(open_count(&w).await, 1);
    let told = subjects(&w).await.len();
    backdate(&w, 3601).await;
    let mut cold = OfflineWatch::new(datetime::unix_secs(now) + 10_000);
    offline_pass(
        &w.biz_pool,
        &w.bus,
        datetime::plus_seconds(now, 60),
        &mut cold,
    )
    .await;
    assert_eq!(
        subjects(&w).await.len(),
        told,
        "no reminder before some presence is fresh"
    );
    let mut warm = OfflineWatch::new(0);
    offline_pass(
        &w.biz_pool,
        &w.bus,
        datetime::plus_seconds(now, 60),
        &mut warm,
    )
    .await;
    assert_eq!(
        subjects(&w).await.len(),
        told + 2,
        "the reminder once the gate is open"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_scan_forgets_the_first_sighting_of_a_silent_agent() {
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    cluster_of(&w, 1, 1, 900, now).await;
    w.offline_once(now).await; // the first sighting
    // the scan fails (the table it reads is gone for a moment)
    w.biz
        .batch_execute("ALTER TABLE servers RENAME TO servers_gone")
        .await
        .unwrap();
    w.offline_once(datetime::plus_seconds(now, 15)).await;
    w.biz
        .batch_execute("ALTER TABLE servers_gone RENAME TO servers")
        .await
        .unwrap();
    // 30 s after the FIRST sighting: it would open, had the sighting been kept; it is a first sighting again
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&w).await, 0);
    w.offline_once(datetime::plus_seconds(now, 60)).await;
    assert_eq!(open_count(&w).await, 1);
}
