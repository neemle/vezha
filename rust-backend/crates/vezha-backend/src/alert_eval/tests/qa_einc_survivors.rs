//! VEZHA-208 E-INC QA: tests written for the PLANTS that survived the developer's 45 and the evaluator tests (see
//! `## VEZHA-208 E-INC QA and TL review` in rust-backend/TESTING.md, section 6). Database tier. A child module of the
//! evaluator tests.

use super::*;

async fn open_count(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
        .await
}

async fn subjects(w: &World) -> Vec<String> {
    w.published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["subject"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_late_repeat_cannot_touch_an_incident_that_was_closed_in_the_meantime() {
    // The closer does not take the key's advisory lock, so a closing can land between the evaluator's read of the open
    // incident and its UPDATE. The guard `AND ended_at IS NULL` of the touch statement is what makes the repeat of a
    // closed incident impossible; a plant that removed it survived every other test. Here the closing lands first, on
    // purpose, and the touch (a repeat and a raise at once) must find nothing, store nothing and say nothing.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        85.0,
        "default",
    )
    .await;
    let id: Uuid = w
        .biz
        .query_one("SELECT id FROM incidents", &[])
        .await
        .unwrap()
        .get(0);
    assert!(close_incident(&w.biz_pool, id, "QA: closed first").await);
    let key = rule_alert_key(rule.id, "default");
    let lock_name = "vezha:test:qa-late-repeat".to_string();
    let condition = Condition {
        cluster_id: w.id("cluster_id"),
        server_id: w.id("server_id"),
        key: &key,
        kind: METRIC_ALERT_TYPE,
        is_global: false,
        lock_name: &lock_name,
        title: "cpu.total Critical threshold breached",
        severity: Severity::Crit,
        metadata: "{}",
        opened: ("AlertTriggered", "opened"),
        detail: "d",
        cooldown_secs: 300,
    };
    let mut conn = w.biz_pool.get().await.unwrap();
    let tx = conn.begin().await.unwrap();
    let touched = touch_incident(&*tx, &condition, id, (true, true)).await;
    let _ = tx.rollback().await;
    assert!(touched.is_none(), "a closed incident is not touched");
    let (severity, repeats): (String, i32) = {
        let row = w
            .biz
            .query_one("SELECT severity, repeat_count FROM incidents", &[])
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!((severity.as_str(), repeats), ("Warning", 0));
    assert_eq!(
        w.count("SELECT count(*) FROM incident_events WHERE event_type IN ('AlertRepeated', 'SeverityRaised')")
            .await,
        0
    );
}

/// The fixture's web server last seen `silent_secs` before `now`, the cluster's threshold `threshold`.
async fn silent_for(w: &World, now: Timestamp, silent_secs: i64, threshold: i32, paused: bool) {
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1, platform_paused = $3 WHERE id = $2",
            &[
                &datetime::plus_seconds(now, -silent_secs),
                &w.id("server_id"),
                &paused,
            ],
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

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_open_offline_incident_closes_when_the_platform_pauses_the_server() {
    // a plant that dropped the `platform_paused` arm of the CLOSE branch of the scan: the incident of a paused server
    // would stay open for ever (the server sends nothing, the agent is exempt from the condition)
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    silent_for(&w, now, 300, 120, false).await;
    offline_pass(&w.biz_pool, &w.bus, now).await;
    assert_eq!(open_count(&w).await, 1);
    // still silent, now paused by the platform: the condition is gone
    silent_for(&w, now, 300, 120, true).await;
    offline_pass(&w.biz_pool, &w.bus, datetime::plus_seconds(now, 15)).await;
    assert_eq!(open_count(&w).await, 0);
    assert_eq!(
        subjects(&w)
            .await
            .iter()
            .filter(|s| s.starts_with("Resolved:"))
            .count(),
        2,
        "the owner is told on both verified channels"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_an_offline_incident_closes_when_the_agent_returns_under_a_stored_threshold_below_the_floor()
 {
    // the CLOSE branch of the scan must use the same 60 s floor as the opening branch. With a stored threshold of 5 s
    // and a last beat 25 s ago the agent is online by the rule (25 < 60), but a scan that read the stored 5 s would not
    // return the row and the incident would stay open although the agent is back (a plant that dropped the floor from
    // the close branch only: in the combined plant run it could not be told from the paused plant)
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    silent_for(&w, now, 300, 5, false).await;
    offline_pass(&w.biz_pool, &w.bus, now).await;
    assert_eq!(
        open_count(&w).await,
        1,
        "300 s of silence is offline under any threshold"
    );
    let later = datetime::plus_seconds(now, 45);
    silent_for(&w, later, 25, 5, false).await;
    offline_pass(&w.biz_pool, &w.bus, later).await;
    assert_eq!(
        open_count(&w).await,
        0,
        "25 s of silence is online under the floor of 60 s"
    );
}
