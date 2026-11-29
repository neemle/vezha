//! VEZHA-133 independent QA: the branches of the verdict in `evaluate` that the developer's tests
//! leave open (a dimension filter that selects nothing, an incident from before VEZHA-110 that has
//! no dimension, the `Below` comparator, the boundary of the threshold, another server's incident),
//! the notifications of a multi-dimension recovery (one "Resolved" per incident, none twice, none
//! missing) and the pins of what stays open for good (a rule edited under an open incident).
//!
//! A child module of the evaluator tests; the helpers are the developer's (`dev133`).

use super::dev133::{
    CPU, DATA, Feed, Point, ROOT, age, auto_resolved_events, closed, closed_dims, dim_of,
    nothing_was_resolved, open, stored,
};
use super::*;

/// An open incident of `rule` WITHOUT a `dim_hash` in its metadata, as VEZHA-110 and earlier stored it.
async fn stored_legacy(w: &World, rule: &EvaluatorRule, age_secs: f64) {
    let metadata = serde_json::json!({
        "rule_id": rule.id.to_string(),
        "metric_key": rule.metric_key,
        "avg_value": 99.0,
        "threshold": rule.warn_threshold,
    })
    .to_string();
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $4), $5)",
            &[
                &Uuid::new_v4(),
                &w.id("cluster_id"),
                &w.id("server_id"),
                &age_secs,
                &metadata,
            ],
        )
        .await
        .unwrap();
}

/// Open incident ids by dimension, `(dim_hash, id)` sorted by dimension.
async fn incidents_of(w: &World, ended: bool) -> Vec<(String, Uuid)> {
    let sql = if ended {
        "SELECT metadata_json::JSONB ->> 'dim_hash' AS dim, id FROM incidents
         WHERE ended_at IS NOT NULL ORDER BY 1, started_at"
    } else {
        "SELECT metadata_json::JSONB ->> 'dim_hash' AS dim, id FROM incidents
         WHERE ended_at IS NULL ORDER BY 1, started_at"
    };
    w.biz
        .query(sql, &[])
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.get::<_, Option<String>>("dim").unwrap_or_default(),
                r.get("id"),
            )
        })
        .collect()
}

/// The "Resolved" notification requests, as `(incident id in the body, subject)`.
async fn resolved_notices_by_incident(w: &World) -> Vec<(String, String)> {
    let mut notices: Vec<(String, String)> = w
        .published("vezha.notification.request")
        .await
        .iter()
        .filter_map(|p| {
            let json = p.json();
            let subject = json["subject"].as_str()?.to_string();
            if !subject.starts_with("Resolved") {
                return None;
            }
            let body = json["body"].as_str()?;
            let id = body
                .lines()
                .find_map(|l| l.strip_prefix("Incident ID: "))?
                .to_string();
            Some((id, subject))
        })
        .collect();
    notices.sort();
    notices
}

// ---------------------------------------------------------------------------
// Rule filters and dimension filters: no verdict
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_label_set_the_dimension_filter_does_not_select_has_no_verdict() {
    // the rule's dimension filter was edited from `/` to `/data` (VEZHA-109): `/` is still
    // reported and clear, but the rule no longer looks at it, so its old incident is not
    // resolved by it; `/data` is selected and clear and closes
    let w = world().await;
    let mut rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    rule.dimension_filter_json = Some(r#"{"mount":"/data"}"#.to_string());
    stored(&w, &rule, &dim_of("/"), 400.0).await;
    stored(&w, &rule, &dim_of("/data"), 400.0).await;
    let (root, data) = (ROOT, DATA);
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent
        .send_n(
            4,
            &[("disk.used_pct", root, 10.0), ("disk.used_pct", data, 10.0)],
        )
        .await;
    assert_eq!(
        closed_dims(&w).await,
        vec![dim_of("/data")],
        "only the selected label set was evaluated"
    );
    assert_eq!(open(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_dimension_filter_that_does_not_parse_selects_nothing_and_resolves_nothing() {
    // VEZHA-109: a stored filter that is not a JSON object of strings selects NOTHING, so the
    // rule is not evaluated at all and its incidents are indeterminate (they used to be closed by
    // the first message, because the rule never triggered). Pinned as the documented stuck-open
    // case of an edited rule (TESTING.md).
    let w = world().await;
    let mut rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    rule.dimension_filter_json = Some("not json".to_string());
    stored(&w, &rule, &dim_of("/"), 400.0).await;
    let root = ROOT;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(5, &[("disk.used_pct", root, 10.0)]).await;
    assert_eq!(closed(&w).await, 0);
    assert_eq!(open(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_edited_to_another_metric_leaves_its_old_incident_open() {
    // PIN of the stuck-open case (owner note in TESTING.md): the incident belongs to a rule that
    // now watches another metric; the old metric is still reported and clear, but nothing
    // evaluates this rule on it any more. It stays open until somebody closes it by hand.
    let w = world().await;
    let mut rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, "default", 400.0).await;
    rule.metric_key = "mem.used_pct".to_string();
    let low: Point = ("cpu.total", &[], 5.0);
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(6, &[low]).await;
    assert_eq!(closed(&w).await, 0);
    assert_eq!(open(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_edited_to_have_no_enabled_threshold_cannot_breach_and_its_incident_closes() {
    // the other side of the edit: the rule is still evaluated, and with both thresholds off it
    // is clear by definition, so the incident closes (not stuck open) as it did before VEZHA-133
    let w = world().await;
    let mut rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, "default", 400.0).await;
    rule.warn_enabled = false;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(2, &[CPU]).await;
    assert_eq!(closed(&w).await, 0, "two samples: nothing evaluated yet");
    agent.send(&[CPU]).await;
    assert_eq!(closed(&w).await, 1, "evaluated, nothing can breach");
}

// ---------------------------------------------------------------------------
// An incident without a dimension (from before VEZHA-110)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_without_a_dimension_needs_the_whole_rule_clear_end_to_end() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    stored_legacy(&w, &rule, 400.0).await;
    let (root, data) = (ROOT, DATA);
    let mut agent = Feed::start(&w, vec![rule]).await;

    // (1) the rule's metric is not reported at all: indeterminate
    let other: Point = ("mem.used_pct", &[], 10.0);
    agent.send_n(4, &[other]).await;
    nothing_was_resolved(&w, "no sample of the rule's metric").await;

    // (2) one label set breaches, the other is clear: the rule is not clear
    agent.reconnect();
    agent
        .send_n(
            4,
            &[("disk.used_pct", root, 99.0), ("disk.used_pct", data, 10.0)],
        )
        .await;
    assert_eq!(
        closed(&w).await,
        0,
        "a label set of the rule breaches: the dimensionless incident stays"
    );

    // (3) every label set evaluated and clear: closed, once, with its notices
    // (the incident the breach of `/` opened in step 2 is young and stays; the old one is 400 s)
    agent.reconnect();
    agent
        .send_n(
            3,
            &[("disk.used_pct", root, 10.0), ("disk.used_pct", data, 10.0)],
        )
        .await;
    let ended = incidents_of(&w, true).await;
    assert_eq!(ended.len(), 1);
    assert_eq!(auto_resolved_events(&w).await, 1);
    let notices = resolved_notices_by_incident(&w).await;
    assert_eq!(notices.len(), 2, "the owner's two verified channels");
    assert!(
        notices
            .iter()
            .all(|(id, subject)| *id == ended[0].1.to_string()
                && subject == "Resolved: disk.used_pct")
    );
}

// ---------------------------------------------------------------------------
// The comparator and the boundary
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_below_rule_keeps_its_incident_through_a_reconnect_and_closes_when_the_metric_is_back() {
    // `Below 20` on the free space: 5 breaches, 90 is clear; the reconnect decides nothing
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("disk.free_pct", "Below", Some(20), None, 300, None)
        .await;
    stored(&w, &rule, "default", 400.0).await;
    let breaching: Point = ("disk.free_pct", &[], 5.0);
    let healthy: Point = ("disk.free_pct", &[], 90.0);
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[breaching]).await;
    assert_eq!(closed(&w).await, 0, "still below the threshold");

    agent.reconnect();
    agent.send_n(2, &[healthy]).await;
    nothing_was_resolved(
        &w,
        "a recovered disk, but the window of the new session is cold",
    )
    .await;
    agent.send(&[healthy]).await;
    assert_eq!(closed(&w).await, 1, "evaluated and clear");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_average_exactly_at_the_threshold_still_breaches_and_the_first_clear_average_closes() {
    // the comparison is at-or-past: 80 on `Above 80` is a breach (the incident stays), the first
    // average under it closes the old incident (the one opened by the steady breach is young)
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, "default", 400.0).await;
    let at: Point = ("cpu.total", &[], 80.0);
    let under: Point = ("cpu.total", &[], 79.0);
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[at]).await;
    assert_eq!(closed(&w).await, 0, "an average of exactly 80 breaches");
    agent.send(&[under]).await;
    assert_eq!(
        closed(&w).await,
        1,
        "(80*3+79)/4 = 79.75 is clear: the old incident closes"
    );
}

// ---------------------------------------------------------------------------
// Another server's incident
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_clear_message_of_one_server_resolves_nothing_of_another_server() {
    // the verdicts are those of ONE message; the incident of the same rule on another server of
    // the cluster is not theirs to resolve
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false,
                     NOW() - interval '400 seconds', $4)",
            &[
                &Uuid::new_v4(),
                &w.id("cluster_id"),
                &w.id("db_server_id"),
                &serde_json::json!({"rule_id": rule.id.to_string(), "dim_hash": "default"})
                    .to_string(),
            ],
        )
        .await
        .unwrap();
    let low: Point = ("cpu.total", &[], 5.0);
    let mut web = Feed::start(&w, vec![rule.clone()]).await;
    web.send_n(4, &[low]).await;
    assert_eq!(
        closed(&w).await,
        0,
        "web-01 is clear, db-01 was not evaluated"
    );
    let mut db = Feed::start(&w, vec![rule]).await.on("db_server_id");
    db.send_n(3, &[low]).await;
    assert_eq!(closed(&w).await, 1, "db-01's own clear message closes it");
}

// ---------------------------------------------------------------------------
// Multi-dimension recovery: one "Resolved" per incident (VEZHA-110 intent)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn each_label_set_incident_gets_exactly_one_resolved_notice_when_it_recovers() {
    // VEZHA-110: one incident per rule AND label set. `/data` recovers first while `/` still
    // breaches: one notice (per channel) for the `/data` incident only; later `/` recovers: its
    // incidents (the old one and the one the steady breach opened) get theirs; nobody is told
    // twice, nobody is missed
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, &dim_of("/"), 400.0).await;
    stored(&w, &rule, &dim_of("/data"), 400.0).await;
    let (root, data) = (ROOT, DATA);
    let mut agent = Feed::start(&w, vec![rule]).await;

    agent
        .send_n(
            3,
            &[("disk.used_pct", root, 99.0), ("disk.used_pct", data, 10.0)],
        )
        .await;
    let data_incident = incidents_of(&w, true).await;
    assert_eq!(data_incident.len(), 1);
    assert_eq!(data_incident[0].0, dim_of("/data"));
    let first = resolved_notices_by_incident(&w).await;
    assert_eq!(first.len(), 2, "one per verified channel, for `/data` only");
    assert!(
        first
            .iter()
            .all(|(id, _)| *id == data_incident[0].1.to_string())
    );
    assert_eq!(w.published("vezha.incident.resolved").await.len(), 1);

    // more steady messages: the closed incident is not resolved again
    agent
        .send_n(
            3,
            &[("disk.used_pct", root, 99.0), ("disk.used_pct", data, 10.0)],
        )
        .await;
    assert_eq!(resolved_notices_by_incident(&w).await.len(), 2, "no repeat");
    assert_eq!(auto_resolved_events(&w).await, 1);

    // `/` recovers (a new session: the window restarts and is warm at the third message)
    age(&w).await;
    agent.reconnect();
    agent
        .send_n(
            3,
            &[("disk.used_pct", root, 10.0), ("disk.used_pct", data, 10.0)],
        )
        .await;
    let ended = incidents_of(&w, true).await;
    let root_ended: Vec<Uuid> = ended
        .iter()
        .filter(|(dim, _)| *dim == dim_of("/"))
        .map(|(_, id)| *id)
        .collect();
    assert!(!root_ended.is_empty(), "the incidents of `/` closed");
    assert!(
        incidents_of(&w, false).await.is_empty(),
        "nothing stays open"
    );
    let notices = resolved_notices_by_incident(&w).await;
    assert_eq!(
        notices.len(),
        2 * ended.len(),
        "every closed incident has exactly its two notices"
    );
    for (_, id) in &ended {
        assert_eq!(
            notices.iter().filter(|(n, _)| *n == id.to_string()).count(),
            2,
            "incident {id}"
        );
    }
    let nats = w.published("vezha.incident.resolved").await;
    assert_eq!(
        nats.len(),
        ended.len(),
        "one NATS message per closed incident"
    );
    assert_eq!(auto_resolved_events(&w).await, ended.len() as i64);
}
