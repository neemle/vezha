//! VEZHA-116: the host of the incident link in the messages of an alert comes from the one
//! configured value (`INCIDENT_LINK_BASE_URL`, `notify::incident_link`), and the default is the
//! host the messages always had (that half is pinned by
//! `firing_an_incident_writes_the_row_the_event_the_snapshots_and_the_messages`, which compares the
//! whole body with `https://app.vezha.io/...` and was not changed).
//!
//! A child module of the evaluator tests (shares `world()`).

use super::*;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_configured_link_host_is_in_the_message_of_every_channel_of_an_alert() {
    let w = world().await;
    w.channels().await;
    let web = w.id("server_id");
    w.samples(&[(web, "cpu.total", 99.0, 10.0)]).await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;

    crate::notify::incident_link::TEST_BASE
        .scope(
            "https://alerts.example.org".to_string(),
            fire_incident(
                &w.biz_pool,
                &w.met_pool,
                &w.client,
                &rule,
                web,
                w.id("cluster_id"),
                Severity::Crit,
                97.25,
                "default",
            ),
        )
        .await;

    let incident_id: Uuid = w
        .biz
        .query_one("SELECT id FROM incidents", &[])
        .await
        .unwrap()
        .get("id");
    let requests = w.published("vezha.notification.request").await;
    assert_eq!(requests.len(), 2, "one request per verified channel");
    for request in &requests {
        assert_eq!(
            request.json()["body"],
            format!(
                "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: {incident_id}\n\n\
                 View incident: https://alerts.example.org/clusters/{}/incidents/{incident_id}",
                w.id("cluster_id")
            )
        );
    }
}
