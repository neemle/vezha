//! VEZHA-36 O1b, commit 1 (the evaluator's part of the golden; the rest is in `nats_o1b_golden_tests.rs`): the incident publish as
//! it is TODAY, before it moves onto the `EventBus` port. Plain tier: no database (`publish_incident_started` takes the event
//! only). The `resolved` and `notification.request` publishes sit inside `fire_incident` and `send_notification_requests` and are
//! pinned in the database tier by `dev133` / `qa133` / `qa112` (resolved) and `dev111` / `dev116` / `dev132` (request), named in
//! the census of `nats_o1b_golden_tests`.

use super::*;
use crate::nats_o1b_golden_tests::seam;
use crate::nats_stub::NatsStub;

#[tokio::test]
async fn golden_an_incident_started_is_published_plain_as_the_json_the_notifier_reads() {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let started = IncidentStarted {
        incident_id: Uuid::parse_str("1c1c1c1c-1c1c-4c1c-8c1c-1c1c1c1c1c1c").unwrap(),
        cluster_id: Uuid::parse_str("2c2c2c2c-2c2c-4c2c-8c2c-2c2c2c2c2c2c").unwrap(),
        server_id: Uuid::parse_str("3c3c3c3c-3c3c-4c3c-8c3c-3c3c3c3c3c3c").unwrap(),
        user_id: Uuid::parse_str("4c4c4c4c-4c4c-4c4c-8c4c-4c4c4c4c4c4c").unwrap(),
        metric_key: "cpu.total_pct",
        severity: "critical",
        avg_value: 93.5,
        threshold: 90,
    };
    publish_incident_started(&nats, &started).await;
    crate::alert_pipeline::wait_until("the incident message", || {
        !stub.published_on("vezha.incident.started").is_empty()
    })
    .await;
    let published = stub.published_on("vezha.incident.started");
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].subject, "vezha.incident.started");
    assert_eq!(published[0].reply, None);
    assert_eq!(
        String::from_utf8(published[0].payload.clone()).unwrap(),
        concat!(
            r#"{"avg_value":93.5,"cluster_id":"2c2c2c2c-2c2c-4c2c-8c2c-2c2c2c2c2c2c","#,
            r#""incident_id":"1c1c1c1c-1c1c-4c1c-8c1c-1c1c1c1c1c1c","metric_key":"cpu.total_pct","#,
            r#""server_id":"3c3c3c3c-3c3c-4c3c-8c3c-3c3c3c3c3c3c","severity":"critical","threshold":90,"#,
            r#""user_id":"4c4c4c4c-4c4c-4c4c-8c4c-4c4c4c4c4c4c"}"#
        ),
        "the exact bytes, no envelope: a PLAIN subject"
    );
}
