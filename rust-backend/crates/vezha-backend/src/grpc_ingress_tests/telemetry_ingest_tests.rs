//! VEZHA-172: what the gRPC ingress does with the CONTENT and the PACE of the telemetry an agent
//! sends, end to end: the real ingress server, a fake agent, the hub, NATS (a stub), the real
//! alert evaluator and the metrics database (`telemetry_world`). The rules themselves are unit
//! tested in `telemetry_ingest/tests.rs`; here each one is proven through the stream:
//!
//! * a NaN or infinite value drops that metric only, the rest of the sample reaches the hub, NATS
//!   and the metrics database;
//! * a `license.*` metric reported by an agent is never stored and never published, while the
//!   backend's own licence metric (the hub's cached days after the filter, the evaluator's own)
//!   is;
//! * a repeated or lower sequence number drops the frame, a gap does not, and a new stream
//!   starts fresh;
//! * a burst over the limit is dropped and counted, the stream stays open, the bucket refills;
//! * the server id in the body of a sample stays ignored.
//!
//! The pacing tests use the real clock for the burst (the bound is on real elapsed time, so it
//! holds on any host) and the paused clock's jump (`jump_clock`) for the refill.

use std::time::Instant as StdInstant;

use super::*;

/// The keys of the metrics array of a published NATS message, in order.
fn published_keys(message: &serde_json::Value) -> Vec<String> {
    message["metrics"]
        .as_array()
        .expect("metrics")
        .iter()
        .map(|m| m["metric_key"].as_str().expect("metric_key").to_string())
        .collect()
}

fn keys_of(sample: &grpc::TelemetrySample) -> Vec<String> {
    sample
        .metrics
        .iter()
        .map(|m| m.metric_key.clone())
        .collect()
}

async fn rows_with(t: &Telemetry, server: Uuid, min_rows: usize) -> Vec<(String, f64)> {
    t.wait_rows(server, min_rows).await
}

/// Waits until the number of NATS messages stops moving for `quiet` (the frames of a flood are
/// handled in order by one task, so a count that has stood still means the flood is done).
pub(super) async fn accepted_when_settled(t: &Telemetry, quiet: Duration) -> usize {
    within("the NATS count to settle", Duration::from_secs(60), async {
        let (mut last, mut since) = (t.accepted().len(), tokio::time::Instant::now());
        loop {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let now = t.accepted().len();
            if now != last {
                (last, since) = (now, tokio::time::Instant::now());
            } else if since.elapsed() >= quiet {
                return last;
            }
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_non_finite_value_drops_that_metric_and_the_rest_of_the_sample_is_stored() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = vec![
        metric("ok.first", 1.0),
        metric("bad.nan", f64::NAN),
        metric("bad.inf", f64::INFINITY),
        metric("bad.ninf", f64::NEG_INFINITY),
        metric("ok.last", 2.0),
    ];
    agent.send_telemetry(sample).await;

    let held = wait_sample(&hub, server, 1).await;
    assert_eq!(
        keys_of(&held),
        ["ok.first", "ok.last"],
        "the hub holds the sample without the three bad values"
    );
    t.wait_accepted(1).await;
    let message = t.accepted()[0].json();
    assert_eq!(published_keys(&message), ["ok.first", "ok.last"]);
    assert!(
        !t.accepted()[0].text().contains("null"),
        "no `value: null` (a NaN as JSON) reaches the evaluator"
    );
    // ok.first, ok.last and the licence metric the evaluator adds
    let rows = rows_with(&t, server, 3).await;
    assert!(rows.contains(&("ok.first".to_string(), 1.0)), "{rows:?}");
    assert!(rows.contains(&("ok.last".to_string(), 2.0)), "{rows:?}");
    assert!(
        rows.iter().all(|(k, _)| !k.starts_with("bad.")),
        "no bad value is stored: {rows:?}"
    );
    assert_eq!(rows.len(), 3, "{rows:?}");

    // the stream was not closed by any of it: the next sample goes through
    assert!(hub.is_online(server).await);
    let mut next = sample_telemetry(server);
    next.seq = 2;
    next.metrics = vec![metric("ok.next", 3.0)];
    agent.send_telemetry(next).await;
    wait_sample(&hub, server, 2).await;
    let stats = hub.telemetry_ingest_stats();
    assert_eq!(stats.non_finite, 3, "three values counted, once each");
    assert_eq!(stats.accepted, 2);
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sample_of_only_bad_values_is_still_held_without_them() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = vec![metric("only.nan", f64::NAN)];
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 1).await;
    assert!(held.metrics.is_empty());
    assert_eq!(
        held.services.len(),
        2,
        "the services of the sample are kept"
    );
    t.wait_accepted(1).await;
    // the evaluator still writes its own licence metric for the sample
    let rows = rows_with(&t, server, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "license.days_until_expiry");
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_reported_licence_metric_is_never_stored_and_the_backends_own_still_flows() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    // 1. before the policy loop has cached the licence days: the evaluator's own metric is the
    //    only one that can be stored
    let mut forged = sample_telemetry(server);
    forged.seq = 1;
    forged.metrics = vec![
        metric("cpu.total", 1.0),
        metric("license.days_until_expiry", 9999.0),
        metric("LICENSE.days_until_expiry", 9998.0),
        metric("licence.days_until_expiry", 9997.0),
        metric(" license.padded", 9996.0),
        metric("license.other", 9995.0),
        // not in the namespace: kept
        metric("licensed.users", 4.0),
        metric("license_total", 5.0),
    ];
    agent.send_telemetry(forged).await;
    let held = wait_sample(&hub, server, 1).await;
    assert_eq!(
        keys_of(&held),
        ["cpu.total", "licensed.users", "license_total"],
        "no reserved name reaches the hub"
    );
    t.wait_accepted(1).await;
    assert_eq!(
        published_keys(&t.accepted()[0].json()),
        ["cpu.total", "licensed.users", "license_total"]
    );
    // cpu.total, licensed.users, license_total + the evaluator's licence metric (30 days)
    let rows = rows_with(&t, server, 4).await;
    let licence_rows: Vec<f64> = rows
        .iter()
        .filter(|(k, _)| k == "license.days_until_expiry")
        .map(|(_, v)| *v)
        .collect();
    assert_eq!(
        licence_rows,
        [30.0],
        "only the real licence metric: {rows:?}"
    );
    let mut names: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "cpu.total",
            "license.days_until_expiry",
            "license_total",
            "licensed.users"
        ],
        "no forged row of any spelling: {rows:?}"
    );

    // 2. with the backend's cached licence days in the hub (what the 30 s policy loop sets) the
    //    hub adds ITS metric after the filter: one metric, the real value, never the forged one
    hub.set_license_days(server, 17.0).await;
    let mut forged = sample_telemetry(server);
    forged.seq = 2;
    forged.metrics = vec![
        metric("license.days_until_expiry", 9999.0),
        metric("cpu.total", 2.0),
    ];
    agent.send_telemetry(forged).await;
    let held = wait_sample(&hub, server, 2).await;
    let licence: Vec<f64> = held
        .metrics
        .iter()
        .filter(|m| m.metric_key == "license.days_until_expiry")
        .map(|m| m.value)
        .collect();
    assert_eq!(licence, [17.0], "the hub's own licence metric, once, real");
    assert_eq!(keys_of(&held), ["cpu.total", "license.days_until_expiry"]);
    t.wait_accepted(2).await;
    let published = t.accepted()[1].json();
    let published_licence: Vec<f64> = published["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["metric_key"] == "license.days_until_expiry")
        .map(|m| m["value"].as_f64().unwrap())
        .collect();
    assert_eq!(published_licence, [17.0]);
    // nothing of the forged value is in the metrics database, ever
    within("the second sample's rows", STEP, async {
        loop {
            if t.rows_of(server)
                .await
                .iter()
                .any(|(k, v)| k == "cpu.total" && *v == 2.0)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let rows = t.rows_of(server).await;
    assert!(
        rows.iter().all(|(_, v)| *v < 9000.0),
        "no forged value is stored: {rows:?}"
    );
    let stats = hub.telemetry_ingest_stats();
    assert_eq!(stats.reserved, 5 + 1, "every reserved metric counted");
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_repeated_or_lower_sequence_is_dropped_a_gap_is_not_and_a_new_stream_starts_fresh() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    // 5, 6 in order; 6 again (duplicate); 4 (replay); 9 (a gap: fine); 9 again; 3; 12
    for seq in [5u64, 6, 6, 4, 9, 9, 3, 12] {
        let mut sample = sample_telemetry(server);
        sample.seq = seq;
        sample.metrics = vec![metric("seq.mark", seq as f64)];
        agent.send_telemetry(sample).await;
    }
    wait_sample(&hub, server, 12).await;
    t.wait_accepted(4).await;
    // 12 was the last frame and the stream handles its frames in order: everything before it is
    // done, so the count is final
    let seqs: Vec<u64> = t
        .accepted()
        .iter()
        .map(|p| p.json()["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(
        seqs,
        [5, 6, 9, 12],
        "only the increasing numbers are published"
    );
    assert_eq!(hub.latest_telemetry(server).await.unwrap().seq, 12);
    assert!(hub.is_online(server).await, "the stream was not closed");
    let stats = hub.telemetry_ingest_stats();
    assert_eq!((stats.accepted, stats.duplicate, stats.replayed), (4, 2, 2));
    // the metrics database holds the four accepted frames only (each with the evaluator's own
    // licence row)
    let rows = rows_with(&t, server, 8).await;
    let marks: Vec<f64> = rows
        .iter()
        .filter(|(k, _)| k == "seq.mark")
        .map(|(_, v)| *v)
        .collect();
    assert_eq!(marks, [5.0, 6.0, 9.0, 12.0], "{rows:?}");

    // the agent reconnects (a new stream evicts the old one): its numbers start again at 1
    let again = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    let mut first = sample_telemetry(server);
    first.seq = 1;
    first.metrics = vec![metric("seq.mark", 1.0)];
    again.send_telemetry(first.clone()).await;
    wait_sample(&hub, server, 1).await;
    // and the guard of the new stream is enforced like the old one's
    again.send_telemetry(first).await;
    let mut second = sample_telemetry(server);
    second.seq = 2;
    second.metrics = vec![metric("seq.mark", 2.0)];
    again.send_telemetry(second).await;
    wait_sample(&hub, server, 2).await;
    t.wait_accepted(6).await;
    let seqs: Vec<u64> = t
        .accepted()
        .iter()
        .map(|p| p.json()["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, [5, 6, 9, 12, 1, 2]);
    assert_eq!(hub.telemetry_ingest_stats().duplicate, 3);
    let _keep = (&agent, &again, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_burst_over_the_limit_is_dropped_the_stream_stays_open_and_the_bucket_refills() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let started = StdInstant::now();
    for seq in 1..=300u64 {
        let mut sample = sample_telemetry(server);
        sample.seq = seq;
        sample.metrics = vec![metric("rate.test", seq as f64)];
        agent.send_telemetry(sample).await;
    }
    let admitted = accepted_when_settled(&t, Duration::from_millis(400)).await;
    let elapsed = started.elapsed();
    // the bucket held 30 and refilled at 5 a second for as long as the test ran
    let most = 30 + (elapsed.as_secs_f64() * 5.0).ceil() as usize + 1;
    assert!(
        (30..=most).contains(&admitted),
        "{admitted} of 300 admitted in {elapsed:?}: expected 30..={most}"
    );
    assert!(admitted < 300, "this was a flood");
    let stats = hub.telemetry_ingest_stats();
    assert_eq!(stats.accepted as usize, admitted);
    assert_eq!(
        stats.rate_limited as usize,
        300 - admitted,
        "every frame over the limit is counted"
    );
    assert!(
        hub.is_online(server).await,
        "the agent was NOT disconnected"
    );

    // an idle agent gets its burst back: the clock jumps a minute (the bucket holds at most 30)
    jump_clock(Duration::from_secs(60)).await;
    let before = t.accepted().len();
    for seq in 301..=330u64 {
        let mut sample = sample_telemetry(server);
        sample.seq = seq;
        sample.metrics = vec![metric("rate.after", seq as f64)];
        agent.send_telemetry(sample).await;
    }
    t.wait_accepted(before + 30).await;
    wait_sample(&hub, server, 330).await;
    assert!(hub.is_online(server).await);
    // what was admitted is stored, in the metrics database, row for row
    let stored = within("the rate rows", Duration::from_secs(60), async {
        loop {
            let n = t
                .rows_of(server)
                .await
                .iter()
                .filter(|(k, _)| k == "rate.test" || k == "rate.after")
                .count();
            if n >= admitted + 30 {
                return n;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(stored, admitted + 30);
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_pace_of_a_real_agent_is_never_limited() {
    // The agent sends one sample a second (its own timer, `MissedTickBehavior::Delay`). Jump the
    // clock a second between samples for 120 samples: all admitted, none dropped.
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    for seq in 1..=120u64 {
        let mut sample = sample_telemetry(server);
        sample.seq = seq;
        sample.metrics = vec![metric("pace", seq as f64)];
        agent.send_telemetry(sample).await;
        wait_sample(&hub, server, seq).await;
        jump_clock(Duration::from_secs(1)).await;
    }
    let stats = hub.telemetry_ingest_stats();
    assert_eq!(
        stats,
        crate::telemetry_ingest::TelemetryIngestStats {
            accepted: 120,
            ..Default::default()
        }
    );
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_body_supplied_server_id_stays_ignored_next_to_the_new_checks() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let other = t.world.id("s_360");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let mut sample = sample_telemetry(server);
    sample.server_id = other.to_string();
    sample.seq = 1;
    sample.metrics = vec![
        metric("cpu.total", 12.5),
        metric("bad.nan", f64::NAN),
        metric("license.days_until_expiry", 9999.0),
    ];
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 1).await;
    assert!(
        hub.latest_telemetry(other).await.is_none(),
        "nothing is held under the id the body claims"
    );
    assert_eq!(
        held.server_id,
        other.to_string(),
        "the body is kept as sent"
    );
    t.wait_accepted(1).await;
    let message = t.accepted()[0].json();
    assert_eq!(message["server_id"], server.to_string());
    assert_eq!(published_keys(&message), ["cpu.total"]);
    let rows = rows_with(&t, server, 2).await;
    assert_eq!(
        rows,
        [
            ("cpu.total".to_string(), 12.5),
            ("license.days_until_expiry".to_string(), 30.0)
        ]
    );
    assert!(
        t.rows_of(other).await.is_empty(),
        "nothing for the claimed server"
    );
    let _keep = (&agent, &t.metrics);
}
