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

// ---------------------------------------------------------------------------------------------
// the QA follow-up: caps, malformed text, the lists of a sample, the duplicated licence row
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_metric_key_with_a_nul_is_dropped_and_does_not_take_the_valid_metrics_with_it() {
    // A NUL in a key makes the single INSERT of a sample fail in Postgres (text cannot hold it):
    // every valid metric of that sample was lost with it before the ingress looked at keys.
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = vec![
        metric("ok.first", 1.0),
        metric("bad\0key", 2.0),
        metric("ok.last", 3.0),
    ];
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 1).await;
    assert_eq!(keys_of(&held), ["ok.first", "ok.last"]);
    t.wait_accepted(1).await;
    assert_eq!(
        published_keys(&t.accepted()[0].json()),
        ["ok.first", "ok.last"]
    );
    // ok.first, ok.last and the evaluator's licence metric: the INSERT of the sample went through
    let rows = rows_with(&t, server, 3).await;
    assert!(rows.contains(&("ok.first".to_string(), 1.0)), "{rows:?}");
    assert!(rows.contains(&("ok.last".to_string(), 3.0)), "{rows:?}");
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(hub.telemetry_ingest_stats().malformed, 1);
    assert!(hub.is_online(server).await);
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sample_over_the_metric_cap_is_cut_the_stream_stays_open_and_the_next_sample_flows() {
    use crate::telemetry_ingest::MAX_METRICS_PER_SAMPLE;
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = (0..MAX_METRICS_PER_SAMPLE + 50)
        .map(|i| metric(&format!("f{i:05}"), i as f64))
        .collect();
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 1).await;
    assert_eq!(held.metrics.len(), MAX_METRICS_PER_SAMPLE);
    assert_eq!(held.metrics[0].metric_key, "f00000", "the first are kept");
    t.wait_accepted(1).await;
    assert_eq!(
        t.accepted()[0].json()["metrics"].as_array().unwrap().len(),
        MAX_METRICS_PER_SAMPLE
    );
    assert_eq!(hub.telemetry_ingest_stats().over_limit, 50);
    // the cut sample is stored (MAX rows + the evaluator's licence row)
    let rows = rows_with(&t, server, MAX_METRICS_PER_SAMPLE + 1).await;
    assert_eq!(rows.len(), MAX_METRICS_PER_SAMPLE + 1);

    assert!(hub.is_online(server).await, "the stream stays open");
    let mut next = sample_telemetry(server);
    next.seq = 2;
    next.metrics = vec![metric("after", 1.0)];
    agent.send_telemetry(next).await;
    wait_sample(&hub, server, 2).await;
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_lists_of_a_sample_are_validated_non_finite_entries_and_bad_groups_are_dropped() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = vec![metric("cpu.total", 1.0)];
    sample.process_entries = vec![
        grpc::ProcessEntry {
            pid: 1,
            name: "init".into(),
            ..Default::default()
        },
        grpc::ProcessEntry {
            pid: 2,
            cpu_pct: f64::NAN,
            ..Default::default()
        },
    ];
    sample.process_groups = vec![
        grpc::ProcessGroupSample {
            group_id: "unit:a".into(),
            metrics: vec![metric("proc.cpu", 3.0), metric("proc.nan", f64::NAN)],
            ..Default::default()
        },
        grpc::ProcessGroupSample {
            group_id: "g".repeat(5000),
            ..Default::default()
        },
    ];
    sample.containers.push(grpc::ContainerInfo {
        name: "inf".into(),
        cpu_pct: f64::INFINITY,
        ..Default::default()
    });
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 1).await;
    assert_eq!(
        held.process_entries
            .iter()
            .map(|p| p.pid)
            .collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(held.process_groups.len(), 1);
    assert_eq!(held.process_groups[0].group_id, "unit:a");
    assert_eq!(
        keys_of_points(&held.process_groups[0].metrics),
        ["proc.cpu"]
    );
    assert_eq!(
        held.containers.len(),
        1,
        "the fake agent's own container stays, the infinite one is gone"
    );
    assert_eq!(held.containers[0].name, "web");
    assert_eq!(held.services.len(), 2, "services are kept");
    let stats = hub.telemetry_ingest_stats();
    assert_eq!(stats.non_finite, 1 + 1 + 1);
    assert_eq!(stats.malformed, 1);
    t.wait_accepted(1).await;
    assert!(hub.is_online(server).await);
    let _keep = (&agent, &t.metrics);
}

fn keys_of_points(points: &[grpc::MetricPoint]) -> Vec<String> {
    points.iter().map(|m| m.metric_key.clone()).collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_stored_sample_has_one_licence_row_and_a_forged_one_on_the_nats_subject_is_not_stored()
{
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    // the hub has the cached licence days (what its policy loop sets): its message to NATS
    // carries them, and the evaluator computes its own from the database
    hub.set_license_days(server, 17.0).await;
    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = vec![metric("cpu.total", 1.0)];
    agent.send_telemetry(sample).await;
    t.wait_accepted(1).await;
    assert!(
        t.accepted()[0].text().contains("license.days_until_expiry"),
        "the hub's message carries its licence metric (what the live view needs)"
    );
    let rows = rows_with(&t, server, 2).await;
    // give the evaluator time to write a (wrong) third row, if it were going to
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows_after = t.rows_of(server).await;
    assert_eq!(rows_after, rows);
    assert_eq!(
        rows,
        [
            ("cpu.total".to_string(), 1.0),
            ("license.days_until_expiry".to_string(), 30.0)
        ],
        "one licence row, the evaluator's (database) value, not the hub's cached 17"
    );

    // a publisher of the unauthenticated subject (VEZHA-210) cannot leave a licence state
    let forged = serde_json::json!({
        "server_id": server,
        "session_id": "rogue",
        "seq": 1,
        "metrics": [
            {"metric_key": "license.days_until_expiry", "labels": {}, "value": 9999.0},
            {"metric_key": "LICENCE.days", "labels": {}, "value": 9998.0},
            {"metric_key": "rogue.ok", "labels": {}, "value": 2.0},
        ],
    });
    t.pipeline
        .nats
        .inject("vezha.telemetry.accepted", forged.to_string().as_bytes());
    let rows = rows_with(&t, server, 4).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows = {
        let later = t.rows_of(server).await;
        assert_eq!(later, rows, "settled");
        later
    };
    assert!(
        rows.iter().all(|(_, v)| *v < 9000.0),
        "no forged licence value: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|(k, _)| k == "license.days_until_expiry")
            .count(),
        2,
        "one per stored message: {rows:?}"
    );
    assert!(rows.contains(&("rogue.ok".to_string(), 2.0)));
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_sample_too_big_for_one_nats_message_is_cut_to_fit_not_lost_whole() {
    // 300 metrics with a 4 000 byte label are about 1.2 MB as JSON: over the 1 MiB `max_payload`
    // of a NATS server (the stub says 1 MiB like the default), the client refuses the publish and
    // the whole sample used to vanish between the ingress and the evaluator without a trace.
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;

    let label = "p".repeat(4_000);
    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.metrics = (0..300)
        .map(|i| grpc::MetricPoint {
            metric_key: format!("big.{i}"),
            labels: [("path".to_string(), label.clone())].into(),
            value: i as f64,
        })
        .collect();
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 1).await;
    let kept = held.metrics.len();
    assert!((150..300).contains(&kept), "{kept}");
    t.wait_accepted(1).await;
    let message = t.accepted()[0].json();
    assert_eq!(message["metrics"].as_array().unwrap().len(), kept);
    assert!(t.accepted()[0].text().len() < 1_048_576);
    assert_eq!(hub.telemetry_ingest_stats().over_limit, 300 - kept as u64);
    // the evaluator stored what was published (+ its licence row)
    let rows = rows_with(&t, server, kept + 1).await;
    assert_eq!(rows.len(), kept + 1);
    // a following sample is not affected
    let mut next = sample_telemetry(server);
    next.seq = 2;
    next.metrics = vec![metric("after", 1.0)];
    agent.send_telemetry(next).await;
    wait_sample(&hub, server, 2).await;
    assert!(hub.is_online(server).await);
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_session_id_over_the_limit_drops_the_frame_and_the_stream_stays_open() {
    let t = telemetry_world().await;
    let hub = t.world.app.state.agent_hub.clone();
    let server = t.world.id("s_total");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut sample = sample_telemetry(server);
    sample.seq = 1;
    sample.session_id = "s".repeat(10_000);
    agent.send_telemetry(sample).await;
    let mut next = sample_telemetry(server);
    next.seq = 1;
    agent.send_telemetry(next).await;
    wait_sample(&hub, server, 1).await;
    t.wait_accepted(1).await;
    assert_eq!(t.accepted()[0].json()["session_id"], "fake-agent-session");
    let stats = hub.telemetry_ingest_stats();
    assert_eq!((stats.malformed, stats.accepted), (1, 1));
    assert!(hub.is_online(server).await);
    let _keep = (&agent, &t.metrics);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn postgres_refuses_a_nul_in_a_metric_key_which_is_why_the_ingress_drops_it() {
    // The premise of `a_metric_key_with_a_nul_is_dropped_...`: the evaluator writes the metrics
    // of a sample in ONE `INSERT`, and a text value with a NUL fails it, taking the valid rows
    // of the sample with it.
    let t = telemetry_world().await;
    let nul_key = "bad\0key".to_string();
    let refused = t
        .metrics_db
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, labels_json) \
             VALUES ('s', 'ok', 1.0, ''), ('s', $1, 2.0, '')",
            &[&nul_key],
        )
        .await;
    assert!(refused.is_err(), "a NUL in text is refused by Postgres");
    let stored: i64 = t
        .metrics_db
        .query_one(
            "SELECT COUNT(*) FROM metric_samples WHERE server_id = 's'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, 0, "the valid row of the same INSERT is lost too");
}
