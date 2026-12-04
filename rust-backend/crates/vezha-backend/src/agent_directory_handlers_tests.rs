//! VEZHA-36 O6: the handlers' reads of the agents, driven against the IN-MEMORY DOUBLE of the agent directory (VEZHA-36 acceptance criterion 3:
//! the doubles are used in tests). The golden (`agent_directory_golden_tests.rs`) runs the same functions over the real hub; here nothing of the
//! gRPC side exists: a handler that read the hub would not compile against these.
//!
//! What is pinned: the ONE rule of the telemetry sample (the node's own agent first, the cache for the agents of other nodes, nothing is the
//! "no data" comment), the viewer guard of a live stream, the merge of the address policy into the platform admin's server list, and that the
//! composition puts ONE hub behind the gateway, the directory and the viewers.

use std::sync::Arc;

use bytes::Bytes;
use prost::Message;
use uuid::Uuid;
use vezha_application::testing::InMemoryAgentDirectory;
use vezha_application::{OnDemandFeature, TelemetryViewers};

use crate::fake_agent::sample_telemetry;
use crate::http_harness::TestApp;
use crate::proto::v1::TelemetrySample;
use crate::redis_stub::{RedisStub, cache_at, disabled_cache};
use crate::*;

const ALL_SECTIONS: TelemetrySections = TelemetrySections {
    processes: true,
    services: true,
    containers: true,
    web_stats: true,
    stream_web: true,
};

fn directory_with(server: Uuid, sample: &TelemetrySample) -> Arc<InMemoryAgentDirectory> {
    let directory = Arc::new(InMemoryAgentDirectory::new());
    directory.connect(server);
    assert!(directory.report(server, Bytes::from(sample.encode_to_vec())));
    directory
}

async fn frame(event: SseEvent) -> String {
    use axum::response::IntoResponse;
    let response = Sse::new(stream::iter([Ok::<_, Infallible>(event)])).into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    String::from_utf8(bytes.to_vec()).expect("a text frame")
}

/// A cache that holds `sample` for `server` (a stub Redis), or the disabled one for `None`.
async fn cache_holding(
    server: Uuid,
    sample: Option<&TelemetrySample>,
) -> (SharedCache, Option<RedisStub>) {
    match sample {
        None => (disabled_cache(), None),
        Some(sample) => {
            let stub = RedisStub::start().await;
            stub.put_blob(&format!("vezha:telemetry:{server}"), sample.encode_to_vec());
            (cache_at(stub.url()).await, Some(stub))
        }
    }
}

#[tokio::test]
async fn the_sample_of_the_agent_on_this_node_wins_over_the_cache() {
    let server = Uuid::new_v4();
    let mut held = sample_telemetry(server);
    held.seq = 11;
    let mut cached = sample_telemetry(server);
    cached.seq = 22;
    let directory = directory_with(server, &held);
    let (cache, _stub) = cache_holding(server, Some(&cached)).await;
    let got = read_telemetry_sample(&*directory, &cache, server).await;
    assert_eq!(got.map(|s| s.seq), Some(11));
}

#[tokio::test]
async fn a_server_this_node_holds_no_agent_of_reads_the_cache() {
    let server = Uuid::new_v4();
    let mut cached = sample_telemetry(server);
    cached.seq = 22;
    let directory = Arc::new(InMemoryAgentDirectory::new());
    let (cache, _stub) = cache_holding(server, Some(&cached)).await;
    let got = read_telemetry_sample(&*directory, &cache, server).await;
    assert_eq!(got.map(|s| s.seq), Some(22));
    // an agent that is connected but has sent nothing is the same: the cache answers
    directory.connect(server);
    let got = read_telemetry_sample(&*directory, &cache, server).await;
    assert_eq!(got.map(|s| s.seq), Some(22));
}

/// The one decision O6 made about a sample the directory cannot decode (the hub's bytes are always a sample, so this is a rule for a
/// directory that is not the hub): it is no sample, and the cache is asked, as if the directory held none.
#[tokio::test]
async fn bytes_that_are_not_a_sample_are_no_sample_and_the_cache_answers() {
    let server = Uuid::new_v4();
    let directory = Arc::new(InMemoryAgentDirectory::new());
    directory.connect(server);
    assert!(directory.report(server, Bytes::from_static(b"\xff\xfe not a sample")));
    let mut cached = sample_telemetry(server);
    cached.seq = 33;
    let (cache, _stub) = cache_holding(server, Some(&cached)).await;
    assert_eq!(
        read_telemetry_sample(&*directory, &cache, server)
            .await
            .map(|s| s.seq),
        Some(33)
    );
    // ... and with no cache either, nothing
    assert!(
        read_telemetry_sample(&*directory, &disabled_cache(), server)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn the_empty_sample_is_a_sample_not_the_absence_of_one() {
    let server = Uuid::new_v4();
    let directory = Arc::new(InMemoryAgentDirectory::new());
    directory.connect(server);
    assert!(directory.report(server, Bytes::new()));
    let (cache, _stub) = cache_holding(server, Some(&sample_telemetry(server))).await;
    let got = read_telemetry_sample(&*directory, &cache, server)
        .await
        .expect("a sample");
    assert_eq!(got, TelemetrySample::default());
}

#[tokio::test]
async fn the_live_event_is_the_sample_the_directory_holds_or_the_no_data_comment() {
    let server = Uuid::new_v4();
    let mut held = sample_telemetry(server);
    held.seq = 5;
    let directory = directory_with(server, &held);
    let text =
        frame(build_sse_event(&*directory, &disabled_cache(), server, ALL_SECTIONS, true).await)
            .await;
    assert!(
        text.starts_with("data:") && text.contains("\"seq\":5"),
        "{text}"
    );

    let nobody = Arc::new(InMemoryAgentDirectory::new());
    let text =
        frame(build_sse_event(&*nobody, &disabled_cache(), server, ALL_SECTIONS, true).await).await;
    assert_eq!(text.trim_end(), ": no data");
}

#[tokio::test]
async fn the_viewer_guard_leaves_every_feature_it_joined_when_it_is_dropped() {
    let server = Uuid::new_v4();
    let double = Arc::new(InMemoryAgentDirectory::new());
    let viewers: Arc<dyn TelemetryViewers> = double.clone();
    let held = vec![
        OnDemandFeature::Processes,
        OnDemandFeature::WebStats,
        OnDemandFeature::WebStats,
    ];
    for f in &held {
        viewers.viewer_joined(server, *f).await;
    }
    assert_eq!(double.viewers(server, OnDemandFeature::WebStats), 2);
    let guard = ViewerGuard {
        viewers: viewers.clone(),
        server_id: server,
        features: held,
    };
    drop(guard);
    // (the guard leaves from a task it spawns)
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    for feature in OnDemandFeature::ALL {
        assert_eq!(double.viewers(server, feature), 0, "{feature:?}");
    }
    // the viewers of another server were not touched
    let other = Uuid::new_v4();
    viewers
        .viewer_joined(other, OnDemandFeature::Services)
        .await;
    drop(ViewerGuard {
        viewers: viewers.clone(),
        server_id: server,
        features: vec![OnDemandFeature::Services],
    });
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(double.viewers(other, OnDemandFeature::Services), 1);
}

#[tokio::test]
async fn the_server_list_takes_the_address_policy_from_the_directory() {
    let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let directory = InMemoryAgentDirectory::new();
    directory.connect(a);
    directory.connect(b);
    directory.ignore_for_address(a, true);
    let mut rows: Vec<AdminServerRow> = [a, b, c]
        .into_iter()
        .map(crate::live_session_count_tests::admin_row)
        .collect();
    // (a gateway with nothing open: the session flags stay off, the address flag is the directory's)
    let gateway = vezha_application::testing::InMemoryAgents::new();
    mark_live_sessions(&gateway, &directory, &mut rows).await;
    let flags: Vec<bool> = rows.iter().map(|r| r.ip_mismatch_ignored).collect();
    assert_eq!(flags, vec![true, false, false]);
    assert!(
        rows.iter()
            .all(|r| !r.active_ssh_session && !r.active_vnc_session)
    );
    // recomputed on every call: the policy that clears it clears the row
    directory.ignore_for_address(a, false);
    mark_live_sessions(&gateway, &directory, &mut rows).await;
    assert!(rows.iter().all(|r| !r.ip_mismatch_ignored));
    // a row whose id is not a uuid is left as it was
    let mut odd = vec![crate::live_session_count_tests::admin_row(a)];
    odd[0].id = "not a uuid".to_string();
    odd[0].ip_mismatch_ignored = true;
    directory.ignore_for_address(a, true);
    mark_live_sessions(&gateway, &directory, &mut odd).await;
    assert!(odd[0].ip_mismatch_ignored, "left as it was");
}

/// The composition: the gateway's local link, the directory and the viewers are over the ONE hub of the process (the one the gRPC ingress
/// registers the agents on).
#[tokio::test]
async fn the_composition_puts_one_hub_behind_the_gateway_the_directory_and_the_viewers() {
    let app = TestApp::unconnected().await;
    let ports = &app.state.ports;
    let hub = &app.state.agent_hub;
    let server = Uuid::new_v4();
    assert_eq!(ports.agent_directory.connected_count().await, 0);
    assert!(!ports.agents.is_online(server).await);

    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let registration = hub.register(server, tx).await;
    assert_eq!(ports.agent_directory.connected_count().await, 1);
    assert!(ports.agents.is_online(server).await);
    assert!(ports.agents.reachable(server).await);

    // a sample the hub stores is the sample the directory hands out, byte for byte
    let sample = sample_telemetry(server);
    assert!(
        hub.store_telemetry(server, registration.generation, sample.clone())
            .await
    );
    assert_eq!(
        ports.agent_directory.latest_telemetry(server).await,
        Some(Bytes::from(sample.encode_to_vec()))
    );

    // the viewers are the hub's counts: a join through the port and one through the hub add up
    assert_eq!(
        ports
            .telemetry_viewers
            .viewer_joined(server, OnDemandFeature::Containers)
            .await,
        1
    );
    assert_eq!(hub.increment_viewers(server, "containers").await, 2);

    assert!(
        hub.deregister_if_current(server, registration.generation)
            .await
    );
    assert_eq!(ports.agent_directory.connected_count().await, 0);
    assert!(
        ports
            .agent_directory
            .latest_telemetry(server)
            .await
            .is_none()
    );
}

/// What a read costs now that the sample travels as bytes (printed with `--nocapture`, no bound asserted: a loaded host decides the time):
/// the clone the hub always made, and the encode and decode that O6 adds for a typical sample and for a big one.
#[tokio::test]
async fn reading_a_sample_costs_an_encode_and_a_decode_more_than_the_clone_it_always_cost() {
    let hub = grpc_modes::AgentHub::new();
    let directory = grpc_modes::LocalAgentDirectory::new(hub.clone());
    let server = Uuid::new_v4();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let registration = hub.register(server, tx).await;
    let mut big = sample_telemetry(server);
    big.process_entries = (0..300u32)
        .map(|i| crate::proto::v1::ProcessEntry {
            pid: i,
            name: format!("process-{i}"),
            exe: format!("/usr/bin/process-{i}"),
            cmdline: format!("/usr/bin/process-{i} --flag={i}"),
            ..Default::default()
        })
        .collect();
    let cache = disabled_cache();
    for (name, sample) in [
        ("typical", sample_telemetry(server)),
        ("300 processes", big),
    ] {
        assert!(
            hub.store_telemetry(server, registration.generation, sample)
                .await
        );
        let rounds = 2000u32;
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            assert!(hub.latest_telemetry(server).await.is_some());
        }
        let clone_only = started.elapsed() / rounds;
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            assert!(
                read_telemetry_sample(&directory, &cache, server)
                    .await
                    .is_some()
            );
        }
        let through_the_port = started.elapsed() / rounds;
        println!(
            "O6 read cost, {name}: hub clone {clone_only:?}, through the port (encode + decode) {through_the_port:?}"
        );
    }
}
