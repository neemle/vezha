//! VEZHA-36 O6: the contract suites of the agent directory ports (`vezha_application::testing`, the ones the application crate runs against
//! its double) run against the REAL local implementation over a real [`AgentHub`], and the wire form of a sample is pinned: what the hub holds
//! and what the port hands out are the same sample.
//!
//! The harness [`HubEnd`] plays the agents' side as the stream task of an agent does: `register` (a newer stream for a connected server
//! replaces it), the ingest gate bound to the generation after it (`bind_ingest_gate`: what the policy of the stream decides), `store_telemetry`
//! for a sample (only the stream that owns the registration stores), and at the end `deregister_if_current` and `unbind_ingest_gate` (the
//! stream's cleanup).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use prost::Message;
use tokio::sync::mpsc;
use vezha_application::testing::{
    DirectoryEnd, port_contract_agent_directory, port_contract_telemetry_viewers,
};
use vezha_application::{AgentDirectory, OnDemandFeature, TelemetryViewers};

use super::*;

const IGNORE: i32 = grpc::IngestMode::Ignore as i32;
const ACTIVE: i32 = grpc::IngestMode::Active as i32;
const MISMATCH: i32 = grpc::IgnoreReason::IpMismatch as i32;

/// The sample number `n` of a server: small, with a metric, so that two numbers are two different byte strings.
pub(crate) fn sample(server: Uuid, n: u64) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        server_id: server.to_string(),
        session_id: "contract".to_string(),
        seq: n,
        timestamp: Some(prost_types::Timestamp {
            seconds: 1_767_225_600 + n as i64,
            nanos: 0,
        }),
        metrics: vec![grpc::MetricPoint {
            metric_key: "cpu.total".to_string(),
            labels: Default::default(),
            value: n as f64 / 4.0,
        }],
        ..Default::default()
    }
}

/// The current stream of each connected server: its generation, and the receiver that keeps its channel open.
type Streams = HashMap<
    Uuid,
    (
        u64,
        mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>,
    ),
>;

/// The agents' side over a real hub.
struct HubEnd {
    hub: Arc<AgentHub>,
    streams: Mutex<Streams>,
}

impl HubEnd {
    fn new(hub: Arc<AgentHub>) -> Self {
        HubEnd {
            hub,
            streams: Mutex::new(HashMap::new()),
        }
    }

    fn generation(&self, server: Uuid) -> Option<u64> {
        self.streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&server)
            .map(|(generation, _)| *generation)
    }
}

#[async_trait]
impl DirectoryEnd for HubEnd {
    async fn connect(&self, server: Uuid) {
        let (tx, rx) = mpsc::channel(8);
        let registration = self.hub.register(server, tx).await;
        // the stream task binds the gate of its policy right after the registration: Active until told otherwise
        self.hub.bind_ingest_gate(
            server,
            registration.generation,
            Arc::new(IngestGate::from_policy(ACTIVE, &[])),
        );
        self.streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(server, (registration.generation, rx));
    }

    async fn disconnect(&self, server: Uuid) {
        let Some((generation, _rx)) = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&server)
        else {
            return;
        };
        self.hub.deregister_if_current(server, generation).await;
        self.hub.unbind_ingest_gate(server, generation);
    }

    async fn report(&self, server: Uuid, n: u64) -> Bytes {
        let generation = self.generation(server).expect("a connected agent reports");
        let sample = sample(server, n);
        let bytes = Bytes::from(sample.encode_to_vec());
        assert!(
            self.hub.store_telemetry(server, generation, sample).await,
            "the stream that owns the registration stores its sample"
        );
        bytes
    }

    async fn ignore_for_address(&self, server: Uuid, ignored: bool) {
        let generation = self
            .generation(server)
            .expect("a connected stream has a gate");
        let gate = if ignored {
            IngestGate::from_policy(IGNORE, &[MISMATCH])
        } else {
            IngestGate::from_policy(ACTIVE, &[])
        };
        self.hub
            .bind_ingest_gate(server, generation, Arc::new(gate));
    }
}

#[tokio::test]
async fn the_local_directory_passes_the_directory_contract_over_a_real_hub() {
    let hub = AgentHub::new();
    let directory = LocalAgentDirectory::new(hub.clone());
    let end = HubEnd::new(hub);
    port_contract_agent_directory(&directory, &end, Uuid::new_v4(), Uuid::new_v4()).await;
}

#[tokio::test]
async fn the_local_viewers_pass_the_viewers_contract_over_a_real_hub() {
    let directory = LocalAgentDirectory::new(AgentHub::new());
    port_contract_telemetry_viewers(&directory, Uuid::new_v4(), Uuid::new_v4()).await;
}

#[tokio::test]
async fn the_double_passes_the_same_contracts_through_the_same_harness_shape() {
    // (the application crate runs them on the double with the double's own harness; here the double is driven through the shape this
    // file's harness has, so a rule of the harness that the double does not keep shows up)
    use vezha_application::testing::InMemoryAgentDirectory;

    struct DoubleEnd(Arc<InMemoryAgentDirectory>);

    #[async_trait]
    impl DirectoryEnd for DoubleEnd {
        async fn connect(&self, server: Uuid) {
            self.0.connect(server);
        }
        async fn disconnect(&self, server: Uuid) {
            self.0.disconnect(server);
        }
        async fn report(&self, server: Uuid, n: u64) -> Bytes {
            let bytes = Bytes::from(sample(server, n).encode_to_vec());
            assert!(self.0.report(server, bytes.clone()));
            bytes
        }
        async fn ignore_for_address(&self, server: Uuid, ignored: bool) {
            self.0.ignore_for_address(server, ignored);
        }
    }

    let double = Arc::new(InMemoryAgentDirectory::new());
    let end = DoubleEnd(double.clone());
    port_contract_agent_directory(&*double, &end, Uuid::new_v4(), Uuid::new_v4()).await;
    port_contract_telemetry_viewers(&*double, Uuid::new_v4(), Uuid::new_v4()).await;
}

/// A newer stream of a connected server replaces the REGISTRATION and not the sample: the hub removes a sample only when the current stream
/// ENDS (`end_registration`), so the last sample stays until the newer stream sends its own. Not a line of the port's contract (another
/// implementation could do otherwise), the behaviour of the hub that the golden's `replaced, no new sample` rows pin and that the double keeps.
#[tokio::test]
async fn a_replacement_keeps_the_last_sample_until_the_newer_stream_sends_one() {
    let hub = AgentHub::new();
    let directory = LocalAgentDirectory::new(hub.clone());
    let end = HubEnd::new(hub);
    let server = Uuid::new_v4();
    end.connect(server).await;
    let first = end.report(server, 1).await;
    end.connect(server).await;
    assert_eq!(directory.connected_count().await, 1, "one agent, not two");
    assert_eq!(
        directory.latest_telemetry(server).await,
        Some(first),
        "the replaced stream's sample stays"
    );
    let second = end.report(server, 2).await;
    assert_eq!(directory.latest_telemetry(server).await, Some(second));
    end.disconnect(server).await;
    assert!(directory.latest_telemetry(server).await.is_none());
}

/// The sample the port hands out IS the sample the hub holds: decoded again it is equal, and the bytes are the wire form of it (a decoded
/// message encodes to the bytes it was decoded from, as prost keeps no unknown field).
#[tokio::test]
async fn the_wire_form_of_a_stored_sample_decodes_to_the_same_sample() {
    let hub = AgentHub::new();
    let directory = LocalAgentDirectory::new(hub.clone());
    let end = HubEnd::new(hub.clone());
    let server = Uuid::new_v4();
    end.connect(server).await;
    let generation = end.generation(server).unwrap();

    let mut samples = vec![
        grpc::TelemetrySample::default(),
        sample(server, 1),
        crate::fake_agent::sample_telemetry(server),
        grpc::TelemetrySample {
            seq: u64::MAX,
            metrics: vec![grpc::MetricPoint {
                metric_key: "\u{1F600} \u{0} \"quoted\"".to_string(),
                labels: [("k".to_string(), "v".to_string())].into(),
                value: -0.0,
            }],
            ..Default::default()
        },
    ];
    let mut big = crate::fake_agent::sample_telemetry(server);
    big.process_entries = (0..500u32)
        .map(|i| grpc::ProcessEntry {
            pid: i,
            name: format!("p\u{f6}-{i}"),
            cmdline: "x".repeat((i % 97) as usize),
            ..Default::default()
        })
        .collect();
    samples.push(big);
    for original in samples {
        assert!(
            hub.store_telemetry(server, generation, original.clone())
                .await
        );
        let bytes = directory
            .latest_telemetry(server)
            .await
            .expect("the sample just stored");
        let decoded = grpc::TelemetrySample::decode(&bytes[..]).expect("a sample");
        assert_eq!(decoded, original, "the sample survives the port");
        assert_eq!(
            bytes.as_ref(),
            original.encode_to_vec().as_slice(),
            "the bytes are the wire form of the sample"
        );
    }
    // the empty sample is a sample, not the absence of one (zero bytes, `Some`)
    assert!(
        hub.store_telemetry(server, generation, grpc::TelemetrySample::default())
            .await
    );
    assert_eq!(directory.latest_telemetry(server).await, Some(Bytes::new()));
}

/// The names the hub knows the features by are the names of the port's closed set, and the hub counts by them.
#[tokio::test]
async fn every_feature_of_the_port_is_a_feature_the_hub_counts() {
    let hub = AgentHub::new();
    let directory = LocalAgentDirectory::new(hub.clone());
    let server = Uuid::new_v4();
    for feature in OnDemandFeature::ALL {
        assert_eq!(
            hub.increment_viewers(server, feature.as_str()).await,
            1,
            "the hub registers {feature:?} under `{}`",
            feature.as_str()
        );
        assert_eq!(directory.viewer_joined(server, feature).await, 2);
        assert_eq!(OnDemandFeature::parse(feature.as_str()), Some(feature));
    }
}
