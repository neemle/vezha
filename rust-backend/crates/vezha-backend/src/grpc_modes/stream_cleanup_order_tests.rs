//! VEZHA-200 TL: what the `StreamCleanup` guard does besides the registration, and in which order.
//!
//! The guard took over three things the end of the stream task did by hand: `deregister_relaying`,
//! `unbind_ingest_gate`, and the return of the stream's slot in the ingress guard, LAST. The tests
//! of `agent_send_tests.rs` watch the first and the end state of the third; a planted copy in which
//! the cleanup forgot the ingest gate, or gave the slot back before the registration was gone,
//! passed all of them. No database, no sockets.

use super::*;
use crate::metrics::IngestDropReason;

const IGNORE: i32 = grpc::IngestMode::Ignore as i32;
const PAUSED: i32 = grpc::IgnoreReason::PlatformPaused as i32;

fn paused_gate() -> Arc<IngestGate> {
    Arc::new(IngestGate::from_policy(IGNORE, &[PAUSED]))
}

fn gates_held(hub: &AgentHub) -> usize {
    hub.ingest_gates.lock().unwrap().len()
}

fn a_permit() -> crate::ingress_guard::StreamPermit {
    Arc::new(IngressGuard::new(IngressLimits::default(), 0))
        .admit(None)
        .expect("a slot")
}

async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn the_normal_end_of_a_stream_unbinds_its_ingest_gate() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let registration = hub.register(server, tx).await;
    let generation = registration.generation;
    hub.bind_ingest_gate(server, generation, paused_gate());
    assert_eq!(
        hub.ingest_drop_reason(server, generation),
        Some(IngestDropReason::PlatformPaused)
    );
    let cleanup = StreamCleanup::new(hub.clone(), None, server, generation, a_permit());
    assert!(cleanup.run().await);
    assert_eq!(gates_held(&hub), 0, "the gate of the ended stream is left");
    assert_eq!(hub.ingest_drop_reason(server, generation), None);
}

#[tokio::test]
async fn the_drop_guard_of_a_panicked_stream_task_unbinds_its_ingest_gate() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let task = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let registration = hub.register(server, tx).await;
            let generation = registration.generation;
            let _cleanup = StreamCleanup::new(hub.clone(), None, server, generation, a_permit());
            hub.bind_ingest_gate(server, generation, paused_gate());
            panic!("planted panic in the stream task");
        })
    };
    assert!(task.await.expect_err("panicked").is_panic());
    let waited = tokio::time::timeout(StdDuration::from_secs(30), async {
        while gates_held(&hub) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "the gate of the panicked stream task was never unbound"
    );
}

/// The slot goes back AFTER the registration is gone: while the registration is still being
/// removed (here: held up behind a parked `store_telemetry`, which holds the `connections` read
/// lock) the slot is still counted against the peer. A slot given back first would let a stuck
/// peer open a new stream while the old one still held the server.
#[tokio::test]
async fn the_slot_is_still_held_while_the_registration_is_being_removed() {
    let ingress = Arc::new(IngressGuard::new(IngressLimits::default(), 0));
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let registration = hub.register(server, tx).await;
    let generation = registration.generation;
    let permit = ingress.admit(Some("peer".to_string())).expect("a slot");
    assert_eq!(ingress.peer_streams("peer").0, 1);

    let gate = hub.gate_stores();
    let storing = {
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.store_telemetry(
                server,
                generation,
                grpc::TelemetrySample {
                    server_id: server.to_string(),
                    seq: 1,
                    ..Default::default()
                },
            )
            .await
        })
    };
    settle().await;
    assert!(!storing.is_finished(), "the store did not park");

    let ending =
        tokio::spawn(StreamCleanup::new(hub.clone(), None, server, generation, permit).run());
    settle().await;
    assert!(
        !ending.is_finished(),
        "the cleanup did not wait for the parked store: the test lost its hold"
    );
    assert_eq!(
        ingress.peer_streams("peer").0,
        1,
        "the slot went back before the registration was gone"
    );

    hub.ungate_stores();
    gate.notify_one();
    assert!(storing.await.expect("the store"));
    assert!(ending.await.expect("the cleanup"));
    assert_eq!(
        ingress.peer_streams("peer"),
        (0, 0),
        "the slot did not go back"
    );
}
