//! QA of VEZHA-200 (the cases `agent_send_tests` leaves out): what a wait for a stuck agent must
//! not hold up, and the eviction racing the other ends of a stream.
//!
//! * a config push to a stuck agent must not hold the `cluster_collectors` lock for its wait (every
//!   server's policy loop writes that map: a writer that waits holds every later reader behind it);
//! * the ingress slot of a stream goes back exactly once over many stuck, evicted, replaced,
//!   panicked and dropped streams (the count returns to its baseline);
//! * the drop of a stuck stream racing the stream's own cleanup and the agent's next registration
//!   (a real multi-thread runtime, real short bounds, many rounds): the newer registration is never
//!   taken down and nothing hangs.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use uuid::Uuid;

use crate::grpc_modes::{AGENT_STUCK_ERROR, AgentHub, IngressGuard, IngressLimits, StreamCleanup};
use crate::proto::v1 as grpc;

type Msg = Result<grpc::ServerToAgent, tonic::Status>;

fn filler() -> Msg {
    Ok(grpc::ServerToAgent { payload: None })
}

fn full(channel: &mpsc::Sender<Msg>) {
    while channel.try_send(filler()).is_ok() {}
}

async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_config_push_to_a_stuck_agent_does_not_hold_the_cluster_collectors_lock() {
    let hub = AgentHub::new();
    let stuck = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(1);
    let held = tx.clone();
    hub.register(stuck, tx).await;
    full(&held);

    // a viewer arrives: the push to the stuck agent waits for room (its whole bound)
    let push = {
        let hub = hub.clone();
        tokio::spawn(async move { hub.increment_viewers(stuck, "services").await })
    };
    settle().await;
    assert!(!push.is_finished(), "the push found room in a full channel");

    // meanwhile the policy loop of ANOTHER server writes the cluster collectors and pushes
    let other = Uuid::new_v4();
    let (other_tx, mut other_rx) = mpsc::channel(16);
    hub.register(other, other_tx).await;
    let wrote = tokio::time::timeout(
        Duration::from_secs(1),
        hub.set_cluster_collectors(other, vec!["cpu".to_string()]),
    )
    .await;
    assert!(
        wrote.is_ok(),
        "set_cluster_collectors waited behind the push to a stuck agent"
    );
    let pushed = tokio::time::timeout(
        Duration::from_secs(1),
        hub.increment_viewers(other, "services"),
    )
    .await;
    assert!(pushed.is_ok(), "another server's push waited");
    assert!(other_rx.try_recv().is_ok());
    assert!(!push.is_finished());
}

/// One stream of a cycle, as the stream task makes it: registered, its slot in the guard.
struct Stream {
    generation: u64,
    cleanup: StreamCleanup,
    held: mpsc::Sender<Msg>,
    _rx: mpsc::Receiver<Msg>,
}

async fn stream(hub: &Arc<AgentHub>, ingress: &Arc<IngressGuard>, server: Uuid) -> Stream {
    let permit = ingress
        .admit(Some("peer".to_string()))
        .expect("a slot of the peer");
    let (tx, rx) = mpsc::channel(1);
    let held = tx.clone();
    let registration = hub.register(server, tx).await;
    Stream {
        generation: registration.generation,
        cleanup: StreamCleanup::new(hub.clone(), None, server, registration.generation, permit),
        held,
        _rx: rx,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ingress_slot_goes_back_exactly_once_over_many_stuck_replaced_and_panicked_streams() {
    let ingress = Arc::new(IngressGuard::new(IngressLimits::default(), 0));
    let hub = AgentHub::new();
    hub.set_agent_send_timeout(Duration::from_millis(5));
    assert_eq!(ingress.peer_streams("peer"), (0, 0));
    assert_eq!(ingress.tracked_peers(), 0);
    let mut spawned_cleanups = 0_u64;

    for round in 0..120_u32 {
        let server = Uuid::new_v4();
        match round % 5 {
            // a stuck stream, dropped by its caller, then the stream's own cleanup
            0 => {
                let s = stream(&hub, &ingress, server).await;
                full(&s.held);
                let error = hub
                    .fire_command(server, 9, HashMap::new())
                    .await
                    .expect_err("stuck");
                assert_eq!(error, AGENT_STUCK_ERROR);
                assert!(!hub.is_online(server).await);
                assert!(!s.cleanup.run().await, "the drop was first");
            }
            // a stuck stream, the stream's own cleanup first, then a late caller finds nobody
            1 => {
                let s = stream(&hub, &ingress, server).await;
                full(&s.held);
                assert!(s.cleanup.run().await);
                assert!(
                    hub.fire_command(server, 9, HashMap::new())
                        .await
                        .is_err_and(|e| e.contains("not connected"))
                );
            }
            // replaced by a newer stream (which then ends), the old one's cleanup is late
            2 => {
                let old = stream(&hub, &ingress, server).await;
                let newer = stream(&hub, &ingress, server).await;
                assert!(newer.generation > old.generation);
                assert!(!old.cleanup.run().await, "it no longer owned the server");
                assert!(hub.is_online(server).await);
                assert!(newer.cleanup.run().await);
            }
            // a guard dropped without running (the task was dropped)
            3 => {
                let s = stream(&hub, &ingress, server).await;
                drop(s.cleanup);
                spawned_cleanups += 1;
            }
            // a panic in the task that owns the guard
            _ => {
                let s = stream(&hub, &ingress, server).await;
                let task = tokio::spawn(async move {
                    let _cleanup = s.cleanup;
                    panic!("planted panic of the slot property test");
                });
                assert!(task.await.expect_err("it panicked").is_panic());
                spawned_cleanups += 1;
            }
        }
    }

    // the cleanups of the dropped and panicked guards run on tasks the guards spawned
    let waited = tokio::time::timeout(Duration::from_secs(20), async {
        while ingress.peer_streams("peer") != (0, 0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "the slot count did not return to its baseline: {:?} (after {spawned_cleanups} guard-run cleanups)",
        ingress.peer_streams("peer")
    );
    assert_eq!(ingress.tracked_peers(), 0, "a peer entry was left");
    // and it never went below: a fresh admit still counts one
    let permit = ingress.admit(Some("peer".to_string())).expect("a slot");
    assert_eq!(ingress.peer_streams("peer").0, 1);
    drop(permit);
    assert_eq!(ingress.peer_streams("peer"), (0, 0));
    assert_eq!(hub.ingest_gates_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_drop_of_a_stuck_stream_racing_its_own_end_and_the_next_registration_leaves_the_newer_one()
 {
    let hub = AgentHub::new();
    hub.set_agent_send_timeout(Duration::from_millis(3));
    for round in 0..150_u32 {
        let server = Uuid::new_v4();
        let (tx, rx) = mpsc::channel(1);
        let held = tx.clone();
        let old = hub.register(server, tx).await;
        full(&held);
        // several callers time out together; the stream's own end and the agent's next
        // registration run at the same time, in a different order every round
        let callers: Vec<_> = (0..3)
            .map(|_| {
                let hub = hub.clone();
                tokio::spawn(async move { hub.fire_command(server, 9, HashMap::new()).await })
            })
            .collect();
        let ender = {
            let hub = hub.clone();
            let generation = old.generation;
            tokio::spawn(async move {
                if round % 2 == 0 {
                    tokio::task::yield_now().await;
                }
                hub.deregister_if_current(server, generation).await
            })
        };
        let register = {
            let hub = hub.clone();
            tokio::spawn(async move {
                for _ in 0..(round % 4) {
                    tokio::task::yield_now().await;
                }
                if round % 3 == 0 {
                    tokio::time::sleep(Duration::from_millis(u64::from(round % 7))).await;
                }
                let (tx, rx) = mpsc::channel(16);
                let registration = hub.register(server, tx).await;
                (registration, rx)
            })
        };
        let (newer, mut newer_rx) = register.await.expect("registration task");
        for call in callers {
            let result = tokio::time::timeout(Duration::from_secs(10), call)
                .await
                .expect("a caller hung")
                .expect("caller task");
            // a call that reached the new stream succeeded; the others failed, none hung
            if let Err(error) = result {
                assert!(
                    error == AGENT_STUCK_ERROR
                        || error.contains("not connected")
                        || error.contains("Send to agent failed"),
                    "round {round}: {error}"
                );
            }
        }
        tokio::time::timeout(Duration::from_secs(10), ender)
            .await
            .expect("the cleanup hung")
            .expect("cleanup task");
        // whatever the order, the newer registration is the one that stands
        assert!(hub.is_online(server).await, "round {round}: newer dropped");
        assert_eq!(
            hub.current_generation(server).await,
            Some(newer.generation),
            "round {round}"
        );
        assert!(
            !newer.cancel.is_cancelled(),
            "round {round}: the stuck-stream drop cancelled the newer stream"
        );
        assert!(
            hub.fire_command(server, 9, HashMap::new()).await.is_ok(),
            "round {round}: the newer stream is not routable"
        );
        assert!(newer_rx.try_recv().is_ok());
        drop(rx);
        drop(held);
    }
}
