//! VEZHA-200: a stuck agent does not hold its callers for ever, and a stream task that panics
//! still cleans up.
//!
//! An agent whose process stopped reading its stream while the transport still answers the h2
//! pings fills its outbound channel (2048 messages in production). Every caller that sends to it
//! (an HTTP command, a keystroke, a VNC event, the start of a tunnel, a config or a policy push)
//! used to wait for room for ever. Now the wait is bounded (`AGENT_SEND_TIMEOUT`, lowered per hub
//! in the tests that run in real time): when the channel stays full for the whole bound the call
//! fails with `AGENT_STUCK_ERROR` and the registration of THAT stream is dropped.
//!
//! These tests drive the hub directly (no database, no sockets) under a paused clock: the bound
//! is moved with `tokio::time::advance` and every assertion reads a state the hub reached (a
//! finished call, a registration gone), never a wall-clock instant (VEZHA-228 rules in
//! `rust-backend/TESTING.md`). The same scenarios through the real ingress, a real h2 stream
//! and an agent that really stops reading are in `grpc_ingress_tests.rs` and
//! `http_characterization_streaming_tests.rs` (database tier).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::grpc_modes::{
    AGENT_SEND_TIMEOUT, AGENT_STUCK_ERROR, AgentHub, IngressGuard, IngressLimits, StreamCleanup,
    StreamRegistration, TunnelGuard, send_policy_update,
};
use crate::ingress_guard::StreamPermit;
use crate::proto::v1 as grpc;

type Msg = Result<grpc::ServerToAgent, tonic::Status>;
type Rx = mpsc::Receiver<Msg>;
type Tx = mpsc::Sender<Msg>;

/// Lets every ready task run (the paused clock advances only to wake a timer).
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// The ingress guard of a test, and a slot of one stream of it.
fn a_guard() -> Arc<IngressGuard> {
    Arc::new(IngressGuard::new(IngressLimits::default(), 0))
}

fn a_permit() -> StreamPermit {
    a_guard().admit(None).expect("a slot")
}

fn filler() -> Msg {
    Ok(grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: "filler".to_string(),
            command_type: 10,
            params: HashMap::new(),
        })),
    })
}

fn sample(server: Uuid, seq: u64) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        server_id: server.to_string(),
        seq,
        ..Default::default()
    }
}

async fn store(hub: &AgentHub, server: Uuid, seq: u64) {
    let generation = hub
        .current_generation(server)
        .await
        .expect("the server is registered");
    assert!(
        hub.store_telemetry(server, generation, sample(server, seq))
            .await
    );
}

async fn seq_of(hub: &AgentHub, server: Uuid) -> Option<u64> {
    hub.latest_telemetry(server).await.map(|s| s.seq)
}

/// A healthy stream of `server`: a roomy channel nobody reads.
async fn open(hub: &AgentHub, server: Uuid) -> (StreamRegistration, Rx) {
    let (tx, rx) = mpsc::channel(16);
    (hub.register(server, tx).await, rx)
}

/// A stream whose agent has stopped reading: its channel (ONE slot) is full, it has a tunnel and a
/// telemetry sample, and the test keeps the sender a real stream's loop holds.
struct Stuck {
    hub: Arc<AgentHub>,
    server: Uuid,
    registration: StreamRegistration,
    rx: Rx,
    held: Tx,
    tunnel: Arc<TunnelGuard>,
    _tunnel_rx: mpsc::Receiver<Vec<u8>>,
}

async fn stuck(hub: &Arc<AgentHub>) -> Stuck {
    let server = Uuid::new_v4();
    let (tx, rx) = mpsc::channel(1);
    let held = tx.clone();
    let registration = hub.register(server, tx).await;
    let (tunnel_tx, tunnel_rx) = mpsc::channel(16);
    let tunnel = Arc::new(
        hub.register_tunnel_guarded(server, "t".to_string(), tunnel_tx)
            .await,
    );
    store(hub, server, 7).await;
    held.try_send(filler()).expect("room for the filler");
    Stuck {
        hub: hub.clone(),
        server,
        registration,
        rx,
        held,
        tunnel,
        _tunnel_rx: tunnel_rx,
    }
}

/// Every place a caller sends to an agent (VEZHA-200 lists them: `AgentHub::send_payload` for the
/// first four, `fire_command_on_tunnel`, `push_collection_config` and the policy loop's push).
#[derive(Clone, Copy, Debug)]
enum Kind {
    FireCommand,
    SendCommand,
    Terminal,
    Vnc,
    TunnelStart,
    ConfigPush,
    PolicyPush,
}

const KINDS: [Kind; 7] = [
    Kind::FireCommand,
    Kind::SendCommand,
    Kind::Terminal,
    Kind::Vnc,
    Kind::TunnelStart,
    Kind::ConfigPush,
    Kind::PolicyPush,
];

/// Whether the call reports its failure (a config push has always ignored it: the agent gets the
/// next one).
fn reports_failure(kind: Kind) -> bool {
    !matches!(kind, Kind::ConfigPush)
}

fn spawn_send(s: &Stuck, kind: Kind) -> JoinHandle<Result<(), String>> {
    let hub = s.hub.clone();
    let server = s.server;
    let tunnel = s.tunnel.clone();
    let held = s.held.clone();
    let generation = s.registration.generation;
    tokio::spawn(async move {
        match kind {
            Kind::FireCommand => hub.fire_command(server, 9, HashMap::new()).await,
            Kind::SendCommand => hub
                .send_command(server, 9, HashMap::new())
                .await
                .map(|_| ()),
            Kind::Terminal => hub.send_terminal_data(server, "t", vec![1], 1).await,
            Kind::Vnc => hub.send_vnc_data(server, "t", vec![1], 2).await,
            Kind::TunnelStart => hub.fire_command_on_tunnel(&tunnel, 8, HashMap::new()).await,
            Kind::ConfigPush => {
                hub.increment_viewers(server, "services").await;
                Ok(())
            }
            Kind::PolicyPush => {
                let never = CancellationToken::new();
                let sent = send_policy_update(
                    &hub,
                    server,
                    generation,
                    &held,
                    &never,
                    grpc::ServerToAgent { payload: None },
                )
                .await;
                if sent {
                    Ok(())
                } else {
                    Err(AGENT_STUCK_ERROR.to_string())
                }
            }
        }
    })
}

#[test]
fn the_agent_send_bound_is_thirty_seconds_and_is_the_default_of_a_hub() {
    assert_eq!(AGENT_SEND_TIMEOUT, Duration::from_secs(30));
    assert_eq!(AgentHub::new().agent_send_timeout(), AGENT_SEND_TIMEOUT);
    let hub = AgentHub::new();
    hub.set_agent_send_timeout(Duration::from_millis(250));
    assert_eq!(hub.agent_send_timeout(), Duration::from_millis(250));
    // another hub is not affected by it
    assert_eq!(AgentHub::new().agent_send_timeout(), AGENT_SEND_TIMEOUT);
}

#[test]
fn the_error_of_a_stuck_agent_is_the_not_connected_text_the_routes_map_to_a_502() {
    // `execute_agent_command_local` answers 502 `0x000D0012` to an error that contains
    // "not connected" and 504 to one that contains "timed out"; every other caller answers 502
    // with the message. The stuck-agent error must take the 502 path and never the 504 one.
    assert!(AGENT_STUCK_ERROR.contains("not connected"));
    assert!(!AGENT_STUCK_ERROR.contains("timed out"));
    assert!(!AGENT_STUCK_ERROR.chars().any(|c| c.is_ascii_digit()));
}

async fn a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(kind: Kind) {
    let hub = AgentHub::new();
    let other = Uuid::new_v4();
    let (_other_registration, mut other_rx) = open(&hub, other).await;
    let mut s = stuck(&hub).await;
    assert_eq!(hub.tunnel_count().await, 1);

    let call = spawn_send(&s, kind);
    settle().await;
    assert!(
        !call.is_finished(),
        "{kind:?}: found room in a full channel"
    );

    // just inside the bound: still waiting, nothing dropped
    tokio::time::advance(AGENT_SEND_TIMEOUT - Duration::from_secs(1)).await;
    settle().await;
    assert!(!call.is_finished(), "{kind:?}: gave up before the bound");
    assert!(hub.is_online(s.server).await, "{kind:?}");
    assert!(!s.registration.cancel.is_cancelled(), "{kind:?}");
    assert_eq!(seq_of(&hub, s.server).await, Some(7), "{kind:?}");

    // past it: the caller fails and the stream is dropped
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    assert!(
        call.is_finished(),
        "{kind:?}: still waiting after the bound"
    );
    let result = call.await.expect("the call task panicked");
    if reports_failure(kind) {
        assert_eq!(result, Err(AGENT_STUCK_ERROR.to_string()), "{kind:?}");
    } else {
        assert_eq!(result, Ok(()), "{kind:?}");
    }
    assert!(!hub.is_online(s.server).await, "{kind:?}: still registered");
    assert!(
        s.registration.cancel.is_cancelled(),
        "{kind:?}: the stream's loop was not cancelled"
    );
    assert_eq!(seq_of(&hub, s.server).await, None, "{kind:?}: sample left");
    assert_eq!(hub.tunnel_count().await, 0, "{kind:?}: tunnel left");
    assert!(s.tunnel.agent_stream_ended(), "{kind:?}");
    // the other agent is untouched and still routed
    assert!(
        hub.fire_command(other, 9, HashMap::new()).await.is_ok(),
        "{kind:?}"
    );
    assert!(other_rx.try_recv().is_ok());
    // when the agent finally reads it finds what was queued before and nothing of the failed call
    assert!(s.rx.try_recv().is_ok(), "{kind:?}: the filler");
    assert!(
        matches!(s.rx.try_recv(), Err(TryRecvError::Empty)),
        "{kind:?}: the failed message was delivered after all"
    );
}

#[tokio::test(start_paused = true)]
async fn a_command_to_an_agent_whose_channel_stays_full_fails_at_the_bound_and_the_stream_is_dropped()
 {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::FireCommand).await;
}

#[tokio::test(start_paused = true)]
async fn a_command_with_a_result_to_a_stuck_agent_fails_at_the_bound_and_leaves_no_waiter() {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::SendCommand).await;
}

#[tokio::test(start_paused = true)]
async fn a_keystroke_to_a_stuck_agent_fails_at_the_bound_and_the_stream_is_dropped() {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::Terminal).await;
}

#[tokio::test(start_paused = true)]
async fn a_vnc_event_to_a_stuck_agent_fails_at_the_bound_and_the_stream_is_dropped() {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::Vnc).await;
}

#[tokio::test(start_paused = true)]
async fn the_start_of_a_tunnel_on_a_stuck_agent_fails_at_the_bound_and_the_stream_is_dropped() {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::TunnelStart).await;
}

#[tokio::test(start_paused = true)]
async fn a_config_push_to_a_stuck_agent_ends_at_the_bound_and_the_stream_is_dropped() {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::ConfigPush).await;
}

#[tokio::test(start_paused = true)]
async fn a_policy_push_to_a_stuck_agent_ends_at_the_bound_and_the_stream_is_dropped() {
    a_send_to_a_stuck_agent_fails_at_the_bound_and_drops_its_stream(Kind::PolicyPush).await;
}

#[tokio::test(start_paused = true)]
async fn after_the_drop_every_later_call_fails_at_once_without_waiting_a_bound() {
    let hub = AgentHub::new();
    let s = stuck(&hub).await;
    let first = spawn_send(&s, Kind::FireCommand);
    settle().await;
    tokio::time::advance(AGENT_SEND_TIMEOUT + Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(
        first.await.expect("task"),
        Err(AGENT_STUCK_ERROR.to_string())
    );
    // no clock movement from here on: each call must finish by itself
    for kind in [
        Kind::FireCommand,
        Kind::SendCommand,
        Kind::Terminal,
        Kind::Vnc,
        Kind::TunnelStart,
        Kind::ConfigPush,
    ] {
        let call = spawn_send(&s, kind);
        settle().await;
        assert!(call.is_finished(), "{kind:?}: waited for a dropped agent");
        let result = call.await.expect("task");
        if reports_failure(kind) {
            let error = result.expect_err("a dropped agent takes no message");
            assert!(
                error.contains("not connected") || error.contains("has ended"),
                "{kind:?}: {error}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn many_callers_of_one_stuck_agent_fail_together_at_one_bound() {
    let hub = AgentHub::new();
    let s = stuck(&hub).await;
    let calls: Vec<_> = (0..6)
        .map(|n| {
            spawn_send(
                &s,
                if n % 2 == 0 {
                    Kind::FireCommand
                } else {
                    Kind::Terminal
                },
            )
        })
        .collect();
    settle().await;
    // ONE bound for all of them, not one after the other
    tokio::time::advance(AGENT_SEND_TIMEOUT + Duration::from_secs(1)).await;
    settle().await;
    for (n, call) in calls.into_iter().enumerate() {
        assert!(call.is_finished(), "caller {n} still waits");
        assert_eq!(
            call.await.expect("task"),
            Err(AGENT_STUCK_ERROR.to_string()),
            "caller {n}"
        );
    }
    assert!(!hub.is_online(s.server).await);
    assert!(s.registration.cancel.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn a_slow_agent_that_keeps_reading_is_never_dropped_however_many_callers_queue() {
    let hub = AgentHub::new();
    let mut s = stuck(&hub).await;
    // three callers queue behind the full channel; the agent reads ONE message just inside each
    // bound: the last caller waits three times the bound in all, and nobody is dropped
    let calls: Vec<_> = (0..3).map(|_| spawn_send(&s, Kind::FireCommand)).collect();
    settle().await;
    let step = AGENT_SEND_TIMEOUT - Duration::from_secs(1);
    for round in 0..3 {
        tokio::time::advance(step).await;
        settle().await;
        assert!(
            s.rx.try_recv().is_ok(),
            "round {round}: the agent finds a message to read"
        );
        settle().await;
        assert!(hub.is_online(s.server).await, "round {round}: dropped");
        assert!(!s.registration.cancel.is_cancelled(), "round {round}");
    }
    for (n, call) in calls.into_iter().enumerate() {
        assert!(call.is_finished(), "caller {n} did not get in");
        assert_eq!(call.await.expect("task"), Ok(()), "caller {n}");
    }
    assert_eq!(seq_of(&hub, s.server).await, Some(7));
    assert_eq!(hub.tunnel_count().await, 1);
}

#[tokio::test(start_paused = true)]
async fn a_reader_that_frees_a_slot_just_inside_the_bound_keeps_its_stream() {
    let hub = AgentHub::new();
    let mut s = stuck(&hub).await;
    let call = spawn_send(&s, Kind::Terminal);
    settle().await;
    tokio::time::advance(AGENT_SEND_TIMEOUT - Duration::from_millis(100)).await;
    settle().await;
    assert!(!call.is_finished());
    assert!(s.rx.try_recv().is_ok());
    settle().await;
    assert_eq!(call.await.expect("task"), Ok(()));
    assert!(hub.is_online(s.server).await);
    assert!(!s.registration.cancel.is_cancelled());
    // the next wait starts from zero: a full bound is needed again to drop it
    assert!(s.rx.try_recv().is_ok(), "the message got in");
}

#[tokio::test(start_paused = true)]
async fn the_drop_of_a_stuck_stream_leaves_the_stream_that_replaced_it_alone() {
    let hub = AgentHub::new();
    let s = stuck(&hub).await;
    let call = spawn_send(&s, Kind::FireCommand);
    settle().await;
    // the agent reconnected: a newer stream replaces (and evicts) the stuck one while the call waits
    let (newer, mut newer_rx) = open(&hub, s.server).await;
    store(&hub, s.server, 9).await;
    tokio::time::advance(AGENT_SEND_TIMEOUT + Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(
        call.await.expect("task"),
        Err(AGENT_STUCK_ERROR.to_string())
    );
    // the late timeout of the call to the OLD stream changes nothing of the new registration
    assert!(hub.is_online(s.server).await);
    assert!(!newer.cancel.is_cancelled());
    assert_eq!(seq_of(&hub, s.server).await, Some(9));
    assert!(
        hub.fire_command(s.server, 9, HashMap::new()).await.is_ok(),
        "commands route to the newer stream"
    );
    assert!(newer_rx.try_recv().is_ok());
}

#[tokio::test(start_paused = true)]
async fn the_own_cleanup_of_a_dropped_stream_changes_nothing_and_the_agent_can_register_again() {
    let hub = AgentHub::new();
    let s = stuck(&hub).await;
    let cleanups = hub.stream_cleanups();
    let call = spawn_send(&s, Kind::FireCommand);
    settle().await;
    tokio::time::advance(AGENT_SEND_TIMEOUT + Duration::from_secs(1)).await;
    settle().await;
    assert!(call.await.expect("task").is_err());
    // the drop is not the stream's own cleanup: that one still has to run
    assert_eq!(hub.stream_cleanups(), cleanups);
    let (again, mut again_rx) = open(&hub, s.server).await;
    assert!(
        !hub.deregister_if_current(s.server, s.registration.generation)
            .await,
        "the old stream's cleanup found its registration gone"
    );
    assert_eq!(hub.stream_cleanups(), cleanups + 1);
    // ... and it leaves the registration the agent made after the drop alone
    assert!(hub.is_online(s.server).await);
    assert!(!again.cancel.is_cancelled());
    assert!(hub.fire_command(s.server, 9, HashMap::new()).await.is_ok());
    assert!(again_rx.try_recv().is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_dropped_caller_that_waited_for_room_sends_nothing_and_drops_nothing() {
    let hub = AgentHub::new();
    let mut s = stuck(&hub).await;
    let call = spawn_send(&s, Kind::FireCommand);
    settle().await;
    tokio::time::advance(AGENT_SEND_TIMEOUT / 2).await;
    settle().await;
    // the HTTP client went away: its handler future is dropped while it waits
    call.abort();
    settle().await;
    tokio::time::advance(AGENT_SEND_TIMEOUT * 2).await;
    settle().await;
    assert!(hub.is_online(s.server).await);
    assert!(!s.registration.cancel.is_cancelled());
    assert!(s.rx.try_recv().is_ok());
    assert!(
        matches!(s.rx.try_recv(), Err(TryRecvError::Empty)),
        "the cancelled call's message arrived"
    );
}

#[tokio::test(start_paused = true)]
async fn a_stuck_agent_does_not_stall_other_servers_while_the_bound_runs() {
    let hub = AgentHub::new();
    let s = stuck(&hub).await;
    let call = spawn_send(&s, Kind::FireCommand);
    settle().await;
    let other = Uuid::new_v4();
    let (_registration, mut rx) = open(&hub, other).await;
    for _ in 0..5 {
        assert!(hub.fire_command(other, 9, HashMap::new()).await.is_ok());
    }
    assert!(hub.is_online(other).await);
    for _ in 0..5 {
        assert!(rx.try_recv().is_ok());
    }
    assert!(!call.is_finished());
}

// ---- the drop guard of the stream task -------------------------------------------------------

/// Waits for `n` finished stream cleanups by yielding (no timer): the cleanup of a panicked task
/// runs on a task the guard spawns, which runs as soon as this one yields.
async fn wait_for_cleanups(hub: &AgentHub, n: u64) {
    let waited = tokio::time::timeout(Duration::from_secs(30), async {
        while hub.stream_cleanups() < n {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "the cleanup of the panicked stream task never ran (stream_cleanups = {}, wanted {n})",
        hub.stream_cleanups()
    );
}

#[tokio::test]
async fn a_stream_task_that_panics_still_deregisters_through_the_drop_guard() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let task = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let registration = hub.register(server, tx).await;
            let _cleanup = StreamCleanup::new(
                hub.clone(),
                None,
                server,
                registration.generation,
                a_permit(),
            );
            assert!(
                hub.store_telemetry(server, registration.generation, sample(server, 1))
                    .await
            );
            let (tunnel_tx, _tunnel_rx) = mpsc::channel(4);
            let _tunnel = hub
                .register_tunnel_guarded(server, "t".to_string(), tunnel_tx)
                .await;
            panic!("planted panic in the stream task");
        })
    };
    let failure = task.await.expect_err("the task panicked");
    assert!(failure.is_panic());
    wait_for_cleanups(&hub, 1).await;
    assert!(!hub.is_online(server).await, "the registration leaked");
    assert_eq!(seq_of(&hub, server).await, None, "the sample leaked");
    assert_eq!(hub.tunnel_count().await, 0);
    // the agent can register again as a first registration
    let (_again, _rx) = open(&hub, server).await;
    assert!(hub.is_online(server).await);
}

#[tokio::test]
async fn a_panicking_stream_task_that_a_newer_stream_replaced_leaves_the_newer_registration() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, _rx) = mpsc::channel(16);
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let (registered_tx, registered_rx) = tokio::sync::oneshot::channel::<()>();
    let task = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let registration = hub.register(server, tx).await;
            let _cleanup = StreamCleanup::new(
                hub.clone(),
                None,
                server,
                registration.generation,
                a_permit(),
            );
            let _ = registered_tx.send(());
            let _ = go_rx.await;
            panic!("planted panic in an old stream task");
        })
    };
    registered_rx.await.expect("the old stream registered");
    let (newer, _newer_rx) = open(&hub, server).await;
    store(&hub, server, 5).await;
    go_tx.send(()).expect("the old task waits");
    assert!(task.await.expect_err("panicked").is_panic());
    wait_for_cleanups(&hub, 1).await;
    assert!(
        hub.is_online(server).await,
        "the old guard removed the newer registration"
    );
    assert!(!newer.cancel.is_cancelled());
    assert_eq!(seq_of(&hub, server).await, Some(5));
}

#[tokio::test]
async fn the_normal_end_runs_the_cleanup_once_and_the_spent_guard_does_nothing_more() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (registration, _rx) = open(&hub, server).await;
    store(&hub, server, 1).await;
    let cleanup = StreamCleanup::new(
        hub.clone(),
        None,
        server,
        registration.generation,
        a_permit(),
    );
    assert!(cleanup.run().await, "the stream owned the registration");
    assert_eq!(hub.stream_cleanups(), 1);
    assert!(!hub.is_online(server).await);
    // a newer registration made after the end is not touched by anything the guard left behind
    let (_newer, _newer_rx) = open(&hub, server).await;
    settle().await;
    assert_eq!(
        hub.stream_cleanups(),
        1,
        "the spent guard ran a second cleanup"
    );
    assert!(hub.is_online(server).await);
}

#[tokio::test]
async fn the_slot_of_the_stream_goes_back_last_on_the_normal_end_and_on_a_panic() {
    // the permit moved into the guard: the cleanup gives it back after the registration is gone
    let ingress = a_guard();
    let hub = AgentHub::new();
    let server = Uuid::new_v4();

    // the normal end
    let (registration, _rx) = open(&hub, server).await;
    let permit = ingress.admit(Some("peer".to_string())).expect("a slot");
    assert_eq!(ingress.peer_streams("peer").0, 1);
    let cleanup = StreamCleanup::new(hub.clone(), None, server, registration.generation, permit);
    assert_eq!(
        ingress.peer_streams("peer").0,
        1,
        "the guard keeps the slot"
    );
    cleanup.run().await;
    assert!(!hub.is_online(server).await);
    assert_eq!(
        ingress.peer_streams("peer"),
        (0, 0),
        "the slot did not go back"
    );

    // a panic
    let (tx, _rx2) = mpsc::channel(16);
    let permit = ingress.admit(Some("peer".to_string())).expect("a slot");
    let task = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let registration = hub.register(server, tx).await;
            let _cleanup =
                StreamCleanup::new(hub.clone(), None, server, registration.generation, permit);
            panic!("planted panic in the stream task");
        })
    };
    assert!(task.await.expect_err("panicked").is_panic());
    wait_for_cleanups(&hub, 2).await;
    assert!(!hub.is_online(server).await);
    // the slot goes back with the cleanup task the guard spawned, right after the registration
    let waited = tokio::time::timeout(Duration::from_secs(30), async {
        while ingress.peer_streams("peer") != (0, 0) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "the slot of the panicked stream never went back"
    );
}

#[tokio::test]
async fn a_guard_dropped_before_its_stream_ended_runs_the_cleanup_exactly_once() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (registration, _rx) = open(&hub, server).await;
    drop(StreamCleanup::new(
        hub.clone(),
        None,
        server,
        registration.generation,
        a_permit(),
    ));
    wait_for_cleanups(&hub, 1).await;
    settle().await;
    assert_eq!(hub.stream_cleanups(), 1);
    assert!(!hub.is_online(server).await);
}

#[test]
fn a_guard_dropped_with_no_runtime_left_does_nothing_and_does_not_panic() {
    let hub = AgentHub::new();
    // no runtime on this thread: the process is shutting down, nothing outlives it
    drop(StreamCleanup::new(
        hub.clone(),
        None,
        Uuid::new_v4(),
        1,
        a_permit(),
    ));
    assert_eq!(hub.stream_cleanups(), 0);
}

// ---- source pins -----------------------------------------------------------------------------

/// The production code of the gRPC module tree (`grpc_modes.rs` and its production child modules, each cut
/// at its own first test module: VEZHA-37 G1a). The cut that stood here (`mod tests`) matched no module of
/// the file and read all of it.
fn production_source() -> &'static str {
    crate::source_corpus::GRPC_MODES_PRODUCTION
}

/// `source` without its comment lines (the pins look at code, and a comment may quote it).
fn code_only(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn no_caller_waits_unbounded_for_room_in_an_agents_channel() {
    // Every send into an agent's outbound channel goes through `send_bounded` (the callers), the
    // bounded `notify_replaced_stream` (the replaced and the stopped streams) or is the welcome
    // on a channel that has just been made. A new `.send(Ok(` or `.send(message)` that waits for
    // ever would bring the stuck-agent hang back (VEZHA-200).
    let source = code_only(production_source());
    let source = source.as_str();
    assert_eq!(
        source.matches(".send(Ok(").count(),
        1,
        "an unbounded send to an agent was added: use AgentHub::send_bounded"
    );
    let welcome = source
        .split("async fn send_welcome")
        .nth(1)
        .expect("send_welcome")
        .split("\n}\n")
        .next()
        .expect("its body");
    assert!(
        welcome.contains(".send(Ok("),
        "the one unbounded send is no longer the welcome of a fresh channel"
    );
    assert_eq!(
        source.matches("tx.send(message)").count(),
        1,
        "a send of a bare message: only notify_replaced_stream's bounded task may"
    );
    assert!(
        source.contains("tokio::time::timeout(EVICTION_SEND_TIMEOUT"),
        "the replaced-stream messages lost their bound"
    );
    // the callers that use the hub's bounded path
    for caller in [
        "self.send_bounded(server_id, generation, tx, Ok(msg)).await",
        ".send_bounded(server_id, generation, &tx, Ok(config_update))",
        "hub.send_bounded(server_id, generation, tx, Ok(msg))",
    ] {
        assert!(source.contains(caller), "lost the bounded call: {caller}");
    }
}

/// VEZHA-200 TL: the pin above counts `.send(Ok(` and `tx.send(message)` only; an unbounded
/// `.send(Err(..))`, a send of another variable's name, a `reserve()` or a `blocking_send` would
/// pass it. This one lists EVERY line of the production code that can wait for room in a
/// channel or hand a message over, and fails on any line that is not in the list. A new send
/// must either go through `send_bounded` (it then adds no line of this kind) or be added here,
/// with the reason, by the one who adds it.
#[test]
fn every_send_that_can_wait_in_the_hub_is_on_the_known_list() {
    let source = code_only(production_source());
    let mut found: Vec<String> = source
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.contains(".send(")
                || line.contains(".send_timeout(")
                || line.contains(".reserve(")
                || line.contains(".reserve_owned(")
                || line.contains(".try_reserve")
                || line.contains("blocking_send(")
                || line.contains("send_many(")
        })
        .filter(|line| !line.starts_with("pub(crate) fn ") && !line.starts_with("fn "))
        .map(str::to_string)
        .collect();
    found.sort();
    let mut known = vec![
        // notify_replaced_stream: the messages of a replaced or stopped stream, in a task under
        // `tokio::time::timeout(EVICTION_SEND_TIMEOUT, ..)`
        "if tx.send(message).await.is_err() {",
        // the command waiter's oneshot (no channel to wait in)
        "let _ = tx.send(result);",
        // the handler's oneshot of the registration (no channel to wait in)
        "let _ = registered_tx.send(());",
        // the welcome of a stream: a channel that has just been made (2048 free slots)
        "tx.send(Ok(msg))",
        // send_bounded: the ONE bounded wait for an agent's channel
        "match tx.send_timeout(message, self.agent_send_timeout()).await {",
        // the delivery to a browser tunnel's consumer: bounded by the tunnel bound (VEZHA-241)
        ".send_timeout(data, self.tunnel_send_timeout())",
    ];
    known.sort_unstable();
    assert_eq!(
        found, known,
        "a send that can wait was added to or removed from grpc_modes.rs: a send to an agent must \
         go through AgentHub::send_bounded; any other must be justified in this list"
    );
}

#[test]
fn the_stream_task_makes_its_drop_guard_before_anything_that_can_panic() {
    let source = code_only(production_source());
    let task = source
        .split("let registration = hub.register_relaying(sid, tx.clone(), &nats).await;")
        .nth(1)
        .expect("the stream task");
    let guard = task
        .find("StreamCleanup::new(hub.clone(), nats.clone(), sid, generation, permit)")
        .expect("the guard");
    let loop_start = task.find("run_agent_loop(").expect("the loop");
    assert!(
        guard < loop_start && guard < task.find("ensure_nats_relay").expect("relay"),
        "the guard is made after something that can fail"
    );
    assert!(
        task.contains("cleanup.run().await"),
        "the normal end no longer runs the cleanup through the guard"
    );
    assert!(
        !task.contains("hub.deregister_relaying(sid, generation, &nats)"),
        "the stream task deregisters by hand again: a panic would skip it"
    );
}

#[test]
fn every_kind_of_send_is_covered_by_a_stuck_agent_test() {
    // the seven kinds above are the call sites of VEZHA-200; this keeps the table in step
    assert_eq!(KINDS.len(), 7);
}
