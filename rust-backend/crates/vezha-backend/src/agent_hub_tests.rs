//! The ownership rule of the agent hub's registrations (VEZHA-153): `AgentHub::register` hands out
//! a generation, and a stream's cleanup, `AgentHub::deregister_if_current`, removes the
//! registration (and the telemetry sample) of its server only while the registration still
//! belongs to that generation. Before, the cleanup of an OLD stream removed the registration of
//! the NEW stream the agent had reconnected with, and the hub showed a healthy agent offline.
//!
//! These tests drive the hub directly (no database, no sockets), so they run in every
//! `cargo test`. The same scenario through the real ingress gRPC server and the fake agent, with
//! the terminal and the command path, is in `http_characterization_streaming_tests.rs`
//! (`a_reconnecting_agent_stays_online_when_its_old_stream_ends` and its two neighbours).
//!
//! The stress tests use no sleeps: their assertions hold for EVERY interleaving of a correct hub, so
//! they are deterministic in outcome and only the interleaving varies. Each runs under one overall
//! timeout ([`STRESS_TIMEOUT`], through [`bounded`]): a hub that deadlocks (two locks taken in
//! opposite orders, a lock held across an await) then fails the test with a message instead of
//! hanging until the 1200 s bound of the CI tier.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use uuid::Uuid;

use crate::grpc_modes::{AgentHub, StreamGeneration};
use crate::proto::v1 as grpc;

type Rx = mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>;

/// The stress tests finish in well under a second; this is only the bound that turns a deadlock
/// into a failure (generous, so that a loaded CI machine never trips it).
const STRESS_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs a stress test body, failing with a clear message when it does not finish in time.
async fn bounded<F: Future<Output = ()>>(test: &str, body: F) {
    if tokio::time::timeout(STRESS_TIMEOUT, body).await.is_err() {
        panic!(
            "{test}: not finished after {STRESS_TIMEOUT:?}: the hub is deadlocked or starved \
             (two locks taken in opposite orders, or a lock held across an await)"
        );
    }
}

/// A new stream of `server`: its registration in the hub and the receiving end of its channel.
async fn open_stream(hub: &AgentHub, server: Uuid) -> (StreamGeneration, Rx) {
    let (tx, rx) = mpsc::channel(16);
    let generation = hub.register(server, tx).await;
    (generation, rx)
}

fn sample(server: Uuid, seq: u64) -> grpc::TelemetrySample {
    grpc::TelemetrySample {
        server_id: server.to_string(),
        seq,
        ..Default::default()
    }
}

async fn seq_of(hub: &AgentHub, server: Uuid) -> Option<u64> {
    hub.latest_telemetry(server).await.map(|s| s.seq)
}

/// Sends a command through the hub's routing; true when the hub accepted it.
async fn routed(hub: &AgentHub, server: Uuid) -> bool {
    hub.fire_command(server, 9, HashMap::new()).await.is_ok()
}

/// How many commands the stream behind `rx` has been sent so far.
fn commands_in(rx: &mut Rx) -> usize {
    let mut n = 0;
    while let Ok(Ok(message)) = rx.try_recv() {
        if matches!(
            message.payload,
            Some(grpc::server_to_agent::Payload::Command(_))
        ) {
            n += 1;
        }
    }
    n
}

#[tokio::test]
async fn generations_are_unique_and_increase_in_registration_order() {
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let (g1, _rx1) = open_stream(&hub, a).await;
    let (g2, _rx2) = open_stream(&hub, b).await;
    let (g3, _rx3) = open_stream(&hub, a).await;
    assert!(g1 < g2 && g2 < g3, "{g1} {g2} {g3}");
}

#[tokio::test]
async fn the_end_of_the_only_stream_deregisters_it_and_its_telemetry() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let other = Uuid::new_v4();
    let (generation, _rx) = open_stream(&hub, server).await;
    let (_other_generation, _other_rx) = open_stream(&hub, other).await;
    hub.store_telemetry(server, sample(server, 1)).await;
    hub.store_telemetry(other, sample(other, 5)).await;
    assert!(hub.is_online(server).await);
    assert_eq!(hub.connected_count().await, 2);

    assert!(hub.deregister_if_current(server, generation).await);
    assert!(!hub.is_online(server).await);
    assert_eq!(seq_of(&hub, server).await, None);
    assert!(
        !routed(&hub, server).await,
        "no command is routed to a server that is gone"
    );
    // another server is not touched
    assert!(hub.is_online(other).await);
    assert_eq!(seq_of(&hub, other).await, Some(5));
    assert_eq!(hub.connected_count().await, 1);
    // the same cleanup twice is harmless
    assert!(!hub.deregister_if_current(server, generation).await);
}

#[tokio::test]
async fn a_replaced_streams_late_cleanup_changes_nothing() {
    // THE scenario of VEZHA-153: the agent reconnects (second registration) while the first
    // stream is open, and the first stream ends afterwards
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open_stream(&hub, server).await;
    let (new, mut new_rx) = open_stream(&hub, server).await;
    hub.store_telemetry(server, sample(server, 9)).await;

    assert!(
        !hub.deregister_if_current(server, old).await,
        "the old stream does not own the registration any more"
    );
    assert!(hub.is_online(server).await);
    assert_eq!(hub.connected_count().await, 1);
    assert_eq!(seq_of(&hub, server).await, Some(9));
    // commands, terminal bytes and VNC bytes still go to the NEW stream only
    assert!(routed(&hub, server).await);
    hub.send_terminal_data(server, "session", b"ls\r".to_vec(), 1)
        .await
        .expect("the terminal bytes are routed");
    hub.send_vnc_data(server, "session", vec![1, 2, 3], 2)
        .await
        .expect("the vnc bytes are routed");
    assert_eq!(commands_in(&mut new_rx), 1);
    assert!(new_rx.try_recv().is_err(), "three messages, all read");
    assert!(old_rx.try_recv().is_err(), "nothing reached the old stream");

    // the new stream's own end takes the server offline
    assert!(hub.deregister_if_current(server, new).await);
    assert!(!hub.is_online(server).await);
    assert_eq!(seq_of(&hub, server).await, None);
}

#[tokio::test]
async fn replacing_a_registration_releases_the_old_streams_sender() {
    // the hub must not keep the replaced registration's channel alive: once the stream's own
    // clones are gone, its receiving side sees the channel closed
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (_old, mut old_rx) = open_stream(&hub, server).await;
    let (_new, _new_rx) = open_stream(&hub, server).await;
    let closed = tokio::time::timeout(Duration::from_secs(5), old_rx.recv())
        .await
        .expect("the old channel is closed once the hub drops its sender");
    assert!(closed.is_none());
}

#[tokio::test]
async fn an_old_stream_that_ends_before_the_new_one_registers_removes_only_itself() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, _old_rx) = open_stream(&hub, server).await;
    hub.store_telemetry(server, sample(server, 1)).await;
    assert!(hub.deregister_if_current(server, old).await);
    assert!(!hub.is_online(server).await);

    // the agent reconnects afterwards
    let (new, mut new_rx) = open_stream(&hub, server).await;
    assert!(new > old);
    hub.store_telemetry(server, sample(server, 2)).await;
    assert!(hub.is_online(server).await);
    // a repeat of the old stream's cleanup (or one that comes late) is a no-op
    assert!(!hub.deregister_if_current(server, old).await);
    assert!(hub.is_online(server).await);
    assert_eq!(seq_of(&hub, server).await, Some(2));
    assert!(routed(&hub, server).await);
    assert_eq!(commands_in(&mut new_rx), 1);
}

#[tokio::test]
async fn a_cleanup_matches_neither_another_server_nor_a_made_up_generation() {
    let hub = AgentHub::new();
    let (a, b, never) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (ga, _rxa) = open_stream(&hub, a).await;
    let (gb, _rxb) = open_stream(&hub, b).await;
    hub.store_telemetry(a, sample(a, 1)).await;
    hub.store_telemetry(b, sample(b, 2)).await;

    // b's generation names no registration of a, and the other way round
    assert!(!hub.deregister_if_current(a, gb).await);
    assert!(!hub.deregister_if_current(b, ga).await);
    // a generation nobody was given, and a server that never registered
    assert!(!hub.deregister_if_current(a, ga + gb + 1000).await);
    assert!(!hub.deregister_if_current(never, ga).await);
    assert_eq!(hub.connected_count().await, 2);
    assert_eq!(seq_of(&hub, a).await, Some(1));
    assert_eq!(seq_of(&hub, b).await, Some(2));
    // the right generation still works
    assert!(hub.deregister_if_current(a, ga).await);
    assert!(hub.is_online(b).await);
}

/// Every order in which three streams can end.
const END_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

#[tokio::test]
async fn three_overlapping_streams_end_in_every_order_and_only_the_newest_ends_the_registration() {
    for order in END_ORDERS {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (g0, mut rx0) = open_stream(&hub, server).await;
        let (g1, mut rx1) = open_stream(&hub, server).await;
        let (g2, mut rx2) = open_stream(&hub, server).await;
        let generations = [g0, g1, g2];
        hub.store_telemetry(server, sample(server, 7)).await;
        let mut newest_ended = false;
        for index in order {
            let removed = hub.deregister_if_current(server, generations[index]).await;
            // only the end of the newest stream (index 2) removes the registration ...
            assert_eq!(removed, index == 2, "order {order:?}, stream {index}");
            newest_ended |= index == 2;
            // ... so the server is online exactly until it ends, with its sample
            assert_eq!(
                hub.is_online(server).await,
                !newest_ended,
                "order {order:?} after stream {index}"
            );
            assert_eq!(
                seq_of(&hub, server).await,
                (!newest_ended).then_some(7),
                "order {order:?} after stream {index}"
            );
        }
        assert_eq!(hub.connected_count().await, 0, "order {order:?}");
        assert!(
            rx0.try_recv().is_err() && rx1.try_recv().is_err() && rx2.try_recv().is_err(),
            "nothing was sent to any stream"
        );
    }
}

#[tokio::test]
async fn while_the_newest_stream_lives_commands_go_to_it_whatever_the_old_ones_do() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (g0, mut rx0) = open_stream(&hub, server).await;
    let (g1, mut rx1) = open_stream(&hub, server).await;
    let (_g2, mut rx2) = open_stream(&hub, server).await;
    for generation in [g1, g0, g1] {
        hub.deregister_if_current(server, generation).await;
        assert!(routed(&hub, server).await);
    }
    assert_eq!(commands_in(&mut rx2), 3);
    assert_eq!(commands_in(&mut rx1), 0);
    assert_eq!(commands_in(&mut rx0), 0);
}

/// One step of a stream's life: it registers (`true`) or its cleanup runs (`false`).
type Step = (usize, bool);

/// Every interleaving of the lives of `streams` streams of one server, each registering once and
/// ending once, after it registered (the order of their cleanups is free): for 4 streams 2520.
fn all_lives(streams: usize) -> Vec<Vec<Step>> {
    fn walk(
        streams: usize,
        registered: u32,
        ended: u32,
        now: &mut Vec<Step>,
        out: &mut Vec<Vec<Step>>,
    ) {
        if now.len() == 2 * streams {
            out.push(now.clone());
            return;
        }
        for stream in 0..streams {
            let bit = 1 << stream;
            if registered & bit == 0 {
                now.push((stream, true));
                walk(streams, registered | bit, ended, now, out);
                now.pop();
            } else if ended & bit == 0 {
                now.push((stream, false));
                walk(streams, registered, ended | bit, now, out);
                now.pop();
            }
        }
    }
    let mut out = Vec::new();
    walk(streams, 0, 0, &mut Vec::new(), &mut out);
    out
}

/// Checks the hub against a model that is written without the hub's data structure: the registration
/// belongs to the stream that registered last, until that stream's own cleanup runs; the sample
/// (stored by each stream right after it registers) goes with the registration; a command reaches
/// the owner of the registration and nobody else. Every interleaving of four streams.
#[tokio::test]
async fn every_interleaving_of_four_streams_agrees_with_the_reference_model() {
    const STREAMS: usize = 4;
    let lives = all_lives(STREAMS);
    assert_eq!(lives.len(), 2520, "8! / 2^4 interleavings");
    for life in lives {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let mut generations: [Option<StreamGeneration>; STREAMS] = [None; STREAMS];
        let mut receivers: Vec<Option<Rx>> = (0..STREAMS).map(|_| None).collect();
        let mut owner: Option<usize> = None; // the model: who owns the registration
        let mut stored: Option<u64> = None; // the model: the stored sample
        let mut expected = [0usize; STREAMS]; // the model: commands each stream must have got
        let mut last_generation = 0;
        for (index, &(stream, registers)) in life.iter().enumerate() {
            let what = format!("{life:?}, step {index}: stream {stream}");
            if registers {
                let (generation, rx) = open_stream(&hub, server).await;
                assert!(
                    generation > last_generation,
                    "{what}: generation does not increase"
                );
                last_generation = generation;
                generations[stream] = Some(generation);
                receivers[stream] = Some(rx);
                hub.store_telemetry(server, sample(server, stream as u64))
                    .await;
                owner = Some(stream);
                stored = Some(stream as u64);
            } else {
                let removed = hub
                    .deregister_if_current(server, generations[stream].expect("registered"))
                    .await;
                assert_eq!(removed, owner == Some(stream), "{what}: cleanup result");
                if owner == Some(stream) {
                    owner = None;
                    stored = None;
                }
            }
            assert_eq!(
                hub.is_online(server).await,
                owner.is_some(),
                "{what}: online"
            );
            assert_eq!(
                hub.connected_count().await,
                usize::from(owner.is_some()),
                "{what}: count"
            );
            assert_eq!(seq_of(&hub, server).await, stored, "{what}: sample");
            assert_eq!(
                routed(&hub, server).await,
                owner.is_some(),
                "{what}: routed"
            );
            if let Some(owner) = owner {
                expected[owner] += 1;
            }
        }
        for (stream, rx) in receivers.iter_mut().enumerate() {
            let got = rx.as_mut().map_or(0, commands_in);
            assert_eq!(
                got, expected[stream],
                "{life:?}: commands that reached stream {stream}"
            );
        }
    }
}

/// Stress 1: a registration that is the newest is never removed by the cleanup of any older
/// stream, whatever the interleaving. One task keeps registering NEW streams for the server (each
/// replaces the one before) and asserts, right after each registration and again after yielding,
/// that the server is online and holds its sample; eight tasks hammer the hub with the cleanups of
/// every stream that was replaced before they started (each must answer `false`), and one more
/// registers and ends streams of other servers. A cleanup that removes by server id, or one that
/// checks and removes under two separate locks, takes the registrar's stream offline and fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_cleanups_never_remove_a_newer_registration_under_concurrent_registration() {
    bounded(
        "stale_cleanups_never_remove_a_newer_registration_under_concurrent_registration",
        stale_cleanups_body(),
    )
    .await;
}

async fn stale_cleanups_body() {
    const STALE: usize = 64;
    const ROUNDS: usize = 400;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut stale: Vec<StreamGeneration> = Vec::new();
    let mut keep = Vec::new();
    for _ in 0..STALE {
        let (generation, rx) = open_stream(&hub, server).await;
        stale.push(generation);
        keep.push(rx);
    }
    // the first registration of the registrar replaces the last stale one before anything runs
    let (first, first_rx) = open_stream(&hub, server).await;
    keep.push(first_rx);
    let stale = Arc::new(stale);

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (hub, stale) = (hub.clone(), stale.clone());
        tasks.push(tokio::spawn(async move {
            for _ in 0..ROUNDS / 8 {
                for generation in stale.iter() {
                    assert!(
                        !hub.deregister_if_current(server, *generation).await,
                        "the cleanup of the replaced stream {generation} removed a registration"
                    );
                    tokio::task::yield_now().await;
                }
            }
        }));
    }
    {
        // streams of another server come and go meanwhile
        let hub = hub.clone();
        tasks.push(tokio::spawn(async move {
            let other = Uuid::new_v4();
            for _ in 0..ROUNDS {
                let (generation, _rx) = open_stream(&hub, other).await;
                tokio::task::yield_now().await;
                assert!(hub.is_online(other).await);
                assert!(hub.deregister_if_current(other, generation).await);
            }
        }));
    }
    let registrar = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let mut current = first;
            let mut receivers = Vec::new();
            for round in 0..ROUNDS as u64 {
                hub.store_telemetry(server, sample(server, round)).await;
                assert!(hub.is_online(server).await, "round {round}: offline");
                tokio::task::yield_now().await;
                assert!(hub.is_online(server).await, "round {round}: went offline");
                assert_eq!(seq_of(&hub, server).await, Some(round), "round {round}");
                let (next, rx) = open_stream(&hub, server).await;
                assert!(next > current);
                receivers.push(rx);
                current = next;
            }
            assert!(hub.is_online(server).await);
            current
        })
    };
    for task in tasks {
        task.await.expect("a stress task panicked");
    }
    let last = registrar.await.expect("the registrar panicked");
    assert!(hub.is_online(server).await);
    // only the owner of the newest registration can end it
    assert!(hub.deregister_if_current(server, last).await);
    assert!(!hub.is_online(server).await);
    assert_eq!(seq_of(&hub, server).await, None);
    assert_eq!(hub.connected_count().await, 0);
    drop(keep);
}

/// Stress 2: a stream's own cleanup racing with the registration that replaces it. One task keeps
/// registering streams for the server; the cleanup of each stream runs as its own task, in
/// parallel with the registrations that follow. Right after a registration, and again after a
/// yield, the registrar asserts the server is online: at that moment only the cleanup of THAT
/// registration (spawned only afterwards) may remove it, so a cleanup that checks the generation
/// under one lock and removes under another (and so removes the registration that replaced the
/// one it checked), or that removes by server id, takes the new registration offline and fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cleanup_racing_with_the_next_registration_never_removes_the_next_registration() {
    bounded(
        "a_cleanup_racing_with_the_next_registration_never_removes_the_next_registration",
        racing_cleanup_body(),
    )
    .await;
}

async fn racing_cleanup_body() {
    const ROUNDS: usize = 2000;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut closers = Vec::with_capacity(ROUNDS);
    for round in 0..ROUNDS {
        let (generation, rx) = open_stream(&hub, server).await;
        assert!(
            hub.is_online(server).await,
            "round {round}: offline just after registering"
        );
        tokio::task::yield_now().await;
        assert!(
            hub.is_online(server).await,
            "round {round}: a cleanup of an older stream removed the new registration"
        );
        let hub = hub.clone();
        closers.push(tokio::spawn(async move {
            let _rx = rx;
            tokio::task::yield_now().await;
            hub.deregister_if_current(server, generation).await
        }));
    }
    let mut removals = 0usize;
    for closer in closers {
        if closer.await.expect("a cleanup task panicked") {
            removals += 1;
        }
    }
    // the cleanup of the newest registration ran last and owned it: it removed it
    assert!(removals >= 1);
    assert!(!hub.is_online(server).await);
    assert_eq!(hub.connected_count().await, 0);
}

/// Stress 3: many streams of one server register, yield and end concurrently, each ending its own
/// generation. Whatever the interleaving, generations stay unique and increasing per stream, and
/// when everyone has ended, nothing is left registered (the newest registration at the end of the
/// run was ended by its owner, which still owned it), with no sample left either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_register_and_deregister_if_current_leave_nothing_behind() {
    bounded(
        "concurrent_register_and_deregister_if_current_leave_nothing_behind",
        concurrent_streams_body(),
    )
    .await;
}

async fn concurrent_streams_body() {
    const TASKS: usize = 8;
    const ROUNDS: usize = 300;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut tasks = Vec::new();
    for _ in 0..TASKS {
        let hub = hub.clone();
        tasks.push(tokio::spawn(async move {
            let mut generations = Vec::with_capacity(ROUNDS);
            let mut removals = 0usize;
            for _ in 0..ROUNDS {
                let (generation, _rx) = open_stream(&hub, server).await;
                generations.push(generation);
                tokio::task::yield_now().await;
                if hub.deregister_if_current(server, generation).await {
                    removals += 1;
                }
                tokio::task::yield_now().await;
            }
            (generations, removals)
        }));
    }
    let mut all: Vec<StreamGeneration> = Vec::new();
    let mut removals = 0usize;
    for task in tasks {
        let (generations, removed) = task.await.expect("a stress task panicked");
        assert!(
            generations.windows(2).all(|w| w[0] < w[1]),
            "generations of one stream task do not increase"
        );
        all.extend(generations);
        removals += removed;
    }
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), TASKS * ROUNDS, "generations are not unique");
    assert!(
        removals >= 1,
        "at least the last registration was ended by its owner"
    );
    assert!(removals <= TASKS * ROUNDS);
    assert!(!hub.is_online(server).await);
    assert_eq!(hub.connected_count().await, 0);
    assert_eq!(seq_of(&hub, server).await, None);
}

/// The other servers of the hub while one agent's channel is full and a send to it waits for room
/// (an agent that stopped reading its stream, 2048 messages queued): they must still register,
/// answer `is_online` and end their streams. `send_payload` and `push_collection_config` used to
/// hold the `connections` read lock across the send, so the first writer (any `register`) waited
/// behind it and every later reader waited behind that writer: one stuck agent froze the hub.
async fn assert_the_hub_serves_other_servers_while_a_send_waits(
    hub: &Arc<AgentHub>,
    slow: Uuid,
    mut slow_rx: Rx,
    waiting_send: tokio::task::JoinHandle<()>,
) {
    // let the waiting send reach the full channel (and, on the old code, take the lock)
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !waiting_send.is_finished(),
        "the send found room in a full channel"
    );

    let five = Duration::from_secs(5);
    let other = Uuid::new_v4();
    let (generation, _other_rx) = tokio::time::timeout(five, open_stream(hub, other))
        .await
        .expect("register of ANOTHER server is stuck behind a send that waits for room");
    assert!(
        tokio::time::timeout(five, hub.is_online(other))
            .await
            .expect("is_online of another server is stuck behind the waiting send")
    );
    assert!(
        tokio::time::timeout(five, routed(hub, other))
            .await
            .expect("a command to another server is stuck behind the waiting send")
    );
    assert!(
        tokio::time::timeout(five, hub.deregister_if_current(other, generation))
            .await
            .expect("the end of another server's stream is stuck behind the waiting send")
    );

    // the stuck agent reads again: the waiting send goes through, nothing was lost
    assert!(slow_rx.recv().await.is_some());
    tokio::time::timeout(five, waiting_send)
        .await
        .expect("the waiting send did not finish once the channel had room")
        .expect("the waiting send task panicked");
    assert!(
        slow_rx.try_recv().is_ok(),
        "the waiting send delivered its message"
    );
    assert!(hub.is_online(slow).await);
}

#[tokio::test]
async fn a_command_waiting_for_room_in_one_agents_channel_does_not_stall_other_servers() {
    let hub = AgentHub::new();
    let slow = Uuid::new_v4();
    let (tx, slow_rx) = mpsc::channel(1);
    hub.register(slow, tx).await;
    assert!(
        routed(&hub, slow).await,
        "the first command takes the only slot"
    );
    let waiting_send = {
        let hub = hub.clone();
        tokio::spawn(async move {
            assert!(
                routed(&hub, slow).await,
                "the waiting command is delivered in the end"
            );
        })
    };
    assert_the_hub_serves_other_servers_while_a_send_waits(&hub, slow, slow_rx, waiting_send).await;
}

#[tokio::test]
async fn a_config_update_waiting_for_room_in_one_agents_channel_does_not_stall_other_servers() {
    let hub = AgentHub::new();
    let slow = Uuid::new_v4();
    let (tx, slow_rx) = mpsc::channel(1);
    hub.register(slow, tx).await;
    assert!(
        routed(&hub, slow).await,
        "the first message takes the only slot"
    );
    // the first viewer of a feature makes the hub push a ConfigUpdate to the agent
    let waiting_send = {
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.increment_viewers(slow, "services").await;
        })
    };
    assert_the_hub_serves_other_servers_while_a_send_waits(&hub, slow, slow_rx, waiting_send).await;
}
