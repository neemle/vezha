//! The ownership rule of the agent hub's registrations (VEZHA-153): `AgentHub::register` hands out
//! a generation, and a stream's cleanup, `AgentHub::deregister_if_current`, removes the
//! registration (and the telemetry sample) of its server only while the registration still
//! belongs to that generation. Before, the cleanup of an OLD stream removed the registration of
//! the NEW stream the agent had reconnected with, and the hub showed a healthy agent offline.
//!
//! The tunnels of a stream (VEZHA-199) are in the second half of this file: each browser tunnel is
//! recorded with the generation of the stream it was opened on, and the end of that stream closes
//! it, owner of the registration or not, without touching the tunnels of a newer stream.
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
use tokio::sync::mpsc::error::TryRecvError;
use uuid::Uuid;

use crate::grpc_modes::{AgentHub, StreamGeneration, TunnelGuard};
use crate::proto::v1 as grpc;

type Rx = mpsc::Receiver<Result<grpc::ServerToAgent, tonic::Status>>;

/// The stress tests finish in well under a second; this is only the bound that turns a deadlock
/// into a failure (generous, so that a loaded CI machine never trips it).
const STRESS_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs a stress test body, failing with a clear message when it does not finish in time.
async fn bounded<F: Future<Output = ()>>(test: &str, body: F) {
    bounded_for(test, STRESS_TIMEOUT, body).await;
}

/// [`bounded`] with the bound as a parameter.
async fn bounded_for<F: Future<Output = ()>>(test: &str, limit: Duration, body: F) {
    if tokio::time::timeout(limit, body).await.is_err() {
        panic!(
            "{test}: not finished after {limit:?}: the hub is deadlocked or starved \
             (two locks taken in opposite orders, or a lock held across an await)"
        );
    }
}

/// [`STRESS_TIMEOUT`] for a test whose rounds each wait for an OS thread to be scheduled: the
/// bound grows as the CPUs available to the process (a cgroup quota counts, `nproc` does not)
/// fall below 8, so that a 4-CPU container takes twice as long and a single CPU eight times as
/// long before a starved run is reported as a deadlock (VEZHA-253). 8 CPUs or more: unchanged.
fn stress_timeout_for_few_cpus() -> Duration {
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    STRESS_TIMEOUT * u32::try_from((8 / cpus).max(1)).unwrap_or(8)
}

/// A new stream of `server`: its registration in the hub and the receiving end of its channel.
async fn open_stream(hub: &AgentHub, server: Uuid) -> (StreamGeneration, Rx) {
    let (tx, rx) = mpsc::channel(16);
    let generation = hub.register(server, tx).await.generation;
    (generation, rx)
}

/// Stores the sample `seq` for `server` under the generation it is registered with right now.
async fn store(hub: &AgentHub, server: Uuid, seq: u64) {
    let generation = hub
        .current_generation(server)
        .await
        .expect("the server is registered");
    assert!(
        hub.store_telemetry(server, generation, sample(server, seq))
            .await,
        "the current registration's sample is stored"
    );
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
    store(&hub, server, 1).await;
    store(&hub, other, 5).await;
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
    store(&hub, server, 9).await;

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
    assert_eq!(
        drain(&mut old_rx).0,
        vec![evicted_line()],
        "nothing reached the old stream but the notice that it was replaced (VEZHA-175)"
    );

    // the new stream's own end takes the server offline
    assert!(hub.deregister_if_current(server, new).await);
    assert!(!hub.is_online(server).await);
    assert_eq!(seq_of(&hub, server).await, None);
}

#[tokio::test]
async fn replacing_a_registration_releases_the_old_streams_sender() {
    // the hub must not keep the replaced registration's channel alive: once the stream's own
    // clones are gone, its receiving side reads the notice that it was replaced (VEZHA-175)
    // and then sees the channel closed
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (_old, mut old_rx) = open_stream(&hub, server).await;
    let (_new, _new_rx) = open_stream(&hub, server).await;
    let notice = tokio::time::timeout(Duration::from_secs(5), old_rx.recv())
        .await
        .expect("the notice is queued for the old stream")
        .expect("the channel closed before the notice");
    assert!(matches!(
        notice.expect("ok").payload,
        Some(grpc::server_to_agent::Payload::SessionEvicted(_))
    ));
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
    store(&hub, server, 1).await;
    assert!(hub.deregister_if_current(server, old).await);
    assert!(!hub.is_online(server).await);

    // the agent reconnects afterwards
    let (new, mut new_rx) = open_stream(&hub, server).await;
    assert!(new > old);
    store(&hub, server, 2).await;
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
    store(&hub, a, 1).await;
    store(&hub, b, 2).await;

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
        store(&hub, server, 7).await;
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
        // (VEZHA-175) the two replaced streams were told once, the newest was sent nothing
        assert_eq!(drain(&mut rx0).0, vec![evicted_line()], "order {order:?}");
        assert_eq!(drain(&mut rx1).0, vec![evicted_line()], "order {order:?}");
        assert_eq!(drain(&mut rx2).0, Vec::<String>::new(), "order {order:?}");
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
        let mut evicted = [false; STREAMS]; // the model: which streams were replaced while live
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
                store(&hub, server, stream as u64).await;
                if let Some(replaced) = owner {
                    evicted[replaced] = true; // VEZHA-175: the live owner is told it was replaced
                }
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
            let lines = rx.as_mut().map_or_else(Vec::new, |rx| drain(rx).0);
            let got = lines.iter().filter(|l| l.starts_with("command")).count();
            assert_eq!(
                got, expected[stream],
                "{life:?}: commands that reached stream {stream}"
            );
            // exactly the streams that were replaced while they owned the registration were told
            assert_eq!(
                lines.iter().filter(|l| l.starts_with("evicted")).count(),
                usize::from(evicted[stream]),
                "{life:?}: eviction notices of stream {stream}"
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
                store(&hub, server, round).await;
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

// ---------------------------------------------------------------------------------------------
// VEZHA-199: the tunnels (browser terminal, VNC, docker exec) of a stream end with that stream.
//
// The real agent stops every session when ITS stream ends, and the stream that replaced it
// ignores the unknown session ids: a browser tunnel that outlived its stream stayed open and
// dead. Each tunnel is recorded with the generation of the stream it was opened on
// (`AgentHub::register_tunnel_guarded`); the cleanup of a stream, `deregister_if_current`,
// closes the tunnels of ITS generation, whether or not it still owned the registration, and
// never those of a newer one. "Closed" is what the relay loop of the WebSocket sees: the
// receiving end of the tunnel channel reads closed once the bytes already queued are read.
// ---------------------------------------------------------------------------------------------

type TunnelRx = mpsc::Receiver<Vec<u8>>;

/// A tunnel (one terminal / VNC / exec session) opened for `server` on the stream it is registered
/// with now: its guard and the receiving end the relay loop reads.
async fn open_tunnel(hub: &AgentHub, server: Uuid, session: &str) -> (TunnelGuard, TunnelRx) {
    let (tx, rx) = mpsc::channel(16);
    let guard = hub
        .register_tunnel_guarded(server, session.to_string(), tx)
        .await;
    (guard, rx)
}

/// True when the relay loop would see its channel closed (nothing queued, no sender left).
fn is_closed(rx: &mut TunnelRx) -> bool {
    matches!(rx.try_recv(), Err(TryRecvError::Disconnected))
}

/// True when the channel is open and empty.
fn is_open(rx: &mut TunnelRx) -> bool {
    matches!(rx.try_recv(), Err(TryRecvError::Empty))
}

#[tokio::test]
async fn the_end_of_the_only_stream_closes_its_tunnels_after_the_bytes_already_queued() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (generation, _rx) = open_stream(&hub, server).await;
    let (guard, mut tunnel) = open_tunnel(&hub, server, "term").await;
    hub.deliver_tunnel_data("term", b"last words".to_vec(), server)
        .await;
    hub.deliver_tunnel_data("term", b"more".to_vec(), server)
        .await;
    assert!(!guard.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 1);

    assert!(hub.deregister_if_current(server, generation).await);

    assert!(guard.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 0);
    // the relay loop still reads what was queued, then sees the channel closed
    assert_eq!(tunnel.recv().await.as_deref(), Some(&b"last words"[..]));
    assert_eq!(tunnel.recv().await.as_deref(), Some(&b"more"[..]));
    assert_eq!(tunnel.recv().await, None);
    // bytes the agent sends for the session afterwards go nowhere (and nothing panics)
    hub.deliver_tunnel_data("term", b"late".to_vec(), server)
        .await;
    drop(guard);
    assert_eq!(hub.tunnel_count().await, 0);
}

#[tokio::test]
async fn the_end_of_a_replaced_stream_leaves_the_tunnels_of_the_newer_stream_and_those_of_the_old_stay_closed()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, _old_rx) = open_stream(&hub, server).await;
    // a terminal, a VNC and a docker-exec tunnel, all opened on the OLD stream
    let (terminal, mut terminal_rx) = open_tunnel(&hub, server, "terminal").await;
    let (vnc, mut vnc_rx) = open_tunnel(&hub, server, "vnc").await;
    let (exec, mut exec_rx) = open_tunnel(&hub, server, "exec").await;
    // the new stream's registration closes those (VEZHA-199 TL: see the tests of the
    // registration below)
    let (new, _new_rx) = open_stream(&hub, server).await;
    // and one opened on the NEW stream
    let (fresh, mut fresh_rx) = open_tunnel(&hub, server, "fresh").await;
    assert_eq!(hub.tunnel_count().await, 1);

    // the OLD stream ends after the new one replaced it: it no longer owns the registration
    assert!(
        !hub.deregister_if_current(server, old).await,
        "the old stream does not own the registration"
    );
    for (name, guard, rx) in [
        ("terminal", &terminal, &mut terminal_rx),
        ("vnc", &vnc, &mut vnc_rx),
        ("exec", &exec, &mut exec_rx),
    ] {
        assert!(is_closed(rx), "the {name} tunnel of the old stream is open");
        assert!(guard.agent_stream_ended(), "{name}");
    }
    // the tunnel of the new stream is untouched and relays
    assert!(
        is_open(&mut fresh_rx),
        "the tunnel of the NEW stream closed"
    );
    assert!(!fresh.agent_stream_ended());
    hub.deliver_tunnel_data("fresh", b"hello".to_vec(), server)
        .await;
    assert_eq!(fresh_rx.recv().await.as_deref(), Some(&b"hello"[..]));
    assert_eq!(hub.tunnel_count().await, 1);
    assert!(hub.is_online(server).await);

    // the end of the new stream closes its own
    assert!(hub.deregister_if_current(server, new).await);
    assert!(is_closed(&mut fresh_rx));
    assert!(fresh.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 0);
}

#[tokio::test]
async fn tunnels_close_when_the_old_stream_ends_before_the_new_one_registers() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, _old_rx) = open_stream(&hub, server).await;
    let (terminal, mut terminal_rx) = open_tunnel(&hub, server, "terminal").await;
    let (vnc, mut vnc_rx) = open_tunnel(&hub, server, "vnc").await;

    assert!(hub.deregister_if_current(server, old).await);
    assert!(!hub.is_online(server).await);
    assert!(is_closed(&mut terminal_rx) && is_closed(&mut vnc_rx));
    assert!(terminal.agent_stream_ended() && vnc.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 0);

    // the agent comes back: a fresh tunnel works, the closed ones stay closed
    let (_new, _new_rx) = open_stream(&hub, server).await;
    let (fresh, mut fresh_rx) = open_tunnel(&hub, server, "fresh").await;
    assert!(is_open(&mut fresh_rx) && !fresh.agent_stream_ended());
    hub.deliver_tunnel_data("terminal", b"zombie".to_vec(), server)
        .await;
    hub.deliver_tunnel_data("fresh", b"alive".to_vec(), server)
        .await;
    assert_eq!(fresh_rx.recv().await.as_deref(), Some(&b"alive"[..]));
    assert!(is_closed(&mut terminal_rx));
    assert_eq!(hub.tunnel_count().await, 1);
}

#[tokio::test]
async fn three_overlapping_streams_each_close_only_their_own_tunnels_in_every_end_order() {
    for order in END_ORDERS {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let mut generations = Vec::new();
        let mut keep = Vec::new();
        let mut tunnels: Vec<[(TunnelGuard, TunnelRx); 2]> = Vec::new(); // per stream: two tunnels
        for stream in 0..3 {
            let (generation, rx) = open_stream(&hub, server).await;
            generations.push(generation);
            keep.push(rx);
            // the registration closed the tunnels of the stream it replaced (VEZHA-199 TL),
            // and only those
            if let Some(previous) = tunnels.last_mut() {
                for (guard, rx) in previous.iter_mut() {
                    assert!(
                        is_closed(rx) && guard.agent_stream_ended(),
                        "stream {stream}"
                    );
                }
            }
            let a = open_tunnel(&hub, server, &format!("{stream}a")).await;
            let b = open_tunnel(&hub, server, &format!("{stream}b")).await;
            tunnels.push([a, b]);
        }
        // only the newest stream's two tunnels are left, whatever order the streams end in
        assert_eq!(hub.tunnel_count().await, 2);
        let mut ended = [true, true, false];
        for index in order {
            hub.deregister_if_current(server, generations[index]).await;
            ended[index] = true;
            for (stream, pair) in tunnels.iter_mut().enumerate() {
                for (guard, rx) in pair.iter_mut() {
                    let what = format!("order {order:?}, stream {index} ended, tunnel of {stream}");
                    assert_eq!(is_closed(rx), ended[stream], "{what}");
                    assert_eq!(guard.agent_stream_ended(), ended[stream], "{what}");
                }
            }
            assert_eq!(
                hub.tunnel_count().await,
                2 * ended.iter().filter(|e| !**e).count(),
                "order {order:?} after stream {index}"
            );
        }
        assert_eq!(hub.tunnel_count().await, 0, "order {order:?}");
    }
}

#[tokio::test]
async fn all_the_tunnels_of_a_stream_close_and_those_of_other_servers_stay() {
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let (ga, _rx_a) = open_stream(&hub, a).await;
    let (_gb, _rx_b) = open_stream(&hub, b).await;
    let mut on_a = Vec::new();
    for n in 0..12 {
        on_a.push(open_tunnel(&hub, a, &format!("a{n}")).await);
    }
    let (b_guard, mut b_rx) = open_tunnel(&hub, b, "b0").await;
    assert_eq!(hub.tunnel_count().await, 13);

    assert!(hub.deregister_if_current(a, ga).await);

    for (n, (guard, rx)) in on_a.iter_mut().enumerate() {
        assert!(is_closed(rx), "tunnel a{n} is open");
        assert!(guard.agent_stream_ended());
    }
    assert!(is_open(&mut b_rx), "a tunnel of ANOTHER server closed");
    assert!(!b_guard.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 1);
}

#[tokio::test]
async fn the_hub_sends_no_stop_to_anyone_when_it_closes_the_tunnels_of_an_ended_stream() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open_stream(&hub, server).await;
    let (_t1, _r1) = open_tunnel(&hub, server, "terminal").await;
    let (_new, mut new_rx) = open_stream(&hub, server).await;
    let (_t2, _r2) = open_tunnel(&hub, server, "fresh").await;
    hub.deregister_if_current(server, old).await;
    assert_eq!(
        commands_in(&mut old_rx),
        0,
        "a command went to the dead stream"
    );
    assert_eq!(
        commands_in(&mut new_rx),
        0,
        "a command went to the new stream"
    );
}

#[tokio::test]
async fn a_tunnel_opened_while_no_stream_is_registered_is_not_recorded_and_reads_closed() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (guard, mut rx) = open_tunnel(&hub, server, "nobody").await;
    assert!(guard.agent_stream_ended(), "nothing to run the session on");
    assert!(is_closed(&mut rx));
    assert_eq!(hub.tunnel_count().await, 0);
    hub.deliver_tunnel_data("nobody", b"x".to_vec(), server)
        .await;
    drop(guard);
    assert_eq!(hub.tunnel_count().await, 0);
    // a server whose stream ended: the same
    let (generation, _stream_rx) = open_stream(&hub, server).await;
    assert!(hub.deregister_if_current(server, generation).await);
    let (late, mut late_rx) = open_tunnel(&hub, server, "late").await;
    assert!(late.agent_stream_ended() && is_closed(&mut late_rx));
    assert_eq!(hub.tunnel_count().await, 0);
}

#[tokio::test]
async fn a_guard_dropped_before_the_stream_ends_leaves_nothing_and_the_end_is_harmless() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (generation, _rx) = open_stream(&hub, server).await;
    let (gone, gone_rx) = open_tunnel(&hub, server, "gone").await;
    let (kept, mut kept_rx) = open_tunnel(&hub, server, "kept").await;
    // the browser closed the first tunnel on its own
    drop(gone_rx);
    drop(gone);
    assert_eq!(hub.tunnel_count().await, 1);
    assert!(!kept.agent_stream_ended());
    assert!(hub.deregister_if_current(server, generation).await);
    assert!(is_closed(&mut kept_rx) && kept.agent_stream_ended());
    // the end of the same stream again, and of a stream that never existed: no effect
    assert!(!hub.deregister_if_current(server, generation).await);
    assert!(!hub.deregister_if_current(server, generation + 1000).await);
    drop(kept);
    assert_eq!(hub.tunnel_count().await, 0);
}

#[tokio::test]
async fn a_stale_cleanup_whatever_its_generation_closes_nothing_of_a_newer_generation() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (g1, _r1) = open_stream(&hub, server).await;
    let (g2, _r2) = open_stream(&hub, server).await;
    let (guard, mut rx) = open_tunnel(&hub, server, "on-g2").await;
    // g1 ends twice, a never-issued generation and another server's id: all no-ops for g2's tunnel
    hub.deregister_if_current(server, g1).await;
    hub.deregister_if_current(server, g1).await;
    hub.deregister_if_current(server, g2 + 7).await;
    hub.deregister_if_current(Uuid::new_v4(), g2).await;
    assert!(is_open(&mut rx) && !guard.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 1);
}

/// A deterministic generator (xorshift64): the model test below is a fixed sequence of random
/// looking operations, the same on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }
}

/// One stream of the model test: the server it belongs to, its generation and the receiving end of
/// its channel (kept so the channel stays open).
struct ModelStream {
    server: usize,
    generation: StreamGeneration,
    _rx: Rx,
}

/// One tunnel of the model test.
struct ModelTunnel {
    session: String,
    server: usize,
    /// The stream it runs on: the owner of its server when it was opened (None: there was none).
    stream: Option<usize>,
    guard: Option<TunnelGuard>,
    rx: TunnelRx,
    /// The browser dropped it.
    dropped: bool,
}

/// The tunnels of the hub against a reference model written without its data structure: a tunnel
/// belongs to the stream that owned its server when it was opened (or to none, when the server had
/// no stream: it is then closed at once); it is open until that stream's cleanup runs, whether or
/// not that stream still owned the registration, or until a newer stream of the server registers
/// (the replaced stream is superseded: VEZHA-199 TL), until the browser drops it, and never
/// because of any other stream. Random operations over three servers, a fixed sequence per seed.
#[tokio::test]
async fn random_lives_of_streams_and_tunnels_agree_with_the_reference_model() {
    for seed in 1..=12u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let hub = AgentHub::new();
        let servers = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let mut streams: Vec<ModelStream> = Vec::new();
        let mut tunnels: Vec<ModelTunnel> = Vec::new();
        let mut owner: [Option<usize>; 3] = [None; 3]; // the model: the stream that owns each server
        let mut ended: Vec<bool> = Vec::new();
        for step in 0..400 {
            let what = format!("seed {seed} step {step}");
            match rng.below(10) {
                0 | 1 => {
                    let server = rng.below(3);
                    let (generation, rx) = open_stream(&hub, servers[server]).await;
                    streams.push(ModelStream {
                        server,
                        generation,
                        _rx: rx,
                    });
                    ended.push(false);
                    // the registration replaces every older stream of the server: their
                    // tunnels close now, whether or not those streams have ended (VEZHA-199 TL)
                    let newest = streams.len() - 1;
                    for (index, older) in streams.iter().enumerate() {
                        if older.server == server && index != newest {
                            ended[index] = true;
                        }
                    }
                    owner[server] = Some(newest);
                }
                2..=5 => {
                    let server = rng.below(3);
                    let session = format!("s{step}");
                    let (guard, rx) = open_tunnel(&hub, servers[server], &session).await;
                    tunnels.push(ModelTunnel {
                        session,
                        server,
                        stream: owner[server],
                        guard: Some(guard),
                        rx,
                        dropped: false,
                    });
                }
                6 | 7 if !streams.is_empty() => {
                    // a stream's cleanup (again, for one that ended already)
                    let index = rng.below(streams.len());
                    let stream = &streams[index];
                    let removed = hub
                        .deregister_if_current(servers[stream.server], stream.generation)
                        .await;
                    assert_eq!(removed, owner[stream.server] == Some(index), "{what}");
                    if owner[stream.server] == Some(index) {
                        owner[stream.server] = None;
                    }
                    ended[index] = true;
                }
                8 if !tunnels.is_empty() => {
                    // the browser drops one tunnel
                    let index = rng.below(tunnels.len());
                    tunnels[index].guard = None;
                    tunnels[index].dropped = true;
                }
                _ if !tunnels.is_empty() => {
                    // the agent sends bytes for one session
                    let index = rng.below(tunnels.len());
                    let t = &tunnels[index];
                    hub.deliver_tunnel_data(&t.session, vec![step as u8], servers[t.server])
                        .await;
                }
                _ => {}
            }
            // every tunnel, against the model
            let mut open = 0;
            for t in tunnels.iter_mut() {
                if t.dropped {
                    continue;
                }
                let model_open = t.stream.is_some_and(|stream| !ended[stream]);
                let seen_open = match t.rx.try_recv() {
                    Ok(_) | Err(TryRecvError::Empty) => true,
                    Err(TryRecvError::Disconnected) => false,
                };
                if model_open {
                    open += 1;
                    assert!(seen_open, "{what}: tunnel {} closed too early", t.session);
                } else {
                    // closed by a stream end (or refused): reads closed once the queue is read
                    while t.rx.try_recv().is_ok() {}
                    assert!(
                        is_closed(&mut t.rx),
                        "{what}: tunnel {} is still open",
                        t.session
                    );
                }
                let guard = t.guard.as_ref().expect("a tunnel the browser kept");
                assert_eq!(
                    guard.agent_stream_ended(),
                    !model_open,
                    "{what}: flag of tunnel {}",
                    t.session
                );
            }
            assert_eq!(hub.tunnel_count().await, open, "{what}: tunnels in the hub");
        }
        // everyone ends: nothing is left in the hub
        for stream in &streams {
            hub.deregister_if_current(servers[stream.server], stream.generation)
                .await;
        }
        assert_eq!(hub.tunnel_count().await, 0, "seed {seed}: leaked tunnels");
    }
}

/// Stress 4 (VEZHA-199): tunnels opened while streams register and end concurrently, with every
/// guard held to the end. When every stream has ended, no tunnel may be left in the hub and every
/// receiver must read closed: a tunnel recorded with a generation whose sweep already ran (the
/// generation read and the insert not one step) is never closed and stays in the count. All the
/// hub's locks are involved at once (`register`, `register_tunnel_guarded`, the cleanup), so a
/// lock-order inversion deadlocks here and fails through [`bounded`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnels_opened_while_streams_register_and_end_leave_no_tunnel_behind() {
    bounded(
        "tunnels_opened_while_streams_register_and_end_leave_no_tunnel_behind",
        tunnel_churn_body(),
    )
    .await;
}

async fn tunnel_churn_body() {
    const TASKS: usize = 8;
    const ROUNDS: usize = 150;
    let hub = AgentHub::new();
    let servers = [Uuid::new_v4(), Uuid::new_v4()];
    let mut tasks = Vec::new();
    for task in 0..TASKS {
        let hub = hub.clone();
        tasks.push(tokio::spawn(async move {
            let mut held: Vec<(TunnelGuard, TunnelRx)> = Vec::new();
            for round in 0..ROUNDS {
                let server = servers[(task + round) % 2];
                let (generation, _stream_rx) = open_stream(&hub, server).await;
                for n in 0..3 {
                    held.push(open_tunnel(&hub, server, &format!("{task}-{round}-{n}")).await);
                    tokio::task::yield_now().await;
                }
                hub.deliver_tunnel_data(&format!("{task}-{round}-0"), vec![1], server)
                    .await;
                if round % 3 == 0 {
                    // the browser side leaves early
                    held.remove(0);
                }
                tokio::task::yield_now().await;
                hub.deregister_if_current(server, generation).await;
                tokio::task::yield_now().await;
            }
            held
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.expect("a stress task panicked"));
    }
    // every stream ended; whichever generation each tunnel was recorded with has ended too
    assert_eq!(hub.tunnel_count().await, 0, "tunnels leaked in the hub");
    for (index, (guard, rx)) in all.iter_mut().enumerate() {
        assert!(guard.agent_stream_ended(), "tunnel {index}: flag not set");
        while rx.try_recv().is_ok() {}
        assert!(is_closed(rx), "tunnel {index} is still open");
    }
    assert_eq!(hub.connected_count().await, 0);
}

/// Stress 5 (VEZHA-199): the race of VEZHA-153 the other way round. A registrar registers new
/// streams of a server and opens a tunnel on each; stale cleanups (of every stream that was
/// replaced) run constantly in parallel. The registrar's tunnel belongs to its CURRENT stream, so no
/// stale cleanup may close it: a sweep by server id, or by "everything not of the cleaning stream's
/// generation", would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_cleanups_never_close_a_tunnel_of_the_newest_stream_under_concurrency() {
    bounded(
        "stale_cleanups_never_close_a_tunnel_of_the_newest_stream_under_concurrency",
        stale_tunnel_body(),
    )
    .await;
}

async fn stale_tunnel_body() {
    const ROUNDS: usize = 600;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let stale: Arc<std::sync::Mutex<Vec<StreamGeneration>>> = Arc::default();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut cleaners = Vec::new();
    for _ in 0..6 {
        let (hub, stale, done) = (hub.clone(), stale.clone(), done.clone());
        cleaners.push(tokio::spawn(async move {
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                let generations: Vec<StreamGeneration> = stale.lock().expect("lock").clone();
                for generation in generations {
                    hub.deregister_if_current(server, generation).await;
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    let mut previous: Option<StreamGeneration> = None;
    let mut keep = Vec::new();
    for round in 0..ROUNDS {
        let (generation, rx) = open_stream(&hub, server).await;
        keep.push(rx);
        // the stream this one replaced is stale from now on: its cleanups may run at any time
        if let Some(previous) = previous.replace(generation) {
            stale.lock().expect("lock").push(previous);
        }
        let (guard, mut tunnel) = open_tunnel(&hub, server, &format!("t{round}")).await;
        for _ in 0..3 {
            tokio::task::yield_now().await;
            assert!(
                !guard.agent_stream_ended() && is_open(&mut tunnel),
                "round {round}: a stale cleanup closed the tunnel of the newest stream"
            );
        }
        hub.deliver_tunnel_data(&format!("t{round}"), vec![9], server)
            .await;
        assert_eq!(tunnel.recv().await, Some(vec![9]), "round {round}");
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    for cleaner in cleaners {
        cleaner.await.expect("a cleaner panicked");
    }
    assert!(hub.is_online(server).await);
    drop(keep);
}

// ---------------------------------------------------------------------------------------------
// VEZHA-199 QA: a tunnel consumer that stopped reading must not hold up the end of a stream.
//
// The end of a stream now sweeps `tunnel_senders` under the write lock, and `deliver_tunnel_data`
// used to await `tx.send` while holding the READ lock: one browser that stopped reading (its
// channel full) kept the sweep of EVERY other agent's stream end waiting, and (a tokio RwLock
// queues readers behind a waiting writer) every other tunnel frame of every other agent with it.
// On the base the stream end took only `connections` and `latest_telemetry`, so this dependency
// is new with the tunnel sweep.
// ---------------------------------------------------------------------------------------------

/// A consumer that stopped reading: its channel of one is full and a second frame waits for room.
/// Returns the guard, the receiving end and the waiting delivery.
async fn stall_a_consumer(
    hub: &Arc<AgentHub>,
    server: Uuid,
    session: &str,
) -> (TunnelGuard, TunnelRx, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
    let guard = hub
        .register_tunnel_guarded(server, session.to_string(), tx)
        .await;
    hub.deliver_tunnel_data(session, vec![0], server).await; // takes the only slot
    let waiting = {
        let (hub, session) = (hub.clone(), session.to_string());
        tokio::spawn(async move { hub.deliver_tunnel_data(&session, vec![1], server).await })
    };
    // let the delivery reach the full channel (absence, bounded in real time)
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !waiting.is_finished(),
        "the send found room in a full channel"
    );
    (guard, rx, waiting)
}

#[tokio::test]
async fn a_stalled_tunnel_consumer_of_another_server_does_not_hold_up_the_end_of_a_stream() {
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let (ga, _rx_a) = open_stream(&hub, a).await;
    let (_gb, _rx_b) = open_stream(&hub, b).await;
    let (a_guard, mut a_rx) = open_tunnel(&hub, a, "a-old").await;
    let (_b_guard, mut b_rx, waiting) = stall_a_consumer(&hub, b, "b").await;

    // A's stream ends while B's consumer is stalled: the cleanup and the close of A's tunnel
    // must not wait for B's consumer
    let five = Duration::from_secs(5);
    assert!(
        tokio::time::timeout(five, hub.deregister_if_current(a, ga))
            .await
            .expect("the end of A's stream waits for the stalled consumer of B's tunnel")
    );
    assert!(is_closed(&mut a_rx), "A's tunnel stayed open");
    assert!(a_guard.agent_stream_ended());

    // A reconnects: its new tunnel is registered and relays while B's consumer is still stalled
    let (_ga2, _rx_a2) = open_stream(&hub, a).await;
    let (fresh, mut fresh_rx) = tokio::time::timeout(five, open_tunnel(&hub, a, "a-new"))
        .await
        .expect("a new tunnel registration waits for the stalled consumer");
    tokio::time::timeout(five, hub.deliver_tunnel_data("a-new", b"alive".to_vec(), a))
        .await
        .expect("another agent's tunnel frame waits for the stalled consumer");
    assert_eq!(fresh_rx.recv().await.as_deref(), Some(&b"alive"[..]));
    assert!(!fresh.agent_stream_ended());

    // B's consumer reads again: the waiting frame goes through, nothing was lost
    assert_eq!(b_rx.recv().await, Some(vec![0]));
    tokio::time::timeout(five, waiting)
        .await
        .expect("the waiting delivery did not finish once there was room")
        .expect("the waiting delivery panicked");
    assert_eq!(b_rx.recv().await, Some(vec![1]));
}

#[tokio::test]
async fn the_end_of_the_stream_of_a_stalled_tunnel_closes_it_once_its_consumer_reads_again() {
    let hub = AgentHub::new();
    let b = Uuid::new_v4();
    let (gb, _rx_b) = open_stream(&hub, b).await;
    let (guard, mut rx, waiting) = stall_a_consumer(&hub, b, "b").await;

    // the stream of the stalled tunnel itself ends: the entry goes and the flag is set at once
    let five = Duration::from_secs(5);
    assert!(
        tokio::time::timeout(five, hub.deregister_if_current(b, gb))
            .await
            .expect("the end of the stream waits for its own stalled consumer")
    );
    assert!(guard.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 0);

    // the consumer reads what was queued, the waiting frame completes, and only then does the
    // channel read closed (the delivery holds a sender until its frame is in)
    assert_eq!(rx.recv().await, Some(vec![0]));
    tokio::time::timeout(five, waiting)
        .await
        .expect("the waiting delivery did not finish once there was room")
        .expect("the waiting delivery panicked");
    assert_eq!(rx.recv().await, Some(vec![1]));
    assert_eq!(rx.recv().await, None, "the channel did not close");
}

// ---------------------------------------------------------------------------------------------
// VEZHA-241: the wait for room in a tunnel's channel is bounded.
//
// `deliver_tunnel_data` runs on the stream task of the agent that produced the frame. After
// VEZHA-199 a stalled browser no longer froze the registry or any other agent, but it still held
// ITS OWN agent's stream task (telemetry, command results, the cleanup at the end of the stream)
// for as long as it stayed stalled. A frame now waits `TUNNEL_SEND_TIMEOUT` (5 s) for room and then
// the one tunnel is closed: entry removed, flag set, the agent told to stop the session, the frame
// dropped. A consumer that reads within the bound keeps its tunnel. These tests run on the paused
// clock (the bound is the constant, nothing waits in real time) and drive the hub directly.
// ---------------------------------------------------------------------------------------------

use crate::grpc_modes::TUNNEL_SEND_TIMEOUT;

/// Lets every ready task run (the paused clock advances only to wake a timer).
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// A tunnel of `server` with a channel of ONE slot (a consumer whose channel is full once a frame
/// is in), `stop_cmd` as its stop command, one frame queued, and a second delivery waiting for room.
async fn stall_with_stop(
    hub: &Arc<AgentHub>,
    server: Uuid,
    session: &str,
    stop_cmd: Option<i32>,
) -> (TunnelGuard, TunnelRx, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
    let guard = hub
        .register_tunnel_with_stop(server, session.to_string(), tx, stop_cmd)
        .await;
    hub.deliver_tunnel_data(session, vec![0], server).await;
    let waiting = deliver_in_the_background(hub, server, session, vec![1]);
    settle().await;
    assert!(
        !waiting.is_finished(),
        "the send found room in a full channel"
    );
    (guard, rx, waiting)
}

fn deliver_in_the_background(
    hub: &Arc<AgentHub>,
    server: Uuid,
    session: &str,
    frame: Vec<u8>,
) -> tokio::task::JoinHandle<()> {
    let (hub, session) = (hub.clone(), session.to_string());
    tokio::spawn(async move { hub.deliver_tunnel_data(&session, frame, server).await })
}

#[test]
fn the_tunnel_send_bound_is_five_seconds_and_is_the_default_of_a_hub() {
    assert_eq!(TUNNEL_SEND_TIMEOUT, Duration::from_secs(5));
    assert_eq!(AgentHub::new().tunnel_send_timeout(), TUNNEL_SEND_TIMEOUT);
    let hub = AgentHub::new();
    hub.set_tunnel_send_timeout(Duration::from_millis(1500));
    assert_eq!(hub.tunnel_send_timeout(), Duration::from_millis(1500));
    // another hub is not affected by it
    assert_eq!(AgentHub::new().tunnel_send_timeout(), TUNNEL_SEND_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_stalled_for_the_whole_bound_is_closed_alone_and_its_session_is_stopped() {
    bounded("a_tunnel_stalled_for_the_whole_bound", async {
        let hub = AgentHub::new();
        let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (_other_generation, _other_stream_rx) = open_stream(&hub, other).await;
        // two tunnels of ONE agent (one stalled, one read) and a tunnel of another agent
        let (stalled, mut stalled_rx, waiting) =
            stall_with_stop(&hub, server, "stalled", Some(9)).await;
        let (reading, mut reading_rx) = open_tunnel_with_stop(&hub, server, "reading", 9).await;
        let (foreign, mut foreign_rx) = open_tunnel_with_stop(&hub, other, "foreign", 9).await;
        assert_eq!(hub.tunnel_count().await, 3);

        // just inside the bound: still waiting, nothing closed, nothing sent to the agent
        tokio::time::advance(TUNNEL_SEND_TIMEOUT - Duration::from_secs(1)).await;
        settle().await;
        assert!(!waiting.is_finished(), "the send gave up before the bound");
        assert!(!stalled.agent_stream_ended());
        assert_eq!(hub.tunnel_count().await, 3);
        assert_eq!(drain(&mut stream_rx), (vec![], false));
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 0);

        // past it: the delivery returns, ONLY the stalled tunnel is closed
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert!(
            waiting.is_finished(),
            "the send still waits after the bound"
        );
        assert!(stalled.agent_stream_ended());
        assert_eq!(hub.tunnel_count().await, 2);
        assert!(!reading.agent_stream_ended());
        assert!(!foreign.agent_stream_ended());
        // the session is stopped on the agent's stream, once
        assert_eq!(
            drain(&mut stream_rx),
            (vec!["command 9 stalled".to_string()], false)
        );
        // the consumer finds what was queued, then the end (the frame that found no room is gone)
        assert_eq!(stalled_rx.recv().await, Some(vec![0]));
        assert_eq!(stalled_rx.recv().await, None, "the channel did not close");
        // later frames of the closed session are dropped at the door, without a wait
        hub.deliver_tunnel_data("stalled", vec![2], server).await;
        assert_eq!(drain(&mut stream_rx), (vec![], false), "a second stop");
        // the other tunnels relay as before
        hub.deliver_tunnel_data("reading", b"mine".to_vec(), server)
            .await;
        hub.deliver_tunnel_data("foreign", b"theirs".to_vec(), other)
            .await;
        assert_eq!(reading_rx.recv().await.as_deref(), Some(&b"mine"[..]));
        assert_eq!(foreign_rx.recv().await.as_deref(), Some(&b"theirs"[..]));
        // and the guard of the closed tunnel cleans up without touching them
        drop(stalled);
        assert_eq!(hub.tunnel_count().await, 2);
        // counted once (VEZHA-171): one tunnel, however many frames found it closed
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 1);
    })
    .await;
}

/// The log of the one `warn` of a stalled close, read from the process-wide capture: the lines
/// that name `session`.
fn stall_log_about(session: &str) -> Vec<String> {
    crate::enrolment_otp_tests::capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(session))
        .map(str::to_string)
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_stalled_close_is_logged_once_with_the_tunnel_id_and_none_of_the_payload() {
    bounded("a_stalled_close_is_logged_once", async {
        crate::enrolment_otp_tests::capture_warnings();
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, _stream_rx) = open_stream(&hub, server).await;
        // a session id and payloads no other test uses
        let session = format!("stall-log-{}", Uuid::new_v4());
        let secret_a = format!("PAYLOAD-A-{}", Uuid::new_v4());
        let secret_b = format!("PAYLOAD-B-{}", Uuid::new_v4());
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1);
        let _guard = hub
            .register_tunnel_with_stop(server, session.clone(), tx, Some(9))
            .await;
        hub.deliver_tunnel_data(&session, secret_a.clone().into_bytes(), server)
            .await;
        let waiting = deliver_in_the_background(&hub, server, &session, secret_b.into_bytes());
        settle().await;
        assert!(
            stall_log_about(&session).is_empty(),
            "logged before the bound"
        );

        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        // more frames of the closed session: dropped at the door, not logged again
        for n in 0..5u8 {
            hub.deliver_tunnel_data(&session, vec![n], server).await;
        }
        let lines = stall_log_about(&session);
        assert_eq!(lines.len(), 1, "one line per tunnel: {lines:?}");
        let line = &lines[0];
        assert!(line.contains("tunnel closed"), "{line}");
        assert!(line.contains(&server.to_string()), "{line}");
        assert!(
            !line.contains("PAYLOAD-"),
            "a byte of the payload is in the log: {line}"
        );
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 1);
        // what was queued is still the consumer's to read
        assert_eq!(rx.recv().await, Some(secret_a.into_bytes()));
        assert_eq!(rx.recv().await, None);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_slow_consumer_that_drains_inside_the_bound_loses_nothing_keeps_order_and_is_not_counted()
{
    bounded("a_slow_consumer_that_drains_inside_the_bound", async {
        const FRAMES: u32 = 120;
        let hub = AgentHub::new();
        // the bound is injected: 120 frames at 4 s each would outrun the guard of `bounded`
        let bound = Duration::from_millis(200);
        hub.set_tunnel_send_timeout(bound);
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        // a channel of 4 slots, a producer that never waits for the consumer (the stream task of
        // the agent) and a consumer that takes one frame every bound minus 50 ms: the channel is full for
        // almost the whole run, every wait for room ends 50 ms inside the bound
        let (guard, mut rx) = open_tunnel_of(&hub, server, "slow", 4, Some(9)).await;
        let producer = {
            let hub = hub.clone();
            tokio::spawn(async move {
                for n in 0..FRAMES {
                    hub.deliver_tunnel_data("slow", n.to_be_bytes().to_vec(), server)
                        .await;
                }
            })
        };
        let mut seen = Vec::new();
        while seen.len() < FRAMES as usize {
            tokio::time::sleep(bound - Duration::from_millis(50)).await;
            let frame = rx
                .recv()
                .await
                .expect("the tunnel was closed under a reader");
            seen.push(u32::from_be_bytes(
                frame.try_into().expect("a frame of 4 bytes"),
            ));
        }
        tokio::time::timeout(Duration::from_secs(1), producer)
            .await
            .expect("the producer did not finish")
            .expect("the producer panicked");
        assert_eq!(
            seen,
            (0..FRAMES).collect::<Vec<_>>(),
            "a frame was lost, doubled or reordered"
        );
        assert!(!guard.agent_stream_ended(), "a draining reader was cut off");
        assert_eq!(hub.tunnel_count().await, 1);
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 0);
        assert_eq!(drain(&mut stream_rx), (vec![], false), "a stop was sent");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_consumer_that_reads_inside_each_bound_keeps_its_tunnel_however_long_it_takes_in_all() {
    bounded("a_consumer_that_reads_inside_each_bound", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (guard, mut rx, mut waiting) = stall_with_stop(&hub, server, "slow", Some(9)).await;
        let started = tokio::time::Instant::now();
        let mut seen = Vec::new();
        // four rounds: the channel stays full, every wait ends 1 s short of the bound
        for round in 1..=4u8 {
            tokio::time::advance(TUNNEL_SEND_TIMEOUT - Duration::from_secs(1)).await;
            settle().await;
            assert!(!waiting.is_finished(), "round {round}: gave up too early");
            seen.push(rx.recv().await.expect("a queued frame"));
            // the read made room: the waiting frame is in and the delivery has returned
            tokio::time::timeout(Duration::from_secs(1), &mut waiting)
                .await
                .expect("the delivery did not finish once there was room")
                .expect("the delivery panicked");
            waiting = deliver_in_the_background(&hub, server, "slow", vec![round + 1]);
            settle().await;
            assert!(!waiting.is_finished(), "round {round}: the channel is full");
        }
        // the bound is per frame: the whole run took four times it, the tunnel is open
        assert!(started.elapsed() >= TUNNEL_SEND_TIMEOUT * 3);
        assert!(!guard.agent_stream_ended(), "a slow reader was cut off");
        assert_eq!(hub.tunnel_count().await, 1);
        assert_eq!(
            drain(&mut stream_rx),
            (vec![], false),
            "a stop was sent for a consumer that was reading"
        );
        assert_eq!(seen, vec![vec![0], vec![1], vec![2], vec![3]]);
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 0);
        // the last frame is delivered when the consumer reads once more
        assert_eq!(rx.recv().await, Some(vec![4]));
        assert_eq!(rx.recv().await, Some(vec![5]));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_stream_task_of_a_stalled_tunnel_goes_on_with_its_telemetry_at_the_bound() {
    bounded("the_stream_task_of_a_stalled_tunnel_goes_on", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (generation, _stream_rx) = open_stream(&hub, server).await;
        let (_guard, _rx) = {
            let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
            let guard = hub
                .register_tunnel_with_stop(server, "t".to_string(), tx, Some(9))
                .await;
            (guard, rx)
        };
        // what the read loop of the agent's stream does, in order: three frames of the stalled
        // tunnel (the second finds no room), then the telemetry sample behind them
        let stream_task = {
            let hub = hub.clone();
            tokio::spawn(async move {
                for n in 0..3u8 {
                    hub.deliver_tunnel_data("t", vec![n], server).await;
                }
                hub.store_telemetry(server, generation, sample(server, 901))
                    .await
            })
        };
        // (the task reaches its stalled send, and arms the bound, before the clock moves)
        settle().await;
        tokio::time::advance(TUNNEL_SEND_TIMEOUT - Duration::from_secs(1)).await;
        settle().await;
        assert!(!stream_task.is_finished());
        assert_eq!(seq_of(&hub, server).await, None, "went on before the bound");
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert!(stream_task.is_finished(), "the stream task is still held");
        assert!(stream_task.await.expect("the stream task panicked"));
        assert_eq!(seq_of(&hub, server).await, Some(901));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_late_timeout_closes_nothing_of_a_newer_tunnel_or_an_ended_stream() {
    bounded("a_late_timeout_closes_nothing", async {
        // (a) the session id is registered AGAIN while a send waits on the old entry: the
        // timeout must not remove or flag the newer registration, nor stop its session
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (old, _old_rx, waiting) = stall_with_stop(&hub, server, "same", Some(9)).await;
        let (newer, mut newer_rx) = open_tunnel_with_stop(&hub, server, "same", 9).await;
        assert_eq!(hub.tunnel_count().await, 1, "the id holds one entry");
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        assert_eq!(hub.tunnel_count().await, 1, "the newer entry was removed");
        assert!(!newer.agent_stream_ended(), "the newer entry was flagged");
        assert_eq!(drain(&mut stream_rx), (vec![], false), "a stop was sent");
        hub.deliver_tunnel_data("same", b"to the newer".to_vec(), server)
            .await;
        assert_eq!(newer_rx.recv().await.as_deref(), Some(&b"to the newer"[..]));
        drop((old, newer));

        // (b) the stream ends while a send waits: the sweep closed the tunnel and set the flag;
        // the timeout that follows finds no entry, sends no stop and takes nothing else
        let other = Uuid::new_v4();
        let (other_generation, mut other_stream_rx) = open_stream(&hub, other).await;
        let (_foreign, mut foreign_rx) = open_tunnel_with_stop(&hub, other, "foreign", 9).await;
        let (gone, _gone_rx, waiting) = stall_with_stop(&hub, other, "gone", Some(9)).await;
        assert!(hub.deregister_if_current(other, other_generation).await);
        assert!(gone.agent_stream_ended());
        // the sweep took both tunnels of that server
        assert_eq!(hub.tunnel_count().await, 0);
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        assert_eq!(
            drain(&mut other_stream_rx),
            (vec![], true),
            "a stop for a stream that has ended"
        );
        assert!(is_closed(&mut foreign_rx));
        // the first stream was not touched by any of this
        assert_eq!(drain(&mut stream_rx), (vec![], false));
        // a timeout that finds its entry replaced or swept closes, and counts, nothing
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 0);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_stalled_tunnel_without_a_stop_command_is_closed_at_the_bound_and_sends_nothing() {
    bounded("a_stalled_tunnel_without_a_stop_command", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (guard, mut rx, waiting) = stall_with_stop(&hub, server, "t", None).await;
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        assert!(guard.agent_stream_ended());
        assert_eq!(hub.tunnel_count().await, 0);
        assert_eq!(drain(&mut stream_rx), (vec![], false));
        assert_eq!(rx.recv().await, Some(vec![0]));
        assert_eq!(rx.recv().await, None);
    })
    .await;
}

#[tokio::test]
async fn a_lowered_bound_closes_a_stalled_tunnel_in_real_time_and_a_gone_consumer_costs_nothing() {
    // (the bound of a hub can be lowered, TEST ONLY: the real-time tests of the ingress use it)
    let hub = AgentHub::new();
    hub.set_tunnel_send_timeout(Duration::from_millis(300));
    let server = Uuid::new_v4();
    let (_generation, _stream_rx) = open_stream(&hub, server).await;
    let (guard, mut rx, waiting) = stall_with_stop(&hub, server, "t", Some(9)).await;
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("a lowered bound of 300 ms did not close the tunnel")
        .expect("the delivery panicked");
    assert!(
        started.elapsed() < TUNNEL_SEND_TIMEOUT - Duration::from_secs(1),
        "the hub waited for the default bound, not the lowered one"
    );
    assert!(guard.agent_stream_ended());
    let ten = Duration::from_secs(10);
    assert_eq!(rx.recv().await, Some(vec![0]));
    assert_eq!(
        tokio::time::timeout(ten, rx.recv())
            .await
            .expect("the channel of the closed tunnel stayed open"),
        None
    );
    // a consumer that is GONE (its receiver dropped) takes no time and closes nothing here
    let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
    let gone = hub
        .register_tunnel_with_stop(server, "gone".to_string(), tx, Some(9))
        .await;
    drop(rx);
    tokio::time::timeout(
        Duration::from_secs(10),
        hub.deliver_tunnel_data("gone", vec![1], server),
    )
    .await
    .expect("a delivery to a gone consumer waits");
    assert!(!gone.agent_stream_ended());
}

// ---------------------------------------------------------------------------------------------
// VEZHA-241 QA: the order of the frames across a timed-out send, a replacement during the wait,
// two agents, the stop of every kind, the agent's own full channel, and what N stalled tunnels
// of one agent cost its stream task. Paused clock, the hub driven directly.
// ---------------------------------------------------------------------------------------------

/// A tunnel of `server` whose channel holds `capacity` frames.
async fn open_tunnel_of(
    hub: &AgentHub,
    server: Uuid,
    session: &str,
    capacity: usize,
    stop_cmd: Option<i32>,
) -> (TunnelGuard, TunnelRx) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(capacity);
    let guard = hub
        .register_tunnel_with_stop(server, session.to_string(), tx, stop_cmd)
        .await;
    (guard, rx)
}

#[tokio::test(start_paused = true)]
async fn a_closed_tunnel_takes_no_later_frame_even_when_its_consumer_makes_room() {
    bounded("a_closed_tunnel_takes_no_later_frame", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (stalled, mut rx) = open_tunnel_of(&hub, server, "t", 2, Some(9)).await;
        let (_ok, mut ok_rx) = open_tunnel_of(&hub, server, "ok", 32, Some(9)).await;
        hub.deliver_tunnel_data("t", vec![0], server).await;
        hub.deliver_tunnel_data("t", vec![1], server).await;
        let waiting = deliver_in_the_background(&hub, server, "t", vec![2]);
        settle().await;
        assert!(
            !waiting.is_finished(),
            "the send found room in a full channel"
        );
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        assert!(stalled.agent_stream_ended());
        // the consumer wakes up and makes room: the channel of the closed tunnel has a free slot
        assert_eq!(rx.recv().await, Some(vec![0]));
        // the later frames of both sessions, interleaved: the closed one takes none of them even
        // with room in its channel, the other one takes all, in order
        for n in 3..9u8 {
            hub.deliver_tunnel_data("t", vec![n], server).await;
            hub.deliver_tunnel_data("ok", vec![n], server).await;
        }
        assert_eq!(rx.recv().await, Some(vec![1]));
        assert_eq!(
            rx.recv().await,
            None,
            "a later frame reached a closed tunnel"
        );
        for n in 3..9u8 {
            assert_eq!(ok_rx.try_recv().ok(), Some(vec![n]));
        }
        assert!(is_open(&mut ok_rx));
        // the stop of the closed session went out once
        assert_eq!(
            drain(&mut stream_rx),
            (vec!["command 9 t".to_string()], false)
        );
        // the same session id registered again after the close (a new relay): it gets its own
        // frames only, and the guard of the closed tunnel dropping later takes nothing of it
        let (newer, mut newer_rx) = open_tunnel_of(&hub, server, "t", 2, Some(9)).await;
        hub.deliver_tunnel_data("t", b"new".to_vec(), server).await;
        drop(stalled);
        assert_eq!(hub.tunnel_count().await, 2);
        hub.deliver_tunnel_data("t", b"newer".to_vec(), server)
            .await;
        assert_eq!(newer_rx.recv().await.as_deref(), Some(&b"new"[..]));
        assert_eq!(newer_rx.recv().await.as_deref(), Some(&b"newer"[..]));
        assert!(!newer.agent_stream_ended());
        assert_eq!(drain(&mut stream_rx), (vec![], false));
    })
    .await;
}

/// A small deterministic generator for the schedules below (no dependency, same run every time).
fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Reads up to `n` frames that are there now into `seen` (each frame is a big-endian `u32`).
fn read_frames(rx: &mut TunnelRx, n: u64, seen: &mut Vec<u32>) {
    for _ in 0..n {
        if let Ok(frame) = rx.try_recv() {
            seen.push(u32::from_be_bytes(
                frame.try_into().expect("a 4-byte frame"),
            ));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn whatever_the_schedule_a_consumer_sees_an_unbroken_prefix_of_its_frames_and_no_duplicate() {
    // (the 40 schedules advance the paused clock by minutes in all, so the usual 60 s bound of
    // `bounded` is too short in VIRTUAL time; a huge one still turns a deadlock into a failure)
    let schedules = async {
        const FRAMES: u32 = 60;
        let (mut closed_runs, mut kept_runs) = (0, 0);
        for seed in 1..=40u64 {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let (_generation, _stream_rx) = open_stream(&hub, server).await;
            let capacity = 1 + (seed % 3) as usize;
            let (guard, mut rx) = open_tunnel_of(&hub, server, "t", capacity, Some(9)).await;
            // the stream task of the agent: one frame after the other, in order
            let stream_task = {
                let hub = hub.clone();
                tokio::spawn(async move {
                    for n in 0..FRAMES {
                        hub.deliver_tunnel_data("t", n.to_be_bytes().to_vec(), server)
                            .await;
                    }
                })
            };
            let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut seen: Vec<u32> = Vec::new();
            for _ in 0..300 {
                settle().await;
                if stream_task.is_finished() {
                    break;
                }
                match xorshift(&mut rng) % 4 {
                    0 => read_frames(&mut rx, xorshift(&mut rng) % 4, &mut seen),
                    1 => read_frames(&mut rx, 1, &mut seen),
                    2 => {
                        tokio::time::advance(Duration::from_millis(xorshift(&mut rng) % 2500)).await
                    }
                    _ => tokio::time::advance(Duration::from_millis(500)).await,
                }
            }
            // the schedule is over: the consumer now reads everything there is, the clock runs on
            while !stream_task.is_finished() {
                settle().await;
                read_frames(&mut rx, 8, &mut seen);
                tokio::time::advance(TUNNEL_SEND_TIMEOUT).await;
            }
            settle().await;
            read_frames(&mut rx, u64::from(FRAMES), &mut seen);
            // what the consumer saw is frames 0, 1, 2, ... k with no gap and no duplicate
            assert_eq!(
                seen,
                (0..seen.len() as u32).collect::<Vec<_>>(),
                "seed {seed}: the frames came out of order, twice, or with a gap"
            );
            if guard.agent_stream_ended() {
                closed_runs += 1;
                assert!(
                    (seen.len() as u32) < FRAMES,
                    "seed {seed}: a closed tunnel got every frame"
                );
                assert!(
                    is_closed(&mut rx),
                    "seed {seed}: the closed channel stayed open"
                );
            } else {
                kept_runs += 1;
                assert_eq!(seen.len() as u32, FRAMES, "seed {seed}: a frame was lost");
            }
        }
        // the schedules are not all of one kind
        assert!(
            closed_runs > 0 && kept_runs > 0,
            "{closed_runs} closed, {kept_runs} kept"
        );
    };
    if tokio::time::timeout(Duration::from_secs(1_000_000), schedules)
        .await
        .is_err()
    {
        panic!("whatever_the_schedule: the hub is deadlocked or starved");
    }
}

#[tokio::test(start_paused = true)]
async fn a_replacement_during_a_stalled_send_stops_the_session_once_and_the_late_timeout_adds_nothing()
 {
    bounded("a_replacement_during_a_stalled_send", async {
        // (a) the newer stream registers while a send waits: the registration closes the tunnel
        // and stops the session on the old stream, before the notice; the timeout that follows
        // finds no entry and sends nothing
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (old_registration, mut old_rx) = open_registered(&hub, server).await;
        let (guard, _rx, waiting) = stall_with_stop(&hub, server, "s", Some(9)).await;
        let (new_registration, mut new_rx) = open_registered(&hub, server).await;
        assert!(new_registration.generation > old_registration.generation);
        assert!(guard.agent_stream_ended());
        assert_eq!(hub.tunnel_count().await, 0);
        assert_eq!(
            drain(&mut old_rx),
            (vec!["command 9 s".to_string(), evicted_line()], true)
        );
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        assert_eq!(drain(&mut old_rx), (vec![], true), "a second stop");
        assert_eq!(
            drain(&mut new_rx),
            (vec![], false),
            "the newer stream was told"
        );
        drop(guard);

        // (b) the timeout comes first, the replacement after it: the session was stopped by the
        // timeout, the registration finds no tunnel of it and adds no second stop, only the notice
        let other = Uuid::new_v4();
        let (_registration, mut old_rx) = open_registered(&hub, other).await;
        let (guard, _rx, waiting) = stall_with_stop(&hub, other, "s2", Some(9)).await;
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished());
        assert!(guard.agent_stream_ended());
        assert_eq!(
            drain(&mut old_rx),
            (vec!["command 9 s2".to_string()], false)
        );
        let (_newer, mut new_rx) = open_registered(&hub, other).await;
        assert_eq!(
            drain(&mut old_rx),
            (vec![evicted_line()], true),
            "the replacement stopped the session a second time"
        );
        assert_eq!(drain(&mut new_rx), (vec![], false));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn two_agents_close_their_stalled_tunnels_each_at_its_own_bound_and_stop_on_its_own_stream() {
    bounded("two_agents_close_their_stalled_tunnels", async {
        let hub = AgentHub::new();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let (_ga, mut a_rx) = open_stream(&hub, a).await;
        let (_gb, mut b_rx) = open_stream(&hub, b).await;
        // A's consumer stalls at t = 0, B's at t = 3 s
        let (a_guard, _a_tunnel, a_wait) = stall_with_stop(&hub, a, "sa", Some(9)).await;
        tokio::time::advance(Duration::from_secs(3)).await;
        let (b_guard, _b_tunnel, b_wait) = stall_with_stop(&hub, b, "sb", Some(4)).await;
        // t = 5.5 s: A's bound has passed, B's has not
        tokio::time::advance(Duration::from_millis(2500)).await;
        settle().await;
        assert!(a_wait.is_finished() && a_guard.agent_stream_ended());
        assert!(!b_wait.is_finished() && !b_guard.agent_stream_ended());
        assert_eq!(drain(&mut a_rx), (vec!["command 9 sa".to_string()], false));
        assert_eq!(drain(&mut b_rx), (vec![], false));
        // t = 8.5 s: B's has too; each stop went to its own agent's stream only
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;
        assert!(b_wait.is_finished() && b_guard.agent_stream_ended());
        assert_eq!(drain(&mut b_rx), (vec!["command 4 sb".to_string()], false));
        assert_eq!(drain(&mut a_rx), (vec![], false));
        assert_eq!(hub.tunnel_count().await, 0);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_frame_of_another_agent_for_a_stalled_session_neither_waits_nor_closes_it() {
    bounded("a_frame_of_another_agent", async {
        let hub = AgentHub::new();
        let (server, intruder) = (Uuid::new_v4(), Uuid::new_v4());
        let (_g, mut stream_rx) = open_stream(&hub, server).await;
        let (_gi, mut intruder_rx) = open_stream(&hub, intruder).await;
        let (guard, _rx, _waiting) = stall_with_stop(&hub, server, "s", Some(9)).await;
        // the intruder's frame for the full tunnel is refused at the door: no wait, no close
        tokio::time::timeout(
            Duration::from_millis(10),
            hub.deliver_tunnel_data("s", b"injected".to_vec(), intruder),
        )
        .await
        .expect("a frame of another agent waited for room in the tunnel");
        assert!(!guard.agent_stream_ended());
        assert_eq!(hub.tunnel_count().await, 1);
        assert_eq!(drain(&mut stream_rx), (vec![], false));
        assert_eq!(drain(&mut intruder_rx), (vec![], false));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_stalled_tunnel_is_stopped_with_the_stop_command_of_its_own_kind() {
    bounded("a_stalled_tunnel_is_stopped_with_the_stop_command", async {
        // the three kinds of the hub: terminal (stop 9), VNC (stop 4), docker exec (stop 17), all
        // stalled at once on one agent
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (_g1, _r1, w1) = stall_with_stop(&hub, server, "term", Some(9)).await;
        let (_g2, _r2, w2) = stall_with_stop(&hub, server, "desk", Some(4)).await;
        let (_g3, _r3, w3) = stall_with_stop(&hub, server, "exec", Some(17)).await;
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(w1.is_finished() && w2.is_finished() && w3.is_finished());
        let (mut stops, closed) = drain(&mut stream_rx);
        stops.sort();
        assert!(!closed);
        assert_eq!(
            stops,
            vec![
                "command 17 exec".to_string(),
                "command 4 desk".to_string(),
                "command 9 term".to_string()
            ]
        );
        assert_eq!(hub.tunnel_count().await, 0);
    })
    .await;
}

/// A message that is not a stop (a command 10 with no session), to fill an agent's channel.
fn filler() -> Result<grpc::ServerToAgent, tonic::Status> {
    Ok(grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: "filler".to_string(),
            command_type: 10,
            params: HashMap::new(),
        })),
    })
}

/// A stream of `server` whose channel (ONE slot) is full: its agent has stopped reading.
async fn open_stream_with_a_full_channel(hub: &AgentHub, server: Uuid) -> (StreamGeneration, Rx) {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(filler()).expect("room for the filler");
    let generation = hub.register(server, tx).await.generation;
    (generation, rx)
}

#[tokio::test(start_paused = true)]
async fn an_agents_full_channel_does_not_hold_its_stream_task_and_the_stop_follows_when_it_reads() {
    bounded("an_agents_full_channel_does_not_hold", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (generation, mut stream_rx) = open_stream_with_a_full_channel(&hub, server).await;
        let (guard, _rx, _waiting) = stall_with_stop(&hub, server, "s", Some(9)).await;
        // the stream task: the stalled frame, then the telemetry sample behind it
        let stream_task = {
            let hub = hub.clone();
            tokio::spawn(async move {
                hub.deliver_tunnel_data("s", vec![9], server).await;
                hub.store_telemetry(server, generation, sample(server, 31))
                    .await
            })
        };
        settle().await;
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        // the tunnel is closed and the stream task went on although the agent's channel is full:
        // the stop did not make it wait
        assert!(guard.agent_stream_ended());
        assert!(
            stream_task.is_finished(),
            "the full channel of the agent held the stream task"
        );
        assert!(stream_task.await.expect("the stream task panicked"));
        // the agent reads: first what was queued before, then the stop (handed to a bounded task)
        match stream_rx.recv().await {
            Some(Ok(message)) => assert!(matches!(
                message.payload,
                Some(grpc::server_to_agent::Payload::Command(ref c)) if c.command_id == "filler"
            )),
            other => panic!("expected the filler first, got {other:?}"),
        }
        settle().await;
        assert_eq!(
            drain(&mut stream_rx),
            (vec!["command 9 s".to_string()], false)
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_stop_that_finds_the_agents_channel_full_for_the_whole_bound_is_dropped_not_retried() {
    bounded("a_stop_that_finds_the_agents_channel_full", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut stream_rx) = open_stream_with_a_full_channel(&hub, server).await;
        let (guard, _rx, waiting) = stall_with_stop(&hub, server, "s", Some(9)).await;
        tokio::time::advance(TUNNEL_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(waiting.is_finished() && guard.agent_stream_ended());
        // the agent does not read for the whole of the stop's own bound: the stop is dropped
        tokio::time::advance(EVICTION_SEND_TIMEOUT + Duration::from_secs(1)).await;
        settle().await;
        assert!(stream_rx.recv().await.is_some(), "the filler");
        settle().await;
        assert_eq!(
            drain(&mut stream_rx),
            (vec![], false),
            "a stop that had timed out was delivered later"
        );
        // and the tunnel stays closed: nothing retries, nothing reopens it
        assert_eq!(hub.tunnel_count().await, 0);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn n_stalled_tunnels_of_one_agent_are_closed_together_at_one_bound_and_a_closed_one_costs_nothing()
 {
    bounded("n_stalled_tunnels_of_one_agent", async {
        // VEZHA-241 QA D2, fixed in the TL review: the bound is per frame and a closed tunnel's
        // later frames are dropped at the door, so the tunnels that were stalled at once used to
        // cost the agent's stream task their own whole bound each, one after the other (N
        // tunnels, N bounds: 3 stalled browsers held the agent's telemetry for 15 s). The frame
        // that waited now closes, with its own tunnel, every other tunnel of the same stream
        // that held frames when the wait began and had none taken by its end: one bound for all.
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (generation, mut stream_rx) = open_stream(&hub, server).await;
        let names = ["a", "b", "c"];
        let mut tunnels = Vec::new();
        for name in names {
            let (guard, rx) = open_tunnel_of(&hub, server, name, 1, Some(9)).await;
            hub.deliver_tunnel_data(name, vec![0], server).await; // the channel is full
            tunnels.push((guard, rx));
        }
        let stream_task = {
            let hub = hub.clone();
            tokio::spawn(async move {
                for name in names {
                    hub.deliver_tunnel_data(name, vec![1], server).await;
                }
                hub.store_telemetry(server, generation, sample(server, 51))
                    .await
            })
        };
        settle().await;
        let started = tokio::time::Instant::now();
        tokio::time::advance(TUNNEL_SEND_TIMEOUT - Duration::from_millis(1)).await;
        settle().await;
        assert_eq!(
            tunnels
                .iter()
                .filter(|(g, _)| g.agent_stream_ended())
                .count(),
            0,
            "nothing is closed inside the bound"
        );
        assert!(!stream_task.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        settle().await;
        // all three are closed at the first bound, and the stream task is free at once
        assert_eq!(
            tunnels.iter().filter(|(g, _)| g.closed_for_stall()).count(),
            3
        );
        assert!(
            stream_task.is_finished(),
            "the stream task waited for more than one bound"
        );
        assert!(stream_task.await.expect("the stream task panicked"));
        assert_eq!(
            started.elapsed(),
            TUNNEL_SEND_TIMEOUT,
            "one bound for all three"
        );
        assert_eq!(hub.tunnel_relay_stats().stalled_closed, 3);
        let (mut stops, _) = drain(&mut stream_rx);
        stops.sort();
        assert_eq!(
            stops,
            vec!["command 9 a", "command 9 b", "command 9 c"],
            "one stop per session, once"
        );
        // a closed tunnel costs nothing more: a thousand later frames of each take no time at all
        let before = tokio::time::Instant::now();
        for _ in 0..1000 {
            for name in names {
                hub.deliver_tunnel_data(name, vec![2], server).await;
            }
        }
        assert_eq!(before.elapsed(), Duration::ZERO);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn only_the_tunnels_that_held_frames_and_had_none_taken_in_the_wait_are_closed_with_the_stalled_one()
 {
    bounded("only_the_tunnels_that_held_frames", async {
        let hub = AgentHub::new();
        let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
        let (_generation, mut stream_rx) = open_stream(&hub, server).await;
        let (_other_generation, mut other_stream_rx) = open_stream(&hub, other).await;
        // companions of the stalled tunnel `a`, all on the same stream: `b` holds frames and its
        // consumer never reads; `c` holds frames and its consumer takes one DURING the wait;
        // `idle` holds nothing; `foreign` is another agent's tunnel with frames nobody reads
        let (b, mut b_rx) = open_tunnel_of(&hub, server, "b", 4, Some(9)).await;
        let (c, mut c_rx) = open_tunnel_of(&hub, server, "c", 4, Some(9)).await;
        let (idle, mut idle_rx) = open_tunnel_of(&hub, server, "idle", 4, Some(9)).await;
        let (foreign, mut foreign_rx) = open_tunnel_of(&hub, other, "foreign", 4, Some(9)).await;
        for name in ["b", "c"] {
            for n in 0..3 {
                hub.deliver_tunnel_data(name, vec![n], server).await;
            }
        }
        for n in 0..3 {
            hub.deliver_tunnel_data("foreign", vec![n], other).await;
        }
        let (a, mut a_rx, waiting) = stall_with_stop(&hub, server, "a", Some(9)).await;
        // inside the wait: `c`'s consumer takes ONE frame (and nothing refills it: the only sender
        // into it is the stream task that is waiting)
        tokio::time::advance(TUNNEL_SEND_TIMEOUT / 2).await;
        settle().await;
        assert_eq!(c_rx.try_recv().ok(), Some(vec![0]));
        tokio::time::advance(TUNNEL_SEND_TIMEOUT / 2).await;
        settle().await;
        assert!(
            waiting.is_finished(),
            "the stream task still waits after the bound"
        );

        assert!(
            a.closed_for_stall() && b.closed_for_stall(),
            "a and b stalled for the whole bound"
        );
        assert!(
            !c.closed_for_stall() && !c.agent_stream_ended(),
            "a consumer that took a frame inside the wait was closed"
        );
        assert!(
            !idle.closed_for_stall(),
            "a tunnel with nothing queued is not stalled, it is idle"
        );
        assert!(
            !foreign.closed_for_stall(),
            "the tunnel of another agent was closed with this agent's stalled one"
        );
        assert_eq!(hub.tunnel_count().await, 3, "c, idle and foreign are left");
        // what was queued is still there for the relay of a closed tunnel to hand over
        assert_eq!(a_rx.try_recv().ok(), Some(vec![0]));
        assert_eq!(b_rx.try_recv().ok(), Some(vec![0]));
        assert!(is_open(&mut idle_rx));
        assert!(foreign_rx.try_recv().is_ok());
        assert!(c_rx.try_recv().is_ok());
        let (mut stops, _) = drain(&mut stream_rx);
        stops.sort();
        assert_eq!(stops, vec!["command 9 a", "command 9 b"]);
        assert_eq!(drain(&mut other_stream_rx).0, Vec::<String>::new());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_relay_stuck_in_a_send_is_woken_when_the_hub_closes_its_tunnel_for_a_stall_and_only_then()
{
    bounded("a_relay_stuck_in_a_send_is_woken", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (generation, _stream_rx) = open_stream(&hub, server).await;
        // `late` holds a frame nobody reads and no relay waits on it: the hub closes it with the stalled one
        let (late, _late_rx) = open_tunnel_of(&hub, server, "late", 4, Some(9)).await;
        hub.deliver_tunnel_data("late", vec![5], server).await;
        let (stalled, _stalled_rx, waiting) =
            stall_with_stop(&hub, server, "stalled", Some(9)).await;
        let stalled = Arc::new(stalled);
        let relay = {
            let stalled = stalled.clone();
            tokio::spawn(async move { stalled.stalled().await })
        };
        settle().await;
        assert!(
            !relay.is_finished(),
            "woken before the hub closed the tunnel"
        );
        assert!(!stalled.closed_for_stall());
        tokio::time::advance(TUNNEL_SEND_TIMEOUT).await;
        settle().await;
        assert!(waiting.is_finished());
        assert!(stalled.closed_for_stall());
        relay.await.expect("the woken relay panicked");
        // the wake is kept for a relay that is not waiting yet (it was busy elsewhere): the next
        // send it starts ends at once
        assert!(late.closed_for_stall());
        tokio::time::timeout(Duration::from_millis(1), late.stalled())
            .await
            .expect("a close that came first was not kept");

        // the end of the stream closes a tunnel too, but that is not a stall: the relay is not
        // woken (it hands over what was queued, VEZHA-199), and the guard says so
        let (ended, mut ended_rx) = open_tunnel_of(&hub, server, "ended", 4, Some(9)).await;
        hub.deliver_tunnel_data("ended", vec![7], server).await;
        assert!(hub.deregister_if_current(server, generation).await);
        assert!(ended.agent_stream_ended());
        assert!(!ended.closed_for_stall(), "a stream end is not a stall");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), ended.stalled())
                .await
                .is_err(),
            "the end of a stream woke a relay that must hand over its queue"
        );
        assert_eq!(ended_rx.recv().await, Some(vec![7]));
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// VEZHA-199 QA: adversarial cases of the tunnel bookkeeping.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_guard_dropped_after_its_session_id_was_registered_again_leaves_the_newer_entry() {
    // The ids are fresh v4 UUIDs in production, so this cannot happen there; the guard still
    // must not take another registration's entry with it.
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (generation, _stream) = open_stream(&hub, server).await;
    let (older, _older_rx) = open_tunnel(&hub, server, "same-id").await;
    let (newer, mut newer_rx) = open_tunnel(&hub, server, "same-id").await;
    assert_eq!(hub.tunnel_count().await, 1, "the id holds one entry");
    drop(older);
    assert_eq!(
        hub.tunnel_count().await,
        1,
        "the older guard removed the newer entry"
    );
    hub.deliver_tunnel_data("same-id", b"to the newer".to_vec(), server)
        .await;
    assert_eq!(newer_rx.recv().await.as_deref(), Some(&b"to the newer"[..]));
    drop(newer);
    assert_eq!(hub.tunnel_count().await, 0);
    assert!(hub.deregister_if_current(server, generation).await);
}

#[tokio::test]
async fn a_panic_while_a_tunnel_is_held_still_removes_it() {
    // the relay loop of a browser tunnel panics: the guard's drop runs in the unwind
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (generation, _stream) = open_stream(&hub, server).await;
    let task = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let (_guard, _rx) = open_tunnel(&hub, server, "doomed").await;
            panic!("the relay loop panicked");
        })
    };
    assert!(task.await.is_err(), "the task did not panic");
    // the removal runs in the unwind (or, when the lock was busy, in a task spawned from it)
    let mut count = hub.tunnel_count().await;
    for _ in 0..50 {
        if count == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        count = hub.tunnel_count().await;
    }
    assert_eq!(count, 0, "the panicked tunnel leaked");
    // and the end of the stream has nothing left to sweep
    assert!(hub.deregister_if_current(server, generation).await);
}

/// 50 servers reconnect and open tunnels at once: every end of a stream closes the tunnels of that
/// server's older generation only; no other server's tunnel, and no newer tunnel of the same
/// server, is ever touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_servers_reconnecting_at_once_never_close_each_others_tunnels() {
    bounded("fifty_servers", fifty_servers_body()).await;
}

async fn fifty_servers_body() {
    const SERVERS: usize = 50;
    const RECONNECTS: usize = 12;
    let hub = AgentHub::new();
    let mut tasks = Vec::new();
    for _ in 0..SERVERS {
        let hub = hub.clone();
        tasks.push(tokio::spawn(async move {
            let server = Uuid::new_v4();
            let mut streams = Vec::new(); // (generation, rx kept open)
            let mut older: Vec<(TunnelGuard, TunnelRx)> = Vec::new();
            for round in 0..RECONNECTS {
                let (generation, rx) = open_stream(&hub, server).await;
                streams.push((generation, rx));
                // two tunnels of this round's stream; the previous round's stream ends now
                let mut mine = Vec::new();
                for n in 0..2 {
                    mine.push(open_tunnel(&hub, server, &format!("{server}-{round}-{n}")).await);
                    tokio::task::yield_now().await;
                }
                if round > 0 {
                    hub.deregister_if_current(server, streams[round - 1].0).await;
                    // this round's tunnels must be untouched by that end
                    for (guard, rx) in mine.iter_mut() {
                        assert!(
                            !guard.agent_stream_ended() && is_open(rx),
                            "round {round}: the end of the older stream closed a tunnel of the newer one"
                        );
                    }
                }
                older.extend(mine);
            }
            (server, streams, older)
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.push(task.await.expect("a server task panicked"));
    }
    // every server's LAST stream is still current: its two tunnels are open, all earlier ones closed
    assert_eq!(hub.tunnel_count().await, SERVERS * 2);
    assert_eq!(hub.connected_count().await, SERVERS);
    for (server, streams, tunnels) in all.iter_mut() {
        let total = tunnels.len();
        for (index, (guard, rx)) in tunnels.iter_mut().enumerate() {
            let last = index >= total - 2;
            assert_eq!(
                guard.agent_stream_ended(),
                !last,
                "server {server} tunnel {index}"
            );
            if last {
                assert!(is_open(rx), "server {server}: a live tunnel is closed");
            } else {
                while rx.try_recv().is_ok() {}
                assert!(is_closed(rx), "server {server}: an old tunnel is open");
            }
        }
        // the last stream ends: its tunnels close, and only those
        let last_generation = streams.last().expect("streams").0;
        assert!(hub.deregister_if_current(*server, last_generation).await);
    }
    assert_eq!(hub.tunnel_count().await, 0);
    assert_eq!(hub.connected_count().await, 0);
}

// ---------------------------------------------------------------------------------------------
// VEZHA-199 TL review: a registration closes the tunnels of the stream it replaces.
//
// A replaced stream is superseded by definition: the agent opened a newer one, so it stopped the
// sessions of the old one (the real agent stops all its sessions when its stream ends, and it
// opens the next stream only after that), commands and keystrokes route to the newer stream, and
// the older stream's sender is already dropped. Waiting for the old stream's own cleanup to close
// its tunnels left them open and dead for as long as the hub took to notice a half-open peer
// (the h2 keep-alive: about 35 s; measured 34.2 s with the real agent and SIGSTOP).
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn registering_a_newer_stream_closes_the_tunnels_of_the_stream_it_replaces_at_once() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let other = Uuid::new_v4();
    let (old, _old_rx) = open_stream(&hub, server).await;
    let (_other_stream, _other_rx) = open_stream(&hub, other).await;
    let (terminal, mut terminal_rx) = open_tunnel(&hub, server, "terminal").await;
    let (vnc, mut vnc_rx) = open_tunnel(&hub, server, "vnc").await;
    let (exec, mut exec_rx) = open_tunnel(&hub, server, "exec").await;
    let (bystander, mut bystander_rx) = open_tunnel(&hub, other, "other-server").await;
    hub.deliver_tunnel_data("terminal", b"last words".to_vec(), server)
        .await;
    assert_eq!(hub.tunnel_count().await, 4);

    // the agent's newer stream registers while the old stream is still open (half-open): its
    // cleanup has NOT run
    let (new, _new_rx) = open_stream(&hub, server).await;

    for (name, guard, rx) in [
        ("terminal", &terminal, &mut terminal_rx),
        ("vnc", &vnc, &mut vnc_rx),
        ("exec", &exec, &mut exec_rx),
    ] {
        // (the bytes queued before the replacement are still read, then the channel reads closed)
        while rx.try_recv().is_ok() {}
        assert!(
            is_closed(rx),
            "the {name} tunnel of the replaced stream is still open"
        );
        assert!(guard.agent_stream_ended(), "{name}: flag");
    }
    // another server's tunnel is untouched
    assert!(is_open(&mut bystander_rx) && !bystander.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 1);
    // frames the half-open old stream still sends for a closed session go nowhere
    hub.deliver_tunnel_data("terminal", b"zombie".to_vec(), server)
        .await;
    assert!(is_closed(&mut terminal_rx));

    // a tunnel opened on the NEW stream stays open, also when the old stream finally ends
    let (fresh, mut fresh_rx) = open_tunnel(&hub, server, "fresh").await;
    assert_eq!(fresh.generation(), Some(new));
    assert!(
        !hub.deregister_if_current(server, old).await,
        "the old stream does not own the registration"
    );
    assert!(is_open(&mut fresh_rx) && !fresh.agent_stream_ended());
    hub.deliver_tunnel_data("fresh", b"alive".to_vec(), server)
        .await;
    assert_eq!(fresh_rx.recv().await.as_deref(), Some(&b"alive"[..]));
    assert!(hub.is_online(server).await);
    assert_eq!(hub.tunnel_count().await, 2);
}

#[tokio::test]
async fn the_first_registration_of_a_server_and_a_registration_after_its_stream_ended_close_nothing()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let other = Uuid::new_v4();
    let (_other_stream, _other_rx) = open_stream(&hub, other).await;
    let (_keep, mut other_tunnel) = open_tunnel(&hub, other, "other").await;
    let (first, _first_rx) = open_stream(&hub, server).await;
    assert!(
        is_open(&mut other_tunnel),
        "the registration of a server closed another server's tunnel"
    );
    let (_t, mut tunnel) = open_tunnel(&hub, server, "t").await;
    // the stream ends (the sweep of its end closes the tunnel), a new one registers
    assert!(hub.deregister_if_current(server, first).await);
    assert!(is_closed(&mut tunnel));
    let (_second, _second_rx) = open_stream(&hub, server).await;
    let (_u, mut after) = open_tunnel(&hub, server, "u").await;
    assert!(is_open(&mut after) && is_open(&mut other_tunnel));
    assert_eq!(hub.tunnel_count().await, 2);
}

/// The registration inserts itself into `connections` and only then sweeps (the lock order
/// forbids sweeping inside `connections`), so a tunnel can be recorded in between with the NEW
/// generation: the sweep of that very registration must leave it alone (it closes the tunnels of
/// OLDER generations only). The test runs the steps of that race one at a time: a tunnel opener
/// waits for the write lock of the registry, a registration then inserts itself and queues its
/// sweep behind the opener; when the lock is released the opener runs first, reads the new
/// generation, and the sweep follows.
#[tokio::test]
async fn the_sweep_of_a_registration_leaves_a_tunnel_recorded_with_that_registration() {
    // the steps wait on each other (a held registry): a lock-order inversion hangs them, so
    // the body is bounded and fails instead
    bounded(
        "the_sweep_of_a_registration_leaves_a_tunnel_recorded_with_that_registration",
        sweep_leaves_a_recorded_tunnel_body(),
    )
    .await;
}

async fn sweep_leaves_a_recorded_tunnel_body() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (first, _first_rx) = open_stream(&hub, server).await;
    let held = hub.hold_tunnel_registry().await;

    let opener = {
        let hub = hub.clone();
        tokio::spawn(async move { open_tunnel(&hub, server, "raced").await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !opener.is_finished(),
        "the opener got the registry while it was held"
    );
    let registering = {
        let hub = hub.clone();
        tokio::spawn(async move { open_stream(&hub, server).await })
    };
    // the new registration is in `connections`, its sweep waits for the registry
    let mut waited = 0;
    while hub.current_generation(server).await != Some(first + 1) {
        waited += 1;
        assert!(waited < 2000, "the registration never inserted itself");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !registering.is_finished(),
        "the registration finished its sweep while the registry was held"
    );

    drop(held);
    let (guard, mut rx) = opener.await.expect("opener");
    let (second, _second_rx) = registering.await.expect("registering");
    assert_eq!(second, first + 1);
    assert_eq!(
        guard.generation(),
        Some(second),
        "the tunnel was recorded with the new registration"
    );
    assert!(
        is_open(&mut rx) && !guard.agent_stream_ended(),
        "the sweep of the registration closed a tunnel recorded with it"
    );
    assert_eq!(hub.tunnel_count().await, 1);
}

/// The registration itself waits for nothing but the registry's write lock, which nobody holds
/// across a wait (VEZHA-199 QA): a consumer that stopped reading must not hold a registration.
#[tokio::test]
async fn a_registration_does_not_wait_for_a_stalled_tunnel_consumer() {
    let hub = AgentHub::new();
    let (stalled_server, server) = (Uuid::new_v4(), Uuid::new_v4());
    let (_a, _a_rx) = open_stream(&hub, stalled_server).await;
    let (_guard, _rx, waiting) = stall_a_consumer(&hub, stalled_server, "stalled").await;
    let registered = tokio::time::timeout(Duration::from_secs(5), open_stream(&hub, server)).await;
    assert!(
        registered.is_ok(),
        "a registration waits for the stalled consumer of another server"
    );
    assert!(!waiting.is_finished());
}

/// Stress 6 (VEZHA-199 TL): tunnels opened while newer streams of the same server register, and
/// no stream ever ends (every older stream is half-open: its own cleanup never runs). At the end
/// exactly the tunnels recorded with the NEWEST generation are open; every tunnel recorded with
/// an older one was closed by the registration that replaced it, none is left in the registry, and
/// none of the newest generation was closed by that registration's own sweep. The locks of the
/// registration (connections, then the registry) and of the tunnel opener (the registry, then
/// connections) are taken from different tasks at once: an inversion deadlocks and fails through
/// [`bounded`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnels_opened_while_newer_streams_register_close_exactly_when_replaced() {
    bounded(
        "tunnels_opened_while_newer_streams_register_close_exactly_when_replaced",
        replaced_tunnels_body(),
    )
    .await;
}

async fn replaced_tunnels_body() {
    const ROUNDS: usize = 200;
    for round in 0..ROUNDS {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_first, first_rx) = open_stream(&hub, server).await;
        let mut keep = vec![first_rx];
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut openers = Vec::new();
        for opener in 0..4 {
            let (hub, stop) = (hub.clone(), stop.clone());
            openers.push(tokio::spawn(async move {
                let mut held: Vec<(TunnelGuard, TunnelRx)> = Vec::new();
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) || n == 0 {
                    held.push(open_tunnel(&hub, server, &format!("{round}-{opener}-{n}")).await);
                    n += 1;
                    tokio::task::yield_now().await;
                }
                held
            }));
        }
        let mut newest = 0;
        for _ in 0..3 {
            tokio::task::yield_now().await;
            let (generation, rx) = open_stream(&hub, server).await;
            keep.push(rx);
            newest = generation;
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut all = Vec::new();
        for opener in openers {
            all.extend(opener.await.expect("an opener panicked"));
        }
        let mut open = 0;
        for (index, (guard, rx)) in all.iter_mut().enumerate() {
            let generation = guard.generation().expect("a stream was registered");
            assert!(generation <= newest, "round {round}: tunnel {index}");
            if generation == newest {
                open += 1;
                assert!(
                    is_open(rx) && !guard.agent_stream_ended(),
                    "round {round}: tunnel {index} of the newest stream was closed"
                );
            } else {
                while rx.try_recv().is_ok() {}
                assert!(
                    is_closed(rx) && guard.agent_stream_ended(),
                    "round {round}: tunnel {index} of the replaced generation {generation} \
                     (newest {newest}) is still open"
                );
            }
        }
        assert_eq!(
            hub.tunnel_count().await,
            open,
            "round {round}: a tunnel of a replaced stream is left in the registry"
        );
        // the newest stream ends: nothing is left
        assert!(hub.deregister_if_current(server, newest).await);
        assert_eq!(hub.tunnel_count().await, 0, "round {round}");
        drop(keep);
    }
}

// ---------------------------------------------------------------------------------------------
// VEZHA-199 TL review: the start command of a tunnel goes to the stream the tunnel was recorded on.
//
// `register_tunnel_guarded` records the tunnel with generation G, the start command used to go to
// whichever stream was registered when it was sent. If a newer stream registered in between, the
// command started a shell on the NEW stream (the real agent runs it) for a tunnel that is then
// closed: an orphaned shell until that stream ends. `fire_command_on_tunnel` sends to the
// registered generation or to nobody.
// ---------------------------------------------------------------------------------------------

/// The (command type, session id) of the first command waiting in the channel of a stream.
fn first_command(rx: &mut Rx) -> Option<(i32, String)> {
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
            let session = command
                .params
                .get("session_id")
                .cloned()
                .unwrap_or_default();
            return Some((command.command_type, session));
        }
    }
    None
}

fn session_params(session: &str) -> HashMap<String, String> {
    HashMap::from([("session_id".to_string(), session.to_string())])
}

#[tokio::test]
async fn a_command_for_a_tunnel_goes_to_the_stream_the_tunnel_was_recorded_on() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (generation, mut rx) = open_stream(&hub, server).await;
    let (guard, _tunnel_rx) = open_tunnel(&hub, server, "term").await;
    assert_eq!(guard.generation(), Some(generation));
    hub.fire_command_on_tunnel(&guard, 8, session_params("term"))
        .await
        .expect("the stream the tunnel runs on is registered");
    assert_eq!(first_command(&mut rx), Some((8, "term".to_string())));
}

#[tokio::test]
async fn a_command_for_a_tunnel_of_a_replaced_or_ended_stream_reaches_nobody() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open_stream(&hub, server).await;
    let (guard, _tunnel_rx) = open_tunnel(&hub, server, "term").await;
    // replaced: the command must not start a shell on the newer stream
    let (new, mut new_rx) = open_stream(&hub, server).await;
    assert!(
        hub.fire_command_on_tunnel(&guard, 8, session_params("term"))
            .await
            .is_err()
    );
    assert_eq!(
        commands_in(&mut new_rx),
        0,
        "a shell started on the NEW stream"
    );
    assert_eq!(commands_in(&mut old_rx), 0);
    // ended: the same
    assert!(hub.deregister_if_current(server, new).await);
    assert!(
        hub.fire_command_on_tunnel(&guard, 8, session_params("term"))
            .await
            .is_err()
    );
    // and a stale cleanup of the first stream changes none of it
    assert!(!hub.deregister_if_current(server, old).await);
    assert_eq!(commands_in(&mut new_rx), 0);
}

#[tokio::test]
async fn a_command_for_a_tunnel_that_was_never_recorded_reaches_nobody() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (guard, _rx) = open_tunnel(&hub, server, "nobody").await; // no stream: not recorded
    assert_eq!(guard.generation(), None);
    // a stream registers afterwards: it must not receive the command of a tunnel it never owned
    let (_generation, mut stream_rx) = open_stream(&hub, server).await;
    assert!(
        hub.fire_command_on_tunnel(&guard, 8, session_params("nobody"))
            .await
            .is_err()
    );
    assert_eq!(commands_in(&mut stream_rx), 0);
}

/// The window of the race, held open: a newer stream has registered (it is the one commands
/// route to) but the sweep of that registration, which sets the flag of the old tunnel, has not
/// run yet (the registry is held). A start command sent for the old tunnel now must still not
/// reach the newer stream: it cannot rely on the flag, only on the generation.
#[tokio::test]
async fn a_command_for_a_tunnel_does_not_reach_a_newer_stream_before_the_sweep_has_run() {
    // bounded for the same reason as the registration test above
    bounded(
        "a_command_for_a_tunnel_does_not_reach_a_newer_stream_before_the_sweep_has_run",
        command_before_the_sweep_body(),
    )
    .await;
}

async fn command_before_the_sweep_body() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (first, _first_rx) = open_stream(&hub, server).await;
    let (guard, mut tunnel_rx) = open_tunnel(&hub, server, "term").await;
    let held = hub.hold_tunnel_registry().await;
    let registering = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let (tx, rx) = mpsc::channel(16);
            let generation = hub.register(server, tx).await.generation;
            (generation, rx)
        })
    };
    let mut waited = 0;
    while hub.current_generation(server).await != Some(first + 1) {
        waited += 1;
        assert!(waited < 2000, "the registration never inserted itself");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !registering.is_finished() && !guard.agent_stream_ended(),
        "the sweep ran although the registry is held"
    );

    let result = hub
        .fire_command_on_tunnel(&guard, 8, session_params("term"))
        .await;

    drop(held);
    let (second, mut second_rx) = registering.await.expect("registering");
    assert_eq!(second, first + 1);
    assert!(
        result.is_err(),
        "the command was accepted for a replaced stream"
    );
    assert_eq!(
        commands_in(&mut second_rx),
        0,
        "a shell was started on the newer stream for a tunnel that is closed"
    );
    assert!(guard.agent_stream_ended() && is_closed(&mut tunnel_rx));
}

/// A relay loop that reads its channel closed must already find the flag set (it then sends no
/// stop command to the newer stream of the server): the sweep stores the flag BEFORE the sender
/// goes. The window between the two orders is a few nanoseconds, so this runs the race many times
/// with a receiver on its own OS thread that spins on `try_recv` and reads the flag the instant the
/// channel reads closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_that_reads_its_channel_closed_always_finds_the_flag_set() {
    bounded_for(
        "a_receiver_that_reads_its_channel_closed_always_finds_the_flag_set",
        stress_timeout_for_few_cpus(),
        flag_before_close_body(),
    )
    .await;
}

async fn flag_before_close_body() {
    // Every round spawns an OS thread that spins until the sweep: on a machine that is heavily
    // oversubscribed (more busy threads than cores) one round can take a whole scheduler quantum
    // (VEZHA-175 QA: 8 of 10 runs failed under 144 busy loops, on the base as well; VEZHA-253:
    // a 4-CPU quota plus 48 busy loops, with the rest of the suite running). The rounds stop at a
    // wall-clock budget, after at least `MIN_ROUNDS`; the bound of the test grows as the CPUs fall
    // below 8 ([`stress_timeout_for_few_cpus`]); slowness only costs detection power, never a
    // failure.
    //
    // How many rounds are enough: a hub that stores the flag AFTER the sender went (the old order,
    // planted in `close_tunnels_where`) leaves the spinning receiver a window of a few
    // nanoseconds per round. Its rate per round depends on how busy the machine is: 149 of 1000
    // rounds (15 %) on the dev's quiet run, and 30 to 310 of 1000 (3 % to 31 %, median about
    // 15 %) in 20 consecutive runs on a shared 24-CPU host (VEZHA-253 QA), and the test failed on
    // its assertion (not on the bound) in all of them and in 3 of 3 runs under a 4-CPU quota with
    // 48 busy loops (see the VEZHA-253 section of TESTING.md). The chance that n rounds find no
    // late round is (1 - p)^n. A run that does all `ROUNDS` misses it with a probability of
    // 0.97^1000 < 1e-13 even at the lowest rate measured; a run cut at `MIN_ROUNDS` = 200 rounds
    // (only when the budget ran out, that is on a starved machine) misses it with 0.97^200 < 0.3 %
    // at that lowest rate and with < 1e-14 at the median one. (100 rounds, the first value of
    // VEZHA-253, would miss it 5 % of the time at the lowest rate measured.)
    const ROUNDS: usize = 1000;
    const MIN_ROUNDS: usize = 200;
    const BUDGET: Duration = Duration::from_secs(20);
    let started = std::time::Instant::now();
    let mut late = 0;
    let mut rounds = 0;
    for round in 0..ROUNDS {
        if round >= MIN_ROUNDS && started.elapsed() > BUDGET {
            break;
        }
        rounds += 1;
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (generation, _stream_rx) = open_stream(&hub, server).await;
        let (guard, mut rx) = open_tunnel(&hub, server, "term").await;
        let guard = Arc::new(guard);
        let spinning = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = {
            let (guard, spinning) = (guard.clone(), spinning.clone());
            std::thread::spawn(move || {
                spinning.store(true, std::sync::atomic::Ordering::SeqCst);
                loop {
                    match rx.try_recv() {
                        Err(TryRecvError::Disconnected) => return guard.agent_stream_ended(),
                        _ => std::hint::spin_loop(),
                    }
                }
            })
        };
        while !spinning.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        // let the watcher settle into its loop, then end the stream (the sweep)
        for _ in 0..(round % 7) {
            tokio::task::yield_now().await;
        }
        assert!(hub.deregister_if_current(server, generation).await);
        if !watcher.join().expect("watcher") {
            late += 1;
        }
    }
    assert_eq!(
        late, 0,
        "in {late} of {rounds} rounds the receiver read its channel closed before the flag was set"
    );
}

/// The three tunnel kinds (terminal, VNC, docker exec) start their session with
/// `fire_command_on_tunnel`, which sends to the stream the tunnel was recorded on. The window of
/// the race that call closes is the time between two statements, so no behavioural test can drive
/// the call sites in `main.rs` (a plain `fire_command` there passed every test, planted failure
/// `Ti` of the VEZHA-199 TL review): this pins the call sites by reading the source, like the
/// guards of suite 6 do for the tests of other tickets.
#[test]
fn the_three_tunnel_kinds_start_their_session_through_fire_command_on_tunnel() {
    // (VEZHA-36 O5c: the three kinds start through ONE call site, the local link's `open`, and a table of the start command of each kind)
    let local = crate::source_corpus::grpc_modes_file("grpc_modes/local_tunnel.rs");
    assert_eq!(
        local.matches("fire_command_on_tunnel(&guard").count(),
        1,
        "the local tunnel lost its start command through fire_command_on_tunnel"
    );
    for kind in ["TerminalStart", "VncStart", "DockerExecStart"] {
        assert!(
            local.contains(&format!("grpc::CommandType::{kind} as i32")),
            "a tunnel kind has no start command: {kind}"
        );
    }
    for plain in [
        "hub.fire_command(server, start_cmd",
        "fire_command(server_id, start_cmd, params)",
        "fire_command(server_id, 8, params)",
        "fire_command(server_id, 16, params)",
    ] {
        assert!(
            !local.contains(plain) && !crate::source_corpus::MAIN.contains(plain),
            "a start command is sent to whichever stream is current again: {plain}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// VEZHA-175: a registration that replaces a live one EVICTS it (spec BR-022).
//
// Before: the replaced stream was never told (`SessionEvicted` is in the proto and was never sent),
// stayed open and was still read, its telemetry overwrote the newer stream's sample, and its agent
// kept the shells of the tunnels the hub had closed. Now the registration sends the old stream
// (never waiting for room, never under a hub lock) the stop commands of its swept sessions and then
// `SessionEvicted`, and cancels its read loop; the telemetry store is guarded by the generation; and
// a per-server flap breaker stops evicting a duplicate that keeps coming back (the REAL agent
// reconnects 5 s after an eviction, so two live processes with one server id would otherwise evict
// each other for ever): more than 3 evictions within 60 s are not evictions any more.
// ---------------------------------------------------------------------------------------------

use crate::grpc_modes::{
    EVICTION_FLAP_MAX, EVICTION_FLAP_WINDOW, EVICTION_SEND_TIMEOUT,
    SESSION_EVICTED_OWNER_ENDED_REASON, SESSION_EVICTED_REASON, StreamRegistration,
};

/// A new stream of `server` with its whole registration (generation and cancel token).
async fn open_registered(hub: &AgentHub, server: Uuid) -> (StreamRegistration, Rx) {
    let (tx, rx) = mpsc::channel(16);
    (hub.register(server, tx).await, rx)
}

/// Everything queued for the stream behind `rx`, in order, one line each (`command <type> <session>`
/// or `evicted <reason>`), and whether its channel is closed after that (the hub and the stream hold
/// no sender any more).
fn drain(rx: &mut Rx) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(Ok(message)) => lines.push(match message.payload {
                Some(grpc::server_to_agent::Payload::Command(c)) => format!(
                    "command {} {}",
                    c.command_type,
                    c.params.get("session_id").cloned().unwrap_or_default()
                ),
                Some(grpc::server_to_agent::Payload::SessionEvicted(e)) => {
                    format!("evicted {}", e.reason)
                }
                other => format!("other {other:?}"),
            }),
            Ok(Err(status)) => lines.push(format!("status {status}")),
            Err(TryRecvError::Empty) => return (lines, false),
            Err(TryRecvError::Disconnected) => return (lines, true),
        }
    }
}

fn evicted_line() -> String {
    format!("evicted {SESSION_EVICTED_REASON}")
}

/// A tunnel whose agent-side session the hub stops itself (`stop_cmd`) when it closes the tunnel.
async fn open_tunnel_with_stop(
    hub: &AgentHub,
    server: Uuid,
    session: &str,
    stop_cmd: i32,
) -> (TunnelGuard, TunnelRx) {
    let (tx, rx) = mpsc::channel(16);
    let guard = hub
        .register_tunnel_with_stop(server, session.to_string(), tx, Some(stop_cmd))
        .await;
    (guard, rx)
}

#[test]
fn the_flap_breaker_constants_and_the_reason_are_pinned() {
    // three evictions per minute are allowed, the fourth is not; the notice names no id
    assert_eq!(EVICTION_FLAP_MAX, 3);
    assert_eq!(EVICTION_FLAP_WINDOW, Duration::from_secs(60));
    assert_eq!(EVICTION_SEND_TIMEOUT, Duration::from_secs(5));
    assert_eq!(
        SESSION_EVICTED_REASON,
        "replaced by a newer connection with the same server identity"
    );
    assert!(!SESSION_EVICTED_REASON.chars().any(|c| c.is_ascii_digit()));
}

#[tokio::test]
async fn replacing_a_live_registration_tells_the_old_stream_exactly_once_and_ends_its_channel() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open_registered(&hub, server).await;
    let (new, mut new_rx) = open_registered(&hub, server).await;

    let (lines, closed) = drain(&mut old_rx);
    assert_eq!(lines, vec![evicted_line()], "exactly one SessionEvicted");
    assert!(closed, "the hub holds no sender of the replaced stream");
    assert!(
        old.cancel.is_cancelled(),
        "the old stream's loop is told to stop"
    );
    // the NEW stream sees nothing at all and keeps its registration
    assert!(!new.cancel.is_cancelled());
    assert_eq!(drain(&mut new_rx), (vec![], false));
    assert_eq!(hub.current_generation(server).await, Some(new.generation));
    assert!(hub.is_online(server).await);
    assert!(routed(&hub, server).await);
    assert_eq!(commands_in(&mut new_rx), 1);
}

#[tokio::test]
async fn a_first_registration_and_a_registration_after_an_end_evict_nobody() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (first, mut first_rx) = open_registered(&hub, server).await;
    assert_eq!(
        drain(&mut first_rx),
        (vec![], false),
        "nothing at the first registration"
    );
    // a normal end: the stream is not told anything, and its token is not cancelled
    assert!(hub.deregister_if_current(server, first.generation).await);
    assert_eq!(drain(&mut first_rx), (vec![], true));
    assert!(!first.cancel.is_cancelled());
    // the agent comes back after the end: there is nobody to evict
    let (second, mut second_rx) = open_registered(&hub, server).await;
    assert_eq!(drain(&mut second_rx), (vec![], false));
    assert!(!first.cancel.is_cancelled() && !second.cancel.is_cancelled());
    assert_eq!(
        drain(&mut first_rx),
        (vec![], true),
        "the ended stream is not told later"
    );
}

#[tokio::test]
async fn another_servers_registration_evicts_nobody() {
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let (stream_a, mut rx_a) = open_registered(&hub, a).await;
    let (_stream_b, _rx_b) = open_registered(&hub, b).await;
    assert_eq!(drain(&mut rx_a), (vec![], false));
    assert!(!stream_a.cancel.is_cancelled());
}

#[tokio::test]
async fn the_sessions_of_a_replaced_stream_are_stopped_before_it_is_told_and_before_its_channel_ends()
 {
    let hub = AgentHub::new();
    let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
    let (_old, mut old_rx) = open_registered(&hub, server).await;
    let (_other_stream, mut other_rx) = open_registered(&hub, other).await;
    let (terminal, mut terminal_rx) = open_tunnel_with_stop(&hub, server, "term-1", 9).await;
    let (vnc, mut vnc_rx) = open_tunnel_with_stop(&hub, server, "vnc-1", 4).await;
    let (exec, mut exec_rx) = open_tunnel_with_stop(&hub, server, "exec-1", 17).await;
    // a tunnel registered without a stop command is closed but nothing is stopped for it
    let (plain, mut plain_rx) = open_tunnel(&hub, server, "plain-1").await;
    // another server's tunnel is not the replaced stream's
    let (bystander, mut bystander_rx) = open_tunnel_with_stop(&hub, other, "other-1", 9).await;
    assert_eq!(hub.tunnel_count().await, 5);

    let (new, mut new_rx) = open_registered(&hub, server).await;

    let (lines, closed) = drain(&mut old_rx);
    assert!(closed);
    assert_eq!(
        lines.len(),
        4,
        "three stops and the eviction notice: {lines:?}"
    );
    let mut stops: Vec<String> = lines[..3].to_vec();
    stops.sort();
    assert_eq!(
        stops,
        vec![
            "command 17 exec-1".to_string(),
            "command 4 vnc-1".to_string(),
            "command 9 term-1".to_string(),
        ],
        "the stop of each swept session, with its own command type"
    );
    assert_eq!(
        lines[3],
        evicted_line(),
        "the eviction notice comes after every stop"
    );
    // the tunnels are closed and flagged, the others untouched
    for (name, guard, rx) in [
        ("terminal", &terminal, &mut terminal_rx),
        ("vnc", &vnc, &mut vnc_rx),
        ("exec", &exec, &mut exec_rx),
        ("plain", &plain, &mut plain_rx),
    ] {
        assert!(is_closed(rx) && guard.agent_stream_ended(), "{name}");
    }
    assert!(is_open(&mut bystander_rx) && !bystander.agent_stream_ended());
    assert_eq!(
        drain(&mut other_rx),
        (vec![], false),
        "another server's stream is told nothing"
    );
    assert_eq!(
        drain(&mut new_rx),
        (vec![], false),
        "the new stream sees nothing"
    );
    assert_eq!(hub.current_generation(server).await, Some(new.generation));
    assert_eq!(hub.tunnel_count().await, 1);
}

#[tokio::test]
async fn only_the_replaced_streams_own_sessions_are_stopped_on_it() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (_first, mut first_rx) = open_registered(&hub, server).await;
    let (_second, mut second_rx) = open_registered(&hub, server).await;
    let (fresh, mut fresh_rx) = open_tunnel_with_stop(&hub, server, "fresh", 9).await;
    // a third stream replaces the second: the tunnel of the second is stopped on the SECOND only
    let (_third, mut third_rx) = open_registered(&hub, server).await;
    assert!(is_closed(&mut fresh_rx) && fresh.agent_stream_ended());
    assert_eq!(
        drain(&mut first_rx),
        (vec![evicted_line()], true),
        "the first stream: the eviction only"
    );
    assert_eq!(
        drain(&mut second_rx),
        (vec!["command 9 fresh".to_string(), evicted_line()], true),
        "the second stream: the stop of its session, then the eviction"
    );
    assert_eq!(drain(&mut third_rx), (vec![], false));
}

#[tokio::test]
async fn a_replaced_stream_whose_channel_is_already_gone_is_replaced_quietly() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, old_rx) = open_registered(&hub, server).await;
    let (_tunnel, mut tunnel_rx) = open_tunnel_with_stop(&hub, server, "t", 9).await;
    drop(old_rx);
    let (new, _new_rx) = open_registered(&hub, server).await;
    assert!(is_closed(&mut tunnel_rx));
    assert!(
        old.cancel.is_cancelled(),
        "the old loop is still told to stop"
    );
    assert_eq!(hub.current_generation(server).await, Some(new.generation));
    assert!(!hub.deregister_if_current(server, old.generation).await);
    assert!(hub.is_online(server).await);
}

/// The cleanup of the cancelled old stream (it still runs: the end of its read loop) must not
/// touch the newer registration, its sample or its tunnels.
#[tokio::test]
async fn the_cleanup_of_an_evicted_stream_leaves_the_newer_registration_alone() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, _old_rx) = open_registered(&hub, server).await;
    let (new, _new_rx) = open_registered(&hub, server).await;
    assert!(old.cancel.is_cancelled());
    assert!(
        hub.store_telemetry(server, new.generation, sample(server, 9))
            .await
    );
    let (fresh, mut fresh_rx) = open_tunnel_with_stop(&hub, server, "fresh", 9).await;
    // the evicted stream's loop ends and its cleanup runs, once or twice
    assert!(!hub.deregister_if_current(server, old.generation).await);
    assert!(!hub.deregister_if_current(server, old.generation).await);
    assert!(hub.is_online(server).await);
    assert_eq!(seq_of(&hub, server).await, Some(9));
    assert!(is_open(&mut fresh_rx) && !fresh.agent_stream_ended());
    assert!(!new.cancel.is_cancelled());
}

// ---- a full or stalled old channel: the registration is bounded ------------------------------

/// A stream whose channel of ONE slot is full (an agent that stopped reading).
async fn open_full_stream(hub: &AgentHub, server: Uuid) -> (StreamRegistration, Rx) {
    let (tx, rx) = mpsc::channel(1);
    let registration = hub.register(server, tx).await;
    assert!(routed(hub, server).await, "the command takes the only slot");
    (registration, rx)
}

#[tokio::test]
async fn evicting_a_stream_with_a_full_channel_does_not_wait_for_room_and_does_not_stall_the_hub() {
    bounded(
        "evicting_a_stream_with_a_full_channel_does_not_wait_for_room_and_does_not_stall_the_hub",
        async {
            let hub = AgentHub::new();
            let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
            let (old, mut old_rx) = open_full_stream(&hub, server).await;
            // a tunnel on the stalled stream: its stop has no room either
            let (_tunnel, mut tunnel_rx) = open_tunnel_with_stop(&hub, server, "t", 9).await;
            let five = Duration::from_secs(5);
            let (new, _new_rx) = tokio::time::timeout(five, open_registered(&hub, server))
                .await
                .expect("the registration waits for room in the replaced stream's full channel");
            assert_eq!(hub.current_generation(server).await, Some(new.generation));
            assert!(
                old.cancel.is_cancelled(),
                "the loop is cancelled although nothing could be sent"
            );
            assert!(is_closed(&mut tunnel_rx));
            // the hub serves everything else meanwhile (the notice is still waiting for room)
            let (generation, _other_rx) = tokio::time::timeout(five, open_stream(&hub, other))
                .await
                .expect("another server's registration is stuck");
            assert!(
                tokio::time::timeout(five, hub.is_online(server))
                    .await
                    .expect("is_online")
            );
            assert!(
                tokio::time::timeout(five, routed(&hub, server))
                    .await
                    .expect("a command")
            );
            assert!(
                tokio::time::timeout(five, hub.deregister_if_current(other, generation))
                    .await
                    .expect("the end of another stream")
            );
            // the stalled agent reads again within the bound: the stop and the notice arrive, in order
            let first = old_rx
                .recv()
                .await
                .expect("the command that filled the channel");
            assert!(matches!(
                first.expect("ok").payload,
                Some(grpc::server_to_agent::Payload::Command(_))
            ));
            let mut kinds = Vec::new();
            while kinds.len() < 2 {
                let message = tokio::time::timeout(five, old_rx.recv())
                    .await
                    .expect("the queued messages never arrived")
                    .expect("the channel closed before the notice arrived")
                    .expect("ok");
                kinds.push(match message.payload {
                    Some(grpc::server_to_agent::Payload::Command(_)) => "command",
                    Some(grpc::server_to_agent::Payload::SessionEvicted(_)) => "evicted",
                    _ => "other",
                });
            }
            assert_eq!(
                kinds,
                vec!["command", "evicted"],
                "the stop first, the eviction last"
            );
        },
    )
    .await;
}

/// The other side of the bound: a stalled agent that reads again WITHIN the bound still gets the
/// stops and the notice (a bound of zero, "drop what finds no room", would lose them), in order,
/// and the stream's channel then ends.
#[tokio::test(start_paused = true)]
async fn a_stalled_agent_that_reads_again_within_the_bound_still_gets_the_stops_and_the_notice() {
    bounded(
        "a_stalled_agent_that_reads_again_within_the_bound_still_gets_the_stops_and_the_notice",
        async {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let (_old, mut old_rx) = open_full_stream(&hub, server).await;
            let (_tunnel, _tunnel_rx) = open_tunnel_with_stop(&hub, server, "t", 9).await;
            let (_new, _new_rx) = open_registered(&hub, server).await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            // 4 s of the 5 s bound pass while the agent reads nothing ...
            tokio::time::advance(EVICTION_SEND_TIMEOUT - Duration::from_secs(1)).await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            // ... then it reads: the command that filled the channel, the stop, the notice, the end
            let mut lines = Vec::new();
            while let Some(item) = old_rx.recv().await {
                lines.push(match item.expect("ok").payload {
                    Some(grpc::server_to_agent::Payload::Command(c)) => format!(
                        "command {} {}",
                        c.command_type,
                        c.params.get("session_id").cloned().unwrap_or_default()
                    ),
                    Some(grpc::server_to_agent::Payload::SessionEvicted(_)) => {
                        "evicted".to_string()
                    }
                    other => format!("other {other:?}"),
                });
            }
            assert_eq!(
                lines,
                vec![
                    "command 9 ".to_string(),
                    "command 9 t".to_string(),
                    "evicted".to_string()
                ],
                "the stops and the notice did not survive a stall shorter than the bound"
            );
        },
    )
    .await;
}

/// Nothing drains the stalled channel: at its bound the waiting notice is dropped and the hub must
/// then hold no sender of the replaced stream any more (the stream can end, nothing leaks, and a
/// notice is never queued late into a channel the agent has long given up on).
#[tokio::test(start_paused = true)]
async fn an_eviction_that_never_finds_room_is_dropped_at_its_bound_and_the_old_channel_is_released()
{
    // (bounded: a registration that waits for room in the full channel would hang this test on
    // the paused clock, which advances only to wake a timer, and `bounded` is one)
    bounded(
        "an_eviction_that_never_finds_room_is_dropped_at_its_bound_and_the_old_channel_is_released",
        async {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let (old, mut old_rx) = open_full_stream(&hub, server).await;
            let (_new, _new_rx) = open_registered(&hub, server).await;
            assert!(old.cancel.is_cancelled());
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(EVICTION_SEND_TIMEOUT + Duration::from_secs(1)).await;
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            let (lines, closed) = drain(&mut old_rx);
            assert_eq!(
                lines,
                vec!["command 9 ".to_string()],
                "only what was queued before is left; the notice found no room and was dropped"
            );
            assert!(
                closed,
                "a sender of the replaced stream outlived the bound of the eviction"
            );
        },
    )
    .await;
}

// ---- the telemetry store is guarded by the generation -----------------------------------------

#[tokio::test]
async fn a_replaced_streams_telemetry_changes_nothing_and_is_not_reported_stored() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, _old_rx) = open_registered(&hub, server).await;
    assert!(
        hub.store_telemetry(server, old.generation, sample(server, 1))
            .await
    );
    let (new, _new_rx) = open_registered(&hub, server).await;
    assert!(
        hub.store_telemetry(server, new.generation, sample(server, 100))
            .await
    );
    // the old stream's late sample (before it noticed it was cancelled) is refused
    assert!(
        !hub.store_telemetry(server, old.generation, sample(server, 2))
            .await
    );
    assert_eq!(seq_of(&hub, server).await, Some(100));
    // and so is a generation nobody was given
    assert!(
        !hub.store_telemetry(server, new.generation + 1000, sample(server, 3))
            .await
    );
    assert_eq!(seq_of(&hub, server).await, Some(100));
    // the newest keeps writing
    assert!(
        hub.store_telemetry(server, new.generation, sample(server, 101))
            .await
    );
    assert_eq!(seq_of(&hub, server).await, Some(101));
}

#[tokio::test]
async fn a_store_after_the_end_of_the_registration_or_for_another_server_stores_nothing() {
    let hub = AgentHub::new();
    let (server, other, never) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (stream, _rx) = open_registered(&hub, server).await;
    let (other_stream, _other_rx) = open_registered(&hub, other).await;
    assert!(hub.deregister_if_current(server, stream.generation).await);
    // a late sample of the ended stream would be left behind for ever (nothing removes it)
    assert!(
        !hub.store_telemetry(server, stream.generation, sample(server, 5))
            .await
    );
    assert_eq!(seq_of(&hub, server).await, None);
    // another server's generation names no registration of this one, and a server that never registered
    assert!(
        !hub.store_telemetry(server, other_stream.generation, sample(server, 6))
            .await
    );
    assert!(
        !hub.store_telemetry(never, stream.generation, sample(never, 7))
            .await
    );
    assert_eq!(seq_of(&hub, server).await, None);
    assert_eq!(seq_of(&hub, never).await, None);
    assert_eq!(seq_of(&hub, other).await, None);
}

/// Stress 7: the old stream keeps storing samples while the newer stream registers. Once the
/// registration returned, nothing the old stream stores may be visible: the final sample is always
/// the newer stream's. A store that checks the generation and inserts under two separate lock holds
/// lets the old stream's sample land after the new one's (the cfg(test) yield inside the real
/// critical section widens that window).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_streams_late_store_never_overwrites_the_newer_sample() {
    bounded(
        "a_replaced_streams_late_store_never_overwrites_the_newer_sample",
        late_store_body(),
    )
    .await;
}

async fn late_store_body() {
    const ROUNDS: u64 = 300;
    let hub = AgentHub::new();
    for round in 0..ROUNDS {
        let server = Uuid::new_v4();
        let (old, _old_rx) = open_stream(&hub, server).await;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let storer = {
            let (hub, stop) = (hub.clone(), stop.clone());
            tokio::spawn(async move {
                let mut seq = 1_000_000;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    seq += 1;
                    hub.store_telemetry(server, old, sample(server, seq)).await;
                    tokio::task::yield_now().await;
                }
            })
        };
        for _ in 0..(round % 5) {
            tokio::task::yield_now().await;
        }
        let (new, _new_rx) = open_stream(&hub, server).await;
        // from here on the old stream's stores are refused; the new stream stores its own
        assert!(
            hub.store_telemetry(server, new, sample(server, round))
                .await
        );
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        storer.await.expect("storer");
        assert_eq!(
            seq_of(&hub, server).await,
            Some(round),
            "round {round}: the replaced stream's sample overwrote the newer stream's"
        );
        assert!(hub.deregister_if_current(server, new).await);
    }
}

/// The same race with its steps run one at a time (the stress test above hits the window only
/// by luck): a store that has passed its generation check is parked, a registration that wants
/// to replace the stream is started, and it must WAIT for that store (the store holds the
/// `connections` read lock from the check to the write). A store that checks under one lock hold
/// and writes under another lets the registration, and the newer stream's first sample, run in
/// between, and the old stream's sample then lands last.
#[tokio::test]
async fn a_registration_waits_for_a_store_that_has_passed_its_generation_check() {
    bounded(
        "a_registration_waits_for_a_store_that_has_passed_its_generation_check",
        async {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let (old, _old_rx) = open_stream(&hub, server).await;
            let gate = hub.gate_stores();
            let storing = {
                let hub = hub.clone();
                tokio::spawn(async move {
                    hub.store_telemetry(server, old, sample(server, 7)).await
                })
            };
            // the store passes its check and parks at the gate (absence of progress, bounded)
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!storing.is_finished(), "the store did not park at the gate");
            let registering = {
                let hub = hub.clone();
                tokio::spawn(async move { open_stream(&hub, server).await })
            };
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !registering.is_finished(),
                "a registration replaced the stream while a store of it was between its check and its write"
            );
            // the store goes on: it stores (it was current when it checked), then the registration runs
            hub.ungate_stores();
            gate.notify_one();
            assert!(storing.await.expect("store"));
            let (new, _new_rx) = registering.await.expect("registration");
            assert!(
                !hub.store_telemetry(server, old, sample(server, 8)).await,
                "the old stream stores again after it was replaced"
            );
            assert!(hub.store_telemetry(server, new, sample(server, 100)).await);
            assert_eq!(seq_of(&hub, server).await, Some(100));
        },
    )
    .await;
}

// ---- the flap breaker -------------------------------------------------------------------------

/// Replaces the live registration of `server` and tells whether the old stream was evicted, read
/// from what the old stream was actually sent (and whether its loop was cancelled).
async fn replace_and_see_if_evicted(
    hub: &AgentHub,
    server: Uuid,
    incumbent: &mut (StreamRegistration, Rx),
) -> bool {
    let next = open_registered(hub, server).await;
    let (lines, _closed) = drain(&mut incumbent.1);
    let evicted = lines.iter().any(|l| l.starts_with("evicted"));
    assert_eq!(
        evicted,
        incumbent.0.cancel.is_cancelled(),
        "the notice and the cancel go together"
    );
    *incumbent = next;
    evicted
}

#[tokio::test(start_paused = true)]
async fn the_fourth_replacement_within_a_minute_is_not_an_eviction() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut incumbent = open_registered(&hub, server).await;
    for n in 1..=3 {
        assert!(
            replace_and_see_if_evicted(&hub, server, &mut incumbent).await,
            "replacement {n} evicts"
        );
    }
    // the 4th and the 5th: the hub keeps today's behaviour (the newer registration owns the entry,
    // the older stream is NOT told and NOT cancelled)
    for n in 4..=5 {
        let old_generation = incumbent.0.generation;
        assert!(
            !replace_and_see_if_evicted(&hub, server, &mut incumbent).await,
            "replacement {n} must not evict"
        );
        assert_eq!(
            hub.current_generation(server).await,
            Some(incumbent.0.generation)
        );
        assert!(incumbent.0.generation > old_generation);
        // the unevicted old stream cannot overwrite what the newer one stores
        assert!(
            hub.store_telemetry(server, incumbent.0.generation, sample(server, 50))
                .await
        );
        assert!(
            !hub.store_telemetry(server, old_generation, sample(server, 51))
                .await
        );
        assert_eq!(seq_of(&hub, server).await, Some(50));
    }
    assert!(hub.is_online(server).await);
}

#[tokio::test(start_paused = true)]
async fn a_refused_eviction_still_stops_the_sessions_of_the_replaced_stream_but_does_not_tell_or_cancel_it()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut incumbent = open_registered(&hub, server).await;
    for _ in 0..3 {
        assert!(replace_and_see_if_evicted(&hub, server, &mut incumbent).await);
    }
    let (tunnel, mut tunnel_rx) = open_tunnel_with_stop(&hub, server, "t", 9).await;
    let (old, mut old_rx) = incumbent;
    let (new, _new_rx) = open_registered(&hub, server).await;
    assert!(is_closed(&mut tunnel_rx) && tunnel.agent_stream_ended());
    assert!(
        !old.cancel.is_cancelled(),
        "a refused eviction does not cancel the old loop"
    );
    assert_eq!(
        drain(&mut old_rx),
        (vec!["command 9 t".to_string()], true),
        "the session is stopped, nothing else is sent, and the hub's sender is dropped as before"
    );
    assert_eq!(hub.current_generation(server).await, Some(new.generation));
}

#[tokio::test(start_paused = true)]
async fn the_breaker_resets_after_the_window_with_a_sliding_edge() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut incumbent = open_registered(&hub, server).await;
    // evictions at t = 0, 10, 20
    for _ in 0..3 {
        assert!(replace_and_see_if_evicted(&hub, server, &mut incumbent).await);
        tokio::time::advance(Duration::from_secs(10)).await;
    }
    // t = 30: refused, and the refusal itself is not recorded
    assert!(!replace_and_see_if_evicted(&hub, server, &mut incumbent).await);
    // t = 59.9: the eviction at t = 0 is 59.9 s old: still refused
    tokio::time::advance(Duration::from_millis(29_900)).await;
    assert!(!replace_and_see_if_evicted(&hub, server, &mut incumbent).await);
    // t = 60.0: the eviction at t = 0 is exactly one window old and has expired: one slot is free
    tokio::time::advance(Duration::from_millis(100)).await;
    assert!(
        replace_and_see_if_evicted(&hub, server, &mut incumbent).await,
        "t = 60 s"
    );
    // (evictions now at 10, 20, 60: full again)
    assert!(!replace_and_see_if_evicted(&hub, server, &mut incumbent).await);
    // t = 70: the one at t = 10 has expired
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(
        replace_and_see_if_evicted(&hub, server, &mut incumbent).await,
        "t = 70 s"
    );
    // a quiet minute with nothing at all: every slot is free again
    tokio::time::advance(Duration::from_secs(61)).await;
    for n in 1..=3 {
        assert!(
            replace_and_see_if_evicted(&hub, server, &mut incumbent).await,
            "after a quiet minute, eviction {n}"
        );
    }
    assert!(!replace_and_see_if_evicted(&hub, server, &mut incumbent).await);
}

#[tokio::test(start_paused = true)]
async fn the_breaker_is_per_server() {
    let hub = AgentHub::new();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let mut stream_a = open_registered(&hub, a).await;
    let mut stream_b = open_registered(&hub, b).await;
    for _ in 0..3 {
        assert!(replace_and_see_if_evicted(&hub, a, &mut stream_a).await);
    }
    assert!(
        !replace_and_see_if_evicted(&hub, a, &mut stream_a).await,
        "a is tripped"
    );
    // b has used none of its own: it still evicts three times, then trips by itself
    for n in 1..=3 {
        assert!(
            replace_and_see_if_evicted(&hub, b, &mut stream_b).await,
            "b, eviction {n}: another server's flapping must not trip it"
        );
    }
    assert!(!replace_and_see_if_evicted(&hub, b, &mut stream_b).await);
    assert!(!replace_and_see_if_evicted(&hub, a, &mut stream_a).await);
}

#[tokio::test(start_paused = true)]
async fn first_registrations_and_registrations_after_an_end_do_not_use_up_the_breaker() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    for _ in 0..10 {
        let (stream, _rx) = open_registered(&hub, server).await;
        assert!(hub.deregister_if_current(server, stream.generation).await);
    }
    let mut incumbent = open_registered(&hub, server).await;
    for n in 1..=3 {
        assert!(
            replace_and_see_if_evicted(&hub, server, &mut incumbent).await,
            "eviction {n}: ordinary reconnects after a clean end are not flapping"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_breaker_keeps_a_bounded_memory_per_server_and_forgets_quiet_servers() {
    let hub = AgentHub::new();
    // one server flapping 100 times in a minute: at most the allowed number of times are kept
    let flapper = Uuid::new_v4();
    let mut incumbent = open_registered(&hub, flapper).await;
    for _ in 0..100 {
        replace_and_see_if_evicted(&hub, flapper, &mut incumbent).await;
    }
    assert_eq!(hub.eviction_log_len(), 1);
    assert!(
        hub.eviction_log_entries() <= 3,
        "{} times kept for one server",
        hub.eviction_log_entries()
    );
    // 500 servers each replaced once: one entry each ...
    let mut streams = Vec::new();
    for _ in 0..500 {
        let server = Uuid::new_v4();
        let first = open_registered(&hub, server).await;
        let second = open_registered(&hub, server).await;
        streams.push((first, second));
    }
    assert_eq!(hub.eviction_log_len(), 501);
    // ... forgotten once a quiet window has passed: the next registration of any server sweeps
    tokio::time::advance(Duration::from_secs(61)).await;
    let (_fresh, _rx) = open_registered(&hub, Uuid::new_v4()).await;
    assert_eq!(hub.eviction_log_len(), 0, "expired entries stay in memory");
    assert_eq!(hub.eviction_log_entries(), 0);
}

// ---- stress: register, evict, store and stream end together ----------------------------------

/// Stress 8 (VEZHA-175): tasks register streams of a few servers (each registration evicts the
/// stream before it: the breaker is switched off so that nearly every one does), open tunnels with
/// stop commands, store samples under the generation they hold and end their streams, all at once.
/// The locks of the registration (connections, the breaker, the tunnel registry), of the tunnel
/// opener (the registry, then connections), of a store (connections, then the sample map) and of a
/// stream end (connections, then the sample map, then the registry) are taken from different tasks:
/// an inversion deadlocks and fails through [`bounded`]. Afterwards: no tunnel and no registration
/// is left, no stream was told twice, and a stream that was cancelled had been told first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_register_evict_store_and_stream_end_neither_deadlock_nor_leak() {
    bounded(
        "concurrent_register_evict_store_and_stream_end_neither_deadlock_nor_leak",
        evict_stress_body(),
    )
    .await;
}

async fn evict_stress_body() {
    const SERVERS: usize = 3;
    const TASKS_PER_SERVER: usize = 4;
    const ROUNDS: usize = 150;
    let hub = AgentHub::new_with_flap_limit(usize::MAX);
    let servers: Vec<Uuid> = (0..SERVERS).map(|_| Uuid::new_v4()).collect();
    let mut tasks = Vec::new();
    for &server in &servers {
        for task in 0..TASKS_PER_SERVER {
            let hub = hub.clone();
            tasks.push(tokio::spawn(async move {
                let mut streams = Vec::new();
                for round in 0..ROUNDS {
                    // the channel is big enough for everything the hub may queue for this stream
                    let (tx, rx) = mpsc::channel(64);
                    let registration = hub.register(server, tx).await;
                    let guard = hub
                        .register_tunnel_with_stop(
                            server,
                            format!("s-{server}-{task}-{round}"),
                            mpsc::channel(4).0,
                            Some(9),
                        )
                        .await;
                    let _ = hub
                        .store_telemetry(
                            server,
                            registration.generation,
                            sample(server, round as u64),
                        )
                        .await;
                    tokio::task::yield_now().await;
                    if round % 3 == 0 {
                        hub.deregister_if_current(server, registration.generation)
                            .await;
                    }
                    drop(guard);
                    streams.push((registration.cancel, rx));
                }
                streams
            }));
        }
    }
    let mut told_total = 0;
    for task in tasks {
        for (cancel, mut rx) in task.await.expect("task") {
            let (lines, _closed) = drain(&mut rx);
            let notices = lines.iter().filter(|l| l.starts_with("evicted")).count();
            assert!(
                notices <= 1,
                "a stream was told it was evicted twice: {lines:?}"
            );
            assert_eq!(
                cancel.is_cancelled(),
                notices == 1,
                "a stream is cancelled exactly when it was told: {lines:?}"
            );
            if notices == 1 {
                // the notice is the last thing a stream is sent: every stop precedes it
                assert_eq!(lines.last(), Some(&evicted_line()), "{lines:?}");
                // (a tunnel opened right after a registration may be recorded with a newer
                // generation than the opener's own: stops of other tasks' sessions can be here)
                assert!(
                    lines[..lines.len() - 1]
                        .iter()
                        .all(|l| l.starts_with("command 9 s-")),
                    "{lines:?}"
                );
            }
            told_total += notices;
        }
    }
    assert!(
        told_total > 0,
        "no eviction happened at all: the test does not exercise the hub"
    );
    // every stream ended or was replaced; end the survivors
    for &server in &servers {
        if let Some(generation) = hub.current_generation(server).await {
            hub.deregister_if_current(server, generation).await;
        }
    }
    assert_eq!(hub.connected_count().await, 0);
    assert_eq!(hub.tunnel_count().await, 0, "tunnels leaked in the hub");
    for &server in &servers {
        assert_eq!(seq_of(&hub, server).await, None);
    }
    // with the breaker switched off nothing is recorded
    assert_eq!(hub.eviction_log_entries(), 0);
}

/// The same with the real breaker (3 per minute): most registrations are refused evictions, a few
/// are evictions, and the same invariants hold; the breaker keeps at most 3 times per server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_breaker_under_concurrent_registrations_keeps_its_bound_and_the_hub_consistent() {
    bounded(
        "the_breaker_under_concurrent_registrations_keeps_its_bound_and_the_hub_consistent",
        breaker_stress_body(),
    )
    .await;
}

async fn breaker_stress_body() {
    const SERVERS: usize = 3;
    const TASKS_PER_SERVER: usize = 4;
    const ROUNDS: usize = 150;
    let hub = AgentHub::new();
    let servers: Vec<Uuid> = (0..SERVERS).map(|_| Uuid::new_v4()).collect();
    let mut tasks = Vec::new();
    for &server in &servers {
        for _ in 0..TASKS_PER_SERVER {
            let hub = hub.clone();
            tasks.push(tokio::spawn(async move {
                let mut streams = Vec::new();
                for _ in 0..ROUNDS {
                    let (tx, rx) = mpsc::channel(64);
                    let registration = hub.register(server, tx).await;
                    tokio::task::yield_now().await;
                    if registration.generation % 5 == 0 {
                        hub.deregister_if_current(server, registration.generation)
                            .await;
                    }
                    streams.push((registration.cancel, rx));
                }
                streams
            }));
        }
    }
    let mut told_total = 0;
    for task in tasks {
        for (cancel, mut rx) in task.await.expect("task") {
            let (lines, _closed) = drain(&mut rx);
            let notices = lines.iter().filter(|l| l.starts_with("evicted")).count();
            assert!(notices <= 1, "{lines:?}");
            assert_eq!(cancel.is_cancelled(), notices == 1, "{lines:?}");
            // Only the breaker's evictions count against its bound. A stream that was refused and
            // is then told because the stream that owned the server ended is legitimately told
            // too (the reason differs): in this test the stream's only sender is the hub's, which
            // is still alive for the few instructions after `register` remembers it, so a racing
            // end of the owner can find it open (this test failed once in twelve runs under 48 busy
            // loops before it counted by reason). A real stream holds its own senders.
            told_total += lines.iter().filter(|l| **l == evicted_line()).count();
        }
    }
    // the breaker allows 3 evictions per server per minute and the run is far shorter than a minute
    assert!(
        told_total <= SERVERS * EVICTION_FLAP_MAX,
        "{told_total} evictions: the breaker did not hold"
    );
    assert!(told_total > 0);
    assert!(hub.eviction_log_entries() <= SERVERS * EVICTION_FLAP_MAX);
    assert!(hub.eviction_log_len() <= SERVERS);
}

/// The three tunnel kinds register with the stop command the hub sends when it closes their
/// tunnel: terminal 9, VNC 4, docker exec 17 (the commands the relay loops send at their end).
/// Like the start command, a call site is a few characters in a 17 000-line file that no
/// behavioural test can swap, so the source is pinned.
#[test]
fn the_three_tunnel_kinds_register_with_the_stop_command_of_their_session() {
    // (VEZHA-36 O5c: ONE registration, the local link's `open`, with the stop command of the kind's row of the table `commands_of`)
    let local = crate::source_corpus::grpc_modes_file("grpc_modes/local_tunnel.rs");
    assert_eq!(
        local.matches(".register_tunnel_with_stop(").count(),
        1,
        "a tunnel kind registers without a stop command (terminal, VNC, exec)"
    );
    assert!(
        !local.contains(".register_tunnel_guarded(")
            && !crate::source_corpus::MAIN.contains(".register_tunnel_guarded("),
        "a tunnel kind registers without a stop command"
    );
    assert!(
        local.contains("frames_tx, Some(stop_cmd))"),
        "the tunnel is registered with the stop command of its kind"
    );
    for stop in ["TerminalStop", "VncStop", "DockerExecStop"] {
        assert!(
            local.contains(&format!("grpc::CommandType::{stop} as i32")),
            "no tunnel kind stops with {stop}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// VEZHA-175 QA: what the dev's tests did not look at. The viewer counts of a server (BR-007 on-demand
// collection) belong to the server, not to a stream: the cleanup of an evicted stream must not reset
// them, and a viewer that arrives after the replacement must reach the NEW stream. A storm of
// registrations for one server, 50 servers replaced at once, two servers that swap ids, three
// stalled agents evicted one after the other, and the memory of the breaker for many servers.
// ---------------------------------------------------------------------------------------------

/// How many `ConfigUpdate` messages are queued for the stream behind `rx` (the on-demand collectors
/// the hub pushes when a viewer arrives or leaves).
fn config_updates_in(rx: &mut Rx) -> usize {
    let mut n = 0;
    while let Ok(Ok(message)) = rx.try_recv() {
        if matches!(
            message.payload,
            Some(grpc::server_to_agent::Payload::ConfigUpdate(_))
        ) {
            n += 1;
        }
    }
    n
}

#[tokio::test]
async fn the_cleanup_of_an_evicted_stream_leaves_the_viewer_counts_and_the_next_viewer_reaches_the_new_stream()
 {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (old, mut old_rx) = open_registered(&hub, server).await;
    // a viewer of the process list is already watching: the first one switches the collector on
    assert_eq!(hub.increment_viewers(server, "processes").await, 1);
    assert_eq!(config_updates_in(&mut old_rx), 1);
    // the agent reconnects: the old stream is evicted and its cleanup runs
    let (new, mut new_rx) = open_registered(&hub, server).await;
    assert!(old.cancel.is_cancelled());
    assert!(!hub.deregister_if_current(server, old.generation).await);
    // the viewer count is the server's: it is still 1, so a second viewer makes 2 (a reset to 0 by
    // the cleanup would answer 1 and switch the collector on again for nobody)
    assert_eq!(
        hub.increment_viewers(server, "processes").await,
        2,
        "the cleanup of the evicted stream reset the viewer count of the server"
    );
    // a viewer of ANOTHER feature arrives after the replacement: its config goes to the new stream only
    assert_eq!(hub.increment_viewers(server, "services").await, 1);
    assert_eq!(config_updates_in(&mut new_rx), 1);
    let (lines, closed) = drain(&mut old_rx);
    assert!(closed);
    assert!(
        lines.iter().all(|l| l.starts_with("evicted")),
        "the evicted stream was sent more than its notice: {lines:?}"
    );
    // the end of the new stream does not reset them either (documented: counts outlive streams)
    assert!(hub.deregister_if_current(server, new.generation).await);
    assert_eq!(hub.increment_viewers(server, "processes").await, 3);
}

/// 1000 registrations of one server in a row (a storm): the breaker lets three evictions through,
/// refuses the rest, keeps at most three times, and the registrations stay cheap.
#[tokio::test]
async fn a_storm_of_registrations_for_one_server_costs_three_evictions_and_bounded_memory() {
    bounded(
        "a_storm_of_registrations_for_one_server_costs_three_evictions_and_bounded_memory",
        async {
            const STORM: usize = 1000;
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let started = std::time::Instant::now();
            let mut incumbent = open_registered(&hub, server).await;
            let mut evicted = 0;
            for _ in 0..STORM {
                if replace_and_see_if_evicted(&hub, server, &mut incumbent).await {
                    evicted += 1;
                }
            }
            eprintln!(
                "storm: {STORM} registrations of one server in {:?}",
                started.elapsed()
            );
            assert_eq!(evicted, EVICTION_FLAP_MAX, "only the allowance is evicted");
            assert_eq!(hub.eviction_log_len(), 1);
            assert!(hub.eviction_log_entries() <= EVICTION_FLAP_MAX);
            assert_eq!(hub.connected_count().await, 1);
            assert_eq!(
                hub.current_generation(server).await,
                Some(incumbent.0.generation)
            );
            assert!(routed(&hub, server).await);
        },
    )
    .await;
}

/// 50 servers each replaced once, all at the same time on a multi-thread runtime: each old stream
/// is told exactly once and cancelled, no new stream is told anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_servers_replaced_at_once_tell_each_old_stream_exactly_once() {
    bounded(
        "fifty_servers_replaced_at_once_tell_each_old_stream_exactly_once",
        async {
            let hub = AgentHub::new();
            let mut firsts = Vec::new();
            for _ in 0..50 {
                let server = Uuid::new_v4();
                firsts.push((server, open_registered(&hub, server).await));
            }
            let mut tasks = Vec::new();
            for (server, _) in &firsts {
                let (hub, server) = (hub.clone(), *server);
                tasks.push(tokio::spawn(
                    async move { open_registered(&hub, server).await },
                ));
            }
            let mut news = Vec::new();
            for task in tasks {
                news.push(task.await.expect("task"));
            }
            for ((_, (old, mut old_rx)), (new, mut new_rx)) in firsts.into_iter().zip(news) {
                assert_eq!(drain(&mut old_rx), (vec![evicted_line()], true));
                assert!(old.cancel.is_cancelled());
                assert_eq!(drain(&mut new_rx), (vec![], false));
                assert!(!new.cancel.is_cancelled());
            }
            assert_eq!(hub.connected_count().await, 50);
        },
    )
    .await;
}

/// Two machines swap their server ids: the machine of `a` now presents `b` and the other way
/// round. Each id is replaced once, each old stream is told once, each new one nothing, and the
/// hub routes each id to the stream that registered last.
#[tokio::test]
async fn two_servers_swapping_ids_evict_each_other_once_per_id() {
    let hub = AgentHub::new();
    let (id_a, id_b) = (Uuid::new_v4(), Uuid::new_v4());
    let (a1, mut a1_rx) = open_registered(&hub, id_a).await;
    let (b1, mut b1_rx) = open_registered(&hub, id_b).await;
    let (a2, mut a2_rx) = open_registered(&hub, id_b).await; // the machine of a now says b
    let (b2, mut b2_rx) = open_registered(&hub, id_a).await; // the machine of b now says a
    assert_eq!(drain(&mut a1_rx), (vec![evicted_line()], true));
    assert_eq!(drain(&mut b1_rx), (vec![evicted_line()], true));
    assert!(a1.cancel.is_cancelled() && b1.cancel.is_cancelled());
    assert_eq!(drain(&mut a2_rx), (vec![], false));
    assert_eq!(drain(&mut b2_rx), (vec![], false));
    assert!(!a2.cancel.is_cancelled() && !b2.cancel.is_cancelled());
    assert_eq!(hub.current_generation(id_b).await, Some(a2.generation));
    assert_eq!(hub.current_generation(id_a).await, Some(b2.generation));
    assert_eq!(hub.eviction_log_len(), 2);
    assert_eq!(hub.eviction_log_entries(), 2);
}

/// Three streams that never read their channel, replaced one after the other (three evictions in a
/// row): every registration returns at once, every old stream is cancelled, and when the bound of
/// each waiting notice has passed no stream's channel is held by the hub any more.
#[tokio::test(start_paused = true)]
async fn three_stalled_agents_evicted_in_a_row_cost_the_registration_nothing_and_release_their_channels()
 {
    bounded(
        "three_stalled_agents_evicted_in_a_row_cost_the_registration_nothing_and_release_their_channels",
        async {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let mut stalled = Vec::new();
            for _ in 0..3 {
                stalled.push(open_full_stream(&hub, server).await);
            }
            let (live, _live_rx) = open_registered(&hub, server).await;
            for (old, _) in &stalled[..3] {
                assert!(
                    old.cancel.is_cancelled(),
                    "a stalled stream was not cancelled"
                );
            }
            assert_eq!(hub.current_generation(server).await, Some(live.generation));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(EVICTION_SEND_TIMEOUT + Duration::from_secs(1)).await;
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            for (_, rx) in &mut stalled {
                let (_lines, closed) = drain(rx);
                assert!(closed, "a bounded eviction send outlived its bound");
            }
        },
    )
    .await;
}

/// The memory of the breaker for many distinct servers: 100 000 servers each replaced once leave
/// 100 000 entries until a quiet window has passed and any registration sweeps them. The size is
/// printed (resident set before and after, Linux only) for the QA report.
#[tokio::test(start_paused = true)]
async fn the_breaker_memory_for_a_hundred_thousand_servers_is_swept_after_a_quiet_window() {
    const SERVERS: usize = 100_000;
    fn rss_kb() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
        line.split_whitespace().nth(1)?.parse().ok()
    }
    let hub = AgentHub::new();
    let before = rss_kb();
    for _ in 0..SERVERS {
        let server = Uuid::new_v4();
        let (first, _first_rx) = open_registered(&hub, server).await;
        let (second, _second_rx) = open_registered(&hub, server).await;
        assert!(first.cancel.is_cancelled());
        // the stream ends: the hub keeps nothing of it, only the breaker remembers the eviction
        assert!(hub.deregister_if_current(server, second.generation).await);
    }
    assert_eq!(hub.eviction_log_len(), SERVERS);
    assert_eq!(hub.connected_count().await, 0);
    let during = rss_kb();
    tokio::time::advance(EVICTION_FLAP_WINDOW + Duration::from_secs(1)).await;
    let (_fresh, _rx) = open_registered(&hub, Uuid::new_v4()).await;
    assert_eq!(hub.eviction_log_len(), 0, "expired entries stay in memory");
    eprintln!(
        "breaker memory: {SERVERS} servers: VmRSS before {before:?} kB, with the entries {during:?} kB"
    );
}

// ---------------------------------------------------------------------------------------------
// VEZHA-175 TL review: the breaker's fallback must not leave the server half-down. When the stream
// that owns a server ends while streams the breaker did not evict are still open (live, never
// told), the hub tells them `SessionEvicted` and cancels them: the real agent then reconnects after
// its fixed 5 s as a FIRST registration (nobody is registered), which costs the breaker nothing.
// ---------------------------------------------------------------------------------------------

/// The sender every real stream keeps while it runs (`run_agent_loop` holds one for the whole life of
/// the loop): a stream the hub only knows by a weak reference stays reachable through it.
type Held = mpsc::Sender<Result<grpc::ServerToAgent, tonic::Status>>;

/// A new stream of `server` that, like a real one, keeps its own sender while it is open.
async fn open_held(hub: &AgentHub, server: Uuid) -> (StreamRegistration, Rx, Held) {
    let (tx, rx) = mpsc::channel(16);
    let held = tx.clone();
    (hub.register(server, tx).await, rx, held)
}

/// How many `evicted ...` notices `rx` was sent (drains it).
fn notices_in(rx: &mut Rx) -> usize {
    drain(rx)
        .0
        .iter()
        .filter(|line| line.starts_with("evicted"))
        .count()
}

/// Brings `server` to the state the breaker leaves: the first stream, then the replacements that
/// spend the three evictions, then `refused` replacements that are not evictions. Returns every
/// stream in registration order: the first `EVICTION_FLAP_MAX` were evicted, the rest are live,
/// the last one owning the server.
async fn trip_the_breaker(
    hub: &AgentHub,
    server: Uuid,
    refused: usize,
) -> Vec<(StreamRegistration, Rx, Held)> {
    let mut streams = vec![open_held(hub, server).await];
    for _ in 0..(EVICTION_FLAP_MAX + refused) {
        streams.push(open_held(hub, server).await);
    }
    streams
}

#[tokio::test(start_paused = true)]
async fn when_the_owning_stream_ends_the_streams_the_breaker_refused_are_told_and_cancelled() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    // s0..s3 (three evictions: s0, s1, s2), s4 and s5 each replace a live stream without evicting it
    let mut streams = trip_the_breaker(&hub, server, 2).await;
    for (n, (registration, rx, _held)) in streams.iter_mut().enumerate() {
        assert_eq!(
            notices_in(rx),
            usize::from(n < 3),
            "stream {n}: only the three evictions were told"
        );
        assert_eq!(registration.cancel.is_cancelled(), n < 3, "stream {n}");
    }
    // s3 and s4 are live and refused; s5 owns the server
    let owner = streams[5].0.generation;
    assert_eq!(hub.current_generation(server).await, Some(owner));

    // the owner's stream ends: the hub drops the registration ...
    assert!(hub.deregister_if_current(server, owner).await);
    assert!(!hub.is_online(server).await);
    // ... and tells the two live streams it never told: each exactly once, and cancels their loops
    for n in [3, 4] {
        assert_eq!(
            drain(&mut streams[n].1).0,
            vec![format!("evicted {SESSION_EVICTED_OWNER_ENDED_REASON}")],
            "stream {n}: exactly one notice, with its own reason"
        );
        assert!(streams[n].0.cancel.is_cancelled(), "stream {n}");
    }
    // the owner's own stream and the evicted ones are told nothing more
    for n in [0, 1, 2, 5] {
        assert_eq!(notices_in(&mut streams[n].1), 0, "stream {n}");
    }
    assert_eq!(hub.refused_streams_len(), 0, "the hub forgot them");
    // each reconnects as a first registration: nobody is evicted, the breaker is not used up
    let entries = hub.eviction_log_entries();
    let (again, mut again_rx, _keep) = open_held(&hub, server).await;
    assert_eq!(notices_in(&mut again_rx), 0);
    assert!(!again.cancel.is_cancelled());
    assert_eq!(hub.eviction_log_entries(), entries);
    assert!(hub.is_online(server).await && routed(&hub, server).await);
}

#[test]
fn the_owner_ended_reason_is_static_and_names_no_id() {
    assert_eq!(
        SESSION_EVICTED_OWNER_ENDED_REASON,
        "the connection that held this server identity ended: reconnect to take it over"
    );
    assert!(
        !SESSION_EVICTED_OWNER_ENDED_REASON
            .chars()
            .any(|c| c.is_ascii_digit())
    );
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_stream_that_does_not_own_the_server_tells_nobody() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    // s0, s1, s2 evicted; s3 refused (live); s4 owns the server
    let mut streams = trip_the_breaker(&hub, server, 1).await;
    for (_, rx, _) in streams.iter_mut() {
        drain(rx);
    }
    assert_eq!(hub.refused_streams_len(), 1);
    // an evicted stream's cleanup (its loop ended because it was cancelled): not the owner
    assert!(
        !hub.deregister_if_current(server, streams[2].0.generation)
            .await
    );
    // a cleanup that matches nothing at all
    assert!(!hub.deregister_if_current(server, 9_999).await);
    assert_eq!(hub.refused_streams_len(), 1);
    assert_eq!(notices_in(&mut streams[3].1), 0);
    assert!(!streams[3].0.cancel.is_cancelled());
    assert!(hub.is_online(server).await);
}

#[tokio::test(start_paused = true)]
async fn a_refused_stream_that_ended_first_is_forgotten_and_never_told() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let mut streams = trip_the_breaker(&hub, server, 2).await;
    for (_, rx, _) in streams.iter_mut() {
        drain(rx);
    }
    assert_eq!(hub.refused_streams_len(), 2);
    // s3 ends by itself: its cleanup forgets it
    let (ended, mut ended_rx, _ended_held) = streams.remove(3);
    assert!(!hub.deregister_if_current(server, ended.generation).await);
    assert_eq!(hub.refused_streams_len(), 1);
    // s4 vanishes without a cleanup (all its senders are gone)
    drop(streams.remove(3));
    let owner = streams[3].0.generation;
    assert!(hub.deregister_if_current(server, owner).await);
    // the owner's end forgets the dead entry; the stream that ended first was never told
    assert_eq!(hub.refused_streams_len(), 0);
    assert!(!ended.cancel.is_cancelled());
    assert_eq!(drain(&mut ended_rx).0, Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn the_refused_list_holds_only_open_streams_and_is_swept() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    // 500 live streams that each replace the one before without being evicted and then vanish
    // WITHOUT a cleanup: at most the newest one is remembered (every refusal prunes the dead)
    let mut incumbent = open_held(&hub, server).await;
    for _ in 0..EVICTION_FLAP_MAX {
        incumbent = open_held(&hub, server).await;
    }
    for _ in 0..500 {
        let next = open_held(&hub, server).await;
        drop(incumbent);
        incumbent = next;
        assert!(hub.refused_streams_len() <= 2, "the refused list grows");
    }
    // a quiet window and any registration sweep the rest
    drop(incumbent);
    tokio::time::advance(EVICTION_FLAP_WINDOW + Duration::from_secs(1)).await;
    let _fresh = open_held(&hub, Uuid::new_v4()).await;
    assert_eq!(hub.refused_streams_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_refused_stream_with_a_full_channel_does_not_hold_up_the_end_of_the_owner() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    // s0..s2 evicted, then s3 (to be refused) with a channel of one slot that is already full
    let mut streams = trip_the_breaker(&hub, server, 0).await;
    let (full_tx, mut full_rx) = mpsc::channel(1);
    let held = full_tx.clone();
    let full = hub.register(server, full_tx).await;
    held.try_send(Ok(grpc::ServerToAgent { payload: None }))
        .expect("one slot");
    let (owner, _owner_rx, _owner_held) = open_held(&hub, server).await;
    for (_, rx, _) in streams.iter_mut() {
        drain(rx);
    }
    assert!(!full.cancel.is_cancelled(), "refused, not evicted");

    // the owner ends: the registration is released at once, the notice waits for room in the
    // background and the stream's loop is cancelled right away
    bounded(
        "a_refused_stream_with_a_full_channel_does_not_hold_up_the_end_of_the_owner",
        async {
            assert!(hub.deregister_if_current(server, owner.generation).await);
        },
    )
    .await;
    assert!(full.cancel.is_cancelled());
    assert!(!hub.is_online(server).await);
    // the agent reads again within the bound: it gets the queued message, then the notice
    assert!(full_rx.recv().await.is_some());
    let notice = full_rx
        .recv()
        .await
        .expect("the notice")
        .expect("not a status");
    assert!(matches!(
        notice.payload,
        Some(grpc::server_to_agent::Payload::SessionEvicted(_))
    ));
}

/// Registrations and ends of streams of one server race: nothing deadlocks, every stream that
/// ended is forgotten (after a quiet window's sweep) and a stream is told at most once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_streams_and_owner_ends_under_concurrency_neither_deadlock_nor_leak() {
    bounded(
        "refused_streams_and_owner_ends_under_concurrency_neither_deadlock_nor_leak",
        async {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let mut tasks = Vec::new();
            for _ in 0..6 {
                let hub = hub.clone();
                tasks.push(tokio::spawn(async move {
                    let mut told = Vec::new();
                    for round in 0..150 {
                        let (registration, rx, held) = open_held(&hub, server).await;
                        tokio::task::yield_now().await;
                        if round % 3 == 0 {
                            hub.deregister_if_current(server, registration.generation)
                                .await;
                        }
                        // some streams end without telling the hub (their senders go)
                        if round % 7 == 0 {
                            drop((held, rx));
                            continue;
                        }
                        told.push((registration.cancel, rx, held));
                    }
                    told
                }));
            }
            for task in tasks {
                for (cancel, mut rx, _held) in task.await.expect("task") {
                    let notices = drain(&mut rx)
                        .0
                        .iter()
                        .filter(|line| line.starts_with("evicted"))
                        .count();
                    assert!(notices <= 1, "a stream was told twice");
                    assert_eq!(cancel.is_cancelled(), notices == 1);
                }
            }
            // every stream is gone now (the vector above was dropped with its senders): one more
            // stream registers and ends as the owner, which forgets every refused entry left
            let (last, _rx, _held) = open_held(&hub, server).await;
            assert!(hub.deregister_if_current(server, last.generation).await);
            assert_eq!(hub.refused_streams_len(), 0, "refused streams leaked");
            assert_eq!(hub.connected_count().await, 0);
            assert_eq!(hub.tunnel_count().await, 0);
        },
    )
    .await;
}

// ───── viewer presence per on-demand feature (VEZHA-155) ─────
//
// `increment_viewers` / `decrement_viewers` keep one count per server and feature, and the
// collectors the agent is told to run follow them. The live-telemetry route registers `web_stats`
// for `includeWebStats` and `includeStreamWeb` (the agent's one WebStats switch runs both the
// access-log tailer and the Stream Web collector). Before VEZHA-155 the hub did not know that
// feature: the call returned 0 and pushed no config, so a cluster whose policy lists no
// `web_stats` collector (the cluster page cannot list it) never got the web collectors, however
// many viewers asked.

/// The collector number of the web collectors in a `ConfigUpdate`.
const WEB_STATS_FEATURE: i32 = grpc::CollectionFeature::WebStats as i32;

/// The on-demand features a viewer can register, with their collector numbers.
const ON_DEMAND: [(&str, i32); 4] = [
    ("processes", grpc::CollectionFeature::Processes as i32),
    ("containers", grpc::CollectionFeature::Containers as i32),
    ("services", grpc::CollectionFeature::Services as i32),
    ("web_stats", WEB_STATS_FEATURE),
];

/// The `active_collectors` of every `ConfigUpdate` queued for the stream behind `rx`, in order.
fn config_collectors(rx: &mut Rx) -> Vec<Vec<i32>> {
    let mut updates = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(grpc::server_to_agent::Payload::ConfigUpdate(update)) = message.payload {
            updates.push(
                update
                    .metric_config
                    .expect("a metric config")
                    .active_collectors,
            );
        }
    }
    updates
}

/// A hub with a connected agent whose cluster policy lists the CPU collector only, so that the
/// on-demand features are the whole difference between two configs.
async fn hub_with_a_cpu_only_cluster() -> (Arc<AgentHub>, Uuid, Rx) {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (_generation, rx) = open_stream(&hub, server).await;
    hub.set_cluster_collectors(server, vec!["cpu".to_string()])
        .await;
    (hub, server, rx)
}

/// Lets the 5 s stop debounce of the paused clock run out.
async fn past_the_stop_debounce() {
    tokio::time::sleep(Duration::from_secs(6)).await;
}

#[tokio::test(start_paused = true)]
async fn a_web_stats_viewer_switches_the_web_collectors_on_with_the_first_and_off_after_the_last() {
    bounded("a_web_stats_viewer_switches_the_web_collectors", async {
        let (hub, server, mut rx) = hub_with_a_cpu_only_cluster().await;
        let cpu = grpc::CollectionFeature::Cpu as i32;
        // the first viewer registers (count 1) and the agent is told at once
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
        assert_eq!(
            config_collectors(&mut rx),
            vec![vec![cpu, WEB_STATS_FEATURE]]
        );
        // a second one registers (count 2) and changes nothing for the agent
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 2);
        assert!(config_collectors(&mut rx).is_empty());
        // one leaves: one is left, the collectors stay on, however long that takes
        hub.decrement_viewers(server, "web_stats").await;
        past_the_stop_debounce().await;
        assert!(
            config_collectors(&mut rx).is_empty(),
            "a viewer is still there"
        );
        // the last one leaves: nothing at once (the debounce), then the web collectors are off
        hub.decrement_viewers(server, "web_stats").await;
        assert!(
            config_collectors(&mut rx).is_empty(),
            "stopped without the debounce"
        );
        past_the_stop_debounce().await;
        assert_eq!(config_collectors(&mut rx), vec![vec![cpu]]);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_web_stats_viewer_that_comes_back_within_the_debounce_keeps_the_collectors_on() {
    bounded("a_web_stats_viewer_that_comes_back", async {
        let (hub, server, mut rx) = hub_with_a_cpu_only_cluster().await;
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
        hub.decrement_viewers(server, "web_stats").await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        // the new viewer cancels the pending stop
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
        past_the_stop_debounce().await;
        let pushed = config_collectors(&mut rx);
        assert!(!pushed.is_empty(), "no config was pushed at all");
        for update in pushed {
            assert!(
                update.contains(&WEB_STATS_FEATURE),
                "a stop went out although a viewer was back: {update:?}"
            );
        }
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 2);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn every_on_demand_kind_counts_up_and_back_down_to_zero_and_the_kinds_are_independent() {
    bounded("every_on_demand_kind_counts_up_and_back_down", async {
        for (kind, feature) in ON_DEMAND {
            let (hub, server, mut rx) = hub_with_a_cpu_only_cluster().await;
            for expected in 1..=3 {
                assert_eq!(
                    hub.increment_viewers(server, kind).await,
                    expected,
                    "{kind}"
                );
            }
            // only the first viewer pushed a config, and it names this kind and no other
            let pushed = config_collectors(&mut rx);
            assert_eq!(pushed.len(), 1, "{kind}: {pushed:?}");
            for (other, other_feature) in ON_DEMAND {
                assert_eq!(
                    pushed[0].contains(&other_feature),
                    other == kind,
                    "{kind} / {other}: {pushed:?}"
                );
            }
            // the other kinds have no viewer: the first one of each is a first (count 1)
            for (other, _) in ON_DEMAND.iter().filter(|(other, _)| *other != kind) {
                assert_eq!(hub.increment_viewers(server, other).await, 1, "{other}");
                hub.decrement_viewers(server, other).await;
            }
            // three leave: the count is back at zero, and the stop reaches the agent
            for _ in 0..3 {
                hub.decrement_viewers(server, kind).await;
            }
            past_the_stop_debounce().await;
            let stopped = config_collectors(&mut rx);
            assert!(
                stopped.last().is_some_and(|last| !last.contains(&feature)),
                "{kind}: the collector was not switched off: {stopped:?}"
            );
            // symmetric: the next viewer is the first again (a count left above zero would say 2)
            assert_eq!(hub.increment_viewers(server, kind).await, 1, "{kind}");
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_decrement_without_a_viewer_is_clamped_at_zero_for_every_kind() {
    bounded("a_decrement_without_a_viewer_is_clamped", async {
        for (kind, _) in ON_DEMAND {
            let (hub, server, _rx) = hub_with_a_cpu_only_cluster().await;
            hub.decrement_viewers(server, kind).await;
            hub.decrement_viewers(server, kind).await;
            // a count that wrapped (u32 below zero) would not answer 1
            assert_eq!(hub.increment_viewers(server, kind).await, 1, "{kind}");
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_kind_the_hub_does_not_know_registers_no_viewer_and_pushes_no_config() {
    bounded("a_kind_the_hub_does_not_know", async {
        let (hub, server, mut rx) = hub_with_a_cpu_only_cluster().await;
        assert_eq!(hub.increment_viewers(server, "telepathy").await, 0);
        hub.decrement_viewers(server, "telepathy").await;
        past_the_stop_debounce().await;
        assert!(config_collectors(&mut rx).is_empty());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_web_stats_viewer_adds_the_web_collectors_once_to_a_cluster_that_already_runs_them() {
    bounded("a_web_stats_viewer_adds_the_web_collectors_once", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (_generation, mut rx) = open_stream(&hub, server).await;
        // no cluster policy: every system collector, the web ones included, is on already
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
        let pushed = config_collectors(&mut rx);
        assert_eq!(pushed.len(), 1);
        assert_eq!(
            pushed[0]
                .iter()
                .filter(|f| **f == WEB_STATS_FEATURE)
                .count(),
            1,
            "listed twice: {:?}",
            pushed[0]
        );
        // and the last viewer leaving does not switch them off (the cluster runs them)
        hub.decrement_viewers(server, "web_stats").await;
        past_the_stop_debounce().await;
        let stopped = config_collectors(&mut rx);
        assert!(
            stopped.iter().all(|u| u.contains(&WEB_STATS_FEATURE)),
            "{stopped:?}"
        );
    })
    .await;
}

/// VEZHA-155, the browser node's half: a hub that holds no stream of the agent (business-api
/// mode) relays its config over NATS. The message names the web collectors in its default list
/// whatever the viewers do, so the viewer travels in `web_stats_viewers`, true only while a
/// `web_stats` viewer of this node holds them (a viewer of another feature does not set it).
#[tokio::test]
async fn a_browser_node_relays_its_web_stats_viewer_in_a_field_of_its_own() {
    bounded("a_browser_node_relays_its_web_stats_viewer", async {
        let nats = crate::nats_stub::NatsStub::start().await;
        let client = async_nats::connect(nats.url()).await.expect("NATS client");
        let hub = AgentHub::new();
        hub.set_nats_for_config(crate::nats_stub::bus_of(&client))
            .await;
        let server = Uuid::new_v4();
        let subject = format!("vezha.config.{server}");
        let relayed = |n: usize| {
            let nats = &nats;
            let subject = subject.clone();
            async move {
                for _ in 0..500 {
                    let seen = nats.published_on(&subject);
                    if seen.len() >= n {
                        return seen[n - 1].json();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("message {n} on {subject} never reached the NATS server");
            }
        };
        // a viewer of the process list: relayed, with no web viewer
        assert_eq!(hub.increment_viewers(server, "processes").await, 1);
        let first = relayed(1).await;
        assert_eq!(first["web_stats_viewers"], false, "{first}");
        // a viewer of the web collectors: the field turns true
        assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
        let second = relayed(2).await;
        assert_eq!(second["web_stats_viewers"], true, "{second}");
        // the default list names the web collectors either way (why the field exists)
        for message in [&first, &second] {
            let listed = message["active_collectors"]
                .as_array()
                .expect("a list")
                .iter()
                .any(|f| f.as_i64() == Some(i64::from(WEB_STATS_FEATURE)));
            assert!(listed, "{message}");
        }
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// VEZHA-247: the generation/start logic of a tunnel, one ordering at a time.
//
// The streaming characterization test of VEZHA-199 meets these orderings by chance (a real agent,
// real sockets, CPU load) and it did not notice a planted `==` -> `>=` in the generation filter of
// `fire_command_on_tunnel`. These tests park the hub at the await points of the race with the
// gates of `AgentHub::gate_tunnel_step` (no sleeps, no load dependence: every step of the race is
// ordered by a gate or by awaiting the state the previous step leaves) and assert, for each
// ordering, the invariants of VEZHA-199: the start command of generation N never reaches a stream
// of generation N+1, a tunnel of generation N that the newer stream never started is not left
// open, and a tunnel recorded on the newer generation is started on the newer stream and survives
// every sweep.
// ---------------------------------------------------------------------------------------------

use crate::grpc_modes::TunnelStep;

/// Every (command type, session id) waiting in the channel of a stream.
fn all_commands(rx: &mut Rx) -> Vec<(i32, String)> {
    let mut found = Vec::new();
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
            let session = command
                .params
                .get("session_id")
                .cloned()
                .unwrap_or_default();
            found.push((command.command_type, session));
        }
    }
    found
}

/// The commands of `rx` that start `session` (type 8, the terminal's).
fn starts_of(rx: &mut Rx, session: &str) -> usize {
    all_commands(rx)
        .into_iter()
        .filter(|command| *command == (8, session.to_string()))
        .count()
}

/// Waits (by yielding, not by time) until `server` is registered with `want`: it tells that a
/// spawned registration or cleanup has made its change to `connections`. The bound only turns a
/// step that never happens into a failure.
async fn wait_for_generation(hub: &AgentHub, server: Uuid, want: Option<StreamGeneration>) {
    for _ in 0..100_000 {
        if hub.current_generation(server).await == want {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the registration of the server never became {want:?}");
}

/// A tunnel with the stop command 9 (the terminal's), registered from a task of its own.
fn spawn_tunnel(
    hub: &Arc<AgentHub>,
    server: Uuid,
    session: &'static str,
) -> tokio::task::JoinHandle<(TunnelGuard, TunnelRx)> {
    let hub = hub.clone();
    tokio::spawn(async move { open_tunnel_with_stop(&hub, server, session, 9).await })
}

/// A new stream of `server`, registered from a task of its own.
fn spawn_stream(
    hub: &Arc<AgentHub>,
    server: Uuid,
) -> tokio::task::JoinHandle<(StreamGeneration, Rx)> {
    let hub = hub.clone();
    tokio::spawn(async move { open_stream(&hub, server).await })
}

/// A newer stream registers AFTER a tunnel read its generation and BEFORE it inserted its entry
/// (the tunnel holds the registry's write lock, so the newer registration's sweep waits for it).
/// The tunnel is recorded with the older generation, so that sweep must find it: it is closed, no
/// start reaches the newer stream, and a tunnel opened on the newer stream afterwards is started
/// there.
#[tokio::test]
async fn a_newer_stream_registering_between_the_generation_read_and_the_insert_closes_that_tunnel()
{
    bounded("generation read to insert", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (first, mut first_rx) = open_stream(&hub, server).await;
        let gate = hub.gate_tunnel_step(TunnelStep::AfterGenerationRead);
        let registering = spawn_tunnel(&hub, server, "old");
        gate.reached().await; // the tunnel has read `first` and holds the registry's write lock
        let newer = spawn_stream(&hub, server);
        wait_for_generation(&hub, server, Some(first + 1)).await;
        assert!(
            !newer.is_finished(),
            "the sweep ran although the tunnel holds the registry"
        );
        gate.release();
        let (guard, mut tunnel_rx) = registering.await.expect("tunnel task");
        let (second, mut second_rx) = newer.await.expect("stream task");
        assert_eq!(second, first + 1);

        assert_eq!(
            guard.generation(),
            Some(first),
            "recorded on the older stream"
        );
        assert!(
            guard.agent_stream_ended() && is_closed(&mut tunnel_rx),
            "a tunnel of the replaced generation is left open"
        );
        assert_eq!(
            hub.tunnel_count().await,
            0,
            "the registry keeps a dead tunnel"
        );
        assert!(
            hub.fire_command_on_tunnel(&guard, 8, session_params("old"))
                .await
                .is_err()
        );
        assert_eq!(
            all_commands(&mut second_rx),
            vec![],
            "a start reached the newer stream for the tunnel of the older one"
        );

        let (fresh, _fresh_rx) = open_tunnel(&hub, server, "new").await;
        assert_eq!(fresh.generation(), Some(second));
        hub.fire_command_on_tunnel(&fresh, 8, session_params("new"))
            .await
            .expect("the newer stream owns the tunnel");
        assert_eq!(all_commands(&mut second_rx), vec![(8, "new".to_string())]);
        assert_eq!(
            starts_of(&mut first_rx, "new"),
            0,
            "the start of the newer tunnel went to the older stream"
        );
    })
    .await;
}

/// A start command is in flight (the generation matched, nothing sent yet) when a newer stream
/// registers and sweeps the tunnel. The command must not reach the newer stream, and the tunnel
/// is not left open.
#[tokio::test]
async fn a_start_in_flight_when_a_newer_stream_registers_never_reaches_the_newer_stream() {
    bounded("start in flight", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (first, _first_rx) = open_stream(&hub, server).await;
        let (guard, mut tunnel_rx) = open_tunnel_with_stop(&hub, server, "term", 9).await;
        assert_eq!(guard.generation(), Some(first));
        let gate = hub.gate_tunnel_step(TunnelStep::BeforeStartSend);
        let guard = Arc::new(guard);
        let mut firing = {
            let (hub, guard) = (hub.clone(), guard.clone());
            tokio::spawn(async move {
                hub.fire_command_on_tunnel(&guard, 8, session_params("term"))
                    .await
            })
        };
        // the generation matched, the sender is taken (a start that is refused before the gate fails
        // the test at once instead of waiting for it)
        tokio::select! {
            () = gate.reached() => {}
            refused = &mut firing => panic!("the start of the current stream was refused: {refused:?}"),
        }
        let (second, mut second_rx) = open_stream(&hub, server).await; // replaces and sweeps
        assert_eq!(second, first + 1);
        gate.release();
        let _ = firing.await.expect("start task");

        assert_eq!(
            all_commands(&mut second_rx),
            vec![],
            "a start of generation {first} reached the stream of generation {second}"
        );
        assert!(guard.agent_stream_ended() && is_closed(&mut tunnel_rx));
        assert_eq!(hub.tunnel_count().await, 0);
        // a start sent after the replacement is refused outright
        assert!(
            hub.fire_command_on_tunnel(&guard, 8, session_params("term"))
                .await
                .is_err()
        );
        assert_eq!(all_commands(&mut second_rx), vec![]);
    })
    .await;
}

/// A tunnel opened on the NEWER stream: it takes the write lock of the registry first (the
/// generation not read yet), the newer stream registers (its sweep waits for the registry), then
/// the tunnel reads the newer generation. The sweep that follows (it closes the OLDER generations
/// only) must keep it, and its start must go to the newer stream and to nobody else.
#[tokio::test]
async fn a_tunnel_recorded_on_the_newer_generation_before_the_sweep_survives_and_is_started_there()
{
    bounded("tunnel on the newer generation", async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (first, mut first_rx) = open_stream(&hub, server).await;
        let (old, mut old_rx) = open_tunnel_with_stop(&hub, server, "old", 9).await;
        let gate = hub.gate_tunnel_step(TunnelStep::BeforeGenerationRead);
        let registering = spawn_tunnel(&hub, server, "young");
        gate.reached().await; // holds the registry's write lock, has not read the generation
        let newer = spawn_stream(&hub, server);
        wait_for_generation(&hub, server, Some(first + 1)).await;
        assert!(
            !newer.is_finished(),
            "the sweep ran although the tunnel holds the registry"
        );
        gate.release();
        let (young, mut young_rx) = registering.await.expect("tunnel task");
        let (second, mut second_rx) = newer.await.expect("stream task");

        assert_eq!(
            young.generation(),
            Some(second),
            "recorded on the newer stream"
        );
        assert!(
            !young.agent_stream_ended() && is_open(&mut young_rx),
            "the sweep of the registration closed the tunnel of the stream it created"
        );
        assert!(old.agent_stream_ended() && is_closed(&mut old_rx));
        assert_eq!(
            hub.tunnel_sessions().await,
            vec![("young".to_string(), second)]
        );
        hub.fire_command_on_tunnel(&young, 8, session_params("young"))
            .await
            .expect("the newer stream owns the tunnel");
        assert_eq!(all_commands(&mut second_rx), vec![(8, "young".to_string())]);
        assert_eq!(
            starts_of(&mut first_rx, "young"),
            0,
            "the start of the newer tunnel went to the older stream"
        );
        // and the old tunnel's start still reaches nobody
        assert!(
            hub.fire_command_on_tunnel(&old, 8, session_params("old"))
                .await
                .is_err()
        );
        assert_eq!(all_commands(&mut second_rx), vec![]);
    })
    .await;
}

/// The cleanup of the old stream and the registration of the newer one run while a tunnel is
/// being opened, in both orders (the cleanup first: it removes the registration it owned; the
/// registration first: the cleanup is stale and removes nothing). Both sweeps wait for the
/// registry, which the new tunnel holds after it took the lock and before it read the generation.
/// The tunnel then reads the newer generation: neither sweep (`older than the newer stream`,
/// `equal to the old stream`) may close it, both must have closed the tunnel of the old stream,
/// and the new tunnel is started on the newer stream.
#[tokio::test]
async fn the_cleanup_of_the_old_stream_and_the_registration_of_the_newer_one_keep_the_newer_tunnel()
{
    for cleanup_first in [true, false] {
        bounded("cleanup and registration", async move {
            let hub = AgentHub::new();
            let server = Uuid::new_v4();
            let (first, _first_rx) = open_stream(&hub, server).await;
            let (old, mut old_rx) = open_tunnel_with_stop(&hub, server, "old", 9).await;
            let gate = hub.gate_tunnel_step(TunnelStep::BeforeGenerationRead);
            let registering = spawn_tunnel(&hub, server, "young");
            gate.reached().await;

            let spawn_cleanup = |hub: &Arc<AgentHub>| {
                let hub = hub.clone();
                tokio::spawn(async move { hub.deregister_if_current(server, first).await })
            };
            let (cleaned, newer);
            if cleanup_first {
                cleaned = spawn_cleanup(&hub);
                wait_for_generation(&hub, server, None).await; // removed, parked at its sweep
                newer = spawn_stream(&hub, server);
                wait_for_generation(&hub, server, Some(first + 1)).await;
            } else {
                newer = spawn_stream(&hub, server);
                wait_for_generation(&hub, server, Some(first + 1)).await;
                cleaned = spawn_cleanup(&hub); // stale: the registration is the newer one's
                tokio::task::yield_now().await; // it checked `connections` and parked at its sweep
            }
            assert!(
                !newer.is_finished() && !cleaned.is_finished(),
                "cleanup_first={cleanup_first}: a sweep ran although the tunnel holds the registry"
            );
            gate.release();
            let (young, mut young_rx) = registering.await.expect("tunnel task");
            let (second, mut second_rx) = newer.await.expect("stream task");
            let owned = cleaned.await.expect("cleanup task");
            assert_eq!(owned, cleanup_first, "cleanup_first={cleanup_first}");

            assert_eq!(
                young.generation(),
                Some(second),
                "cleanup_first={cleanup_first}"
            );
            assert!(
                !young.agent_stream_ended() && is_open(&mut young_rx),
                "cleanup_first={cleanup_first}: a sweep closed the tunnel of the newer stream"
            );
            assert!(
                old.agent_stream_ended() && is_closed(&mut old_rx),
                "cleanup_first={cleanup_first}: the old tunnel is left open"
            );
            assert_eq!(
                hub.tunnel_sessions().await,
                vec![("young".to_string(), second)],
                "cleanup_first={cleanup_first}"
            );
            assert_eq!(hub.current_generation(server).await, Some(second));
            assert!(
                hub.fire_command_on_tunnel(&old, 8, session_params("old"))
                    .await
                    .is_err()
            );
            hub.fire_command_on_tunnel(&young, 8, session_params("young"))
                .await
                .expect("the newer stream owns the tunnel");
            assert_eq!(
                all_commands(&mut second_rx),
                vec![(8, "young".to_string())],
                "cleanup_first={cleanup_first}"
            );
        })
        .await;
    }
}
