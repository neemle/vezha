//! VEZHA-36 O6b QA and TL review: the cancel safety of a viewer join, proved a second way that does not depend on the cooperative
//! budget of tokio (the harness of `viewer_join_tests.rs` makes a future pend by burning the budget of its task, so it sees exactly the
//! await points that SPEND budget).
//!
//! Three independent instruments, none of them the author's:
//!
//! 1. **Contention.** A hub lock is held by the test, the join is polled once and pends AT THAT LOCK whatever its budget (a real
//!    contended lock, not an exhausted budget), is dropped there, and the count must be what it was before. One run per lock of the join
//!    path, and one for the wait for room in a full channel, and one for the eviction of a stuck agent after the bound elapsed (a path the
//!    budget harness cannot reach: it never lets the timer fire). Each lock also has a CONTROL run (the same contention, the lock is
//!    released, the join completes and holds its viewer) so that a lock that stopped being on the path turns its test red.
//! 2. **State.** The stop debounce is a state the compensation must restore: a leave arms it, a join cancels it, a cancelled join must
//!    arm it again, and the agent must really be told to stop 5 s later (the author's consequence test covers a count that went from 2 to
//!    1, where no debounce is involved).
//! 3. **Real clients on real timers.** Hundreds of clients on a multi-thread runtime against an agent that reads one message at a time,
//!    each cut at a random instant (a timeout of microseconds, a task abort, a normal end): when the dust settles no viewer is left and the
//!    agent is told to stop.
//!
//! Also the runtime-shutdown and no-runtime exits of the guard's drop.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use vezha_application::testing::InMemoryBus;
use vezha_application::{OnDemandFeature, TelemetryViewers};

use super::*;
use crate::http::telemetry_live::ViewerGuard;

type Inbox = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

#[derive(Clone, Copy, Debug)]
enum Agent {
    Healthy,
    /// Channel of ONE place, taken by the first push; nobody reads.
    Stuck,
    OtherNode,
}

struct Rig {
    hub: Arc<AgentHub>,
    directory: Arc<LocalAgentDirectory>,
    server: Uuid,
    inbox: Option<Inbox>,
    _registration: Option<StreamRegistration>,
}

impl Rig {
    async fn new(agent: Agent, prior: &[OnDemandFeature]) -> Rig {
        let hub = AgentHub::new();
        let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
        let server = Uuid::new_v4();
        let (mut inbox, mut registration) = (None, None);
        match agent {
            Agent::Healthy | Agent::Stuck => {
                let capacity = if matches!(agent, Agent::Stuck) { 1 } else { 16 };
                let (tx, rx) = mpsc::channel(capacity);
                registration = Some(hub.register(server, tx).await);
                inbox = Some(rx);
            }
            Agent::OtherNode => {
                let bus: crate::SharedBus = Arc::new(InMemoryBus::new());
                hub.set_nats_for_config(bus).await;
            }
        }
        for &feature in prior {
            directory.viewer_joined(server, feature).await;
        }
        Rig {
            hub,
            directory,
            server,
            inbox,
            _registration: registration,
        }
    }

    fn counts(&self) -> [u32; 4] {
        counts_of(&self.hub, self.server)
    }
}

/// The counts in the order of `OnDemandFeature::ALL`; `try_read`, so it must not be called while the test holds `viewer_counts`.
fn counts_of(hub: &AgentHub, server: Uuid) -> [u32; 4] {
    let map = hub
        .viewer_counts
        .try_read()
        .expect("nobody holds the viewer map");
    map.get(&server).map_or([0; 4], |counts| {
        [
            counts.processes.load(Ordering::Relaxed),
            counts.services.load(Ordering::Relaxed),
            counts.containers.load(Ordering::Relaxed),
            counts.web_stats.load(Ordering::Relaxed),
        ]
    })
}

async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
}

async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

fn collectors(message: &grpc::ServerToAgent) -> Option<Vec<i32>> {
    match &message.payload {
        Some(grpc::server_to_agent::Payload::ConfigUpdate(update)) => update
            .metric_config
            .as_ref()
            .map(|config| config.active_collectors.clone()),
        _ => None,
    }
}

fn lists(active: &[i32], feature: grpc::CollectionFeature) -> bool {
    active.contains(&(feature as i32))
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 1. contention: the join pends at a real lock and is dropped there
// ---------------------------------------------------------------------------------------------------------------------------------

/// One lock of the join path: the join of the first viewer of processes pends at `$field` held by the test, and
/// (a) dropped there gives back what it took, (b) released instead, completes and holds its viewer (the control).
macro_rules! contended_at {
    ($agent:expr, $field:ident, $reads_counts:expr, $taken_while_pending:expr) => {{
        // (a) the cancel
        let rig = Rig::new($agent, &[]).await;
        let held = rig.hub.$field.write().await;
        let mut join = Box::pin(
            rig.directory
                .viewer_joined(rig.server, OnDemandFeature::Processes),
        );
        assert!(
            poll_once(&mut join).await.is_pending(),
            "{:?}: the join pends at {}",
            $agent,
            stringify!($field)
        );
        if $reads_counts {
            assert_eq!(
                rig.counts()[0],
                $taken_while_pending,
                "{:?}: the count at the instant the join pends at {}",
                $agent,
                stringify!($field)
            );
        }
        drop(join);
        drop(held);
        settle().await;
        assert_eq!(
            rig.counts(),
            [0; 4],
            "{:?}: the join dropped at {} gave back what it took",
            $agent,
            stringify!($field)
        );
        // the hub is whole: the next join is the first viewer again
        assert_eq!(
            rig.directory
                .viewer_joined(rig.server, OnDemandFeature::Processes)
                .await,
            1
        );

        // (b) the control: the same contention, released, completes
        let rig = Rig::new($agent, &[]).await;
        let held = rig.hub.$field.write().await;
        let mut join = Box::pin(
            rig.directory
                .viewer_joined(rig.server, OnDemandFeature::Processes),
        );
        assert!(poll_once(&mut join).await.is_pending());
        drop(held);
        assert_eq!(
            join.await,
            1,
            "{:?}: released, the join completes ({})",
            $agent,
            stringify!($field)
        );
        assert_eq!(rig.counts(), [1, 0, 0, 0]);
    }};
}

#[tokio::test(start_paused = true)]
async fn a_join_dropped_while_a_hub_lock_of_its_path_is_held_gives_its_count_back() {
    // before the count is taken: the viewer map itself (nothing was taken: the count stays zero)
    contended_at!(Agent::Healthy, viewer_counts, false, 0);
    // after the count is taken (it is 1 while the join pends)
    contended_at!(Agent::Healthy, stop_debounce, true, 1);
    contended_at!(Agent::Healthy, cluster_collectors, true, 1);
    contended_at!(Agent::Healthy, remote_on_demand, true, 1);
    contended_at!(Agent::Healthy, connections, true, 1);
    contended_at!(Agent::OtherNode, nats_for_config, true, 1);
}

/// The join of a later viewer (which pushes nothing) pends only at the viewer map and the debounce's lock; both give back what they took
/// and none steals the viewer that is there.
#[tokio::test(start_paused = true)]
async fn a_later_viewer_dropped_at_a_lock_leaves_the_earlier_viewer_alone() {
    let rig = Rig::new(Agent::Healthy, &[OnDemandFeature::Processes]).await;
    let before = rig.counts();
    assert_eq!(before, [1, 0, 0, 0]);
    let held = rig.hub.stop_debounce.write().await;
    let mut join = Box::pin(
        rig.directory
            .viewer_joined(rig.server, OnDemandFeature::Processes),
    );
    assert!(poll_once(&mut join).await.is_pending());
    assert_eq!(rig.counts(), [2, 0, 0, 0], "the second count is taken");
    drop(join);
    drop(held);
    settle().await;
    assert_eq!(
        rig.counts(),
        before,
        "given back, and the first viewer stays"
    );
}

/// The wait for room in a full channel, dropped: the count is given back and the NEXT join is a first viewer that waits again.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_in_the_wait_for_room_gives_its_count_back() {
    let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
    let before = rig.counts();
    let mut join = Box::pin(
        rig.directory
            .viewer_joined(rig.server, OnDemandFeature::Processes),
    );
    assert!(poll_once(&mut join).await.is_pending());
    assert_eq!(rig.counts(), [1, 0, 1, 0]);
    drop(join);
    settle().await;
    assert_eq!(rig.counts(), before);
    let mut again = Box::pin(
        rig.directory
            .viewer_joined(rig.server, OnDemandFeature::Processes),
    );
    assert!(
        poll_once(&mut again).await.is_pending(),
        "the next join is the first viewer again"
    );
}

/// The path the budget harness cannot reach: the wait for room ENDS (the bound elapsed, nothing moved) and the hub drops the stuck
/// agent's registration, which takes a lock; the join pends there (the lock is held) and is dropped inside the eviction.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_inside_the_eviction_of_a_stuck_agent_gives_its_count_back() {
    let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
    rig.hub.set_agent_send_timeout(Duration::from_millis(100));
    let before = rig.counts();
    let mut join = Box::pin(
        rig.directory
            .viewer_joined(rig.server, OnDemandFeature::Processes),
    );
    assert!(
        poll_once(&mut join).await.is_pending(),
        "parked in the wait for room"
    );
    let held = rig.hub.connections.write().await;
    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(
        poll_once(&mut join).await.is_pending(),
        "the bound elapsed: the join is now in the eviction, at the lock of the registrations"
    );
    assert_eq!(rig.counts(), [1, 0, 1, 0], "the count is still taken");
    drop(join);
    drop(held);
    settle().await;
    assert_eq!(rig.counts(), before);
}

/// The whole stack: `open_telemetry_stream` (guard first, then a join per feature) dropped while its SECOND join waits at a held lock:
/// the first viewer comes back by the guard, the second by the port, and the viewer that was there before both is not touched.
#[tokio::test(start_paused = true)]
async fn a_stream_open_dropped_in_its_second_join_gives_back_both() {
    // a prior viewer of containers: the first join of the open is a LATER viewer (no push), the second one, processes, is a first
    // viewer: it pushes, and waits at the lock of the cluster's collectors, which the test holds
    let rig = Rig::new(Agent::Healthy, &[OnDemandFeature::Containers]).await;
    let held = rig.hub.cluster_collectors.write().await;
    let mut open = Box::pin(crate::open_telemetry_stream(
        rig.directory.clone(),
        rig.directory.clone(),
        crate::redis_stub::disabled_cache(),
        rig.server,
        crate::TelemetrySections {
            processes: true,
            services: false,
            containers: true,
            web_stats: false,
            stream_web: false,
        },
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        vec![OnDemandFeature::Containers, OnDemandFeature::Processes],
    ));
    assert!(poll_once(&mut open).await.is_pending());
    assert_eq!(
        rig.counts(),
        [1, 0, 2, 0],
        "containers joined, processes is taken and waits"
    );
    drop(open);
    drop(held);
    settle().await;
    assert_eq!(rig.counts(), [0, 0, 1, 0], "only the prior viewer is left");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 2. state: the stop debounce
// ---------------------------------------------------------------------------------------------------------------------------------

/// A viewer left (the debounce is pending), a join cancelled the debounce and was dropped in its push: the compensation takes the count to
/// zero and must ARM the debounce again, so that the agent really is told to stop, 5 s after it. (A compensation that only took the count
/// down would leave the collector on for ever: the debounce the join cancelled is gone, and the leave that armed it has long returned.)
#[tokio::test(start_paused = true)]
async fn a_join_that_cancelled_the_pending_stop_and_was_dropped_re_arms_the_stop() {
    let mut rig = Rig::new(Agent::Stuck, &[]).await;
    rig.hub.set_agent_send_timeout(Duration::from_secs(3600));
    let mut inbox = rig.inbox.take().expect("an inbox");
    let (directory, server) = (rig.directory.clone(), rig.server);

    // X: the first viewer; its push takes the only place of the channel (nobody has read it)
    assert_eq!(
        directory
            .viewer_joined(server, OnDemandFeature::Processes)
            .await,
        1
    );
    // X leaves: the count is zero and the stop is pending for 5 s
    directory
        .viewer_left(server, OnDemandFeature::Processes)
        .await;
    assert_eq!(rig.counts(), [0; 4]);
    assert_eq!(
        rig.hub.stop_debounce.read().await.len(),
        1,
        "the stop of the collector is pending"
    );

    // A: joins (the first viewer again): it CANCELS the pending stop and then waits for room, the channel is full
    let mut join = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
    assert!(poll_once(&mut join).await.is_pending());
    assert_eq!(rig.counts(), [1, 0, 0, 0]);
    assert_eq!(
        rig.hub.stop_debounce.read().await.len(),
        0,
        "the join cancelled the pending stop"
    );

    // A's client leaves while it waits
    drop(join);
    settle().await;
    assert_eq!(rig.counts(), [0; 4], "the count came back");
    assert_eq!(
        rig.hub.stop_debounce.read().await.len(),
        1,
        "the compensation armed the stop again: the collector would otherwise stay on"
    );

    // the agent wakes up and reads: the first push, which switched processes on, then (5 s) the stop
    let on = inbox.try_recv().expect("the push of X").expect("a message");
    assert!(lists(
        &collectors(&on).expect("a config"),
        grpc::CollectionFeature::Processes
    ));
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    assert!(inbox.try_recv().is_err(), "not before the debounce");
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    let off = inbox
        .try_recv()
        .expect("the stop reached the agent after the debounce")
        .expect("a message");
    assert!(
        !lists(
            &collectors(&off).expect("a config"),
            grpc::CollectionFeature::Processes
        ),
        "the stop no longer lists processes"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the exits of the guard's own drop
// ---------------------------------------------------------------------------------------------------------------------------------

/// The runtime goes down while the compensation of a dropped join is spawned and has not run: nothing panics, nothing hangs (the count
/// dies with the process, which is what the guard's comment says).
#[test]
fn a_runtime_dropped_while_the_compensation_waits_neither_panics_nor_hangs() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime");
    let (hub, server) = runtime.block_on(async {
        let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
        let mut join = Box::pin(
            rig.directory
                .viewer_joined(rig.server, OnDemandFeature::Processes),
        );
        assert!(poll_once(&mut join).await.is_pending());
        drop(join); // the compensation is spawned and has not run
        (rig.hub.clone(), rig.server)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    assert!(
        counts_of(&hub, server)[0] <= 1,
        "at most the one count the compensation never got to give back"
    );
}

/// A join future dropped on a thread that has no runtime (a test thread, the end of the process): no spawn is possible, and nothing
/// panics.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_on_a_thread_without_a_runtime_does_not_panic() {
    let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
    let hub: &'static Arc<AgentHub> = Box::leak(Box::new(rig.hub.clone()));
    let server = rig.server;
    let mut join = Box::pin(hub.increment_viewers(server, "processes"));
    assert!(poll_once(&mut join).await.is_pending());
    std::thread::spawn(move || drop(join))
        .join()
        .expect("the drop of a join on a thread with no runtime does not panic");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 3. real clients on real timers
// ---------------------------------------------------------------------------------------------------------------------------------

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// 300 clients on a multi-thread runtime against an agent that reads one message at a time and slowly (a channel of one place, a
/// millisecond per message), so that the pushes of first viewers really wait for room. Each client opens its viewers like the handler
/// does (a `ViewerGuard`, a join per feature) and is cut at a random instant: a timeout of some microseconds (the future is dropped in
/// whatever await it is at), a task abort (dropped wherever it is, also while it holds), or it ends normally. When all are done: no
/// viewer anywhere, and the agent's last configuration no longer lists an on-demand collector.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_cut_at_random_instants_leave_no_viewer_and_the_collector_off() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(1);
    let _registration = hub.register(server, tx).await;
    let last: Arc<std::sync::Mutex<Option<Vec<i32>>>> = Arc::new(std::sync::Mutex::new(None));
    let reader = tokio::spawn({
        let last = last.clone();
        async move {
            while let Some(Ok(message)) = rx.recv().await {
                if let Some(active) = collectors(&message) {
                    *last.lock().expect("the last config") = Some(active);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut clients = Vec::new();
    for client in 0..300_u32 {
        let features: Vec<OnDemandFeature> = OnDemandFeature::ALL
            .iter()
            .copied()
            .filter(|_| next(&mut seed).is_multiple_of(2))
            .collect();
        let start = Duration::from_micros(next(&mut seed) % 3000);
        let patience = Duration::from_micros(next(&mut seed) % 4000);
        let hold = Duration::from_micros(next(&mut seed) % 3000);
        let directory = directory.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(start).await;
            let mut guard = ViewerGuard::new(directory, server);
            let work = async {
                for feature in features {
                    guard.join(feature).await;
                }
                tokio::time::sleep(hold).await;
            };
            // the timeout drops `work` wherever it is; a normal end is a client that stayed
            let _ = tokio::time::timeout(patience, work).await;
            drop(guard);
        });
        if client.is_multiple_of(4) {
            // an abort: the whole task is dropped where it stands (inside a join, or holding)
            let after = Duration::from_micros(next(&mut seed) % 5000);
            let abort = handle.abort_handle();
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                abort.abort();
            });
        }
        clients.push(handle);
    }
    for client in clients {
        let _ = client.await;
    }

    let waited = std::time::Instant::now();
    loop {
        let counts = counts_of(&hub, server);
        let quiet = counts == [0; 4];
        let off = last
            .lock()
            .expect("the last config")
            .as_ref()
            .is_some_and(|active| {
                !lists(active, grpc::CollectionFeature::Processes)
                    && !lists(active, grpc::CollectionFeature::Services)
                    && !lists(active, grpc::CollectionFeature::Containers)
            });
        if quiet && off {
            break;
        }
        assert!(
            waited.elapsed() < Duration::from_secs(40),
            "after the clients ended: counts {counts:?}, the last configuration the agent got: {:?}",
            last.lock().expect("the last config")
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    reader.abort();
}
