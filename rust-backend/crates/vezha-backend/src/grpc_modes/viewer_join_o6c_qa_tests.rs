//! VEZHA-36 O6c QA and TL review: the count and the stop debounce of the hub, attacked with instruments that are not the author's.
//!
//! 1. **A model.** Seeded random sequences of operations (join, join dropped at a held debounce lock, armed guard dropped at a free
//!    lock, leave, time) on a paused clock, each followed by a full settle, against a four-line model of the count and of the debounce
//!    of every (server, feature). After EVERY operation the count and the presence of the debounce in the hub's map must be what the
//!    model says, and the debounce must fire exactly 5 s after the last registration. The author's tests pin single paths; the model
//!    pins their composition (a leave of nobody, a replaced debounce, a debounce that a join cancelled, a dropped join at a lock that is
//!    held and at one that is free, two features of two servers).
//! 2. **A stale arm.** `Drop` spawns the arm of the debounce when the lock is held; the task can run AFTER a later viewer joined, so
//!    a debounce is registered for a count that is not zero (D1 of the author). The stop push that this debounce makes must still list
//!    the collector of the viewer that holds it.
//! 3. **Liveness and quiet under contention.** 300 clients on a multi-thread runtime that join, leave, are cut by a timeout of
//!    microseconds or by an abort, while another task holds the debounce lock at random and an agent reads one message per millisecond:
//!    no deadlock (the whole run is bounded), no count is left, the map drains on real 5 s timers, the agent is last told to collect
//!    nothing on demand.
//! 4. **Runtime shutdown** with a join armed at a FREE lock (the `try_write` branch registers a debounce with `tokio::spawn` while the
//!    runtime is going down) and at a held one, on both runtime flavours: no panic, no hang.
//! 5. **Guard at an extreme count**: `u32::MAX` viewers and the drop of an armed guard.
//!
//! The pieces are bounded by a count of trials and by one timeout against a hang; no assertion is a duration.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use vezha_application::{OnDemandFeature, TelemetryViewers};

use super::*;

async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
}

async fn settle() {
    for _ in 0..40 {
        tokio::task::yield_now().await;
    }
}

fn count_in(hub: &AgentHub, server: Uuid, feature: &'static str) -> u32 {
    let map = hub
        .viewer_counts
        .try_read()
        .expect("nobody holds the viewer map");
    map.get(&server).map_or(0, |counts| {
        counter_of(counts, feature)
            .expect("a feature of the closed set")
            .load(Ordering::Relaxed)
    })
}

fn has_debounce(hub: &AgentHub, server: Uuid, feature: &'static str) -> bool {
    hub.stop_debounce
        .try_read()
        .expect("nobody holds the debounce map")
        .contains_key(&(server, feature))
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

fn on_demand(list: &[i32]) -> Vec<i32> {
    let on_demand = [
        grpc::CollectionFeature::Processes as i32,
        grpc::CollectionFeature::Containers as i32,
        grpc::CollectionFeature::Services as i32,
    ];
    list.iter()
        .copied()
        .filter(|feature| on_demand.contains(feature))
        .collect()
}

/// xorshift64*: the sequences are the same on every run, a failure names its seed.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 1. the model
// ---------------------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
struct Cell {
    count: u32,
    /// `Some(age in seconds)` while a debounce is registered.
    debounce: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Join,
    JoinDroppedAtAHeldLock,
    ArmedGuardDroppedAtAFreeLock,
    Leave,
    Time(u64),
}

/// One sequence of `steps` operations over two servers and two features; every step is checked.
async fn run_sequence(seed: u64, steps: usize) {
    let hub = AgentHub::new();
    let servers = [Uuid::new_v4(), Uuid::new_v4()];
    let features: [&'static str; 2] = ["processes", "web_stats"];
    let mut model: HashMap<(usize, usize), Cell> = HashMap::new();
    let mut rng = Rng::new(seed);
    let mut log: Vec<String> = Vec::new();
    for step in 0..steps {
        let (s, f) = (rng.below(2) as usize, rng.below(2) as usize);
        let (server, feature) = (servers[s], features[f]);
        let op = match rng.below(10) {
            0..=2 => Op::Join,
            3 | 4 => Op::JoinDroppedAtAHeldLock,
            5 => Op::ArmedGuardDroppedAtAFreeLock,
            6..=7 => Op::Leave,
            _ => Op::Time([1, 2, 3, 4, 5, 6][rng.below(6) as usize]),
        };
        log.push(format!("{step}: {op:?} on server {s} feature {feature}"));
        match op {
            Op::Join => {
                let answer = hub.increment_viewers(server, feature).await;
                let cell = model.entry((s, f)).or_default();
                cell.count += 1;
                // a join takes the lock after its count and removes (cancels) the debounce of the pair
                cell.debounce = None;
                assert_eq!(answer, cell.count, "seed {seed}: {log:#?}");
            }
            Op::JoinDroppedAtAHeldLock => {
                let held = hub.stop_debounce.write().await;
                let mut join = Box::pin(hub.increment_viewers(server, feature));
                assert!(
                    poll_once(&mut join).await.is_pending(),
                    "seed {seed}: the join waits at the lock the test holds: {log:#?}"
                );
                assert_eq!(
                    count_in(&hub, server, feature),
                    model.get(&(s, f)).map_or(0, |c| c.count) + 1,
                    "seed {seed}: the join holds its count while it waits: {log:#?}"
                );
                drop(join);
                // the count is back AT the drop, the lock is still held
                assert_eq!(
                    count_in(&hub, server, feature),
                    model.get(&(s, f)).map_or(0, |c| c.count),
                    "seed {seed}: the count is back at the drop: {log:#?}"
                );
                drop(held);
                settle().await;
                let cell = model.entry((s, f)).or_default();
                if cell.count == 0 {
                    // the count reached zero: the task of the drop registers the debounce
                    cell.debounce = Some(0);
                }
            }
            Op::ArmedGuardDroppedAtAFreeLock => {
                let counts = hub
                    .viewer_counts
                    .write()
                    .await
                    .entry(server)
                    .or_insert_with(|| Arc::new(ViewerCounts::new()))
                    .clone();
                counter_of(&counts, feature)
                    .unwrap()
                    .fetch_add(1, Ordering::Relaxed);
                let guard = ViewerJoinGuard::arm(&hub, &counts, server, feature);
                drop(guard);
                // no await since the drop: the count and the debounce are both there
                let cell = model.entry((s, f)).or_default();
                if cell.count == 0 {
                    cell.debounce = Some(0);
                }
                assert_eq!(
                    count_in(&hub, server, feature),
                    cell.count,
                    "seed {seed}: the guard gave the count back at the drop: {log:#?}"
                );
                assert_eq!(
                    has_debounce(&hub, server, feature),
                    cell.debounce.is_some(),
                    "seed {seed}: the debounce is registered AT the drop when the lock is free: {log:#?}"
                );
                settle().await;
            }
            Op::Leave => {
                hub.decrement_viewers(server, feature).await;
                let cell = model.entry((s, f)).or_default();
                if cell.count <= 1 {
                    cell.count = 0;
                    cell.debounce = Some(0);
                } else {
                    cell.count -= 1;
                }
                assert_eq!(
                    has_debounce(&hub, server, feature),
                    cell.debounce.is_some(),
                    "seed {seed}: a leave that reached zero has registered its debounce when it returns: {log:#?}"
                );
                settle().await;
            }
            Op::Time(seconds) => {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                settle().await;
                for cell in model.values_mut() {
                    if let Some(age) = cell.debounce {
                        let age = age + seconds;
                        cell.debounce = if age >= 5 { None } else { Some(age) };
                    }
                }
            }
        }
        for (s, server) in servers.iter().enumerate() {
            for (f, feature) in features.iter().enumerate() {
                let cell = model.get(&(s, f)).copied().unwrap_or_default();
                assert_eq!(
                    count_in(&hub, *server, feature),
                    cell.count,
                    "seed {seed}, after step {step}, server {s} {feature}: the count: {log:#?}"
                );
                assert_eq!(
                    has_debounce(&hub, *server, feature),
                    cell.debounce.is_some(),
                    "seed {seed}, after step {step}, server {s} {feature}: the debounce ({cell:?}): {log:#?}"
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_count_and_the_debounce_follow_a_model_over_random_sequences() {
    for seed in 1..=300 {
        run_sequence(seed, 45).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 2. a debounce registered for a count that is not zero
// ---------------------------------------------------------------------------------------------------------------------------------

/// The guard dropped while the lock is held spawns the arm; the arm has not run when the lock is released and a later viewer joins at
/// once. The task then registers a debounce for a count of 1 (D1 of the author: harmless). Pinned here: the debounce IS registered
/// (the stale state exists), and when it fires the push it makes still lists the collector of the viewer that holds it; the map empties.
#[tokio::test(start_paused = true)]
async fn a_debounce_armed_late_for_a_held_count_pushes_a_config_that_still_lists_the_collector() {
    let hub = AgentHub::new();
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, mut inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(16);
    let _registration = hub.register(server, tx).await;

    let held = hub.stop_debounce.write().await;
    let mut dropped = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
    assert!(poll_once(&mut dropped).await.is_pending());
    drop(dropped); // count back, the arm is spawned and has not been polled
    drop(held);
    // the later viewer joins BEFORE the arm task has run (nothing yielded: the join takes the free lock itself)
    assert_eq!(
        directory
            .viewer_joined(server, OnDemandFeature::Processes)
            .await,
        1
    );
    settle().await;
    assert_eq!(count_in(&hub, server, "processes"), 1);
    assert!(
        has_debounce(&hub, server, "processes"),
        "the late arm registered a debounce for a count of 1"
    );
    while inbox.try_recv().is_ok() {}
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    let told: Vec<Vec<i32>> = std::iter::from_fn(|| inbox.try_recv().ok())
        .filter_map(|message| collectors(&message.expect("no error frame")))
        .collect();
    assert!(
        !told.is_empty(),
        "the stale debounce fired and pushed a config"
    );
    for list in &told {
        assert!(
            list.contains(&(grpc::CollectionFeature::Processes as i32)),
            "the stop push of a debounce armed late must not switch off the collector of the viewer that holds it: {told:?}"
        );
    }
    assert!(
        !has_debounce(&hub, server, "processes"),
        "the debounce left the map"
    );
    assert_eq!(count_in(&hub, server, "processes"), 1);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 3. liveness and quiet under contention
// ---------------------------------------------------------------------------------------------------------------------------------

/// 300 clients, a lock holder, an agent that reads slowly, real timers. Bounded as a whole (a deadlock fails after 120 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_hundred_clients_and_a_lock_holder_leave_no_viewer_and_a_quiet_hub() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (tx, mut inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(1);
        let _registration = hub.register(server, tx).await;
        let last: Arc<std::sync::Mutex<Option<Vec<i32>>>> = Arc::default();
        let reader = tokio::spawn({
            let last = last.clone();
            async move {
                while let Some(message) = inbox.recv().await {
                    if let Some(list) = collectors(&message.expect("no error frame")) {
                        *last.lock().unwrap() = Some(list);
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let holder = tokio::spawn({
            let hub = hub.clone();
            let running = running.clone();
            async move {
                let mut rng = Rng::new(7);
                while running.load(Ordering::Relaxed) {
                    {
                        let _held = hub.stop_debounce.write().await;
                        for _ in 0..rng.below(4) {
                            tokio::task::yield_now().await;
                        }
                    }
                    tokio::task::yield_now().await;
                }
            }
        });
        let features: [&'static str; 4] = ["processes", "containers", "services", "web_stats"];
        let mut clients = Vec::new();
        for client in 0..300u64 {
            let hub = hub.clone();
            let running = running.clone();
            clients.push(tokio::spawn(async move {
                let mut rng = Rng::new(1000 + client);
                let mut held: Vec<&'static str> = Vec::new();
                while running.load(Ordering::Relaxed) {
                    let feature = features[rng.below(4) as usize];
                    match rng.below(6) {
                        // joined and left
                        0 | 1 => {
                            hub.increment_viewers(server, feature).await;
                            tokio::task::yield_now().await;
                            hub.decrement_viewers(server, feature).await;
                        }
                        // cut by a timeout of microseconds
                        2 | 3 => {
                            let cut = Duration::from_micros(rng.below(400));
                            if tokio::time::timeout(cut, hub.increment_viewers(server, feature))
                                .await
                                .is_ok()
                            {
                                held.push(feature);
                            }
                        }
                        // cut by an abort after a few yields
                        4 => {
                            let task = tokio::spawn({
                                let hub = hub.clone();
                                async move { hub.increment_viewers(server, feature).await }
                            });
                            for _ in 0..rng.below(5) {
                                tokio::task::yield_now().await;
                            }
                            task.abort();
                            if let Ok(_count) = task.await {
                                held.push(feature);
                            }
                        }
                        // a leave of a viewer this client holds
                        _ => {
                            if let Some(feature) = held.pop() {
                                hub.decrement_viewers(server, feature).await;
                            }
                        }
                    }
                }
                for feature in held {
                    hub.decrement_viewers(server, feature).await;
                }
            }));
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        running.store(false, Ordering::Relaxed);
        for client in clients {
            client.await.expect("no client panics");
        }
        holder.await.expect("the lock holder does not panic");
        // every viewer has left: the count of every feature is zero
        for feature in features {
            assert_eq!(
                hub.viewer_counts
                    .read()
                    .await
                    .get(&server)
                    .map_or(0, |counts| counter_of(counts, feature)
                        .unwrap()
                        .load(Ordering::Relaxed)),
                0,
                "{feature}: a viewer is left"
            );
        }
        // the debounces drain on their real 5 s timers (the last ones were registered a moment ago)
        let drained_by = tokio::time::Instant::now() + Duration::from_secs(40);
        while hub.pending_stop_debounces().await != 0 {
            assert!(
                tokio::time::Instant::now() < drained_by,
                "the stop debounces did not drain"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // (a stale timer that was replaced may still be asleep: its push is built from the counts, so it is harmless; give them time)
        tokio::time::sleep(Duration::from_secs(6)).await;
        // one more push so that the last config the agent reads is built from the final counts, then let the agent drain
        hub.push_collection_config(server).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        reader.abort();
        let last = last
            .lock()
            .unwrap()
            .clone()
            .expect("the agent was told something");
        assert_eq!(
            on_demand(&last),
            Vec::<i32>::new(),
            "the agent is left collecting something on demand: {last:?}"
        );
    })
    .await
    .expect("a deadlock: the run did not end within 120 s");
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 4. runtime shutdown
// ---------------------------------------------------------------------------------------------------------------------------------

/// A join pends in the push (a full channel) while the debounce lock is FREE; the runtime is dropped with the future inside a task. The
/// drop of the guard runs while the runtime shuts down: the `try_write` branch registers the debounce with `tokio::spawn` there.
fn shutdown_with(multi_thread: bool, hold_the_lock: bool) {
    let runtime = if multi_thread {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let (hub, server, counts_ok) = runtime.block_on(async {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (tx, inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(1);
        let registration = hub.register(server, tx).await;
        std::mem::forget(registration);
        std::mem::forget(inbox); // nobody reads: the channel stays full
        // the first viewer of containers takes the only place of the channel
        hub.increment_viewers(server, "containers").await;
        if hold_the_lock {
            // held for ever (a leaked guard of a throw-away hub): the join waits at the lock
            std::mem::forget(hub.stop_debounce.write().await);
        }
        let task = tokio::spawn({
            let hub = hub.clone();
            async move { hub.increment_viewers(server, "processes").await }
        });
        // let the join reach its wait (a multi-thread runtime runs it on a worker: a bounded wait, not a count of yields)
        let mut taken = 0;
        for _ in 0..5000 {
            taken = hub
                .viewer_counts
                .read()
                .await
                .get(&server)
                .map_or(0, |counts| counts.processes.load(Ordering::Relaxed));
            if taken == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // (and a moment more, so that it has really reached the wait after the count)
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::mem::forget(task);
        (hub, server, taken)
    });
    assert_eq!(counts_ok, 1, "the join took its count and waits");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(runtime)));
    assert!(
        outcome.is_ok(),
        "dropping the runtime panicked (multi_thread {multi_thread}, lock held {hold_the_lock})"
    );
    // the guard's drop gave the count back inside the shutdown
    assert_eq!(
        count_in(&hub, server, "processes"),
        0,
        "multi_thread {multi_thread}, lock held {hold_the_lock}: the count is back"
    );
}

#[test]
fn a_runtime_dropped_with_a_join_in_flight_gives_the_count_back_and_does_not_panic() {
    for multi_thread in [false, true] {
        for hold_the_lock in [false, true] {
            shutdown_with(multi_thread, hold_the_lock);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// 5. extreme counts
// ---------------------------------------------------------------------------------------------------------------------------------

/// `u32::MAX` viewers and one armed guard dropped: one less, no wrap, no debounce (the count did not reach zero). A guard dropped at a
/// count of zero (a double compensation that a bug elsewhere would make) leaves zero, never `u32::MAX`, and still registers.
#[tokio::test(start_paused = true)]
async fn an_armed_guard_at_the_extremes_never_wraps() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let counts = Arc::new(ViewerCounts::new());
    hub.viewer_counts
        .write()
        .await
        .insert(server, counts.clone());
    counts.services.store(u32::MAX, Ordering::Relaxed);
    drop(ViewerJoinGuard::arm(&hub, &counts, server, "services"));
    assert_eq!(counts.services.load(Ordering::Relaxed), u32::MAX - 1);
    assert!(!has_debounce(&hub, server, "services"));
    counts.services.store(0, Ordering::Relaxed);
    drop(ViewerJoinGuard::arm(&hub, &counts, server, "services"));
    assert_eq!(
        counts.services.load(Ordering::Relaxed),
        0,
        "a release at zero saturates"
    );
    assert!(has_debounce(&hub, server, "services"));
}
