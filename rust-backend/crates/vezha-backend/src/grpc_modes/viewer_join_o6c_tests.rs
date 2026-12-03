//! VEZHA-36 O6c (F-1, F-2 of the O6b QA): the count of a cancelled viewer join goes back AT the drop, and the leave is one atomic step.
//!
//! * **F-1.** O6b gave the count of a dropped join back from a spawned task. A viewer that joined the same server and feature after the
//!   drop and before that task ran saw the phantom count (2 instead of 1), was not a first viewer, pushed nothing, and the agent was not
//!   told to collect for it until the next tick of the policy loop (up to 30 s). The guard now gives the count back inside `Drop`
//!   (`try_update`), and only the stop debounce is spawned. Two tests: the deterministic repro of the QA on a current-thread runtime
//!   (no scheduler between the drop and the next join, so the old code failed it every time) and the same race on a multi-thread
//!   runtime, bounded to 2 000 trials (the QA's probe made 20 000, 18 197 of them saw the phantom).
//! * **F-2.** `decrement_viewers` clamped with `fetch_sub` and then `store(0)`: a join that landed between the two had its count
//!   erased. It is one `try_update` with a saturating subtraction now. The tests do not depend on how often the scheduler lands in a
//!   window of two instructions: the behaviour of the step is pinned value by value, the race is run in a bounded number of trials
//!   (a count, never a clock) at the level of the atomic and of the hub, and a source scan pins that the step has no absolute store.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::AtomicU32;
use std::task::Poll;
use std::thread;

use vezha_application::{OnDemandFeature, TelemetryViewers};

use super::*;

type Inbox = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
}

fn count_of(hub: &AgentHub, server: Uuid, feature: OnDemandFeature) -> u32 {
    let map = hub
        .viewer_counts
        .try_read()
        .expect("nobody holds the viewer map");
    map.get(&server).map_or(0, |counts| {
        counter_of(counts, feature.as_str())
            .expect("a feature of the closed set")
            .load(Ordering::Relaxed)
    })
}

/// The collectors a `ConfigUpdate` lists, `None` for any other message.
fn collectors(message: &grpc::ServerToAgent) -> Option<Vec<i32>> {
    match &message.payload {
        Some(grpc::server_to_agent::Payload::ConfigUpdate(update)) => update
            .metric_config
            .as_ref()
            .map(|config| config.active_collectors.clone()),
        _ => None,
    }
}

fn lists_processes(message: &grpc::ServerToAgent) -> bool {
    collectors(message)
        .is_some_and(|active| active.contains(&(grpc::CollectionFeature::Processes as i32)))
}

fn drain(inbox: &mut Inbox) -> Vec<grpc::ServerToAgent> {
    let mut messages = Vec::new();
    while let Ok(message) = inbox.try_recv() {
        messages.push(message.expect("no error frame"));
    }
    messages
}

// ---------------------------------------------------------------------------------------------------------------------------------
// F-1
// ---------------------------------------------------------------------------------------------------------------------------------

/// The deterministic repro of the O6b QA (F-1): an agent whose channel of one place is full, the first viewer of processes waits in the
/// push and is dropped, and the NEXT viewer of processes joins before the runtime has run anything. On the code of O6b the count of the
/// dropped join was still there (it went back from a task that had not run): the next viewer answered 2, was not a first viewer, pushed
/// nothing, and the agent was never told to collect processes. Now the count went back at the drop: the next viewer is the first, it
/// waits for room in the push like the dropped one did, and when the agent reads, the agent is told to collect processes.
#[tokio::test(start_paused = true)]
async fn a_viewer_joining_right_after_a_cancelled_first_join_is_a_first_viewer() {
    let hub = AgentHub::new();
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, mut inbox) = mpsc::channel(1);
    let _registration = hub.register(server, tx).await;
    // another collector's first viewer takes the only place of the channel: the agent reads nothing now
    directory
        .viewer_joined(server, OnDemandFeature::Containers)
        .await;

    let mut a = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
    assert!(
        poll_once(&mut a).await.is_pending(),
        "the push of the first viewer waits for room"
    );
    assert_eq!(count_of(&hub, server, OnDemandFeature::Processes), 1);
    drop(a);
    // (nothing yielded since the drop: no task of the runtime has run)
    assert_eq!(
        count_of(&hub, server, OnDemandFeature::Processes),
        0,
        "the count of the dropped join went back AT the drop, not from a task that has not run yet"
    );

    let mut b = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
    assert!(
        poll_once(&mut b).await.is_pending(),
        "the next viewer is the FIRST (it pushes and waits for room); on O6b it answered 2 at once and pushed nothing"
    );
    // the agent reads: the place of the first push is free, B's push goes in
    let first = inbox
        .recv()
        .await
        .expect("the agent reads")
        .expect("no error frame");
    assert!(
        !lists_processes(&first),
        "the first message is the push of containers"
    );
    assert_eq!(b.await, 1, "the next viewer is the first viewer");
    let told = drain(&mut inbox);
    assert!(
        told.iter().any(lists_processes),
        "the agent is told to collect processes for the next viewer (on O6b it never was): {told:?}"
    );
    assert_eq!(count_of(&hub, server, OnDemandFeature::Processes), 1);
}

/// The same race on a multi-thread runtime, as the QA probe ran it: the first join waits at the stop debounce's lock (held by the
/// test), is dropped there, and the next viewer joins from another worker at once. 2 000 trials, each on a hub of its own with a healthy
/// agent: the next viewer is ALWAYS the first (it answers 1 and the agent is told to collect processes). The number of trials is a count,
/// not a clock; on the code of O6b the compensation task raced the next viewer, and most trials saw the phantom count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_viewer_joining_from_another_thread_right_after_a_dropped_join_never_sees_its_count() {
    const TRIALS: usize = 2_000;
    let mut phantoms = 0;
    for _ in 0..TRIALS {
        let hub = AgentHub::new();
        let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
        let server = Uuid::new_v4();
        let (tx, mut inbox) = mpsc::channel(8);
        let _registration = hub.register(server, tx).await;

        let held = hub.stop_debounce.write().await;
        let mut a = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
        assert!(
            poll_once(&mut a).await.is_pending(),
            "the join waits at the lock the test holds"
        );
        drop(a);
        let next = tokio::spawn({
            let directory = directory.clone();
            async move {
                directory
                    .viewer_joined(server, OnDemandFeature::Processes)
                    .await
            }
        });
        drop(held);
        let answer = next.await.expect("the next viewer's task does not panic");
        let told = drain(&mut inbox);
        if answer != 1 || !told.iter().any(lists_processes) {
            phantoms += 1;
        }
        assert_eq!(
            count_of(&hub, server, OnDemandFeature::Processes),
            1,
            "only the next viewer's count is left"
        );
    }
    assert_eq!(
        phantoms, 0,
        "the next viewer saw the count of the dropped join in {phantoms} of {TRIALS} trials"
    );
}

/// The count goes back inside the drop even on a thread with no runtime (the O6b guard gave it back only from a task, so there it
/// never did): the debounce is not armed (a task cannot be spawned), nothing panics, the count is zero.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_on_a_thread_without_a_runtime_gives_its_count_back_all_the_same() {
    let hub = AgentHub::new();
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, _inbox) = mpsc::channel(1);
    let _registration = hub.register(server, tx).await;
    directory
        .viewer_joined(server, OnDemandFeature::Containers)
        .await;
    let hub_for_thread: &'static Arc<AgentHub> = Box::leak(Box::new(hub.clone()));
    let mut join = Box::pin(hub_for_thread.increment_viewers(server, "processes"));
    assert!(poll_once(&mut join).await.is_pending());
    assert_eq!(count_of(&hub, server, OnDemandFeature::Processes), 1);
    thread::spawn(move || drop(join))
        .join()
        .expect("the drop of a join on a thread with no runtime does not panic");
    assert_eq!(
        count_of(&hub, server, OnDemandFeature::Processes),
        0,
        "the count went back although there was no runtime to spawn the debounce on"
    );
}

/// What the spawned part still does: the count is back at the drop, and the stop debounce is armed from a task (it has to wait for a
/// lock). A viewer held processes, a second join was dropped (the count went 2 -> 1: no debounce), the first leaves (1 -> 0: debounce).
#[tokio::test(start_paused = true)]
async fn the_debounce_of_a_cancelled_last_join_is_armed_from_a_task() {
    let hub = AgentHub::new();
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, _inbox) = mpsc::channel(1);
    let _registration = hub.register(server, tx).await;
    directory
        .viewer_joined(server, OnDemandFeature::Containers)
        .await;

    let mut a = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
    assert!(poll_once(&mut a).await.is_pending());
    drop(a);
    assert_eq!(
        hub.pending_stop_debounces().await,
        0,
        "not armed at the drop"
    );
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        hub.pending_stop_debounces().await,
        1,
        "the spawned task armed the debounce for the zero count"
    );
}

/// A cancelled join that leaves another viewer behind (the count goes 2 -> 1) arms NO debounce: the collector stays on for the viewer
/// that is there.
#[tokio::test(start_paused = true)]
async fn a_cancelled_later_join_arms_no_debounce() {
    let hub = AgentHub::new();
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, _inbox) = mpsc::channel(8);
    let _registration = hub.register(server, tx).await;
    directory
        .viewer_joined(server, OnDemandFeature::Processes)
        .await;

    let held = hub.stop_debounce.write().await;
    let mut later = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
    assert!(poll_once(&mut later).await.is_pending());
    assert_eq!(count_of(&hub, server, OnDemandFeature::Processes), 2);
    drop(later);
    assert_eq!(
        count_of(&hub, server, OnDemandFeature::Processes),
        1,
        "the later viewer's count went back at the drop, the first viewer's stays"
    );
    drop(held);
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        hub.pending_stop_debounces().await,
        0,
        "a viewer is still there: nothing is to be stopped"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// F-2
// ---------------------------------------------------------------------------------------------------------------------------------

/// The step value by value: one less, never below zero, and whether the debounce is due (zero reached or already zero).
#[test]
fn a_release_is_one_saturating_step_and_says_whether_zero_was_reached() {
    for (before, after, zero) in [
        (0, 0, true),
        (1, 0, true),
        (2, 1, false),
        (3, 2, false),
        (u32::MAX, u32::MAX - 1, false),
    ] {
        let counter = AtomicU32::new(before);
        assert_eq!(release_viewer(&counter), zero, "from {before}");
        assert_eq!(counter.load(Ordering::Relaxed), after, "from {before}");
    }
}

/// A join that lands while a leave takes the count to zero keeps its count: with the leave and the join racing from two threads on a
/// counter that one viewer holds, the count is ALWAYS 1 afterwards (the leave's one, the join's one). A `fetch_sub` followed by
/// `store(0)` erases the join's count whenever the join lands between the two; 20 000 trials, a count, not a clock. (The window is two
/// instructions wide: the plant of the report widens it with a `yield_now` to show that this test sees it when it is there.)
#[test]
fn a_join_landing_during_a_release_keeps_its_count() {
    const TRIALS: usize = 20_000;
    let counter = Arc::new(AtomicU32::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let join = thread::spawn({
        let (counter, barrier) = (counter.clone(), barrier.clone());
        move || {
            for _ in 0..TRIALS {
                barrier.wait();
                counter.fetch_add(1, Ordering::Relaxed);
                barrier.wait();
            }
        }
    });
    let mut lost = 0;
    for _ in 0..TRIALS {
        counter.store(1, Ordering::Relaxed);
        barrier.wait();
        release_viewer(&counter);
        barrier.wait();
        if counter.load(Ordering::Relaxed) != 1 {
            lost += 1;
        }
    }
    join.join().expect("the joining thread does not panic");
    assert_eq!(
        lost, 0,
        "a join lost its count in {lost} of {TRIALS} trials"
    );
}

/// The same at the level of the hub: `decrement_viewers` against `increment_viewers` of the same server and feature from two workers,
/// 2 000 trials on a hub of its own, one viewer holds the count at the start: afterwards the count is 1 (the join's).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_landing_during_a_leave_of_the_hub_keeps_its_count() {
    const TRIALS: usize = 2_000;
    let mut lost = 0;
    for _ in 0..TRIALS {
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        hub.increment_viewers(server, "processes").await;
        let leave = tokio::spawn({
            let hub = hub.clone();
            async move { hub.decrement_viewers(server, "processes").await }
        });
        let join = tokio::spawn({
            let hub = hub.clone();
            async move { hub.increment_viewers(server, "processes").await }
        });
        leave.await.expect("the leave does not panic");
        join.await.expect("the join does not panic");
        if count_of(&hub, server, OnDemandFeature::Processes) != 1 {
            lost += 1;
        }
    }
    assert_eq!(
        lost, 0,
        "a join lost its count in {lost} of {TRIALS} trials"
    );
}

/// Behaviour kept: a leave with nobody there is nothing for the count (it stays at zero: no wrap-around) and still arms the debounce, as
/// it always did.
#[tokio::test(start_paused = true)]
async fn a_leave_of_nobody_keeps_zero_and_still_arms_the_debounce() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    for _ in 0..3 {
        hub.decrement_viewers(server, "processes").await;
    }
    assert_eq!(count_of(&hub, server, OnDemandFeature::Processes), 0);
    assert_eq!(hub.pending_stop_debounces().await, 1);
    assert_eq!(
        hub.increment_viewers(server, "processes").await,
        1,
        "the next join is the first viewer"
    );
    // an unknown feature registers nothing, in either direction
    assert_eq!(hub.increment_viewers(server, "nonsense").await, 0);
    hub.decrement_viewers(server, "nonsense").await;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the text of the step and of the guard (scans, read at run time)
// ---------------------------------------------------------------------------------------------------------------------------------

fn production(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n");
    let end = crate::source_corpus::production_end(&text);
    text[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn body<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` not found"));
    let to = text[from..]
        .find(end)
        .unwrap_or_else(|| panic!("`{end}` not found after `{start}`"));
    &text[from..from + to]
}

/// The step that takes a viewer away is ONE atomic read-modify-write with a saturating subtraction: no absolute store, no separate
/// `fetch_sub` (the two-instruction window of F-2 is a thing of the text of the step, which a race test can only sample).
#[test]
fn the_release_step_is_one_try_update_with_no_store() {
    let guard = production("src/grpc_modes/viewer_join_guard.rs");
    let step = body(&guard, "pub(super) fn release_viewer(", "\n}\n");
    assert!(step.contains("try_update("), "{step}");
    assert!(step.contains("saturating_sub(1)"), "{step}");
    assert!(
        !step.contains(".store(") && !step.contains("fetch_sub("),
        "an absolute store or a bare fetch_sub in the step: {step}"
    );
    let config = production("src/grpc_modes/hub_config.rs");
    let leave = body(
        &config,
        "pub async fn decrement_viewers(",
        "pub(super) async fn push_collection_config(",
    );
    assert!(leave.contains("release_viewer("), "{leave}");
    assert!(
        !leave.contains(".store(") && !leave.contains("fetch_sub("),
        "the hub's leave clamps by itself again: {leave}"
    );
}

/// The guard gives the count back INSIDE its drop (no await, no task between the drop and the give-back), and what it spawns is the
/// debounce alone.
#[test]
fn the_guard_gives_the_count_back_inside_its_drop_and_spawns_only_the_debounce() {
    let guard = production("src/grpc_modes/viewer_join_guard.rs");
    let drop_fn = body(&guard, "impl Drop for ViewerJoinGuard", "\n}\n");
    let released = drop_fn
        .find("release_viewer(")
        .expect("the drop gives the count back");
    let spawned = drop_fn
        .find(".spawn(")
        .expect("the drop spawns the debounce");
    assert!(
        released < spawned,
        "the count goes back before anything is spawned"
    );
    assert!(
        !drop_fn[..released].contains("spawn("),
        "nothing is spawned before the count is back"
    );
    let task = &drop_fn[spawned..];
    assert!(task.contains("arm_stop_debounce("), "{task}");
    assert!(
        !task.contains("decrement_viewers(") && !task.contains("release_viewer("),
        "the spawned task gives the count back again, or from a task: {task}"
    );
    assert!(
        !drop_fn[..spawned].contains(".await"),
        "a drop cannot wait, and a wait before the spawn would be the window again"
    );
}
