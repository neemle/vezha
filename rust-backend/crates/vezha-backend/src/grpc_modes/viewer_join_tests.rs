//! VEZHA-36 O6b (F-1 of the O6 QA): a viewer join that is dropped in the middle gives its count back, against the REAL hub.
//!
//! The defect: `AgentHub::increment_viewers` takes the count first and then awaits (the stop debounce's lock, and for the first viewer of
//! a collector the push of the configuration, which waits for room in the agent's channel); a caller that is dropped at one of those
//! awaits (the client of a live-telemetry stream left while the agent is slow) kept the count, so the next viewer's leave took it from
//! 2 to 1 and never to 0, no stop was pushed and the collector ran on the agent until the backend restarted.
//!
//! The harness is DETERMINISTIC and has no sleep: every lock, channel and timer of tokio spends one unit of the task's cooperative budget
//! (128 at the start of a task), and a resource that finds none returns `Pending`. So a fresh task that burns `128 - room` units and then
//! polls the future ONCE with `room` left makes the future pend at its `room`-th resource, whatever it is; sweeping `room` from 0 up
//! until the future completes drops it at EVERY await point that can pend, one by one, with nothing racing and nothing timed. The
//! calibration test pins that the harness leaves exactly the room it is asked for (a tokio that counts differently turns it red instead
//! of making the sweep vacuous), and every sweep asserts that it found cancel points and that the count was really taken at some of them.

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::Duration;

use vezha_application::testing::InMemoryBus;
use vezha_application::{OnDemandFeature, TelemetryViewers};

use super::*;

/// The budget a task starts a poll with (tokio's `Budget::initial`): the calibration test pins it.
const TASK_BUDGET: u32 = 128;

/// One drive of a future: a fresh task, `room` units of the cooperative budget, ONE poll of the future built by `make`. A future that is
/// not done is DROPPED (the cancel) and `probe` reads the state AT the cancel point, the future still alive and pending (O6c: the count
/// is back inside the drop, so after it there is nothing left to see). Returns the output of a future that completed.
async fn drive<F, T, P>(
    room: u32,
    make: impl FnOnce() -> F + Send + 'static,
    probe: impl FnOnce() -> P + Send + 'static,
) -> (Option<T>, P)
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
    P: Send + 'static,
{
    assert!(room < TASK_BUDGET, "the room is below the task's budget");
    tokio::spawn(async move {
        for _ in 0..(TASK_BUDGET - room) {
            tokio::task::consume_budget().await;
        }
        let mut future = Box::pin(make());
        match poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await {
            Poll::Ready(output) => (Some(output), probe()),
            Poll::Pending => {
                // the state AT the cancel point, the future still alive and pending: since O6c the guard gives the count back inside
                // the drop, so a probe after it would no longer see what the join had taken (`viewer_join_o6c_tests` pins that the
                // count is back right after the drop)
                let at_the_cancel = probe();
                drop(future);
                (None, at_the_cancel)
            }
        }
    })
    .await
    .expect("the drive task does not panic")
}

/// Lets every task that is ready run (the compensation of a dropped join is one): yields, no sleep and no clock.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// How the agent of the server is, for a rig.
#[derive(Clone, Copy, Debug)]
enum Agent {
    /// Connected here, with room in its channel: a push goes in at once.
    Healthy,
    /// Connected here, its channel of ONE place full (the first push took it) and nobody reading: a push waits for room.
    Stuck,
    /// Not connected here: the push travels over the bus (an in-memory one).
    OtherNode,
}

type Inbox = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

/// A hub with one server and its agent.
struct Rig {
    hub: Arc<AgentHub>,
    directory: Arc<LocalAgentDirectory>,
    server: Uuid,
    inbox: Option<Inbox>,
    _registration: Option<StreamRegistration>,
}

impl Rig {
    /// `prior`: joins that COMPLETED before the join under test (their viewers stay for the whole run).
    async fn new(agent: Agent, prior: &[OnDemandFeature]) -> Rig {
        let hub = AgentHub::new();
        let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
        let server = Uuid::new_v4();
        let (mut inbox, mut registration) = (None, None);
        match agent {
            Agent::Healthy => {
                let (tx, rx) = mpsc::channel(16);
                registration = Some(hub.register(server, tx).await);
                inbox = Some(rx);
            }
            Agent::Stuck => {
                let (tx, rx) = mpsc::channel(1);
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

fn slot(feature: OnDemandFeature) -> usize {
    OnDemandFeature::ALL
        .iter()
        .position(|f| *f == feature)
        .expect("a feature of the closed set")
}

/// The four counts of a server in the order of `OnDemandFeature::ALL` (processes, services, containers, web stats); zeros for a server
/// the hub never counted. Read with `try_read`: no await, no budget.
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

/// The counts at a cancel point, the join still alive and pending. A join that pends while it waits for the viewer map itself (the
/// future of an `RwLock` acquire that is queued) makes `try_read` fail: it has taken nothing yet, so `untaken` (what the counts were)
/// is the answer there.
fn counts_at_a_cancel(hub: &AgentHub, server: Uuid, untaken: [u32; 4]) -> [u32; 4] {
    match hub.viewer_counts.try_read() {
        Ok(map) => map.get(&server).map_or([0; 4], |counts| {
            [
                counts.processes.load(Ordering::Relaxed),
                counts.services.load(Ordering::Relaxed),
                counts.containers.load(Ordering::Relaxed),
                counts.web_stats.load(Ordering::Relaxed),
            ]
        }),
        Err(_) => untaken,
    }
}

/// What a sweep over the rooms found.
#[derive(Debug)]
struct Swept {
    /// The rooms at which the future was dropped (cancel points that the sweep tried).
    cancelled: u32,
    /// Of them: the rooms at which the count was already taken when the future was dropped (the probe at the cancel point).
    taken: u32,
    /// The room at which the future first completed (`None`: it never did, the agent is stuck).
    completed_at: Option<u32>,
}

/// Drops the join of `feature` at every await point it can pend at, one run each on a fresh rig, and asserts after each: the count is
/// what it was before the join, the hub is whole (the next join is the first, its leave pairs), and a viewer of the SAME feature that
/// completed before the join is untouched (a compensation for a join that took nothing would steal it).
async fn sweep_the_join(
    agent: Agent,
    prior: &[OnDemandFeature],
    feature: OnDemandFeature,
    last_room: u32,
) -> Swept {
    let mut swept = Swept {
        cancelled: 0,
        taken: 0,
        completed_at: None,
    };
    for room in 0..=last_room {
        let rig = Rig::new(agent, prior).await;
        let before = rig.counts();
        let (directory, server) = (rig.directory.clone(), rig.server);
        let hub = rig.hub.clone();
        let (done, right_after) = drive(
            room,
            move || async move { directory.viewer_joined(server, feature).await },
            move || counts_at_a_cancel(&hub, server, before),
        )
        .await;
        settle().await;
        let after = rig.counts();
        match done {
            Some(count) => {
                let mut expected = before;
                expected[slot(feature)] += 1;
                assert_eq!(
                    count,
                    expected[slot(feature)],
                    "{agent:?} {prior:?} {feature:?}: the join that completed answers the count after it (room {room})"
                );
                assert_eq!(
                    after, expected,
                    "{agent:?} {prior:?} {feature:?}: a join that completed keeps its viewer (room {room})"
                );
                swept.completed_at = Some(room);
                return swept;
            }
            None => {
                swept.cancelled += 1;
                if right_after != before {
                    swept.taken += 1;
                }
                assert_eq!(
                    after, before,
                    "{agent:?} {prior:?} {feature:?}: a join dropped at its await point number {room} kept its count (before {before:?}, \
                     right after the drop {right_after:?}, after the compensation {after:?})"
                );
                // the hub is whole: the next join takes the count from where it was and a leave brings it back
                // (a stuck agent makes the join of a first viewer wait: there it is the sweep itself that is the proof)
                if !(matches!(agent, Agent::Stuck) && before[slot(feature)] == 0) {
                    let next = rig.directory.viewer_joined(rig.server, feature).await;
                    assert_eq!(next, before[slot(feature)] + 1, "{agent:?}: the next join");
                    rig.directory.viewer_left(rig.server, feature).await;
                    settle().await;
                    assert_eq!(rig.counts(), before, "{agent:?}: the leave pairs the join");
                }
            }
        }
    }
    swept
}

/// A sweep must have looked at something: points where the join waits, and (when it can complete) points where it had taken its count.
fn assert_found(what: &str, swept: &Swept, at_least: u32, taken: u32) {
    assert!(
        swept.cancelled >= at_least,
        "{what}: the sweep found {} cancel points (at least {at_least} expected): {swept:?}",
        swept.cancelled
    );
    assert!(
        swept.taken >= taken,
        "{what}: the count was taken before the drop at {} of the cancel points (at least {taken} expected): {swept:?}",
        swept.taken
    );
}

/// The harness leaves EXACTLY the room it is asked for: after the burn, `room` more resources are served before the first `Pending`.
#[tokio::test]
async fn the_harness_leaves_exactly_the_room_it_is_asked_for() {
    for room in [0, 1, 2, 7, 64, TASK_BUDGET - 1] {
        let (served, _) = drive(
            room,
            || async {
                let mut served = 0u32;
                loop {
                    let mut one = Box::pin(tokio::task::consume_budget());
                    match poll_fn(|cx| Poll::Ready(one.as_mut().poll(cx))).await {
                        Poll::Ready(()) => served += 1,
                        Poll::Pending => return served,
                    }
                }
            },
            || (),
        )
        .await;
        assert_eq!(served, Some(room), "the room asked for was {room}");
    }
}

/// A future that pends forever is dropped by the drive and reports nothing; one that completes reports its output.
#[tokio::test]
async fn a_drive_drops_what_is_pending_and_returns_what_is_done() {
    let (pending, _) = drive(5, std::future::pending::<u32>, || ()).await;
    assert_eq!(pending, None);
    let (done, _) = drive(5, || async { 7u32 }, || ()).await;
    assert_eq!(done, Some(7));
}

/// The repro of the O6 QA (F-1), without a timer: an agent that reads nothing (one place, taken by the first push), a first join of
/// another collector that waits for room, dropped while it waits; nobody holds that viewer, so the count is zero and the NEXT join of it
/// is the first one again (it pushes, it waits again). On the code of O6 the count stayed 1 and the next join returned 2 at once.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_while_it_waits_for_a_stuck_agent_gives_its_count_back() {
    let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
    assert_eq!(
        rig.counts(),
        [0, 0, 1, 0],
        "the first join took the only place of the channel"
    );
    let (directory, server) = (rig.directory.clone(), rig.server);
    let (done, right_after) = drive(
        TASK_BUDGET - 1,
        move || async move {
            directory
                .viewer_joined(server, OnDemandFeature::Processes)
                .await
        },
        {
            let hub = rig.hub.clone();
            move || counts_at_a_cancel(&hub, server, [0; 4])
        },
    )
    .await;
    assert_eq!(done, None, "the push to a stuck agent waits for room");
    assert_eq!(
        right_after,
        [1, 0, 1, 0],
        "the count was taken when the join was dropped"
    );
    settle().await;
    assert_eq!(
        rig.counts(),
        [0, 0, 1, 0],
        "the dropped join gave its count back; the viewer that was there stays"
    );
    // the next join of processes is the FIRST one again: it pushes (and waits again, the agent is still stuck)
    let (directory, server) = (rig.directory.clone(), rig.server);
    let (again, _) = drive(
        TASK_BUDGET - 1,
        move || async move {
            directory
                .viewer_joined(server, OnDemandFeature::Processes)
                .await
        },
        || (),
    )
    .await;
    assert_eq!(
        again, None,
        "the next join is the first viewer and waits for room again (on O6 it returned 2 at once)"
    );
}

/// The sweep over the healthy agent, for EVERY feature (the hub counts each with its own arm) and for the first viewer of it, the one
/// that pushes the configuration, and for a later one, which does not.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_at_every_await_point_against_a_healthy_agent_gives_back_what_it_took() {
    for feature in OnDemandFeature::ALL {
        let first = sweep_the_join(Agent::Healthy, &[], feature, 100).await;
        assert!(
            first.completed_at.is_some(),
            "{feature:?}: the join completes when nothing is stuck: {first:?}"
        );
        assert_found(&format!("first viewer of {feature:?}"), &first, 7, 5);

        let second = sweep_the_join(Agent::Healthy, &[feature], feature, 100).await;
        assert!(second.completed_at.is_some(), "{feature:?}: {second:?}");
        assert_found(&format!("second viewer of {feature:?}"), &second, 2, 1);
        // (the second viewer pushes nothing: it has fewer places to wait at than the first)
        assert!(
            second.cancelled < first.cancelled,
            "{feature:?}: {first:?} {second:?}"
        );
    }
}

/// An agent of another node: the push is a publish on the bus.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_at_every_await_point_of_a_push_over_the_bus_gives_back_what_it_took() {
    let swept = sweep_the_join(Agent::OtherNode, &[], OnDemandFeature::WebStats, 100).await;
    assert!(swept.completed_at.is_some(), "{swept:?}");
    assert_found("a push over the bus", &swept, 6, 2);
}

/// A stuck agent: the join never completes, and every point it waits at, the first resources and then the wait for room itself, gives
/// the count back.
#[tokio::test(start_paused = true)]
async fn a_join_dropped_at_every_await_point_against_a_stuck_agent_gives_back_what_it_took() {
    let swept = sweep_the_join(
        Agent::Stuck,
        &[OnDemandFeature::Containers],
        OnDemandFeature::Services,
        30,
    )
    .await;
    assert_eq!(swept.completed_at, None, "the agent never reads: {swept:?}");
    assert_eq!(swept.cancelled, 31, "{swept:?}");
    assert_found("a stuck agent", &swept, 31, 20);
}

/// The consequence that matters: a cancelled join does not keep the collector on. A viewer holds processes; a second join is dropped
/// while it waits for the lock of the stop debounce (the count is taken, nothing is pushed yet); the first viewer leaves: the count is
/// zero, so after the debounce the agent is told to stop collecting. On the code of O6 the count stayed 1 and no stop was ever sent.
#[tokio::test(start_paused = true)]
async fn a_cancelled_join_does_not_keep_the_collector_running_after_the_last_viewer_left() {
    let mut rig = Rig::new(Agent::Healthy, &[OnDemandFeature::Processes]).await;
    let mut inbox = rig.inbox.take().expect("a healthy agent has an inbox");
    let on = inbox
        .try_recv()
        .expect("the first viewer switched processes on")
        .expect("a message");
    assert!(lists_processes(&on), "the first push lists processes");

    let held = rig.hub.stop_debounce.write().await;
    let (directory, server) = (rig.directory.clone(), rig.server);
    let (done, right_after) = drive(
        TASK_BUDGET - 1,
        move || async move {
            directory
                .viewer_joined(server, OnDemandFeature::Processes)
                .await
        },
        {
            let hub = rig.hub.clone();
            move || counts_at_a_cancel(&hub, server, [0; 4])
        },
    )
    .await;
    assert_eq!(done, None, "the join waits for the debounce's lock");
    assert_eq!(
        right_after,
        [2, 0, 0, 0],
        "the second viewer's count was taken"
    );
    drop(held);
    settle().await;
    assert_eq!(
        rig.counts(),
        [1, 0, 0, 0],
        "the dropped join gave its count back"
    );

    // the real viewer leaves: the last one, the debounce runs, the agent is told to stop
    rig.directory
        .viewer_left(rig.server, OnDemandFeature::Processes)
        .await;
    assert_eq!(rig.counts(), [0; 4]);
    settle().await;
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    let off = inbox
        .try_recv()
        .expect("the stop was pushed after the debounce")
        .expect("a message");
    assert!(
        !lists_processes(&off),
        "the stop push no longer lists processes"
    );
}

fn lists_processes(message: &grpc::ServerToAgent) -> bool {
    match &message.payload {
        Some(grpc::server_to_agent::Payload::ConfigUpdate(update)) => {
            update.metric_config.as_ref().is_some_and(|config| {
                config
                    .active_collectors
                    .contains(&(grpc::CollectionFeature::Processes as i32))
            })
        }
        _ => false,
    }
}

/// A join that PANICS (or is torn down by the unwinding of its task) while it waits gives its count back: the guard is in the future's
/// own state, so the drop of the unwinding is the cancel.
#[tokio::test(start_paused = true)]
async fn a_join_whose_task_panics_while_it_waits_gives_its_count_back() {
    let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
    let (directory, server) = (rig.directory.clone(), rig.server);
    let task = tokio::spawn(async move {
        let mut join = Box::pin(directory.viewer_joined(server, OnDemandFeature::Processes));
        let polled = poll_fn(|cx| Poll::Ready(join.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "the push waits for room");
        panic!("the task fails while its join waits");
    });
    let failed = task.await.expect_err("the task panicked");
    assert!(failed.is_panic());
    settle().await;
    assert_eq!(rig.counts(), [0, 0, 1, 0]);
}

/// A join that is cut by a timeout (the future is dropped by `tokio::time::timeout`, the clock paused: the wait is the clock's, not the
/// test's) gives its count back.
#[tokio::test(start_paused = true)]
async fn a_join_cut_by_a_timeout_gives_its_count_back() {
    let rig = Rig::new(Agent::Stuck, &[OnDemandFeature::Containers]).await;
    // (the agent's own bound for a push is longer than the caller's)
    assert!(rig.hub.agent_send_timeout() > Duration::from_secs(1));
    let cut = tokio::time::timeout(
        Duration::from_secs(1),
        rig.directory
            .viewer_joined(rig.server, OnDemandFeature::Services),
    )
    .await;
    assert!(
        cut.is_err(),
        "the join waited for room until the timeout cut it"
    );
    settle().await;
    assert_eq!(rig.counts(), [0, 0, 1, 0]);
}

/// The whole stack of the live-telemetry stream: `open_telemetry_stream` (the guard first, then a join per feature) over the REAL port and
/// hub, dropped at every await point of the four joins. Whatever the point, no viewer is left; the one run that completes holds all four
/// until the stream is dropped.
#[tokio::test(start_paused = true)]
async fn a_stream_opened_over_the_real_hub_and_dropped_at_every_await_point_leaves_no_viewer() {
    let all = OnDemandFeature::ALL.to_vec();
    let mut cancelled = 0;
    let mut taken = 0;
    let mut completed = false;
    for room in 0..=TASK_BUDGET - 1 {
        let rig = Rig::new(Agent::Healthy, &[]).await;
        let (directory, server) = (rig.directory.clone(), rig.server);
        let features = all.clone();
        let (stream, right_after) = drive(
            room,
            move || async move {
                crate::open_telemetry_stream(
                    directory.clone(),
                    directory,
                    crate::redis_stub::disabled_cache(),
                    server,
                    crate::TelemetrySections {
                        processes: true,
                        services: true,
                        containers: true,
                        web_stats: true,
                        stream_web: true,
                    },
                    Arc::new(std::sync::atomic::AtomicBool::new(true)),
                    features,
                )
                .await
            },
            {
                let hub = rig.hub.clone();
                move || counts_at_a_cancel(&hub, server, [0; 4])
            },
        )
        .await;
        settle().await;
        match stream {
            None => {
                cancelled += 1;
                if right_after != [0; 4] {
                    taken += 1;
                }
                assert_eq!(
                    rig.counts(),
                    [0; 4],
                    "the stream dropped at its await point number {room} kept viewers (right after the drop {right_after:?})"
                );
            }
            Some(stream) => {
                completed = true;
                assert_eq!(
                    rig.counts(),
                    [1; 4],
                    "the live stream holds a viewer of each feature"
                );
                drop(stream);
                settle().await;
                assert_eq!(
                    rig.counts(),
                    [0; 4],
                    "and gives them back when it is dropped"
                );
                break;
            }
        }
    }
    assert!(completed, "the sweep ended with a stream that opened");
    assert!(
        cancelled >= 25,
        "four joins: the sweep found {cancelled} cancel points"
    );
    assert!(taken >= 10, "the viewers were held at {taken} of them");
}
