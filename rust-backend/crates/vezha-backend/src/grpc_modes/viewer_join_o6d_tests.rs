//! VEZHA-36 O6d (F-2 of the O6c QA): the timer of a stop debounce removes ITS OWN entry of the map, never the entry of
//! a newer debounce.
//!
//! The timer pushes the configuration without the collector and then removes `(server, feature)` from the map. The push
//! waits for room when the agent does not read. A viewer that joins (the join removes the entry and cancels the token,
//! which the timer in its push no longer observes) and leaves (the leave registers a NEWER debounce under the same key)
//! in that time had its entry removed by the first timer: the map read empty while a stop push was still owed. Harmless
//! in production (every stop push is rebuilt from the counts), but it defeats the idiom "no viewer and no debounce in
//! the map: nothing is owed" of the streaming tier. The entry carries the identity of its debounce (`Arc::ptr_eq`) now.
//!
//! The tests run on a paused clock and an in-memory agent whose channel holds one message (a stuck agent): nothing
//! depends on the speed of the host.

use std::time::Duration;

use vezha_application::{OnDemandFeature, TelemetryViewers};

use super::*;

type Inbox = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

struct Rig {
    hub: Arc<AgentHub>,
    directory: Arc<LocalAgentDirectory>,
    server: Uuid,
    inbox: Inbox,
    _registration: StreamRegistration,
}

async fn settle() {
    for _ in 0..40 {
        tokio::task::yield_now().await;
    }
}

fn drain(inbox: &mut Inbox) -> usize {
    std::iter::from_fn(|| inbox.try_recv().ok()).count()
}

/// A hub, its directory and one registered agent whose channel holds ONE message, so a push waits for room until the
/// agent reads.
async fn stuck_agent() -> Rig {
    let hub = AgentHub::new();
    let directory = Arc::new(LocalAgentDirectory::new(hub.clone()));
    let server = Uuid::new_v4();
    let (tx, inbox) = mpsc::channel::<Result<grpc::ServerToAgent, Status>>(1);
    let registration = hub.register(server, tx).await;
    Rig {
        hub,
        directory,
        server,
        inbox,
        _registration: registration,
    }
}

impl Rig {
    async fn join(&self, feature: OnDemandFeature) {
        self.directory.viewer_joined(self.server, feature).await;
    }

    /// (the timer of the debounce this registers is spawned: it arms its sleep when it first runs, so it is run before
    /// the test moves the clock, or the 5 s would count from the moved clock)
    async fn leave(&self, feature: OnDemandFeature) {
        self.directory.viewer_left(self.server, feature).await;
        settle().await;
    }

    async fn pending(&self) -> usize {
        self.hub.pending_stop_debounces().await
    }

    /// D1: a viewer of processes joins and leaves; the agent reads the start push, a viewer of containers fills the
    /// channel again (the agent is stuck) and D1 fires: its stop push waits for room, its entry is still in the map.
    async fn d1_is_mid_push(&mut self) {
        self.join(OnDemandFeature::Processes).await;
        self.leave(OnDemandFeature::Processes).await;
        assert_eq!(self.pending().await, 1, "D1 is registered");
        assert!(self.inbox.recv().await.is_some(), "the start push");
        self.join(OnDemandFeature::Containers).await;
        tokio::time::advance(Duration::from_secs(6)).await;
        settle().await;
        assert_eq!(self.pending().await, 1, "D1 is mid-push");
    }

    /// D2: a viewer of processes joins (D1's entry goes) and is dropped in its own push (the guard gives the count back
    /// and registers D2 at the drop).
    async fn d2_is_registered_by_a_dropped_join(&self) {
        let mut join = Box::pin(
            self.directory
                .viewer_joined(self.server, OnDemandFeature::Processes),
        );
        let waiting = futures_util::poll!(join.as_mut()).is_pending();
        assert!(waiting, "the join waits for room in its push");
        drop(join);
        settle().await;
        assert_eq!(
            self.hub.viewers_held(self.server).await,
            1,
            "only containers is held"
        );
        assert_eq!(self.pending().await, 1, "D2 is registered");
    }
}

/// The deterministic repro of the O6c QA (`scratch_stale_removal_of_a_newer_debounce`). D1 is mid-push. A viewer of
/// the same feature joins (D1's entry goes) and is dropped in its own push (the guard gives the count back and
/// registers D2 at the drop). The agent reads, D1's push goes in and D1's timer ends: D2's entry must still be in the
/// map, and D2 must push 5 s after its registration, after which the map is empty.
#[tokio::test(start_paused = true)]
async fn a_timer_that_ends_after_a_newer_debounce_was_registered_leaves_the_newer_entry() {
    let mut rig = stuck_agent().await;
    rig.d1_is_mid_push().await;
    rig.d2_is_registered_by_a_dropped_join().await;
    // the agent reads: D1's push goes in and D1's timer ends
    assert!(rig.inbox.recv().await.is_some());
    settle().await;
    assert_eq!(
        rig.pending().await,
        1,
        "D1's timer removed the entry of D2: the map reads empty while D2's stop push is still owed"
    );
    // D2 is alive: it pushes 5 s after its registration, and then the map is empty
    drain(&mut rig.inbox);
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    assert!(
        drain(&mut rig.inbox) > 0,
        "D2's stop push was owed and must come"
    );
    settle().await;
    assert_eq!(
        rig.pending().await,
        0,
        "D2's timer removes its own entry after its push"
    );
}

/// The other order: the timer that ends is the NEWEST. A leave, 5 s of silence, the push goes (a free channel) and the
/// entry goes with it: the removal of an own entry still happens (a plant that never removes would leave the map at 1
/// for ever).
#[tokio::test(start_paused = true)]
async fn a_timer_removes_its_own_entry_after_its_push() {
    let mut rig = stuck_agent().await;
    rig.join(OnDemandFeature::Processes).await;
    assert!(rig.inbox.recv().await.is_some(), "the start push");
    rig.leave(OnDemandFeature::Processes).await;
    assert_eq!(rig.pending().await, 1);
    tokio::time::advance(Duration::from_secs(6)).await;
    settle().await;
    assert_eq!(drain(&mut rig.inbox), 1, "the stop push");
    assert_eq!(rig.pending().await, 0);
}

/// A debounce replaced by a leave that follows a join (same key, a newer token) keeps ONE entry, the newest, and the
/// older timer, which the join cancelled before its sleep ended, never pushes: the identity compare must not turn a
/// cancelled timer into a removal.
#[tokio::test(start_paused = true)]
async fn a_cancelled_timer_neither_pushes_nor_removes_the_newer_entry() {
    let mut rig = stuck_agent().await;
    rig.join(OnDemandFeature::Processes).await;
    assert!(rig.inbox.recv().await.is_some(), "the start push");
    rig.leave(OnDemandFeature::Processes).await;
    // 3 s later a viewer comes back and leaves again: D1 is cancelled, D2 registered
    tokio::time::advance(Duration::from_secs(3)).await;
    rig.join(OnDemandFeature::Processes).await;
    assert!(rig.inbox.recv().await.is_some(), "the second start push");
    // (D1's timer sees its cancel before the clock moves: a timer that finds its sleep over AND its cancel at the same
    // poll picks one at random, and that is not what this test is about)
    settle().await;
    rig.leave(OnDemandFeature::Processes).await;
    // 3 s more: D1's 5 s are over, D2's are not
    tokio::time::advance(Duration::from_secs(3)).await;
    settle().await;
    assert_eq!(rig.pending().await, 1, "D2 is still pending");
    assert_eq!(
        drain(&mut rig.inbox),
        0,
        "D1 was cancelled and pushes nothing"
    );
    // D2 fires 5 s after its registration
    tokio::time::advance(Duration::from_secs(3)).await;
    settle().await;
    assert_eq!(drain(&mut rig.inbox), 1, "D2's stop push");
    assert_eq!(rig.pending().await, 0);
}

/// The identity compare is in the text of the timer (a plant that removes by key alone is killed by the first test;
/// this pins the form so that a rewrite that keeps the behaviour but drops the compare is a decision).
#[test]
fn the_timer_removes_the_entry_only_when_it_is_its_own() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/grpc_modes/viewer_join_guard.rs");
    let text = std::fs::read_to_string(path).expect("the guard's source");
    let timer = &text[text.find("tokio::spawn(").expect("the timer")..];
    let timer = &timer[..timer.find("\n        });").expect("the end of the timer")];
    let compare = timer
        .find("Arc::ptr_eq(entry, &cancel)")
        .expect("the timer compares the identity of its entry");
    assert!(
        compare < timer.find(".remove(").expect("the removal"),
        "the removal comes before the compare"
    );
}
