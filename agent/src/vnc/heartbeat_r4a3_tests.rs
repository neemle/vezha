//! VEZHA-26 R4a-3 (F4b): a wedged RDP bridge goes quiet. The bridge's own 20 ms tick stamps a
//! progress stamp; the heartbeat of its session skips its beat when the stamp of a RUNNING bridge
//! is older than 45 s, so the viewer's 120 s watchdog can fire again.
//!
//! Clock-driven: the paused clock of tokio (`start_paused`) and explicit instants, no sleeping.
//! The manager runs on the doubles of `vnc::testing`; a "bridge" here is the test itself calling
//! `stamp` (what the tick of the real bridge does) or a real bridge thread parked in a host that
//! never answers.

use super::heartbeat::{spawn_watching, BridgeSlot, BridgeStamp, BRIDGE_STALL_AFTER};
use super::testing::{platform, service_platform, RecordingCapture};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;
const EVERY: Duration = Duration::from_secs(15);

async fn settle() {
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
}

async fn pass(d: Duration) {
    tokio::time::advance(d).await;
    settle().await;
}

fn beats(rx: &mut mpsc::Receiver<AgentToServer>) -> usize {
    let mut n = 0;
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            if v.action == i32::from(VncAction::Frame) && v.data.is_empty() {
                n += 1;
            }
        }
    }
    n
}

/// A session's heartbeat over `slot`, and the receiving end of what it sends.
fn watched(slot: &Arc<BridgeSlot>) -> (mpsc::Receiver<AgentToServer>, CancellationToken) {
    let (tx, rx) = mpsc::channel(4096);
    let cancel = CancellationToken::new();
    drop(spawn_watching(
        tx,
        "s".to_owned(),
        EVERY,
        cancel.clone(),
        slot.clone(),
    ));
    (rx, cancel)
}

/// A wait in real time for the bridge of `id` to end and free its input route (it runs on a REAL
/// thread; a tokio sleep would only move the paused clock).
async fn wait_route_freed(mgr: &VncManager, id: &str) {
    for _ in 0..5000 {
        let routed = mgr
            .sessions
            .read()
            .await
            .get(id)
            .is_some_and(|e| e.rdp_input.is_some());
        if !routed {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("the bridge of {id} never ended");
}

// ----- the stamp and the slot, with explicit instants -----------------------------------------

#[tokio::test(start_paused = true)]
async fn a_stamp_is_wedged_only_when_it_is_older_than_45_seconds() {
    assert_eq!(BRIDGE_STALL_AFTER, Duration::from_secs(45));
    let t0 = tokio::time::Instant::now();
    let stamp = BridgeStamp::new();
    let slot = BridgeSlot::default();
    slot.set(stamp.clone());
    assert!(!slot.wedged_at(t0), "fresh");
    assert!(!slot.wedged_at(t0 + Duration::from_secs(44)));
    assert!(
        !slot.wedged_at(t0 + BRIDGE_STALL_AFTER),
        "exactly 45 s is not older than 45 s"
    );
    assert!(
        slot.wedged_at(t0 + BRIDGE_STALL_AFTER + Duration::from_millis(1)),
        "one millisecond more is"
    );
    // a stamp makes it fresh again, at the moment it is made
    stamp.stamp_at(t0 + Duration::from_secs(40));
    assert!(!slot.wedged_at(t0 + Duration::from_secs(85)));
    assert!(slot.wedged_at(t0 + Duration::from_secs(85) + Duration::from_millis(1)));
}

#[tokio::test(start_paused = true)]
async fn a_stamp_never_moves_backwards() {
    let t0 = tokio::time::Instant::now();
    let stamp = BridgeStamp::new();
    stamp.stamp_at(t0 + Duration::from_secs(10));
    stamp.stamp_at(t0 + Duration::from_secs(5)); // a late writer with an older clock reading
    assert_eq!(stamp.age_at(t0 + Duration::from_secs(10)), Duration::ZERO);
    assert_eq!(
        stamp.age_at(t0 + Duration::from_secs(30)),
        Duration::from_secs(20)
    );
    // an instant before the stamp is no age at all, not an underflow
    assert_eq!(stamp.age_at(t0), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn no_bridge_or_a_cleared_slot_is_never_wedged() {
    let t0 = tokio::time::Instant::now();
    let slot = BridgeSlot::default();
    assert!(
        !slot.wedged_at(t0 + Duration::from_secs(10_000)),
        "no bridge"
    );
    slot.set(BridgeStamp::new());
    assert!(
        slot.wedged_at(t0 + Duration::from_secs(10_000)),
        "an old one"
    );
    slot.clear();
    assert!(
        !slot.wedged_at(t0 + Duration::from_secs(10_000)),
        "the bridge ended: the login form"
    );
}

// ----- the heartbeat over a slot ---------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_healthy_bridge_keeps_the_heartbeat_going() {
    // the bridge's tick stamps every 20 ms; here every 5 s is far less than it does and still
    // enough: ten minutes, every beat delivered
    let slot = Arc::new(BridgeSlot::default());
    let stamp = BridgeStamp::new();
    slot.set(stamp.clone());
    let (mut rx, cancel) = watched(&slot);
    settle().await;
    let mut total = 0;
    for _ in 0..120 {
        pass(Duration::from_secs(5)).await;
        stamp.stamp();
        total += beats(&mut rx);
    }
    assert_eq!(total, 40, "a beat every 15 s for ten minutes");
    cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_bridge_whose_stamp_is_older_than_45_seconds_silences_the_heartbeat_and_it_resumes_with_the_stamp(
) {
    let slot = Arc::new(BridgeSlot::default());
    let stamp = BridgeStamp::new(); // the bridge starts, stamps, and then wedges
    slot.set(stamp.clone());
    let (mut rx, cancel) = watched(&slot);
    settle().await;
    // 15, 30 and 45 s: the stamp is 15, 30 and 45 s old, not older than 45 s: three beats
    let mut first_minute = 0;
    for _ in 0..4 {
        pass(EVERY).await;
        first_minute += beats(&mut rx);
    }
    assert_eq!(
        first_minute, 3,
        "the beat of the 60 s mark is the first one skipped"
    );
    // ten minutes more, not one beat
    for _ in 0..40 {
        pass(EVERY).await;
        assert_eq!(beats(&mut rx), 0, "a wedged bridge's session beat");
    }
    // the bridge moves again: the very next beat is back
    stamp.stamp();
    pass(EVERY).await;
    assert_eq!(beats(&mut rx), 1);
    pass(EVERY).await;
    assert_eq!(beats(&mut rx), 1);
    cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn the_heartbeat_between_two_bridges_goes_on_whatever_the_age_of_the_last_stamp() {
    // the bridge wedges and is stopped (its slot is cleared when it ends): the session sits at the
    // login form and beats again at once, and a NEW bridge brings a new, fresh stamp
    let slot = Arc::new(BridgeSlot::default());
    slot.set(BridgeStamp::new());
    let (mut rx, cancel) = watched(&slot);
    settle().await;
    for _ in 0..8 {
        pass(EVERY).await;
    }
    let _ = beats(&mut rx);
    pass(EVERY).await;
    assert_eq!(
        beats(&mut rx),
        0,
        "silent while the wedged bridge is the session's"
    );
    slot.clear();
    pass(EVERY).await;
    assert_eq!(beats(&mut rx), 1, "the bridge ended: beating again");
    slot.set(BridgeStamp::new());
    for _ in 0..3 {
        pass(EVERY).await;
        assert_eq!(beats(&mut rx), 1, "a new bridge starts fresh");
    }
    pass(EVERY).await;
    assert_eq!(beats(&mut rx), 0, "and wedges in its turn");
    cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_heartbeat_without_a_watched_bridge_is_the_old_one() {
    // `spawn` (no slot given) is what the tests of the earlier slices use: it beats for ever
    let (tx, mut rx) = mpsc::channel(4096);
    let cancel = CancellationToken::new();
    drop(super::heartbeat::spawn(
        tx,
        "s".to_owned(),
        EVERY,
        cancel.clone(),
    ));
    settle().await;
    let mut total = 0;
    for _ in 0..40 {
        pass(EVERY).await;
        total += beats(&mut rx);
    }
    assert_eq!(total, 40);
    cancel.cancel();
}

// ----- through the manager ---------------------------------------------------------------------

/// A host whose `acquire` never answers: the bridge thread of a login on it never gets past the
/// acquire (the stand-in for a bridge that is wedged).
struct HangingHost;

impl rdp_host::HostProvider for HangingHost {
    fn acquire(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<rdp_host::HostGuard, String>> + Send>,
    > {
        Box::pin(std::future::pending())
    }
}

#[tokio::test(start_paused = true)]
async fn a_wedged_bridge_goes_quiet_so_the_viewers_watchdog_fires() {
    // the characterisation test of the R4a-2 QA (F4b) flipped: a bridge that never makes progress
    // left the viewer a message every 15 s for ever, and the 120 s watchdog never fired. Now the
    // session beats while the bridge's stamp is fresh (the first 45 s) and then not at all.
    let (tx, mut rx) = mpsc::channel(4096);
    let platform = platform::VncPlatform::new(
        Arc::new(RecordingCapture::without_screen()),
        Arc::new(HangingHost),
    );
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    settle().await;
    let _ = beats(&mut rx);
    let mut early = 0;
    let mut late = 0;
    for i in 0..40 {
        pass(EVERY).await;
        let n = beats(&mut rx);
        if i < 4 {
            early += n;
        } else {
            late += n;
        }
    }
    assert_eq!(early, 3, "beats while the stamp is not older than 45 s");
    assert_eq!(late, 0, "a wedged bridge still beat after all");
    // the stop ends the session as ever
    mgr.stop_session("s").await;
}

#[tokio::test(start_paused = true)]
async fn a_bridge_that_ended_leaves_the_session_beating_for_ever() {
    // the login form between two bridges: the bridge ended at once on the fake host's refusal, its
    // slot was cleared with its input route, and the old stamp must not silence the session
    // (ten minutes: a stamp left in the slot would have silenced it after the first 45 s)
    let (tx, mut rx) = mpsc::channel(4096);
    let mgr = VncManager::on_platform(tx, service_platform().0);
    mgr.start_session("s", 50, 10).await;
    settle().await;
    mgr.handle_input("s", LOGIN).await;
    wait_route_freed(&mgr, "s").await;
    let _ = beats(&mut rx);
    let mut total = 0;
    for _ in 0..40 {
        pass(EVERY).await;
        total += beats(&mut rx);
    }
    assert!(
        total >= 39,
        "the session fell quiet after its bridge ended ({total} beats)"
    );
    assert!(
        mgr.sessions
            .read()
            .await
            .get("s")
            .is_some_and(|e| !e.bridge.wedged_at(tokio::time::Instant::now())),
        "no bridge, nothing wedged"
    );
}

#[tokio::test(start_paused = true)]
async fn a_legacy_capture_session_is_unaffected() {
    // a session with a running capture loop has no heartbeat and no bridge: no stamp is made for
    // it, nothing can be wedged, and no beat is ever sent (the viewer's 15 s watchdog is its
    // detector, as before R4a-2)
    let (tx, mut rx) = mpsc::channel(4096);
    let mgr = VncManager::on_platform(tx, platform().0);
    mgr.start_session("s", 50, 10).await;
    settle().await;
    for _ in 0..40 {
        pass(EVERY).await;
    }
    assert_eq!(beats(&mut rx), 0);
    assert!(mgr.sessions.read().await.get("s").is_some_and(|e| {
        e.rdp_input.is_none()
            && !e
                .bridge
                .wedged_at(tokio::time::Instant::now() + EVERY * 1000)
    }));
}

#[tokio::test(start_paused = true)]
async fn the_replacement_of_a_session_does_not_inherit_the_stamp_of_the_old_bridge() {
    // a bridge wedges; the viewer reconnects and the backend starts the SAME session id again: the
    // new entry has its own empty slot and its own heartbeat, which beats
    let (tx, mut rx) = mpsc::channel(4096);
    let platform = platform::VncPlatform::new(
        Arc::new(RecordingCapture::without_screen()),
        Arc::new(HangingHost),
    );
    let mgr = VncManager::on_platform(tx, platform);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    settle().await;
    for _ in 0..8 {
        pass(EVERY).await;
    }
    let _ = beats(&mut rx);
    pass(EVERY).await;
    assert_eq!(beats(&mut rx), 0, "the old session's bridge is wedged");
    mgr.start_session("s", 50, 10).await;
    settle().await;
    let _ = beats(&mut rx);
    pass(EVERY).await;
    assert_eq!(beats(&mut rx), 1, "the new session beats");
    mgr.stop_session("s").await;
}

/// Give session `id` a bridge: an input route and a fresh stamp (what `start_rdp` does); returns
/// the route's receiving end (kept alive by the caller) and the weak handle its thread keeps.
async fn attach_bridge(
    mgr: &VncManager,
    id: &str,
) -> (
    mpsc::UnboundedReceiver<Vec<u8>>,
    mpsc::WeakUnboundedSender<Vec<u8>>,
) {
    let (route, receiver) = mpsc::unbounded_channel::<Vec<u8>>();
    let weak = route.downgrade();
    let mut map = mgr.sessions.write().await;
    let entry = map.get_mut(id).unwrap();
    entry.rdp_input = Some(route);
    entry.bridge.set(BridgeStamp::new());
    (receiver, weak)
}

#[tokio::test(start_paused = true)]
async fn only_the_bridge_that_owns_the_route_clears_the_slot_of_a_session() {
    // the old bridge thread of a replaced session ends AFTER the replacement started a bridge of
    // its own: it must not take away the stamp the replacement's heartbeat watches (the route is
    // protected the same way: `old_bridge_ending_after_a_replace_leaves_the_replacements_rdp_input`)
    let (tx, _rx) = mpsc::channel(8);
    let mgr = VncManager::for_test(tx);
    let far = tokio::time::Instant::now() + Duration::from_secs(3600);
    mgr.register_session("s", 50, 10).await;
    let (_old_rx, old) = attach_bridge(&mgr, "s").await;
    mgr.register_session("s", 50, 10).await; // replaced: a new entry, an empty slot
    let (_new_rx, new) = attach_bridge(&mgr, "s").await;
    let mut map = mgr.sessions.write().await;
    clear_rdp_input(&mut map, "s", &old);
    let entry = map.get("s").unwrap();
    assert!(entry.rdp_input.is_some(), "the replacement's route stands");
    assert!(
        entry.bridge.wedged_at(far),
        "the replacement's stamp stands: the old bridge must not clear it"
    );
    clear_rdp_input(&mut map, "s", &new);
    let entry = map.get("s").unwrap();
    assert!(entry.rdp_input.is_none());
    assert!(!entry.bridge.wedged_at(far), "its own end clears its stamp");
}
