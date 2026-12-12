//! VEZHA-26 E-STALL-2 QA: the ending path, the stall clock and F1, through the manager and real
//! loopback sockets (a child of the dev's `stall2` module, so it reuses its doubles).
//!
//! * the stall clock: a bridge that takes one message per 29 s is never ended, one that stops is
//!   ended between 30 s and 31 s after its last take, a flood after a long idle period is not a
//!   stall, two bridges stalled at once are ended once each (the host setting is put back only when
//!   the LAST bridge is gone), a healthy third one is left alone;
//! * the ending: stall and backlog at once, `stop_session` racing the watchdog, an ending while the
//!   REAL bridge is still connecting (a listener that never answers), while a real session loop is
//!   in the reactivation, a viewer that is already gone, an uplink that is full; the watchdog task
//!   does not outlive the bridge;
//! * F1 where the dev's text pins stopped: the write of a REACTIVATION step that fails in the
//!   kernel (EPIPE after a real shutdown of the socket) tells the viewer; a parked one that is
//!   cancelled stays silent; a read that fails in the reactivation tells the viewer too (finding F1,
//!   fixed in E-VIEW-5, the repros are plain tests now);
//! * healthy mixed bursts of 10 000 messages on a bridge that reads.
//!
//! The 30 seconds are virtual (paused clock) in every committed test; the probe that waits the real
//! 30 s is `#[ignore]`d. No test asserts a wall-clock threshold.

use super::*;
use ironrdp_pdu::rdp::capability_sets::{DemandActive, ServerDemandActive};
use ironrdp_pdu::rdp::headers::{ServerDeactivateAll, ShareControlHeader, ShareControlPdu};
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize as Counter;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `secs` virtual seconds, one at a time, letting every task run after each (the watchdog looks
/// every second; a jump of `secs` at once would be one look).
async fn tick(secs: u64) {
    for _ in 0..secs {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }
}

fn take_one(bridge: &ArmedBridge) -> Option<Vec<u8>> {
    bridge
        .queue
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .try_recv()
        .ok()
}

// =============================================================================================
// the stall clock
// =============================================================================================

/// A bridge that is slow but takes input (one message per 29 s) is never ended; when it stops, it is
/// ended between 30 s and 31 s after its LAST take (the watchdog looks every second).
#[tokio::test(start_paused = true)]
async fn qa_a_slow_bridge_taking_one_message_per_29_seconds_is_never_ended() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    for _ in 0..40 {
        w.input(&key_message(true)).await;
    }
    for round in 0..12 {
        tick(29).await;
        assert!(w.registered().await, "alive in round {round}");
        assert!(w.uplink.errors().is_empty());
        assert!(take_one(&bridge).is_some());
    }
    // it stops taking: 29 s after its last take it is still alive ...
    tick(29).await;
    assert!(w.registered().await, "29 s after the last take");
    assert!(w.uplink.errors().is_empty());
    // ... and by 31 s it is ended (the watchdog's look is up to a second late)
    tick(2).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_stalled").await;
}

/// A flood that arrives after a long idle period is not a stall (the clock of an old empty queue
/// must not count), a healthy bridge that drains it is never ended, and the same bridge that then
/// stops is ended 30-31 s after the push that started the wait, not at once.
#[tokio::test(start_paused = true)]
async fn qa_a_flood_after_a_long_idle_period_ends_nothing_and_the_next_stall_starts_a_fresh_clock()
{
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    // 25 minutes of idling under the reaper's 30 (a keepalive every minute, as the viewer sends)
    for _ in 0..25 {
        tick(60).await;
        w.input(b"").await;
    }
    assert!(w.registered().await);
    // a flood, drained every second by a healthy bridge
    for _ in 0..60 {
        for _ in 0..100 {
            w.input(&key_message(true)).await;
        }
        tick(1).await;
        assert_eq!(bridge.drain().len(), 100);
        w.input(b"").await;
    }
    assert!(w.registered().await, "a healthy bridge was ended");
    assert!(w.uplink.errors().is_empty());
    // idle again for 20 minutes
    for _ in 0..20 {
        tick(60).await;
        w.input(b"").await;
    }
    assert!(w.registered().await);
    // one message that nobody takes: 29 s later alive, by 31 s ended
    w.input(&key_message(false)).await;
    tick(29).await;
    assert!(
        w.registered().await,
        "the idle time before the push counted as a stall"
    );
    tick(2).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_stalled").await;
}

// =============================================================================================
// several sessions
// =============================================================================================

/// A bridge per session id: takes the host guard, asks for input once, keeps its queue.
struct MultiArmed {
    queues: Mutex<HashMap<String, input_queue::InputRx>>,
    ended: Mutex<Vec<String>>,
}

impl MultiArmed {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queues: Mutex::new(HashMap::new()),
            ended: Mutex::new(Vec::new()),
        })
    }
    fn started(&self, sid: &str) -> bool {
        self.queues.lock().unwrap().contains_key(sid)
    }
    fn ended(&self, sid: &str) -> bool {
        self.ended.lock().unwrap().iter().any(|s| s == sid)
    }
    fn drain(&self, sid: &str) -> usize {
        let mut queues = self.queues.lock().unwrap();
        let rx = queues.get_mut(sid).unwrap();
        std::iter::from_fn(|| rx.try_recv().ok()).count()
    }
}

impl Bridge for MultiArmed {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let BridgeJob {
                sid,
                cancel,
                mut input_rx,
                host,
                ..
            } = job;
            let guard = host.acquire().await.expect("the fake host");
            let _ = input_rx.try_recv();
            self.queues.lock().unwrap().insert(sid.clone(), input_rx);
            cancel.cancelled().await;
            drop(guard);
            self.ended.lock().unwrap().push(sid);
        })
    }
}

/// What the viewers received, with the session id of every message.
struct Frames {
    rx: mpsc::Receiver<AgentToServer>,
    seen: Vec<(String, i32, Vec<u8>)>,
}

impl Frames {
    fn pump(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            if let Some(agent_to_server::Payload::VncData(d)) = m.payload {
                self.seen.push((d.session_id, d.action, d.data));
            }
        }
    }
    fn errors_of(&mut self, sid: &str) -> Vec<serde_json::Value> {
        self.pump();
        self.seen
            .iter()
            .filter(|(s, a, d)| {
                s == sid && *a == i32::from(VncAction::Frame) && d.first() == Some(&TAG_STATUS)
            })
            .map(|(_, _, d)| serde_json::from_slice::<serde_json::Value>(&d[1..]).unwrap())
            .filter(|v| v["type"] == "rdp_error")
            .collect()
    }
    fn stopped_of(&mut self, sid: &str) -> usize {
        self.pump();
        self.seen
            .iter()
            .filter(|(s, a, _)| s == sid && *a == i32::from(VncAction::Stopped))
            .count()
    }
}

async fn multi_world(
    bridge: Arc<dyn Bridge>,
    ids: &[&str],
) -> (Arc<VncManager>, Frames, Arc<RecHost>) {
    let host = Arc::new(RecHost {
        deny: Mutex::new(1),
        sets: Mutex::new(Vec::new()),
    });
    let provider = RecProvider {
        ops: host.clone(),
        state: Arc::new(HostState::default()),
    };
    let platform = VncPlatform::new(
        Arc::new(RecordingCapture::with_screen()),
        Arc::new(provider),
    )
    .with_bridge(bridge)
    .with_rdp_bridge(true);
    let (tx, rx) = mpsc::channel(200_000);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    for id in ids {
        mgr.start_session(id, 50, 10).await;
        mgr.handle_input(id, LOGIN).await;
    }
    (
        mgr,
        Frames {
            rx,
            seen: Vec::new(),
        },
        host,
    )
}

/// Two bridges stalled at once: each is ended once, with its own error, and told its own `Stopped`;
/// the Remote Desktop setting stays flipped while the third (healthy) bridge holds its guard and is
/// put back when the last one is gone; the healthy one is never touched.
#[tokio::test(start_paused = true)]
async fn qa_two_stalled_bridges_end_once_each_and_the_host_is_restored_by_the_last_one_only() {
    let bridge = MultiArmed::new();
    let (mgr, mut frames, host) = multi_world(bridge.clone(), &["a", "b", "c"]).await;
    for id in ["a", "b", "c"] {
        settle(id, || bridge.started(id)).await;
    }
    for id in ["a", "b", "c"] {
        mgr.handle_input(id, &key_message(true)).await;
    }
    // c is healthy: its bridge takes what waits, every second
    for _ in 0..40 {
        tick(1).await;
        assert!(bridge.drain("c") <= 1);
        mgr.handle_input("c", &key_message(false)).await;
        mgr.handle_input("c", b"").await;
        for id in ["a", "b"] {
            mgr.handle_input(id, b"").await; // keepalives only: nothing more is queued
        }
    }
    settle("a ended", || bridge.ended("a")).await;
    settle("b ended", || bridge.ended("b")).await;
    for id in ["a", "b"] {
        let errors = frames.errors_of(id);
        assert_eq!(errors.len(), 1, "{id}: {errors:?}");
        assert_eq!(errors[0]["code"], "input_stalled");
        assert_eq!(frames.stopped_of(id), 1, "{id}: one Stopped");
        assert!(!mgr.sessions.read().await.contains_key(id));
    }
    assert!(frames.errors_of("c").is_empty());
    assert_eq!(frames.stopped_of("c"), 0);
    assert!(mgr.sessions.read().await.contains_key("c"));
    assert!(!bridge.ended("c"));
    assert_eq!(
        *host.sets.lock().unwrap(),
        vec![0],
        "c still holds its guard: the setting is not put back yet"
    );
    mgr.stop_session("c").await;
    settle("c ended", || bridge.ended("c")).await;
    assert_eq!(
        *host.sets.lock().unwrap(),
        vec![0, 1],
        "put back by the last one, once"
    );
    assert!(
        frames.errors_of("c").is_empty(),
        "a stop on purpose is silent"
    );
}

// =============================================================================================
// double endings
// =============================================================================================

/// The backlog and the stall at the same time (either order): the viewer is told once and gets one
/// `Stopped`; the cause that came first is the one it is told.
#[tokio::test(start_paused = true)]
async fn qa_a_backlog_and_a_stall_at_once_end_the_session_once() {
    for push_first in [true, false] {
        let bridge = ArmedBridge::new();
        let mut w = world(bridge.clone()).await;
        settle("the bridge started", || bridge.started()).await;
        for _ in 0..input_queue::BACKLOG_MESSAGES {
            w.input(&[TAG_AUDIO]).await;
        }
        tick(29).await;
        assert!(w.registered().await);
        let code = if push_first {
            // the watchdog is due (a second later) and the push that overflows comes first
            w.input(&[TAG_AUDIO]).await;
            tick(3).await;
            "input_backlog"
        } else {
            tick(3).await;
            w.input(&[TAG_AUDIO]).await;
            tick(1).await;
            "input_stalled"
        };
        settle("the bridge ended", || bridge.ended()).await;
        w.assert_ended_with(code).await;
        tick(5).await;
        assert_eq!(
            w.uplink.errors().len(),
            1,
            "told once, after the end as well"
        );
        assert_eq!(w.uplink.stopped(), 1);
    }
}

/// `stop_session` first (the viewer left), the watchdog later: no error, one `Stopped`, no second
/// teardown, the guard restored once.
#[tokio::test(start_paused = true)]
async fn qa_a_stop_that_wins_against_the_watchdog_leaves_no_error() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    w.input(&key_message(true)).await;
    tick(29).await;
    // the watchdog is due on the next second; the stop comes first
    tokio::time::advance(Duration::from_secs(1)).await;
    w.mgr.stop_session("s").await;
    tick(5).await;
    settle("the bridge ended", || bridge.ended()).await;
    assert!(
        w.uplink.errors().is_empty(),
        "a stop on purpose says nothing: {:?}",
        w.uplink.errors()
    );
    assert_eq!(w.uplink.stopped(), 1);
    assert_eq!(*w.host.sets.lock().unwrap(), vec![0, 1]);
}

/// The watchdog's own ending first, then the manager's explicit stop and a second `stop_all`: the
/// session is not torn down twice and the viewer hears one `Stopped`.
#[tokio::test(start_paused = true)]
async fn qa_a_stop_after_the_input_ending_is_a_no_op() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    w.input(&key_message(true)).await;
    tick(31).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.mgr.stop_session("s").await;
    w.mgr.stop_session("s").await;
    w.mgr.stop_all().await;
    tick(3).await;
    w.assert_ended_with("input_stalled").await;
}

// =============================================================================================
// the watchdog task does not outlive the bridge
// =============================================================================================

/// A bridge that ends by itself (the login failed, the server closed) and counts its runs.
struct Quick {
    runs: AtomicUsize,
}

impl Bridge for Quick {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let BridgeJob { host, input_rx, .. } = job;
            let guard = host.acquire().await.expect("the fake host");
            drop(input_rx); // the bridge's end of the queue is gone: it ended on its own
            drop(guard);
            self.runs.fetch_add(1, Ordering::SeqCst);
        })
    }
}

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// A bridge that ends by itself: the watchdog sees the queue gone within a second and ends, however
/// often the viewer tries again on the same session.
#[tokio::test(start_paused = true)]
async fn qa_the_watchdog_ends_when_the_bridge_ends_by_itself() {
    let quick = Arc::new(Quick {
        runs: AtomicUsize::new(0),
    });
    let mut w = world(quick.clone()).await;
    settle("the first bridge ran", || {
        quick.runs.load(Ordering::SeqCst) == 1
    })
    .await;
    tick(3).await;
    let base = alive_tasks();
    for run in 2..=6 {
        // the viewer logs in again: a new queue, a new watchdog, a new bridge that ends at once
        w.input(LOGIN).await;
        settle("the next bridge ran", || {
            quick.runs.load(Ordering::SeqCst) == run
        })
        .await;
        tick(3).await;
        assert!(
            w.registered().await,
            "a bridge that ended by itself leaves the session"
        );
        assert_eq!(
            alive_tasks(),
            base,
            "a watchdog outlived its bridge (login {run})"
        );
    }
    assert!(
        w.uplink.errors().is_empty(),
        "nothing is said about an ending by itself"
    );
}

/// A session stopped by the manager ends its watchdog.
#[tokio::test(start_paused = true)]
async fn qa_the_watchdog_ends_with_a_stopped_session() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    tick(2).await;
    let with_watchdog = alive_tasks();
    w.mgr.stop_session("s").await;
    settle("the bridge ended", || bridge.ended()).await;
    tick(3).await;
    assert!(
        alive_tasks() < with_watchdog,
        "the watchdog of a stopped session is still there"
    );
    assert!(w.uplink.errors().is_empty());
}

/// A session replaced by a new start of its id is torn down with its watchdog.
#[tokio::test(start_paused = true)]
async fn qa_the_watchdog_ends_with_a_replaced_session() {
    let bridge = ArmedBridge::new();
    let w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    tick(2).await;
    let before = alive_tasks();
    w.mgr.start_session("s", 50, 10).await;
    settle("the old bridge ended", || bridge.ended()).await;
    tick(3).await;
    assert!(
        alive_tasks() < before,
        "the watchdog of a replaced session is still there"
    );
}

/// Only the bridge that is STILL the session's own ends it: an ending of the OLD bridge that comes
/// late (a refusal whose task was spawned before the session was replaced, or a watchdog past its
/// decision) must not cut the session that replaced it under the same id. Found by the plant
/// `M13` (the ownership test of `end_for_input` removed): nothing killed it before this test.
#[tokio::test(start_paused = true)]
async fn qa_a_late_ending_of_an_old_bridge_does_not_cut_the_session_that_replaced_it() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the first bridge started", || bridge.started()).await;
    let old = w
        .mgr
        .sessions
        .read()
        .await
        .get("s")
        .and_then(|e| e.rdp_input.as_ref().map(|q| q.downgrade()))
        .expect("the first bridge's queue");
    // the id is started again (the old session is torn down) and the viewer logs in again
    w.mgr.start_session("s", 50, 10).await;
    w.input(LOGIN).await;
    settle("the second bridge started", || {
        bridge.started.load(Ordering::SeqCst) == 2
    })
    .await;
    settle("the first bridge ended", || {
        bridge.ended.load(Ordering::SeqCst) == 1
    })
    .await;
    // the old bridge's ending, late
    crate::vnc::end_for_input(
        &w.mgr.sessions,
        &w.mgr.tx,
        "s".to_owned(),
        old,
        crate::vnc::rdp::InputEnd::Backlog,
    )
    .await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(
        w.registered().await,
        "the new session was cut by the old bridge's ending"
    );
    assert_eq!(
        bridge.ended.load(Ordering::SeqCst),
        1,
        "the second bridge was cancelled"
    );
    assert!(
        w.uplink.errors().is_empty(),
        "the viewer was told about the old bridge"
    );
    assert_eq!(w.uplink.stopped(), 0);
}

// =============================================================================================
// the viewer is gone, the uplink is full
// =============================================================================================

async fn armed_world_on(
    tx: mpsc::Sender<AgentToServer>,
    bridge: Arc<dyn Bridge>,
) -> (Arc<VncManager>, Arc<RecHost>) {
    let host = Arc::new(RecHost {
        deny: Mutex::new(1),
        sets: Mutex::new(Vec::new()),
    });
    let provider = RecProvider {
        ops: host.clone(),
        state: Arc::new(HostState::default()),
    };
    let platform = VncPlatform::new(
        Arc::new(RecordingCapture::with_screen()),
        Arc::new(provider),
    )
    .with_bridge(bridge)
    .with_rdp_bridge(true);
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    (mgr, host)
}

/// The uplink is already closed (the gRPC stream is gone): the ending still tears the session down,
/// restores the host and does not panic or hang.
#[tokio::test(start_paused = true)]
async fn qa_an_ending_with_the_viewer_already_gone_still_tears_the_session_down() {
    let bridge = ArmedBridge::new();
    let (tx, rx) = mpsc::channel(8);
    let (mgr, host) = armed_world_on(tx, bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    drop(rx);
    mgr.handle_input("s", &key_message(true)).await;
    tick(31).await;
    settle("the bridge ended", || bridge.ended()).await;
    assert!(!mgr.sessions.read().await.contains_key("s"));
    assert_eq!(*host.sets.lock().unwrap(), vec![0, 1]);
    // and a backlog ending with nobody listening
    let bridge = ArmedBridge::new();
    let (tx, rx) = mpsc::channel(8);
    let (mgr, host) = armed_world_on(tx, bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    drop(rx);
    mgr.handle_input("s", &vec![TAG_AUDIO; input_queue::MESSAGE_LIMIT + 1])
        .await;
    settle("the bridge ended", || bridge.ended()).await;
    assert!(!mgr.sessions.read().await.contains_key("s"));
    assert_eq!(*host.sets.lock().unwrap(), vec![0, 1]);
}

/// The uplink is FULL (a backed-up gRPC stream): the teardown (registry, cancel, guard, socket) does
/// not wait for room, only the notifications do; they arrive, in order, when the stream drains.
#[tokio::test(start_paused = true)]
async fn qa_an_ending_into_a_full_uplink_tears_down_first_and_notifies_when_there_is_room() {
    let bridge = ArmedBridge::new();
    let (tx, mut rx) = mpsc::channel(1); // `Started` fills it
    let (mgr, host) = armed_world_on(tx, bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    mgr.handle_input("s", &key_message(true)).await;
    tick(31).await;
    settle("the bridge ended", || bridge.ended()).await;
    assert!(
        !mgr.sessions.read().await.contains_key("s"),
        "out of the registry"
    );
    assert_eq!(
        *host.sets.lock().unwrap(),
        vec![0, 1],
        "the host is restored"
    );
    // nothing but the Started has been delivered; the rest waits for room
    let mut got: Vec<(i32, Vec<u8>)> = Vec::new();
    for _ in 0..3 {
        let m = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a notification arrives once there is room")
            .expect("the stream is open");
        if let Some(agent_to_server::Payload::VncData(d)) = m.payload {
            got.push((d.action, d.data));
        }
        tick(1).await;
    }
    assert_eq!(got[0].0, i32::from(VncAction::Started));
    assert_eq!(got[1].0, i32::from(VncAction::Frame));
    let status: serde_json::Value = serde_json::from_slice(&got[1].1[1..]).unwrap();
    assert_eq!(status["code"], "input_stalled");
    assert_eq!(
        got[2].0,
        i32::from(VncAction::Stopped),
        "the error, then Stopped"
    );
}

// =============================================================================================
// an ending while the REAL bridge is connecting
// =============================================================================================

/// A host whose Remote Desktop port is the one of a listener the test owns (nothing ever dials
/// 3389: the bridge dials this port on 127.0.0.1).
struct PortHost {
    port: u16,
    deny: Mutex<u32>,
    sets: Mutex<Vec<u32>>,
}

impl HostOps for PortHost {
    fn read_dword(&self, _key: &str, name: &str) -> Option<u32> {
        match name {
            "PortNumber" => Some(u32::from(self.port)),
            "fDenyTSConnections" => Some(*self.deny.lock().unwrap()),
            _ => None,
        }
    }
    fn set_deny_ts_connections(&self, value: u32) -> Result<(), String> {
        *self.deny.lock().unwrap() = value;
        self.sets.lock().unwrap().push(value);
        Ok(())
    }
    fn start_term_service(&self) {}
    fn wait_listening(&self, _port: u16) -> bool {
        true
    }
    fn rdp_auto_enable(&self) -> bool {
        true
    }
}

struct PortProvider {
    ops: Arc<PortHost>,
    state: Arc<HostState>,
}

impl HostProvider for PortProvider {
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>> {
        let ops: Arc<dyn HostOps> = self.ops.clone();
        Box::pin(HostGuard::acquire_on(ops, self.state.clone()))
    }
}

/// The real bridge (`rdp::run`) dials a listener that accepts and never answers, so it sits in the
/// connect with the host guard taken; the viewer's input then crosses a limit: the session ends as
/// a whole (the connect is cancelled, the guard dropped and the setting put back, the socket closed,
/// the viewer told once and `Stopped` once).
async fn end_while_the_real_bridge_connects(overflow: &[u8], code: &str, repeat: usize) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = std::thread::spawn(move || listener.accept().unwrap().0);
    let host = Arc::new(PortHost {
        port,
        deny: Mutex::new(1),
        sets: Mutex::new(Vec::new()),
    });
    let provider = PortProvider {
        ops: host.clone(),
        state: Arc::new(HostState::default()),
    };
    // the platform's own bridge: the real one
    let platform = VncPlatform::new(
        Arc::new(RecordingCapture::with_screen()),
        Arc::new(provider),
    )
    .with_rdp_bridge(true);
    let (tx, rx) = mpsc::channel(200_000);
    let mut frames = Frames {
        rx,
        seen: Vec::new(),
    };
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    // the bridge has dialed: the listener accepted
    settle("the bridge dialed the listener", || accepted.is_finished()).await;
    let peer = accepted.join().unwrap();
    for _ in 0..repeat {
        mgr.handle_input("s", overflow).await;
    }
    settle("the session ended", || {
        mgr.sessions
            .try_read()
            .map(|m| !m.contains_key("s"))
            .unwrap_or(false)
    })
    .await;
    // the bridge ends its guard on its own thread: wait for the restore
    settle("the setting was put back", || {
        *host.sets.lock().unwrap() == vec![0, 1]
    })
    .await;
    let errors = frames.errors_of("s");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["code"], code);
    assert_eq!(frames.stopped_of("s"), 1);
    // `rdp_connecting` came first, `Stopped` last
    frames.pump();
    let first = frames
        .seen
        .iter()
        .find(|(_, a, _)| *a == i32::from(VncAction::Frame))
        .unwrap();
    assert!(String::from_utf8_lossy(&first.2[1..]).contains("rdp_connecting"));
    // the socket the bridge dialed is closed: the listener reads what it was sent, then the end
    let mut peer = peer;
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let end = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut got = Vec::new();
        peer.read_to_end(&mut got).map(|_| got.len())
    })
    .await
    .unwrap();
    assert!(end.is_ok(), "the connect's socket was not closed: {end:?}");
}

#[tokio::test]
async fn qa_a_backlog_while_the_real_bridge_connects_ends_the_session_as_a_whole() {
    end_while_the_real_bridge_connects(
        &[TAG_AUDIO],
        "input_backlog",
        input_queue::BACKLOG_MESSAGES + 1,
    )
    .await;
}

#[tokio::test]
async fn qa_a_too_large_message_while_the_real_bridge_connects_ends_the_session_as_a_whole() {
    end_while_the_real_bridge_connects(
        &vec![TAG_AUDIO; input_queue::MESSAGE_LIMIT + 1],
        "input_too_large",
        1,
    )
    .await;
}

// =============================================================================================
// a REAL session loop in the reactivation
// =============================================================================================

/// What a server sends: a share control PDU as an MCS send-data indication in an X.224 data TPDU.
fn server_frame(pdu: ShareControlPdu) -> Vec<u8> {
    let header = ShareControlHeader {
        share_control_pdu: pdu,
        pdu_source: 1002,
        share_id: 0x1000,
    };
    let user_data = ironrdp_core::encode_vec(&header).expect("share control header");
    let indication = ironrdp_pdu::mcs::SendDataIndication {
        initiator_id: 1002,
        channel_id: 1003,
        user_data: std::borrow::Cow::Owned(user_data),
    };
    ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(indication)).expect("the frame")
}

fn deactivate_all() -> Vec<u8> {
    server_frame(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll))
}

fn demand_active() -> Vec<u8> {
    server_frame(ShareControlPdu::ServerDemandActive(ServerDemandActive {
        pdu: DemandActive {
            source_descriptor: "RDP".to_owned(),
            capability_sets: Vec::new(),
        },
    }))
}

/// The bridge's side of a real loopback socket, able to fail its writes the way a kernel does
/// (`mode` 1: the socket is shut down for writing first, so the write really returns the error of
/// a broken pipe) or to park them for ever (`mode` 2); it counts what it read.
struct Flaky {
    inner: TcpStream,
    mode: Arc<Counter>,
    read: Arc<Counter>,
    shut: bool,
}

impl AsyncRead for Flaky {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            self.read
                .fetch_add(buf.filled().len() - before, Ordering::SeqCst);
        }
        r
    }
}

impl AsyncWrite for Flaky {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.mode.load(Ordering::SeqCst) {
            1 => {
                if !self.shut {
                    self.shut = true;
                    let _ = Pin::new(&mut self.inner).poll_shutdown(cx);
                }
                Pin::new(&mut self.inner).poll_write(cx, data)
            }
            2 => Poll::Pending,
            _ => Pin::new(&mut self.inner).poll_write(cx, data),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Session {
    cancel: CancellationToken,
    grpc: Uplink,
    mode: Arc<Counter>,
    read: Arc<Counter>,
    input: input_queue::InputTx,
    future: Pin<Box<dyn Future<Output = ()>>>,
}

fn session_over(client: TcpStream) -> Session {
    let (tx, rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let (input, input_rx) = input_queue::channel_with(input_queue::Limits::exact());
    let (_cmd, cmd_rx) = mpsc::unbounded_channel();
    let out = Out::new(tx, SID.to_owned(), cancel.clone());
    let mode = Arc::new(Counter::new(0));
    let read = Arc::new(Counter::new(0));
    let stream = Flaky {
        inner: client,
        mode: mode.clone(),
        read: read.clone(),
        shut: false,
    };
    let session_cancel = cancel.clone();
    let future = Box::pin(tokio::task::unconstrained(async move {
        let _cmd = _cmd;
        run_session(
            TokioFramed::new(stream),
            connection(),
            SID,
            &out,
            70,
            10,
            session_cancel,
            input_rx,
            cmd_rx,
            Arc::new(Mutex::new(MicState::default())),
            BridgeStamp::new(),
        )
        .await
    }));
    Session {
        cancel,
        grpc: Uplink::new(rx),
        mode,
        read,
        input,
        future,
    }
}

impl Session {
    /// Poll until the session has read `bytes` from the socket and has gone through them (one more
    /// poll after the read), i.e. it is parked again.
    #[allow(deprecated)]
    async fn until_read(&mut self, bytes: usize) {
        for _ in 0..2_000 {
            assert!(poll!(self.future.as_mut()).is_pending(), "ended early");
            if self.read.load(Ordering::SeqCst) >= bytes {
                assert!(poll!(self.future.as_mut()).is_pending(), "ended early");
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("a defect: the session never read the frames (guard)");
    }
}

/// F1 in the REACTIVATION, with a real socket and a real broken pipe: the server sends Deactivate
/// All and a Demand Active, the session answers with its Confirm Active, and the write fails in the
/// kernel: the viewer is told the connection closed, once; the session ended by itself.
#[tokio::test]
#[allow(deprecated)]
async fn qa_a_reactivation_write_that_fails_in_the_kernel_tells_the_viewer() {
    let (client, mut peer) = pair().await;
    let mut s = session_over(client);
    s.mode.store(1, Ordering::SeqCst); // the first write after this finds a broken pipe
    use tokio::io::AsyncWriteExt;
    let mut frames = deactivate_all();
    frames.extend(demand_active());
    peer.write_all(&frames).await.unwrap();
    within(30, s.future.as_mut()).await;
    assert!(!s.cancel.is_cancelled(), "ended by itself");
    let errors = s.grpc.errors();
    assert_eq!(errors.len(), 1, "exactly one thing is said: {errors:?}");
    assert_eq!(errors[0]["message"], MSG_CONNECTION_CLOSED);
    drop(peer);
}

/// The same write parked (the server stopped reading mid-reactivation) and the session cancelled:
/// silence, and the session ends at once.
#[tokio::test]
#[allow(deprecated)]
async fn qa_a_cancelled_reactivation_write_ends_in_silence() {
    let (client, mut peer) = pair().await;
    let mut s = session_over(client);
    s.mode.store(2, Ordering::SeqCst); // every write parks
    use tokio::io::AsyncWriteExt;
    let mut frames = deactivate_all();
    frames.extend(demand_active());
    peer.write_all(&frames).await.unwrap();
    s.until_read(frames.len()).await;
    assert_eq!(
        s.grpc.statuses().len(),
        1,
        "only rdp_connected: parked in the write"
    );
    s.cancel.cancel();
    within(30, s.future.as_mut()).await;
    assert!(
        s.grpc.errors().is_empty(),
        "a cancelled session says nothing"
    );
    drop(peer);
}

/// The viewer's input while the real loop is in the reactivation (it takes nothing): the stall
/// clock is the manager's, so this is the loop's side only: the queue holds what was pushed, and the
/// cancel of an ending (as `end_for_input` does it) gets the loop out of the reactivation, closes the
/// socket and says nothing itself.
#[tokio::test]
#[allow(deprecated)]
async fn qa_the_cancel_of_an_input_ending_gets_the_real_loop_out_of_the_reactivation() {
    let (client, mut peer) = pair().await;
    let mut s = session_over(client);
    use tokio::io::AsyncWriteExt;
    let frame = deactivate_all();
    peer.write_all(&frame).await.unwrap();
    s.until_read(frame.len()).await; // parked in the reactivation, waiting for the Demand Active
    for _ in 0..50 {
        s.input.send(key_message(true)).unwrap();
    }
    assert!(poll!(s.future.as_mut()).is_pending());
    assert_eq!(
        s.input.len(),
        50,
        "the loop takes no input while it reactivates"
    );
    s.cancel.cancel();
    within(30, s.future.as_mut()).await;
    assert!(s.grpc.errors().is_empty());
    drop(s.future);
    let got = read_to_the_end(peer).await;
    let _ = got; // the socket was closed: the read returned
}

/// FINDING F1 (E-STALL-2 QA, low-medium, same class as the dev's F1, present since `ba20452`), FIXED
/// in E-VIEW-5: a READ that fails in the reactivation (the server reset the connection while the
/// session waited for the Demand Active) ended the session in silence, while the same failure in the
/// main loop says `Remote Desktop connection closed`. The `DeactivateAll` arm now says
/// `build_connection_closed()` on a failed step when the session was not cancelled (the same message
/// for a PDU that does not decode: the step does not tell the two apart; the QA suggested the
/// protocol-error text for it, and the viewer text for "the connection ended" is the one all the
/// other failed paths of the loop use).
#[tokio::test]
#[allow(deprecated)]
async fn qa_finding_a_read_that_fails_in_the_reactivation_tells_the_viewer() {
    let (client, mut peer) = pair().await;
    let mut s = session_over(client);
    use tokio::io::AsyncWriteExt;
    let frame = deactivate_all();
    peer.write_all(&frame).await.unwrap();
    s.until_read(frame.len()).await; // parked in the reactivation, waiting for the Demand Active
    peer.set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer); // RST
    within(30, s.future.as_mut()).await;
    assert!(!s.cancel.is_cancelled());
    let errors = s.grpc.errors();
    assert_eq!(errors.len(), 1, "the viewer heard {errors:?}");
}

/// The same for a PDU that does not decode in the reactivation (the main loop says `RDP protocol
/// error`; the reactivation step cannot tell a bad PDU from a failed read, so the viewer hears the
/// connection-closed text, once).
#[tokio::test]
#[allow(deprecated)]
async fn qa_finding_a_protocol_error_in_the_reactivation_tells_the_viewer() {
    let (client, mut peer) = pair().await;
    let mut s = session_over(client);
    use tokio::io::AsyncWriteExt;
    let frame = deactivate_all();
    peer.write_all(&frame).await.unwrap();
    s.until_read(frame.len()).await;
    // an X.224 data TPDU with nothing in it: not an MCS PDU
    let junk = [
        0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x00, 0x00, 0x00, 0x00,
    ];
    peer.write_all(&junk).await.unwrap();
    within(30, s.future.as_mut()).await;
    assert!(!s.cancel.is_cancelled());
    let errors = s.grpc.errors();
    assert_eq!(errors.len(), 1, "the viewer heard {errors:?}");
    drop(peer);
}

// =============================================================================================
// healthy bursts
// =============================================================================================

/// 10 000 messages of every shape back to back through `handle_input` into a bridge whose peer reads:
/// with the exact queue every byte arrives in order (the wire is what the same messages make by
/// hand); with the production queue nothing ends and the last position and every key event arrive.
/// The clock is the real one (the production stall limit is 30 s; the burst takes seconds).
fn mixed_burst(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| match i % 11 {
            0..=5 => mouse_move((i % 1000) as u16),
            6 => key_message(true),
            7 => key_message(false),
            8 => br#"{"type":"mousedown","x":10,"y":20,"button":0}"#.to_vec(),
            9 => br#"{"type":"wheel","x":10,"y":20,"dx":0,"dy":100}"#.to_vec(),
            _ => audio_chunk(961),
        })
        .collect()
}

#[tokio::test]
async fn qa_a_mixed_burst_of_ten_thousand_messages_arrives_whole_on_a_healthy_bridge() {
    let bridge = LiveBridge::new(true);
    let mut w = world_with(bridge.clone(), input_queue::Limits::exact()).await;
    settle("the bridge connected", || bridge.started()).await;
    let burst = mixed_burst(10_000);
    let expected = wire_of(&burst);
    for message in &burst {
        w.input(message).await;
    }
    settle("every frame reached the peer", || {
        bridge.received.lock().unwrap().len() >= expected.len()
    })
    .await;
    assert_eq!(
        *bridge.received.lock().unwrap(),
        expected,
        "every byte, in order"
    );
    assert!(w.registered().await);
    assert!(w.uplink.errors().is_empty());
    assert_eq!(w.uplink.stopped(), 0);
    w.mgr.stop_session("s").await;
    settle("the bridge ended", || bridge.ended()).await;
}

#[tokio::test]
async fn qa_a_mixed_burst_through_the_production_queue_ends_nothing_and_the_last_position_arrives()
{
    let bridge = LiveBridge::new(true);
    let mut w = world(bridge.clone()).await;
    settle("the bridge connected", || bridge.started()).await;
    let burst = mixed_burst(10_000);
    for message in &burst {
        w.input(message).await;
    }
    // a last position after the burst: the frame of it is the end of what the peer receives, once
    // the bridge has gone through everything that was queued (merged moves are the only thing that
    // may be missing on the way)
    w.input(&mouse_move(777)).await;
    let tail = frame_for(&mouse_move(777));
    settle("the last position reached the peer", || {
        bridge.received.lock().unwrap().ends_with(&tail)
    })
    .await;
    assert!(w.registered().await, "a healthy session was ended");
    assert!(w.uplink.errors().is_empty());
    assert_eq!(w.uplink.stopped(), 0);
    w.mgr.stop_session("s").await;
    settle("the bridge ended", || bridge.ended()).await;
}

// =============================================================================================
// probe: the real 30 s
// =============================================================================================

/// Waits the REAL stall limit once: a bridge really parked in a write, the production bounds, the
/// real clock. Prints the seconds between the flood and the end of the session (expect 30 to 31 plus
/// the time of the flood).
#[tokio::test]
#[ignore = "probe: waits the real 30 s; prints when the session ended"]
async fn qa_probe_the_real_clock_stall() {
    let bridge = LiveBridge::new(false);
    let mut w = world(bridge.clone()).await;
    settle("the bridge connected", || bridge.started()).await;
    let started = std::time::Instant::now();
    for message in key_burst(40_000) {
        w.input(&message).await;
    }
    let flooded = started.elapsed();
    settle("the bridge parked in a write", || {
        bridge.pending.load(Ordering::SeqCst)
    })
    .await;
    let parked = started.elapsed();
    let mut ended_at = None;
    for _ in 0..1200 {
        if !w.registered().await {
            ended_at = Some(started.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!(
        "QA-REAL-CLOCK: flooded after {flooded:?}, parked seen after {parked:?}, session ended after {ended_at:?}"
    );
    assert!(ended_at.is_some(), "never ended");
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_stalled").await;
}
