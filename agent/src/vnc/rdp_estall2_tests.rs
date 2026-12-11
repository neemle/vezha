//! VEZHA-26 E-STALL-2: F1 and the bounds of the viewer's input, through the session and the
//! manager. A child of `estall_tests` (like the QA's module), so it reuses the loopback helpers.
//!
//! * F1: a session that ends on a write that FAILED (the peer reset the connection) tells the
//!   viewer, a cancelled one stays silent.
//! * The stall: a bridge that takes nothing from a non-empty input queue for `STALL_LIMIT` ends the
//!   WHOLE session (registry entry removed, bridge cancelled, host guard restored, socket closed,
//!   viewer told with an error class, one `Stopped`). Exact bounds on the PAUSED clock with a
//!   double that never takes input; against a bridge really parked in a write to a real socket,
//!   only the lower bound that the clock moved past the limit (the real bridge stamps its takes
//!   with its own thread's real clock).
//! * The backstop (messages, bytes), the message cap and the merge of mouse moves, through
//!   `handle_input`.
//! * A burst of 10 000 messages back to back through a HEALTHY bridge ends nothing.
//!
//! The queue's own boundaries are in `input_queue_tests.rs`. No test asserts a wall-clock
//! threshold: every wait for the other thread is a real pause with a generous guard that fires only
//! for a defect, and the 30 seconds are virtual.

use super::qa::Watched;
use super::*;
use crate::vnc::platform::VncPlatform;
use crate::vnc::rdp_host::{HostGuard, HostOps, HostProvider, HostState};
use crate::vnc::testing::RecordingCapture;
use std::sync::atomic::AtomicUsize;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

fn key_message(down: bool) -> Vec<u8> {
    let ty = if down { "keydown" } else { "keyup" };
    format!(r#"{{"type":"{ty}","key":"a","code":"KeyA"}}"#).into_bytes()
}

/// `n` key events: down, up, down, up ... (none of them can be merged).
fn key_burst(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| key_message(i % 2 == 0)).collect()
}

fn audio_chunk(len: usize) -> Vec<u8> {
    let mut chunk = vec![TAG_AUDIO];
    chunk.resize(len, 7);
    chunk
}

/// What the session writes to the server for `messages`, in order: one input state and one stage
/// for the whole series, as the loop has them.
fn wire_of(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut input = InputState {
        db: Database::new(),
        width: WIDTH,
        height: HEIGHT,
    };
    let mut stage = stage();
    let mut image = DecodedImage::new(PixelFormat::RgbA32, WIDTH, HEIGHT);
    let mut wire = Vec::new();
    for message in messages {
        if let InputAction::Events(events) = input.handle(message) {
            if !events.is_empty() {
                let out = stage.process_fastpath_input(&mut image, &events).unwrap();
                for frame in response_frames(out) {
                    wire.extend(frame);
                }
            }
        }
    }
    wire
}

/// Wait (real pauses, no tokio timer: the paused clock stays where the test put it) until `cond`
/// holds; a defect if it never does.
async fn settle(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..20_000 {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
        tokio::task::yield_now().await;
    }
    panic!("a defect: never happened: {what} (guard)");
}

// ----- what the viewer received ----------------------------------------------------------------

struct Uplink {
    rx: mpsc::Receiver<AgentToServer>,
    seen: Vec<(i32, Vec<u8>)>,
}

impl Uplink {
    fn new(rx: mpsc::Receiver<AgentToServer>) -> Self {
        Self {
            rx,
            seen: Vec::new(),
        }
    }

    fn pump(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            if let Some(agent_to_server::Payload::VncData(d)) = m.payload {
                self.seen.push((d.action, d.data));
            }
        }
    }

    /// The JSON of every status frame so far.
    fn statuses(&mut self) -> Vec<serde_json::Value> {
        self.pump();
        self.seen
            .iter()
            .filter(|(action, data)| {
                *action == i32::from(VncAction::Frame) && data.first() == Some(&TAG_STATUS)
            })
            .map(|(_, data)| serde_json::from_slice(&data[1..]).unwrap())
            .collect()
    }

    /// The `rdp_error` statuses.
    fn errors(&mut self) -> Vec<serde_json::Value> {
        self.statuses()
            .into_iter()
            .filter(|s| s["type"] == "rdp_error")
            .collect()
    }

    fn stopped(&mut self) -> usize {
        self.pump();
        self.seen
            .iter()
            .filter(|(action, _)| *action == i32::from(VncAction::Stopped))
            .count()
    }

    /// Index of the first `rdp_error` frame and of the first `Stopped` (the viewer is told BEFORE
    /// the session is announced as stopped).
    fn order(&mut self) -> (Option<usize>, Option<usize>) {
        self.pump();
        let error = self.seen.iter().position(|(action, data)| {
            *action == i32::from(VncAction::Frame)
                && data.first() == Some(&TAG_STATUS)
                && String::from_utf8_lossy(&data[1..]).contains("rdp_error")
        });
        let stopped = self
            .seen
            .iter()
            .position(|(action, _)| *action == i32::from(VncAction::Stopped));
        (error, stopped)
    }
}

// ----- a host whose guard can be seen to restore ------------------------------------------------

/// A host with Remote Desktop refused: the guard flips it to 0 and, dropped, puts 1 back.
struct RecHost {
    deny: Mutex<u32>,
    sets: Mutex<Vec<u32>>,
}

impl HostOps for RecHost {
    fn read_dword(&self, _key: &str, name: &str) -> Option<u32> {
        match name {
            "PortNumber" => Some(3389),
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

struct RecProvider {
    ops: Arc<RecHost>,
    state: Arc<HostState>,
}

impl HostProvider for RecProvider {
    fn acquire(&self) -> Pin<Box<dyn Future<Output = Result<HostGuard, String>> + Send>> {
        let ops: Arc<dyn HostOps> = self.ops.clone();
        Box::pin(HostGuard::acquire_on(ops, self.state.clone()))
    }
}

// ----- the bridges -------------------------------------------------------------------------------

/// A bridge that takes the host guard, asks for input once (on an empty queue: it is "serving", and
/// every stamp of the queue comes from a push on the test's clock) and then takes NOTHING, like a
/// bridge parked in a write; it keeps the queue so that the test can look into it, and ends with
/// the session's cancel, dropping the guard last as `run_bridge` does.
struct ArmedBridge {
    queue: Mutex<Option<input_queue::InputRx>>,
    started: AtomicUsize,
    ended: AtomicUsize,
}

impl ArmedBridge {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(None),
            started: AtomicUsize::new(0),
            ended: AtomicUsize::new(0),
        })
    }

    fn started(&self) -> bool {
        self.started.load(Ordering::SeqCst) == 1
    }

    fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst) == 1
    }

    /// Messages waiting in the bridge's queue.
    fn waiting(&self) -> usize {
        self.queue.lock().unwrap().as_ref().unwrap().len()
    }

    /// Take everything that waits.
    fn drain(&self) -> Vec<Vec<u8>> {
        let mut guard = self.queue.lock().unwrap();
        let rx = guard.as_mut().unwrap();
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }
}

impl Bridge for ArmedBridge {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let BridgeJob {
                cancel,
                mut input_rx,
                host,
                ..
            } = job;
            let guard = host.acquire().await.expect("the fake host");
            let _ = input_rx.try_recv(); // the first ask: the bridge is serving
            *self.queue.lock().unwrap() = Some(input_rx);
            self.started.fetch_add(1, Ordering::SeqCst);
            cancel.cancelled().await;
            drop(guard);
            self.ended.fetch_add(1, Ordering::SeqCst);
        })
    }
}

/// The real session loop over a real loopback socket, with the host guard dropped after the socket
/// as `run_bridge` does. The peer is read by a thread (a HEALTHY bridge) or not read at all (a
/// bridge that parks in a write).
struct LiveBridge {
    reading: bool,
    peers: Mutex<Vec<std::net::TcpStream>>,
    received: Arc<Mutex<Vec<u8>>>,
    pending: Arc<AtomicBool>,
    started: AtomicBool,
    ended: AtomicUsize,
}

impl LiveBridge {
    fn new(reading: bool) -> Arc<Self> {
        Arc::new(Self {
            reading,
            peers: Mutex::new(Vec::new()),
            received: Arc::new(Mutex::new(Vec::new())),
            pending: Arc::new(AtomicBool::new(false)),
            started: AtomicBool::new(false),
            ended: AtomicUsize::new(0),
        })
    }

    fn started(&self) -> bool {
        self.started.load(Ordering::SeqCst)
    }

    fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst) == 1
    }
}

impl Bridge for LiveBridge {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let BridgeJob {
                sid,
                tx,
                cancel,
                input_rx,
                host,
                progress,
                ..
            } = job;
            let guard = host.acquire().await.expect("the fake host");
            let (client, peer) = pair().await;
            let peer = peer.into_std().unwrap();
            peer.set_nonblocking(false).unwrap();
            if self.reading {
                let received = self.received.clone();
                let mut peer = peer;
                std::thread::spawn(move || {
                    use std::io::Read;
                    peer.set_read_timeout(Some(Duration::from_secs(60)))
                        .unwrap(); // a hang guard only
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = peer.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        received.lock().unwrap().extend_from_slice(&buf[..n]);
                    }
                });
            } else {
                self.peers.lock().unwrap().push(peer);
            }
            self.started.store(true, Ordering::SeqCst);
            let out = Out::new(tx, sid.clone(), cancel.clone());
            let (_cmd, cmd_rx) = mpsc::unbounded_channel();
            run_session(
                TokioFramed::new(Watched {
                    inner: client,
                    pending: self.pending.clone(),
                }),
                connection(),
                &sid,
                &out,
                70,
                10,
                cancel,
                input_rx,
                cmd_rx,
                Arc::new(Mutex::new(MicState::default())),
                progress,
            )
            .await;
            drop(guard);
            self.ended.fetch_add(1, Ordering::SeqCst);
        })
    }
}

// ----- the world of a manager test -----------------------------------------------------------------

struct World {
    mgr: Arc<VncManager>,
    uplink: Uplink,
    host: Arc<RecHost>,
}

/// A manager (production bounds on its input queues) whose host is the recording one and whose
/// bridge is `bridge`, with session `s` registered and the viewer's `rdp_login` sent.
async fn world(bridge: Arc<dyn Bridge>) -> World {
    world_with(bridge, input_queue::Limits::production()).await
}

/// [`world`] with other bounds for the input queue (the probe that measures the raw depth).
async fn world_with(bridge: Arc<dyn Bridge>, limits: input_queue::Limits) -> World {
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
    let mgr = Arc::new(
        VncManager::for_test_with(tx, IdlePolicy::default(), platform).with_input_limits(limits),
    );
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    World {
        mgr,
        uplink: Uplink::new(rx),
        host,
    }
}

impl World {
    async fn registered(&self) -> bool {
        self.mgr.sessions.read().await.contains_key("s")
    }

    async fn input(&self, message: &[u8]) {
        self.mgr.handle_input("s", message).await;
    }

    /// The session ended as a WHOLE: out of the registry, the viewer told `code` before `Stopped`
    /// (once), the bridge cancelled (the caller waits for its end), the host setting flipped and
    /// put back.
    async fn assert_ended_with(&mut self, code: &str) {
        assert!(!self.registered().await, "the session is still registered");
        let errors = self.uplink.errors();
        assert_eq!(errors.len(), 1, "the viewer was told {errors:?}");
        assert_eq!(errors[0]["code"], code);
        assert!(
            errors[0]["message"].as_str().is_some_and(|m| m.len() > 20),
            "a message the viewer can read: {errors:?}"
        );
        assert_eq!(self.uplink.stopped(), 1, "one Stopped");
        let (error, stopped) = self.uplink.order();
        assert!(
            error < stopped,
            "the viewer is told before the session is announced stopped"
        );
        assert_eq!(
            *self.host.sets.lock().unwrap(),
            vec![0, 1],
            "the Remote Desktop setting was flipped and put back"
        );
        // and the viewer's input after the end reaches nobody
        self.input(&key_message(true)).await;
        assert_eq!(self.uplink.errors().len(), 1);
    }
}

// =============================================================================================
// F1: a failed write is told to the viewer
// =============================================================================================

#[tokio::test]
#[allow(deprecated)]
async fn a_session_that_ends_on_a_failed_write_tells_the_viewer_the_connection_closed() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(
        poll!(rig.session.as_mut()).is_pending(),
        "parked in the write"
    );
    let mut up = Uplink::new(std::mem::replace(&mut rig.grpc, mpsc::channel(1).1));
    assert_eq!(up.statuses().len(), 1, "only rdp_connected so far");
    peer.set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer); // RST while the write is parked
    within(10, rig.session.as_mut()).await;
    assert!(!rig.cancel.is_cancelled(), "ended by itself");
    let errors = up.errors();
    assert_eq!(errors.len(), 1, "exactly one thing is said: {errors:?}");
    assert_eq!(errors[0]["message"], MSG_CONNECTION_CLOSED);
    assert!(
        errors[0].get("code").is_none(),
        "the same frame a failed read sends"
    );
}

/// The cancel is silent by design (the session was stopped on purpose): F1 must not change that.
#[tokio::test]
async fn a_cancelled_session_ends_in_silence() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(
        poll!(rig.session.as_mut()).is_pending(),
        "parked in the write"
    );
    let mut up = Uplink::new(std::mem::replace(&mut rig.grpc, mpsc::channel(1).1));
    assert_eq!(up.statuses().len(), 1);
    rig.cancel.cancel();
    within(10, rig.session.as_mut()).await;
    assert!(up.errors().is_empty(), "a cancelled session says nothing");
    drop(peer);
}

/// The reset arrives while the cancel does too (the manager stopping a session whose server just
/// died): a cancelled session stays silent whichever of the two the write saw first.
#[tokio::test]
#[allow(deprecated)]
async fn a_reset_and_a_cancel_at_once_end_the_session_and_say_at_most_one_thing() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    let mut up = Uplink::new(std::mem::replace(&mut rig.grpc, mpsc::channel(1).1));
    assert_eq!(up.statuses().len(), 1);
    peer.set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer);
    rig.cancel.cancel();
    within(10, rig.session.as_mut()).await;
    assert!(up.errors().len() <= 1);
}

// =============================================================================================
// The stall, exact: a bridge that takes nothing
// =============================================================================================

#[tokio::test(start_paused = true)]
async fn a_bridge_that_takes_nothing_is_ended_after_the_stall_limit_and_not_before() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    w.input(&mouse_move(5)).await;
    w.input(&key_message(true)).await;

    // 29.999 s on the (paused) clock: nothing happens, however often the watchdog looks
    tokio::time::advance(input_queue::STALL_LIMIT - Duration::from_millis(1)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(w.registered().await, "ended before the limit");
    assert!(w.uplink.errors().is_empty());
    assert!(!bridge.ended());

    // one more second (the watchdog looks every second): the limit has passed
    tokio::time::advance(input_queue::WATCH_EVERY + Duration::from_millis(1)).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_stalled").await;
    assert!(w.uplink.errors()[0]["message"]
        .as_str()
        .unwrap()
        .contains("30 seconds"));
}

/// A viewer that keeps sending does not keep a stalled bridge alive: the clock counts from the
/// oldest message that waits.
#[tokio::test(start_paused = true)]
async fn a_viewer_that_keeps_sending_does_not_keep_a_stalled_bridge_alive() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    w.input(&mouse_move(1)).await;
    for step in 1..=2 {
        tokio::time::advance(Duration::from_secs(10)).await;
        w.input(&mouse_move(step + 1)).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(w.registered().await, "alive at {} s", step * 10);
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    w.input(&key_message(false)).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_stalled").await;
}

/// No input waiting, no stall: a bridge that is idle because the viewer is idle lives for ever.
#[tokio::test(start_paused = true)]
async fn an_idle_session_with_nothing_waiting_is_never_ended_by_the_stall_limit() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    w.input(&key_message(true)).await;
    assert_eq!(bridge.drain().len(), 1, "the bridge takes what waits");
    // the idle reaper's own bound is 30 minutes; stay under it and keep the session alive with
    // a keepalive, as the viewer does
    for _ in 0..20 {
        tokio::time::advance(Duration::from_secs(60)).await;
        w.input(b"").await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }
    assert!(w.registered().await);
    assert!(w.uplink.errors().is_empty());
    assert!(!bridge.ended());
}

/// A bridge that has not asked for input yet (still connecting) is not stalled by what waits.
#[tokio::test(start_paused = true)]
async fn a_bridge_that_is_still_connecting_is_not_ended_by_the_stall_limit() {
    struct Connecting {
        started: AtomicUsize,
    }
    impl Bridge for Connecting {
        fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
            Box::pin(async move {
                // never asks for input
                let BridgeJob {
                    cancel, input_rx, ..
                } = job;
                self.started.fetch_add(1, Ordering::SeqCst);
                cancel.cancelled().await;
                drop(input_rx);
            })
        }
    }
    let bridge = Arc::new(Connecting {
        started: AtomicUsize::new(0),
    });
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || {
        bridge.started.load(Ordering::SeqCst) == 1
    })
    .await;
    w.input(&key_message(true)).await;
    // twenty times the stall limit, under the idle reaper's own 30 minutes
    tokio::time::advance(input_queue::STALL_LIMIT * 20).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(
        w.registered().await,
        "a connecting bridge reads nothing yet"
    );
    assert!(w.uplink.errors().is_empty());
}

// =============================================================================================
// The stall, against a bridge really parked in a write to a socket nobody reads
// =============================================================================================

#[tokio::test]
async fn a_bridge_really_parked_in_a_write_is_ended_as_a_whole_session_after_the_stall_limit() {
    let bridge = LiveBridge::new(false);
    let mut w = world(bridge.clone()).await;
    settle("the bridge connected", || bridge.started()).await;
    // The test's clock stops HERE, before anything slow happens: however long the flood below
    // takes on a loaded machine, the stall limit is measured on the clock that only `advance`
    // moves, so nothing ends the session before the test says so.
    tokio::time::pause();
    // enough keys that the frames outgrow the kernel buffers: the bridge parks in a write
    for message in key_burst(40_000) {
        w.input(&message).await;
    }
    settle("the bridge parked in a write", || {
        bridge.pending.load(Ordering::SeqCst)
    })
    .await;
    assert!(w.registered().await);
    assert!(!bridge.ended());

    // The clock moves past the limit. The bridge (on a thread of its own, with its own real
    // clock) stamped its last take with real time, which is AHEAD of this paused clock by as
    // much real time as the flood took; so only a lower bound is asserted here (the exact
    // bounds are the tests above), and the advance is large (25 minutes) while still inside the
    // idle reaper's 30.
    tokio::time::advance(Duration::from_secs(25 * 60)).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_stalled").await;

    // the socket is closed: the peer reads whatever the kernel took, then the end of the stream
    use std::io::Read;
    let mut peer = bridge.peers.lock().unwrap().remove(0);
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert!(!got.is_empty());
}

// =============================================================================================
// The backstop, the message cap, the merge: through handle_input
// =============================================================================================

#[tokio::test(start_paused = true)]
async fn more_than_eight_mib_of_waiting_input_ends_the_session() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    let chunk = audio_chunk(input_queue::MESSAGE_LIMIT);
    for _ in 0..128 {
        w.input(&chunk).await; // exactly 8 MiB of 128 messages
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(w.registered().await, "8 MiB exactly is within the budget");
    assert_eq!(bridge.waiting(), 128);
    // one byte more
    w.input(&[TAG_AUDIO]).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_backlog").await;
}

#[tokio::test(start_paused = true)]
async fn more_than_sixty_five_thousand_waiting_messages_end_the_session() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    for _ in 0..input_queue::BACKLOG_MESSAGES {
        w.input(&[TAG_AUDIO]).await;
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(
        w.registered().await,
        "65 536 waiting messages are within the backstop"
    );
    assert_eq!(bridge.waiting(), input_queue::BACKLOG_MESSAGES);
    w.input(&[TAG_AUDIO]).await;
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_backlog").await;
}

#[tokio::test(start_paused = true)]
async fn a_message_over_64_kib_is_refused_and_the_viewer_is_told() {
    let bridge = ArmedBridge::new();
    let mut w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    w.input(&audio_chunk(input_queue::MESSAGE_LIMIT)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(w.registered().await, "exactly 64 KiB is accepted");
    assert_eq!(bridge.waiting(), 1);

    w.input(&audio_chunk(input_queue::MESSAGE_LIMIT + 1)).await;
    // refused before it was queued
    assert_eq!(
        bridge.waiting(),
        1,
        "the oversized message never entered the queue"
    );
    settle("the bridge ended", || bridge.ended()).await;
    w.assert_ended_with("input_too_large").await;
    assert!(w.uplink.errors()[0]["message"]
        .as_str()
        .unwrap()
        .contains("64 KiB"));
}

/// A deep queue merges consecutive moves and keeps every key event, in order.
#[tokio::test(start_paused = true)]
async fn a_flood_of_mouse_moves_is_merged_and_never_eats_a_key_up() {
    let bridge = ArmedBridge::new();
    let w = world(bridge.clone()).await;
    settle("the bridge started", || bridge.started()).await;
    for i in 0..20_000 {
        w.input(&mouse_move(i % 1000)).await;
    }
    w.input(&key_message(true)).await;
    for i in 0..20_000 {
        w.input(&mouse_move(i % 1000)).await;
    }
    w.input(&key_message(false)).await;
    for i in 0..20_000 {
        w.input(&mouse_move(i % 1000)).await;
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(w.registered().await);
    let got = bridge.drain();
    assert!(
        got.len() < 2_000,
        "{} messages held for 60 002 sent",
        got.len()
    );
    let at = |m: &Vec<u8>| {
        got.iter()
            .position(|g| g == m)
            .expect("the key event is queued")
    };
    let (down, up) = (at(&key_message(true)), at(&key_message(false)));
    assert!(down < up, "in order");
    assert_eq!(
        got.iter().filter(|m| **m == key_message(true)).count(),
        1,
        "the key-down once"
    );
    assert_eq!(
        got.last().unwrap(),
        &mouse_move(19_999 % 1000),
        "the last position wins"
    );
}

// =============================================================================================
// A healthy bridge under a burst
// =============================================================================================

const BURST: usize = 10_000;

/// 10 000 key events back to back through `handle_input` into a bridge whose peer reads: all
/// of them arrive, in order, and nothing ends. The queue is not merged for keys, so this is the
/// production bounds at their hardest: the depth is whatever the drain leaves.
#[tokio::test]
async fn a_burst_of_ten_thousand_key_events_through_a_healthy_bridge_ends_nothing() {
    let bridge = LiveBridge::new(true);
    let mut w = world(bridge.clone()).await;
    settle("the bridge connected", || bridge.started()).await;
    // the test's clock stops here: what is asserted is the backstop and the delivery, not how fast
    // a loaded machine drains (the stall clock is exercised on the paused clock in its own tests)
    tokio::time::pause();
    let burst = key_burst(BURST);
    let expected = wire_of(&burst);
    let mut worst = 0usize;
    for message in &burst {
        w.input(message).await;
        let depth = w
            .mgr
            .sessions
            .read()
            .await
            .get("s")
            .and_then(|e| e.rdp_input.as_ref().map(|q| q.len()))
            .unwrap_or(0);
        worst = worst.max(depth);
    }
    println!("BURST keys: {BURST} back to back, worst queue depth {worst}");
    settle("every frame reached the peer", || {
        bridge.received.lock().unwrap().len() >= expected.len()
    })
    .await;
    assert_eq!(
        *bridge.received.lock().unwrap(),
        expected,
        "every key event, in order"
    );
    assert!(w.registered().await, "a healthy session was not ended");
    assert!(w.uplink.errors().is_empty());
    assert_eq!(w.uplink.stopped(), 0);
    assert!(!bridge.ended());
    w.mgr.stop_session("s").await;
    settle("the bridge ended", || bridge.ended()).await;
}

/// The same burst of mouse moves: the queue merges them while it is deep, the final position
/// always arrives, and nothing ends.
#[tokio::test]
async fn a_burst_of_ten_thousand_mouse_moves_through_a_healthy_bridge_ends_nothing() {
    let bridge = LiveBridge::new(true);
    let mut w = world(bridge.clone()).await;
    settle("the bridge connected", || bridge.started()).await;
    tokio::time::pause(); // as above
    let mut worst = 0usize;
    for i in 0..BURST {
        w.input(&series(i)).await;
        let depth = w
            .mgr
            .sessions
            .read()
            .await
            .get("s")
            .and_then(|e| e.rdp_input.as_ref().map(|q| q.len()))
            .unwrap_or(0);
        worst = worst.max(depth);
    }
    println!("BURST moves: {BURST} back to back, worst queue depth {worst}");
    assert!(worst <= input_queue::COALESCE_DEPTH + 1, "depth {worst}");
    let last = frame_for(&series(BURST - 1));
    settle("the last position reached the peer", || {
        bridge.received.lock().unwrap().ends_with(&last)
    })
    .await;
    assert!(w.registered().await, "a healthy session was not ended");
    assert!(w.uplink.errors().is_empty());
    assert_eq!(w.uplink.stopped(), 0);
    assert!(!bridge.ended());
    w.mgr.stop_session("s").await;
    settle("the bridge ended", || bridge.ended()).await;
}

/// The worst queue depth of a burst of `n` messages of `shape` through a healthy bridge, for the
/// given bounds (printed; no assertion): `E2_BURST=n cargo test ... probe_the_depth_of_a_burst
/// -- --ignored --nocapture`. The `exact` figures are what the queue held BEFORE E-STALL-2
/// (nothing merged, the old unbounded channel's depth).
#[tokio::test]
#[ignore = "probe: prints the worst queue depth of a burst through a healthy bridge, merged and raw; run with --ignored --nocapture"]
async fn probe_the_depth_of_a_burst() {
    let n: usize = std::env::var("E2_BURST")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(BURST);
    for (shape, limits) in [
        (
            "mouse moves, raw (before E-STALL-2)",
            input_queue::Limits::exact(),
        ),
        (
            "mouse moves, merged (now)",
            input_queue::Limits::production(),
        ),
        (
            "key events (never merged)",
            input_queue::Limits::production(),
        ),
    ] {
        let bridge = LiveBridge::new(true);
        let w = world_with(bridge.clone(), limits).await;
        settle("the bridge connected", || bridge.started()).await;
        let messages: Vec<Vec<u8>> = if shape.starts_with("key") {
            key_burst(n)
        } else {
            (0..n).map(series).collect()
        };
        let started = std::time::Instant::now();
        let mut worst = 0usize;
        for message in &messages {
            w.input(message).await;
            let depth = w
                .mgr
                .sessions
                .read()
                .await
                .get("s")
                .and_then(|e| e.rdp_input.as_ref().map(|q| q.len()))
                .unwrap_or(0);
            worst = worst.max(depth);
        }
        println!(
            "E2-BURST {shape}: {n} back to back, worst queue depth {worst} ({:.0}% of the burst), produced in {:?}",
            worst as f64 * 100.0 / n as f64,
            started.elapsed()
        );
        w.mgr.stop_session("s").await;
        settle("the bridge ended", || bridge.ended()).await;
    }
}

// =============================================================================================
// Probe: what the bounded queue holds (ignored: prints numbers)
// =============================================================================================

/// Resident set of this process in KiB (Linux only; 0 elsewhere).
fn rss_kib() -> usize {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<usize>().ok())
        .map(|pages| pages * 4)
        .unwrap_or(0)
}

/// What a bridge that takes nothing holds after a flood of one message shape, with the production
/// bounds: the events held, the bytes, the resident memory per held event, and why it ended.
/// One shape per process (`E2_SHAPE=mouse|key|audio`) for a clean memory figure:
/// `cargo test --locked probe_what_the_bounded_queue_holds -- --ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "probe: prints what the bounded queue holds for a bridge that takes nothing; run with --ignored --nocapture"]
async fn probe_what_the_bounded_queue_holds() {
    let mut audio = vec![TAG_AUDIO];
    audio.extend(std::iter::repeat_n(7u8, 960));
    for (name, message, n) in [
        ("mouse", mouse_move(321), 200_000usize),
        ("key", key_message(true), 200_000usize),
        ("audio", audio, 50_000usize),
    ] {
        if let Ok(only) = std::env::var("E2_SHAPE") {
            if name != only {
                continue;
            }
        }
        let bridge = ArmedBridge::new();
        let mut w = world(bridge.clone()).await;
        settle("the bridge started", || bridge.started()).await;
        let before = rss_kib();
        for _ in 0..n {
            w.input(&message).await;
        }
        let after = rss_kib();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        let held = bridge.waiting().max(1);
        let ended = !w.registered().await;
        let errors = w.uplink.errors();
        println!(
            "E2-PROBE {name}: {} bytes/event, {n} sent, {held} held ({} KiB), rss +{} KiB = {:.1} bytes/held event, session ended: {ended} {:?}",
            message.len(),
            held * message.len() / 1024,
            after.saturating_sub(before),
            (after.saturating_sub(before) * 1024) as f64 / held as f64,
            errors.first().map(|e| e["code"].clone()),
        );
        w.mgr.stop_session("s").await;
    }
}

// VEZHA-26 E-STALL-2 QA: the stall clock, the ending path, a real session loop in the reactivation (a child, so it reuses the doubles above).
#[path = "rdp_estall2_qa_tests.rs"]
mod qa;
