//! VEZHA-26 E-STALL QA: what the dev's real-socket tests did not try.
//!
//! This module is a CHILD of `estall_tests` (declared at the end of `rdp_estall_tests.rs`), so it
//! reuses that file's private helpers (`pair`, `rig_over`, `fill_and_settle`, `frame_table`, ...).
//!
//! The dev's six tests cover: a peer that stops reading (write parked, cancel ends it, goodbye
//! bounded, socket closed), a peer that resumes, one stalled bridge next to a healthy one. Here:
//!
//! * the peer RESETS the connection while the write is parked (RST, not FIN);
//! * the peer HALF-CLOSES (FIN) while the write is parked, and the same while it keeps reading;
//! * the peer reads a TRICKLE (one byte at a time, count-based, never a threshold on time);
//! * the viewer DISCONNECTS (input channel and gRPC receiver dropped) during the stall;
//! * TWO bridges stalled at once;
//! * the session FUTURE is dropped (not cancelled) in the goodbye and in the parked write;
//! * the manager level: `stop_session`, the idle reaper, both at once, and `stop_all`, against a
//!   bridge that is really parked in a write to a real socket (through `VncManager::handle_input`,
//!   the same route the viewer's input takes);
//! * the cost of E-STALL-1 (ignored probes that print numbers, no assertion on a duration).
//!
//! No test here asserts a wall-clock threshold. Real pauses are used only to let the kernel settle
//! (as in the dev's file) or as the pace of a deliberately slow peer, and every wait for an end has
//! a generous guard that fires only for a defect.

use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// ----- helpers ----------------------------------------------------------------------------------

/// The `type` (and message) of every status the session sent to the viewer so far.
fn statuses(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(m) = rx.try_recv() {
        let Some(agent_to_server::Payload::VncData(d)) = m.payload else {
            continue;
        };
        if d.data.first() != Some(&TAG_STATUS) {
            continue;
        }
        let v: serde_json::Value = serde_json::from_slice(&d.data[1..]).unwrap();
        seen.push(format!(
            "{}:{}",
            v["type"].as_str().unwrap_or("?"),
            v["message"].as_str().unwrap_or("")
        ));
    }
    seen
}

/// `got` is `k` WHOLE frames of the series from the first, then EITHER at most a prefix of the next
/// series frame, OR (the cancel came between two frames) a prefix of the goodbye. Returns whether
/// some `k` explains the bytes.
fn explained_by_frames_then_goodbye_or_prefix(got: &[u8], table: &[Vec<u8>]) -> bool {
    let flen = table[0].len();
    let goodbye = goodbye_frame();
    for k in 0..=got.len() / flen {
        let ok_frames = (0..k).all(|i| got[i * flen..(i + 1) * flen] == table[i % POSITIONS][..]);
        if !ok_frames {
            return false; // frames are in order: a bad frame is bad for every larger k
        }
        let rest = &got[k * flen..];
        if rest.len() < flen && rest == &table[k % POSITIONS][..rest.len()] {
            return true;
        }
        if rest.len() <= goodbye.len() && rest == &goodbye[..rest.len()] {
            return true;
        }
    }
    false
}

/// A `TcpStream` that says when a write of it answered `Pending` (the proof that the session is
/// parked in a write of a frame the kernel could not take), for tests that cannot poll the
/// session by hand (the manager runs it on a thread of its own).
pub(super) struct Watched {
    pub(super) inner: TcpStream,
    pub(super) pending: Arc<AtomicBool>,
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if polled.is_pending() {
            self.pending.store(true, Ordering::SeqCst);
        }
        polled
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ----- 1. the peer resets the connection while the write is parked -------------------------------

/// A RST (SO_LINGER 0, then close) instead of a FIN. The parked write must fail by itself and end
/// the session WITHOUT the cancel, and the socket must be released. REAL clock: the end of the
/// session needs the kernel to deliver the reset, and a guard on tokio's PAUSED clock fires the
/// moment the runtime is idle (while the kernel is still delivering): see `read_to_the_end`.
#[tokio::test]
#[allow(deprecated)]
async fn qa_a_peer_that_resets_while_the_write_is_parked_ends_the_session_by_itself() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    let _ = statuses(&mut rig.grpc); // rdp_connected

    peer.set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer); // RST

    // no cancel: the failed write ends the loop
    within(10, rig.session.as_mut()).await;
    assert!(!rig.cancel.is_cancelled());
    // what the viewer was told: the loop ended on a failed write, and the read side never got to
    // report it (QA finding: the session ends in silence, see `qa_finding_*` below)
    let told = statuses(&mut rig.grpc);
    println!("QA-OBS reset while parked: statuses after the end = {told:?}");
}

/// A write that FAILS (reset by the peer) ends the session; the viewer must be told, as it is when
/// the READ fails (`build_connection_closed`). Today the write path breaks out of the loop
/// without a word: a viewer is left on a frozen picture of a session that no longer exists (on a
/// machine with no screen, with the heartbeat still going). Reproduction of QA finding F1.
#[tokio::test]
#[allow(deprecated)]
async fn qa_finding_a_session_that_ends_on_a_failed_write_tells_the_viewer() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    let _ = statuses(&mut rig.grpc);
    peer.set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer);
    within(10, rig.session.as_mut()).await;
    let told = statuses(&mut rig.grpc);
    assert!(
        told.iter().any(|s| s.starts_with("rdp_error:")),
        "the session ended on a failed write and the viewer got {told:?}"
    );
}

// ----- 2. the peer half-closes -------------------------------------------------------------------

/// FIN from the peer while the write is parked and the peer is NOT reading. Two outcomes are
/// right, and the kernel decides which (it may take a few more bytes at any moment, which lets the
/// loop pass through its `select!` once, and a loop that reaches the read side sees the FIN): the
/// write is still parked, and then ONLY the cancel ends it (at once, socket closed); or the loop
/// went on to the read side and ended BY ITSELF with the connection-closed status. A hang is
/// neither.
#[tokio::test(start_paused = true)]
async fn qa_a_peer_that_half_closes_but_does_not_read_is_still_ended_by_the_cancel() {
    use tokio::io::AsyncWriteExt;
    let (client, mut peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    let _ = statuses(&mut rig.grpc); // rdp_connected
    peer.shutdown().await.unwrap(); // FIN of the peer's write side only
    tokio::time::advance(Duration::from_secs(3600)).await;
    if poll!(rig.session.as_mut()).is_pending() {
        rig.cancel.cancel();
        let before = tokio::time::Instant::now();
        within(10, rig.session.as_mut()).await;
        // the goodbye is not tried when the cancel ends a parked write: no virtual time passes;
        // a loop that had gone on to its `select!` says the goodbye (bounded)
        assert!(
            tokio::time::Instant::now() - before <= GOODBYE_WRITE_LIMIT + Duration::from_millis(5)
        );
    } else {
        assert!(!rig.cancel.is_cancelled());
        let told = statuses(&mut rig.grpc);
        assert!(
            told.iter().any(|s| s.starts_with("rdp_error:")),
            "the loop ended by itself and the viewer got {told:?}"
        );
    }
    let got = read_to_the_end(peer).await;
    assert!(assert_frames_then_a_prefix(&got, &frame_table()) > 0);
}

/// FIN from the peer, which then reads everything the session wrote: the session writes the
/// whole queue, then its read side sees the end of the stream and the session ends BY ITSELF with
/// the connection-closed status (no cancel).
#[tokio::test]
async fn qa_a_peer_that_half_closes_and_keeps_reading_ends_the_session_with_connection_closed() {
    use tokio::io::AsyncWriteExt;
    let (client, mut peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    peer.shutdown().await.unwrap();
    let mut sink = Vec::new();
    {
        let mut session = rig.session.as_mut();
        let drain = peer.read_to_end(&mut sink);
        tokio::pin!(drain);
        let mut session_done = false;
        // the session ends first (nothing closes its socket before), then the peer reads the end
        while !session_done {
            tokio::select! {
                r = &mut drain => { r.unwrap(); panic!("the peer saw the end before the session ended"); }
                _ = &mut session => { session_done = true; }
            }
        }
    }
    assert!(!rig.cancel.is_cancelled());
    let told = statuses(&mut rig.grpc);
    assert!(
        told.iter().any(|s| s.starts_with("rdp_error:")),
        "no connection-closed status: {told:?}"
    );
}

// ----- 3. the peer reads a trickle -----------------------------------------------------------------

/// A peer that is slow but alive (one byte at a time, a pause between): the write keeps making
/// progress, the session is NOT ended by itself (it is not stalled, only slow), and the cancel
/// ends it all the same, with the socket closed and the bytes the peer got explained by
/// whole frames in order, then a prefix of the next frame or of the goodbye. The pace is real
/// time, but nothing asserts a duration: the test waits for a COUNT of bytes.
#[tokio::test]
async fn qa_a_peer_that_reads_one_byte_at_a_time_keeps_the_session_and_the_cancel_ends_it() {
    use std::io::Read;
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    let mut peer = peer.into_std().unwrap();
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let taken = Arc::new(AtomicUsize::new(0));
    let taken_by_reader = taken.clone();
    let done = Arc::new(AtomicBool::new(false));
    let done_for_reader = done.clone();
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        let mut byte = [0u8; 1];
        // one byte at a time while the session lives; once it has ended, the rest in one read
        while !done_for_reader.load(Ordering::SeqCst) {
            match peer.read(&mut byte) {
                Ok(0) => return got,
                Ok(_) => {
                    got.push(byte[0]);
                    taken_by_reader.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) => panic!("the trickle reader: {e}"),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        peer.read_to_end(&mut got).unwrap();
        got
    });
    {
        let mut session = rig.session.as_mut();
        // a count of bytes taken one by one while the session lives on
        while taken.load(Ordering::SeqCst) < 300 {
            tokio::select! {
                _ = &mut session => panic!("the session ended while the peer was only slow"),
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    }
    rig.cancel.cancel();
    within(30, rig.session.as_mut()).await;
    done.store(true, Ordering::SeqCst);
    let got = reader.join().unwrap();
    assert!(got.len() >= 300);
    assert!(
        explained_by_frames_then_goodbye_or_prefix(&got, &frame_table()),
        "the peer's bytes ({}) are not whole frames, then a prefix",
        got.len()
    );
}

// ----- 4. the viewer goes away while the write is parked -------------------------------------------

/// The viewer disconnects during the stall: its input channel is dropped and nobody reads the
/// gRPC stream any more. The loop is parked in the write, so neither is looked at: it stays
/// parked (the cancel of the session is the only way out, which is what `stop_session` and the
/// backend's own 120 s stop do), and the cancel then ends it in zero virtual time.
#[tokio::test(start_paused = true)]
async fn qa_a_viewer_that_disconnects_during_the_stall_does_not_end_it_and_the_cancel_does() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    let Rig {
        cancel,
        input,
        grpc,
        _cmd,
        mut session,
    } = rig;
    drop(input);
    drop(grpc);
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert!(poll!(session.as_mut()).is_pending());
    cancel.cancel();
    let before = tokio::time::Instant::now();
    within(10, session.as_mut()).await;
    assert_eq!(tokio::time::Instant::now() - before, Duration::ZERO);
    let got = read_to_the_end(peer).await;
    assert!(assert_frames_then_a_prefix(&got, &frame_table()) > 0);
}

/// The viewer's disconnect and the cancel arrive together (the input channel is closed and the
/// token is cancelled before the loop looks): the session ends, within the goodbye bound, with
/// the socket closed (either arm of the `select!` may be taken).
#[tokio::test(start_paused = true)]
async fn qa_the_viewers_disconnect_and_the_cancel_at_once_end_an_idle_stalled_session() {
    let (client, peer) = pair().await;
    let mut by_hand = client.into_std().unwrap();
    let filled = fill_and_settle(&mut by_hand);
    let client = TcpStream::from_std(by_hand).unwrap();
    let mut rig = rig_over(client, None);
    assert!(poll!(rig.session.as_mut()).is_pending());
    let Rig {
        cancel,
        input,
        grpc,
        _cmd,
        mut session,
    } = rig;
    drop(input);
    cancel.cancel();
    drop(grpc);
    let before = tokio::time::Instant::now();
    within(10, session.as_mut()).await;
    assert!(tokio::time::Instant::now() - before <= GOODBYE_WRITE_LIMIT + Duration::from_millis(5));
    let got = read_to_the_end(peer).await;
    assert!(got.len() >= filled && got[..filled].iter().all(|b| *b == FILL));
}

// ----- 5. two bridges stalled at once ---------------------------------------------------------------

/// Both bridges are parked in a stalled write (the dev's sibling test has one stalled and one
/// healthy). The cancel of one ends that one, and only that one; the other stays parked until its
/// own cancel; then both sockets are closed.
#[test]
fn qa_two_bridges_stalled_at_once_end_each_with_its_own_cancel_only() {
    use std::io::Read;
    let (tx, _grpc) = mpsc::channel(64);
    let a = spawn_bridge(tx.clone(), true);
    let b = spawn_bridge(tx, true);
    a.parked.recv().unwrap();
    b.parked.recv().unwrap();
    assert!(!a.ended.load(Ordering::SeqCst) && !b.ended.load(Ordering::SeqCst));

    b.cancel.cancel();
    let b_ended = b.ended.clone();
    let mut b_peer = b.end();
    assert!(b_ended.load(Ordering::SeqCst));
    // `a` is untouched by the end of `b`
    assert!(!a.ended.load(Ordering::SeqCst));
    // a message of the viewer of `a` changes nothing for a bridge that is parked (and is held)
    a.input.send(series(3)).unwrap();
    assert!(!a.ended.load(Ordering::SeqCst));

    a.cancel.cancel();
    let a_ended = a.ended.clone();
    let mut a_peer = a.end();
    assert!(a_ended.load(Ordering::SeqCst));
    for peer in [&mut a_peer, &mut b_peer] {
        peer.set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap(); // a hang guard only
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        assert!(assert_frames_then_a_prefix(&got, &frame_table()) > 0);
    }
}

// ----- 6. the session future is dropped, not cancelled -----------------------------------------------

/// The future of a session that is in its goodbye (the cancel fired, the goodbye is parked on a
/// full socket) is DROPPED: the runtime goes away, a task is aborted. The socket must be closed by
/// that drop alone (the peer reads the end of the stream), without waiting for the goodbye bound.
#[tokio::test(start_paused = true)]
async fn qa_dropping_the_session_in_its_goodbye_closes_the_socket() {
    let (client, peer) = pair().await;
    let mut by_hand = client.into_std().unwrap();
    let filled = fill_and_settle(&mut by_hand);
    let client = TcpStream::from_std(by_hand).unwrap();
    let mut rig = rig_over(client, None);
    assert!(poll!(rig.session.as_mut()).is_pending());
    rig.cancel.cancel();
    // inside the goodbye now: parked, with its 2 s bound still running
    assert!(poll!(rig.session.as_mut()).is_pending());
    drop(rig.session);
    let got = read_to_the_end(peer).await;
    assert!(got.len() >= filled && got[..filled].iter().all(|b| *b == FILL));
}

/// The same for a session parked in the write of a frame.
#[tokio::test(start_paused = true)]
async fn qa_dropping_the_session_in_its_parked_write_closes_the_socket() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(poll!(rig.session.as_mut()).is_pending());
    drop(rig.session);
    let got = read_to_the_end(peer).await;
    assert!(assert_frames_then_a_prefix(&got, &frame_table()) > 0);
}

// ----- 7. the manager level ----------------------------------------------------------------------------

use super::super::super::platform::{Bridge, BridgeJob};
use super::super::super::testing::platform;
use super::super::super::{reap_idle, IdlePolicy, VncManager};

/// A bridge that is the real session loop over a real loopback socket whose peer the test keeps
/// from reading. Everything the manager hands a bridge (the session's cancel, the input
/// channel, the progress stamp, the gRPC sender) goes into `run_session` unchanged.
struct SocketBridge {
    peers: Mutex<Vec<std::net::TcpStream>>,
    pending: Arc<AtomicBool>,
    ended: AtomicUsize,
}

impl SocketBridge {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peers: Mutex::new(Vec::new()),
            pending: Arc::new(AtomicBool::new(false)),
            ended: AtomicUsize::new(0),
        })
    }
}

impl Bridge for SocketBridge {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let BridgeJob {
                sid,
                tx,
                cancel,
                input_rx,
                progress,
                ..
            } = job;
            let (client, peer) = pair().await;
            let peer = peer.into_std().unwrap();
            peer.set_nonblocking(false).unwrap();
            self.peers.lock().unwrap().push(peer);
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
            self.ended.fetch_add(1, Ordering::SeqCst);
        })
    }
}

/// A manager with one session `s` whose bridge is parked in a write to a peer that does not read,
/// reached the way the viewer reaches it: `rdp_login`, then a flood of mouse moves through
/// `handle_input`.
async fn parked_session() -> (
    Arc<VncManager>,
    Arc<SocketBridge>,
    mpsc::Receiver<AgentToServer>,
) {
    let bridge = SocketBridge::new();
    let (tx, grpc) = mpsc::channel(100_000);
    // E-STALL-2: every message of the flood must reach the bridge as sent (these tests compare the
    // bytes the peer got with the series), so the queue does not merge mouse moves here
    let mgr = Arc::new(
        VncManager::for_test_with(
            tx,
            IdlePolicy::default(),
            platform()
                .0
                .with_bridge(bridge.clone())
                .with_rdp_bridge(true),
        )
        .with_input_limits(input_queue::Limits::exact()),
    );
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input(
        "s",
        br#"{"type":"rdp_login","username":"u","password":"p"}"#,
    )
    .await;
    for _ in 0..5000 {
        if !bridge.peers.lock().unwrap().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        !bridge.peers.lock().unwrap().is_empty(),
        "the bridge never started"
    );
    for i in 0..FLOOD {
        mgr.handle_input("s", &series(i)).await;
    }
    // the bridge's thread parks in a write the kernel cannot take (a poll that answered Pending)
    for _ in 0..5000 {
        if bridge.pending.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        bridge.pending.load(Ordering::SeqCst),
        "the bridge never parked in a write"
    );
    (mgr, bridge, grpc)
}

/// The bridge ended and its socket was released: the peer reads to a real end of stream.
async fn assert_ended_and_closed(bridge: &SocketBridge) {
    for _ in 0..10_000 {
        if bridge.ended.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        bridge.ended.load(Ordering::SeqCst),
        1,
        "a defect: the bridge did not end (guard)"
    );
    use std::io::Read;
    let mut peer = bridge.peers.lock().unwrap().remove(0);
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert!(assert_frames_then_a_prefix(&got, &frame_table()) > 0);
}

fn stopped_count(rx: &mut mpsc::Receiver<AgentToServer>) -> usize {
    let mut n = 0;
    while let Ok(m) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(d)) = m.payload {
            if d.action == i32::from(VncAction::Stopped) {
                n += 1;
            }
        }
    }
    n
}

#[tokio::test]
async fn qa_stop_session_ends_a_bridge_parked_in_a_stalled_write() {
    let (mgr, bridge, mut grpc) = parked_session().await;
    mgr.stop_session("s").await;
    assert_ended_and_closed(&bridge).await;
    assert_eq!(stopped_count(&mut grpc), 1);
}

#[tokio::test]
async fn qa_the_idle_reaper_ends_a_bridge_parked_in_a_stalled_write() {
    let (mgr, bridge, mut grpc) = parked_session().await;
    let reaped = reap_idle(
        &mgr.sessions,
        &mgr.tx,
        tokio::time::Instant::now() + Duration::from_secs(3600),
        Duration::from_secs(60),
    )
    .await;
    assert_eq!(reaped, vec!["s".to_owned()]);
    assert_ended_and_closed(&bridge).await;
    assert_eq!(stopped_count(&mut grpc), 1);
}

/// `stop_session` and the reaper race for the same parked session: exactly one tears it down,
/// exactly one `Stopped` goes to the backend, and the bridge ends once with its socket closed.
#[tokio::test]
async fn qa_stop_session_racing_the_reaper_on_a_parked_bridge_ends_it_once() {
    for _ in 0..5 {
        let (mgr, bridge, mut grpc) = parked_session().await;
        let (_, reaped) = tokio::join!(
            mgr.stop_session("s"),
            reap_idle(
                &mgr.sessions,
                &mgr.tx,
                tokio::time::Instant::now() + Duration::from_secs(3600),
                Duration::from_secs(60),
            )
        );
        assert!(reaped.len() <= 1);
        assert_ended_and_closed(&bridge).await;
        assert_eq!(stopped_count(&mut grpc), 1, "one teardown, one Stopped");
        assert!(mgr.sessions.read().await.is_empty());
    }
}

/// The agent's stream goes away: `stop_all` (cancel without a notification) ends a parked bridge.
#[tokio::test]
async fn qa_stop_all_ends_a_bridge_parked_in_a_stalled_write() {
    let (mgr, bridge, _grpc) = parked_session().await;
    mgr.stop_all().await;
    assert_ended_and_closed(&bridge).await;
}

// ----- 8. E-STALL-1: what a parked bridge costs (ignored probes, they print numbers) -----------------------

/// Resident set of this process in KiB (Linux only; 0 elsewhere).
fn rss_kib() -> usize {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<usize>().ok())
        .map(|pages| pages * 4)
        .unwrap_or(0)
}

/// Memory per held viewer event, and the rate `handle_input` takes them at, for the real
/// message shapes of the viewer (mouse move JSON, key JSON, a 960-byte audio chunk).
#[tokio::test]
#[ignore = "probe: prints the cost of E-STALL-1; run with --ignored --nocapture"]
async fn qa_probe_what_one_held_event_costs() {
    let parked = Arc::new(ParkedBridge {
        queue: Mutex::new(None),
    });
    let (tx, _grpc) = mpsc::channel(100);
    let mgr = VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform()
            .0
            .with_bridge(parked.clone())
            .with_rdp_bridge(true),
    );
    mgr.start_session("p", 50, 10).await;
    mgr.handle_input(
        "p",
        br#"{"type":"rdp_login","username":"u","password":"p"}"#,
    )
    .await;
    for _ in 0..5000 {
        if parked.queue.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        parked.queue.lock().unwrap().is_some(),
        "the bridge never started"
    );
    let mut key = br#"{"type":"keydown","key":"a","code":"KeyA"}"#.to_vec();
    key.resize(62, b' ');
    let mut audio = vec![TAG_AUDIO];
    audio.extend(std::iter::repeat_n(7u8, 960));
    for (name, message, n) in [
        ("mousemove json", mouse_move(321), 200_000usize),
        ("keydown json", key, 200_000usize),
        ("audio chunk", audio, 50_000usize),
    ] {
        // one shape per process measures the memory cleanly (a freed block of an earlier shape
        // would be reused by the next): QA_SHAPE=mousemove|keydown|audio
        if let Ok(only) = std::env::var("QA_SHAPE") {
            if !name.starts_with(&only) {
                continue;
            }
        }
        let before = rss_kib();
        let started = std::time::Instant::now();
        for _ in 0..n {
            mgr.handle_input("p", &message).await;
        }
        let took = started.elapsed();
        let after = rss_kib();
        // E-STALL-2: the queue is bounded, so the events HELD are what the queue says, not the
        // events sent (mouse moves merge; the backstop ends the session at 65 536 messages or 8 MiB)
        let held = parked.queue.lock().unwrap().as_ref().unwrap().len().max(1);
        println!(
            "QA-PROBE {name}: {} bytes/event, {n} events sent, {held} held, rss +{} KiB = {:.1} bytes/held event, {:.0} events/s through handle_input",
            message.len(),
            after.saturating_sub(before),
            (after.saturating_sub(before) * 1024) as f64 / held as f64,
            n as f64 / took.as_secs_f64()
        );
        // drain between shapes, so that the next one is measured from the same base
        let mut guard = parked.queue.lock().unwrap();
        let rx = guard.as_mut().unwrap();
        while rx.try_recv().is_ok() {}
    }
    mgr.stop_session("p").await;
}

// ----- 9. TLS (the production stream is TLS over the loopback socket) -----------------------------------

/// A session over a real TLS client stream (`ironrdp_tls::upgrade`, the call the bridge makes
/// after the X.224 negotiation) whose server is `openssl s_server`, STOPPED with SIGSTOP after the
/// handshake: a real process that holds the connection open and reads nothing. Linux only, needs
/// the `openssl` binary; so it is not part of the suite (`--ignored`, one test at a time because
/// it looks at a file descriptor number):
///
/// `cargo test --locked qa_probe_a_tls_stream_over_a_stopped_peer -- --ignored --exact --nocapture`
///   (the path of the test is `vnc::rdp::estall_tests::qa::qa_probe_a_tls_stream_over_a_stopped_peer`)
///
/// Checks, for a parked write and for a goodbye over a full TLS stream: the loop parks, the cancel
/// ends it, the socket's descriptor is closed when the session returns, and the goodbye is bounded.
/// It prints how long the goodbye took (no assertion on the duration).
#[cfg(unix)]
#[tokio::test]
#[ignore = "probe: needs the `openssl` binary and Linux (SIGSTOP of an s_server); run with --ignored --exact --nocapture"]
async fn qa_probe_a_tls_stream_over_a_stopped_peer() {
    use std::os::fd::AsRawFd;
    use std::process::{Child, Command, Stdio};
    use tokio::io::AsyncWriteExt;

    type Tls = ironrdp_tls::TlsStream<TcpStream>;

    struct Peer {
        child: Child,
        _stdin: std::process::ChildStdin,
        _dir: tempfile::TempDir,
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            unsafe { libc::kill(self.child.id() as i32, libc::SIGCONT) };
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    async fn stopped_tls_peer() -> (Tls, i32, Peer) {
        let dir = tempfile::tempdir().unwrap();
        let (key, cert) = (dir.path().join("k.pem"), dir.path().join("c.pem"));
        let made = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the openssl binary")
            .success();
        assert!(made, "openssl req failed");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Command::new("openssl")
            .args(["s_server", "-quiet", "-no_ticket", "-accept"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut tcp = None;
        for _ in 0..500 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
                tcp = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let peer = Peer {
            child,
            _stdin: stdin,
            _dir: dir,
        };
        let tcp = tcp.expect("s_server never listened");
        let fd = tcp.as_raw_fd();
        let (tls, _cert) = within(20, ironrdp_tls::upgrade(tcp, "127.0.0.1"))
            .await
            .expect("the TLS handshake");
        // the server stops reading: the process is frozen with the connection open
        unsafe { libc::kill(peer.child.id() as i32, libc::SIGSTOP) };
        (tls, fd, peer)
    }

    fn closed(fd: i32) -> bool {
        unsafe { libc::fcntl(fd, libc::F_GETFD) == -1 }
    }

    fn rig_over_tls(stream: Tls) -> Rig {
        let (tx, grpc) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let (input, input_rx) = input_queue::channel_with(input_queue::Limits::exact());
        let (_cmd, cmd_rx) = mpsc::unbounded_channel();
        let out = Out::new(tx, SID.to_owned(), cancel.clone());
        let session_cancel = cancel.clone();
        let session = Box::pin(tokio::task::unconstrained(async move {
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
        Rig {
            cancel,
            input,
            grpc,
            _cmd,
            session,
        }
    }

    // 1. a parked write over TLS: the queued input fills rustls' buffer and the socket
    let (tls, fd, _peer) = stopped_tls_peer().await;
    let mut rig = rig_over_tls(tls);
    rig.flood(FLOOD);
    assert!(
        poll!(rig.session.as_mut()).is_pending(),
        "parked in the write"
    );
    assert!(!closed(fd));
    rig.cancel.cancel();
    let started = std::time::Instant::now();
    within(10, rig.session.as_mut()).await;
    println!(
        "QA-PROBE TLS parked write: ended by the cancel in {:?}",
        started.elapsed()
    );
    drop(rig);
    assert!(
        closed(fd),
        "the TCP socket under the TLS stream is still open"
    );

    // 2. a goodbye over a full TLS stream: fill it by hand until a write does not finish
    let (mut tls, fd, _peer2) = stopped_tls_peer().await;
    let chunk = [FILL; 4096];
    let mut filled = 0usize;
    loop {
        match tokio::time::timeout(Duration::from_millis(300), tls.write(&chunk)).await {
            Ok(Ok(n)) => filled += n,
            Ok(Err(e)) => panic!("filling the TLS stream: {e}"),
            Err(_) => break,
        }
    }
    assert!(filled > 0);
    let mut rig = rig_over_tls(tls);
    assert!(poll!(rig.session.as_mut()).is_pending());
    rig.cancel.cancel();
    let started = std::time::Instant::now();
    within(10, rig.session.as_mut()).await;
    println!(
        "QA-PROBE TLS goodbye over a full stream ({filled} bytes held): the session ended after {:?} (limit {:?})",
        started.elapsed(),
        GOODBYE_WRITE_LIMIT
    );
    drop(rig);
    assert!(
        closed(fd),
        "the TCP socket under the TLS stream is still open"
    );
}

// ----- 10. E-STALL-2 design: how far does a burst get ahead of a HEALTHY bridge? ----------------------------

/// A bound on the bridge's input queue (E-STALL-2: 4096, end the session on overflow) must not end
/// a session whose bridge is healthy. This probe measures, for a bridge that is NOT stalled (its
/// peer reads everything at once), how many viewer messages are waiting in the queue at the worst
/// moment when `handle_input` delivers `n` messages back to back (what the command loop does when
/// the backend hands it a backlog of the viewer's input after a hiccup of the downlink or a pause
/// of the backend). The depth is `sent - written`, `written` being what the peer has received
/// (one frame per message), so it counts what the bridge has not taken yet or has not finished
/// writing. It prints the maximum for a burst of 1k, 4k, 16k and 64k and the drain rate; no assertion.
#[tokio::test]
#[ignore = "probe: prints the queue depth of a healthy bridge under a burst; run with --ignored --nocapture"]
async fn qa_probe_the_queue_depth_of_a_healthy_bridge_under_a_burst() {
    use std::io::Read;
    let table = frame_table();
    let flen = table[0].len();
    for n in [1_000usize, 4_096, 16_384, 65_536] {
        let bridge = SocketBridge::new();
        let (tx, _grpc) = mpsc::channel(1_000_000);
        // E-STALL-2: the probe measures the RAW depth of a burst, so the queue does not merge here
        // (`stall2::a_burst_of_ten_thousand_...` is the test of what production does with it)
        let mgr = VncManager::for_test_with(
            tx,
            IdlePolicy::default(),
            platform()
                .0
                .with_bridge(bridge.clone())
                .with_rdp_bridge(true),
        )
        .with_input_limits(input_queue::Limits::exact());
        mgr.start_session("h", 50, 10).await;
        mgr.handle_input(
            "h",
            br#"{"type":"rdp_login","username":"u","password":"p"}"#,
        )
        .await;
        for _ in 0..5000 {
            if !bridge.peers.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let mut peer = bridge.peers.lock().unwrap().remove(0);
        let received = Arc::new(AtomicUsize::new(0));
        let received_by_reader = received.clone();
        let reader = std::thread::spawn(move || {
            peer.set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match peer.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        received_by_reader.fetch_add(k, Ordering::SeqCst);
                    }
                    Err(_) => break,
                }
            }
        });
        let mut worst = 0usize;
        let started = std::time::Instant::now();
        for i in 0..n {
            mgr.handle_input("h", &series(i)).await;
            let written = received.load(Ordering::SeqCst) / flen;
            worst = worst.max((i + 1).saturating_sub(written));
        }
        let produced_in = started.elapsed();
        while received.load(Ordering::SeqCst) / flen < n {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let drained_in = started.elapsed();
        println!(
            "QA-PROBE burst of {n} back to back through handle_input: worst queue depth {worst} ({:.0}% of the burst); produced in {produced_in:?} ({:.0}/s), all written in {drained_in:?} ({:.0}/s)",
            worst as f64 * 100.0 / n as f64,
            n as f64 / produced_in.as_secs_f64(),
            n as f64 / drained_in.as_secs_f64(),
        );
        mgr.stop_session("h").await;
        reader.join().unwrap();
    }
}
