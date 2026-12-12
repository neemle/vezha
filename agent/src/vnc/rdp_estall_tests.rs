//! VEZHA-26 E-STALL: the session loop of the RDP bridge against a REAL loopback peer that stops
//! reading (F4c, never run against a socket before).
//!
//! R4a-4 proved the helpers (`write_to_server`, `write_goodbye`, `Out`) against `AsyncWrite` doubles
//! and pinned the text of the loop. A double answers `Pending` by construction; a socket does it
//! only when the kernel's send buffer and the peer's receive buffer are both full, a half-written
//! frame is what the kernel really took, and the close of the connection is a real FIN that the
//! peer sees. These tests run the whole session loop (`run_session`, the code `run_bridge` runs
//! after the connect) over a `TcpStream` on 127.0.0.1 whose peer is a plain socket that the test
//! keeps from reading.
//!
//! How the stall is made. The viewer's input is a queue of mouse moves, far more than the kernel
//! can hold (260 KB of frames against buffers of a few KB), so the session itself fills the
//! buffers and parks in a write of a frame it cannot place; the future is POLLED BY HAND (and
//! made unconstrained, so that tokio's cooperative budget does not end a poll early): one `poll!`
//! runs the loop until every branch waits, and with input always queued the only place it can wait
//! is the write, so "parked in the write" is a fact and not a guess after a sleep. The kernel may
//! take a few more bytes at any moment (a delayed ACK frees send buffer, a window probe is
//! accepted), so no test depends on an exact byte count: the peer must have received WHOLE frames
//! in order and then at most a PREFIX of the next one. The one test that needs an idle loop with
//! full buffers (the goodbye) fills the socket by hand and waits until the kernel has stopped
//! taking bytes (a settle of real time, not an assertion on a duration).
//!
//! No test asserts a wall-clock threshold: the bound of the goodbye is measured on tokio's PAUSED
//! clock (virtual time moves only when everything waits), and a hang is caught by a generous guard
//! (`within`, or a socket read timeout) that fires only for a defect.
//!
//! Not covered: a TLS stream (the production stream is TLS over this socket; the stall is the
//! same at the socket, the TLS layer is not in these tests), a real RDP server (the xrdp harness
//! of the runbook), and the Windows kernel (see the section `## VEZHA-26 E-STALL` of TESTING.md).

use super::*;
use futures::poll;
use ironrdp_connector::connection_activation::ConnectionActivationFactory;
use ironrdp_connector::ConnectionResult;
use ironrdp_tokio::TokioFramed;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpSocket};

const WIDTH: u16 = 1280;
const HEIGHT: u16 = 720;
const SID: &str = "sess-estall";
/// The kernel buffers of both ends (a request: Linux doubles it and keeps a floor), small so that
/// the fill is quick.
const SOCKET_BUFFER: u32 = 8 * 1024;
/// How many distinct mouse positions the input cycles through (consecutive ones always differ,
/// so every message is a move and every move is a frame).
const POSITIONS: usize = 1200;
/// Queued input events: far more frames than any kernel buffer holds.
const FLOOD: usize = 20_000;
/// What the idle test writes into the socket by hand.
const FILL: u8 = 0xAB;

async fn within<F: Future>(secs: u64, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), f)
        .await
        .expect("a defect: this never ended (guard)")
}

// ----- the loopback pair -----------------------------------------------------------------------

/// A connected pair on 127.0.0.1 with small kernel buffers: `(bridge side, peer)`.
async fn pair() -> (TcpStream, TcpStream) {
    let listening = TcpSocket::new_v4().unwrap();
    listening.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
    listening.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener: TcpListener = listening.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let dialing = TcpSocket::new_v4().unwrap();
    dialing.set_send_buffer_size(SOCKET_BUFFER).unwrap();
    let (bridge, accepted) = tokio::join!(dialing.connect(addr), listener.accept());
    (bridge.unwrap(), accepted.unwrap().0)
}

/// Write into `stream` by hand until the kernel refuses (`WouldBlock`), then keep trying after
/// every pause of real time (longer than the kernel's longest delayed-ACK timer, 200 ms) until a
/// whole pause passes with nothing taken: the buffers are full and the kernel has stopped taking
/// bytes. Returns the bytes taken. A blocking `thread::sleep`, so that tokio's paused clock is not
/// involved, and a plain `std` socket: every write is a real system call (tokio's `try_write`
/// answers `WouldBlock` from its cached readiness without asking the kernel again, and the cache
/// is refreshed only when the runtime turns its I/O driver, which a blocking pause does not).
fn fill_and_settle(stream: &mut std::net::TcpStream) -> usize {
    use std::io::Write;
    let mut taken = 0;
    let chunk = [FILL; 512];
    let mut quiet_rounds = 0;
    while quiet_rounds < 2 {
        let before = taken;
        loop {
            match stream.write(&chunk) {
                Ok(n) => taken += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("filling the socket: {e}"),
            }
        }
        std::thread::sleep(Duration::from_millis(250));
        quiet_rounds = if taken == before { quiet_rounds + 1 } else { 0 };
    }
    taken
}

// ----- a connected session by hand -------------------------------------------------------------

fn login() -> Login {
    Login {
        username: "user".to_owned(),
        password: Secret::new("pw-estall".to_owned()),
        domain: None,
        width: WIDTH,
        height: HEIGHT,
    }
}

/// What a finished connect would have produced, made by hand (the fields are public).
fn connection() -> ConnectionResult {
    ConnectionResult {
        io_channel_id: 1003,
        user_channel_id: 1002,
        message_channel_id: None,
        share_id: 0x1000,
        static_channels: ironrdp_svc::StaticChannelSet::new(),
        desktop_size: DesktopSize {
            width: WIDTH,
            height: HEIGHT,
        },
        input_flags: ironrdp_pdu::rdp::capability_sets::InputFlags::empty(),
        enable_server_pointer: false,
        pointer_software_rendering: false,
        refresh_rect_support: false,
        suppress_output_support: false,
        window_support_level: None,
        monitor_layout: None,
        activation_factory: ConnectionActivationFactory::new(
            build_config(&login()).unwrap(),
            1003,
            1002,
        ),
        compression_type: None,
    }
}

fn stage() -> ironrdp_session::ActiveStage {
    let result = connection();
    ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build()
}

fn mouse_move(x: u16) -> Vec<u8> {
    format!(r#"{{"type":"mousemove","x":{x},"y":7}}"#).into_bytes()
}

/// The `i`-th message of the input series: a move to a position that differs from the previous one.
fn series(i: usize) -> Vec<u8> {
    mouse_move((i % POSITIONS) as u16)
}

/// The bytes the session writes to the server for the viewer message `message` (computed with the
/// same stage and input state, so the test knows the frame without parsing the loop's output).
fn frame_for(message: &[u8]) -> Vec<u8> {
    let mut input = InputState {
        db: Database::new(),
        width: WIDTH,
        height: HEIGHT,
    };
    let InputAction::Events(events) = input.handle(message) else {
        panic!("the message is not an input event");
    };
    let mut image = DecodedImage::new(PixelFormat::RgbA32, WIDTH, HEIGHT);
    let mut frames = response_frames(stage().process_fastpath_input(&mut image, &events).unwrap());
    assert_eq!(frames.len(), 1);
    frames.remove(0)
}

/// The frames of every position of the series (one per position, all of one length).
fn frame_table() -> Vec<Vec<u8>> {
    let table: Vec<Vec<u8>> = (0..POSITIONS).map(|i| frame_for(&series(i))).collect();
    assert!(table.iter().all(|f| f.len() == table[0].len()));
    table
}

/// What the session writes to the server when it says goodbye.
fn goodbye_frame() -> Vec<u8> {
    let mut frames = response_frames(stage().graceful_shutdown().unwrap());
    assert_eq!(frames.len(), 1);
    frames.remove(0)
}

/// One bridge session over `stream`, everything it is connected to in the hands of the test.
struct Rig {
    cancel: CancellationToken,
    /// the viewer's input, as `handle_input` routes it to the bridge
    input: input_queue::InputTx,
    /// the gRPC stream of the agent
    grpc: mpsc::Receiver<AgentToServer>,
    /// the handlers of the RDP channels hold this; dropped, the loop would spin on a closed channel
    _cmd: mpsc::UnboundedSender<Cmd>,
    session: Pin<Box<dyn Future<Output = ()>>>,
}

impl Rig {
    /// Queue `n` messages of the input series.
    fn flood(&self, n: usize) {
        for i in 0..n {
            self.input.send(series(i)).unwrap();
        }
    }
}

fn rig_over(stream: TcpStream, tx: Option<mpsc::Sender<AgentToServer>>) -> Rig {
    let (own_tx, grpc) = mpsc::channel(4);
    let tx = tx.unwrap_or(own_tx);
    let cancel = CancellationToken::new();
    // E-STALL-2: these tests check that every frame of the series reaches a reading peer in order,
    // so the queue they feed does not merge mouse moves (the bounds are the production ones
    // otherwise; the merge has its own tests in `stall2`)
    let (input, input_rx) = input_queue::channel_with(input_queue::Limits::exact());
    let (_cmd, cmd_rx) = mpsc::unbounded_channel();
    let out = Out::new(tx, SID.to_owned(), cancel.clone());
    let session_cancel = cancel.clone();
    // unconstrained: tokio's cooperative budget would otherwise end a poll after 128 queue reads,
    // a Pending that is not a stall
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

/// Everything the peer still gets after the session ended: the bytes in the kernel, then the end
/// of the stream (a real FIN: this returns only because the bridge closed its socket).
///
/// QA finding F2 (VEZHA-26 E-STALL QA): the guard is on the REAL clock (a blocking read on a thread
/// of its own, 60 s read timeout). It was `within(10, peer.read_to_end(..))`, and in the tests with
/// a paused clock that guard runs on VIRTUAL time, which tokio advances the moment the runtime is
/// idle; the runtime is idle exactly while the kernel is still delivering the last bytes and the
/// FIN of the connection the session just closed (real I/O, no timer), so on a loaded machine the
/// 10 virtual seconds elapsed before the kernel had delivered and the test failed with "a defect:
/// this never ended (guard)" although nothing was wrong.
async fn read_to_the_end(peer: TcpStream) -> Vec<u8> {
    let mut std = peer.into_std().unwrap();
    std.set_nonblocking(false).unwrap();
    std.set_read_timeout(Some(Duration::from_secs(60))).unwrap(); // a hang guard only
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut got = Vec::new();
        std.read_to_end(&mut got).unwrap();
        got
    })
    .await
    .unwrap()
}

/// `got` is WHOLE frames of the series, in order from the first, then at most a PREFIX of the
/// next one (the write the cancel cut short), nothing else; and not the whole input. Returns the
/// number of whole frames.
///
/// E-STALL-2 QA: a GOODBYE frame at the very end is allowed too. The kernel may free buffer space
/// at any moment (a delayed ACK) while the session is being cancelled; a write that was parked then
/// completes, the loop reaches its cancel arm and writes its goodbye, which the kernel takes, so the
/// peer reads whole frames and then the goodbye. That is the documented best-effort goodbye, not a
/// defect: without this the helper failed on about one run in forty (3 in 25 when the process also
/// ran the queue stress tests), in `qa_two_bridges_stalled_at_once_end_each_with_its_own_cancel_only`
/// and `a_bridge_stalled_on_its_peer_does_not_hold_up_another_bridge_or_the_agents_stream`, on the
/// unmutated E-STALL tip as well.
fn assert_frames_then_a_prefix(got: &[u8], table: &[Vec<u8>]) -> usize {
    let goodbye = goodbye_frame();
    let got = got.strip_suffix(goodbye.as_slice()).unwrap_or(got);
    let flen = table[0].len();
    let whole = got.len() / flen;
    assert!(whole < FLOOD, "the whole input got through a stalled peer");
    for i in 0..whole {
        assert_eq!(
            &got[i * flen..(i + 1) * flen],
            &table[i % POSITIONS][..],
            "frame {i} is not the frame the viewer's input {i} makes"
        );
    }
    let rest = &got[whole * flen..];
    assert_eq!(
        rest,
        &table[whole % POSITIONS][..rest.len()],
        "a mix of frames, not a prefix"
    );
    whole
}

// ----- 1. a frame written to a peer that stopped reading --------------------------------------

#[tokio::test(start_paused = true)]
async fn a_write_to_a_peer_that_stopped_reading_blocks_and_only_the_cancel_ends_it() {
    let (client, peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);

    // one poll runs the loop until every branch waits: it takes input and writes frames until the
    // kernel cannot take another; with input still queued, the only way to wait is the write
    assert!(poll!(rig.session.as_mut()).is_pending());
    // the only thing sent to the viewer so far is the `rdp_connected` status of the start
    let connected = rig.grpc.try_recv().expect("the connected status");
    let Some(agent_to_server::Payload::VncData(sent)) = connected.payload else {
        panic!("not a VNC message");
    };
    assert_eq!(sent.data.first(), Some(&TAG_STATUS));
    // it stays so: the session does not end by itself (a mutant that gave the write a limit would
    // end it here once the paused clock has moved past that limit)
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert!(poll!(rig.session.as_mut()).is_pending());
    assert!(rig.grpc.try_recv().is_err(), "nothing else was sent");

    // the cancel ends the write at once: the goodbye is not tried (the loop is not at its cancel
    // arm), so no virtual time passes at all; with the loop idle it would take the goodbye limit
    rig.cancel.cancel();
    let before = tokio::time::Instant::now();
    within(10, rig.session.as_mut()).await;
    assert_eq!(
        tokio::time::Instant::now() - before,
        Duration::ZERO,
        "the cancel did not end the parked write at once"
    );

    // the socket is released: the peer reads what the kernel took, then the end of the stream
    let got = read_to_the_end(peer).await;
    let whole = assert_frames_then_a_prefix(&got, &frame_table());
    assert!(whole > 0, "the session wrote nothing before it stalled");
}

// ----- 2. the goodbye to a peer that stopped reading ------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_goodbye_to_a_peer_that_stopped_reading_ends_at_its_limit_and_the_socket_closes() {
    let (client, peer) = pair().await;
    let mut by_hand = client.into_std().unwrap();
    let filled = fill_and_settle(&mut by_hand);
    assert!(filled > 0, "the kernel took nothing");
    let client = TcpStream::from_std(by_hand).unwrap();
    let mut rig = rig_over(client, None);
    // idle: nothing to write, every branch waits
    assert!(poll!(rig.session.as_mut()).is_pending());

    rig.cancel.cancel();
    let before = tokio::time::Instant::now();
    within(10, rig.session.as_mut()).await;
    let took = tokio::time::Instant::now() - before;
    // virtual time: the goodbye was tried for its limit, all frames together, and not longer
    assert!(
        took >= GOODBYE_WRITE_LIMIT,
        "the goodbye gave up before its limit: {took:?}"
    );
    assert!(
        took <= GOODBYE_WRITE_LIMIT + Duration::from_millis(5),
        "the goodbye outlasted its limit: {took:?}"
    );
    // and, whatever the constant says, never long (the existing pin allows 500 ms to 5 s)
    assert!(
        took <= Duration::from_secs(5),
        "a goodbye to a stalled peer holds the session for {took:?}"
    );
    // the peer gets the bytes the test wrote, then at most a prefix of the goodbye, then the end
    let got = read_to_the_end(peer).await;
    assert!(got.len() >= filled && got[..filled].iter().all(|b| *b == FILL));
    let rest = &got[filled..];
    let goodbye = goodbye_frame();
    assert!(rest.len() < goodbye.len(), "the whole goodbye got through");
    assert_eq!(rest, &goodbye[..rest.len()]);
}

// ----- 3. a slow peer is not a stalled one ------------------------------------------------------

#[tokio::test]
async fn a_peer_that_resumes_reading_gets_every_byte_in_order_and_the_session_goes_on() {
    let (client, mut peer) = pair().await;
    let mut rig = rig_over(client, None);
    rig.flood(FLOOD);
    assert!(
        poll!(rig.session.as_mut()).is_pending(),
        "parked in the write"
    );

    // the peer comes back and reads everything: the session writes every frame, in order, with
    // nothing dropped or reordered (back-pressure, not loss)
    let table = frame_table();
    let flen = table[0].len();
    let mut got = vec![0u8; FLOOD * flen];
    {
        let mut session = rig.session.as_mut();
        tokio::select! {
            r = peer.read_exact(&mut got) => { r.unwrap(); }
            _ = &mut session => panic!("the session ended while the peer was only slow"),
        }
    }
    for i in 0..FLOOD {
        assert_eq!(
            &got[i * flen..(i + 1) * flen],
            &table[i % POSITIONS][..],
            "frame {i}"
        );
    }
    assert!(
        poll!(rig.session.as_mut()).is_pending(),
        "the session is still alive"
    );

    // and it still ends with the cancel, saying goodbye to the peer that is reading again
    rig.cancel.cancel();
    within(10, rig.session.as_mut()).await;
    let rest = read_to_the_end(peer).await;
    assert_eq!(rest, goodbye_frame());
}

// ----- 4. one stalled bridge does not hold up another ------------------------------------------

/// A bridge on a thread of its own with its own current-thread runtime, as `start_rdp` runs it;
/// the agent's one gRPC sender is shared.
struct Threaded {
    cancel: CancellationToken,
    input: input_queue::InputTx,
    ended: Arc<AtomicBool>,
    parked: std::sync::mpsc::Receiver<()>,
    peer: std::net::TcpStream,
    done: std::sync::mpsc::Receiver<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Threaded {
    /// Wait for the end of the bridge (a hang guard: a bridge that does not end is a defect, and a
    /// bare `join` would hang the test run with it).
    fn end(self) -> std::net::TcpStream {
        self.done
            .recv_timeout(Duration::from_secs(60))
            .expect("a defect: the bridge did not end after its cancel (guard)");
        self.thread.join().unwrap();
        self.peer
    }
}

fn spawn_bridge(tx: mpsc::Sender<AgentToServer>, stalled: bool) -> Threaded {
    let (setup_tx, setup_rx) = std::sync::mpsc::channel();
    let (parked_tx, parked) = std::sync::mpsc::channel();
    let ended = Arc::new(AtomicBool::new(false));
    let ended_by_thread = ended.clone();
    let (done_tx, done) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (client, peer) = pair().await;
            let mut rig = rig_over(client, Some(tx));
            if stalled {
                // input that leaves the loop parked in the write of a frame
                rig.flood(FLOOD);
            }
            let peer = peer.into_std().unwrap();
            peer.set_nonblocking(false).unwrap();
            setup_tx
                .send((rig.cancel.clone(), rig.input.clone(), peer))
                .unwrap();
            // the first poll: a stalled loop is parked in the write, a healthy one waits for input
            assert!(poll!(rig.session.as_mut()).is_pending());
            parked_tx.send(()).unwrap();
            rig.session.as_mut().await;
            ended_by_thread.store(true, Ordering::SeqCst);
        });
        let _ = done_tx.send(());
    });
    let (cancel, input, peer) = setup_rx.recv().unwrap();
    Threaded {
        cancel,
        input,
        ended,
        parked,
        peer,
        done,
        thread,
    }
}

#[test]
fn a_bridge_stalled_on_its_peer_does_not_hold_up_another_bridge_or_the_agents_stream() {
    use std::io::Read;
    let (tx, _grpc) = mpsc::channel(64);
    let stalled = spawn_bridge(tx.clone(), true);
    let healthy = spawn_bridge(tx, false);
    // both loops have run to their wait (the stalled one is parked in its write)
    stalled.parked.recv().unwrap();
    healthy.parked.recv().unwrap();
    assert!(!stalled.ended.load(Ordering::SeqCst));

    // the healthy bridge does its job while the other one is stuck: the viewer's event becomes a
    // frame that the healthy peer reads (a blocking read: it returns when the bytes arrive; a
    // bridge held up by the stalled one would never write them)
    let message = series(40);
    healthy.input.send(message.clone()).unwrap();
    let frame = frame_for(&message);
    let mut peer = healthy.peer.try_clone().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let mut got = vec![0u8; frame.len()];
    peer.read_exact(&mut got).unwrap();
    assert_eq!(got, frame);

    // the healthy bridge ends with its cancel, says goodbye to its reading peer and closes
    healthy.cancel.cancel();
    let _ = healthy.end();
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, goodbye_frame());
    // meanwhile the stalled one is still where it was, and it was not touched by the other's end
    let stalled_ended = stalled.ended.clone();
    assert!(!stalled_ended.load(Ordering::SeqCst));

    // its own cancel ends it, with the socket closed
    stalled.cancel.cancel();
    let mut peer = stalled.end();
    assert!(stalled_ended.load(Ordering::SeqCst));
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert!(assert_frames_then_a_prefix(&got, &frame_table()) > 0);
}

// ----- 5. what a stalled bridge costs the agent in memory (finding E-STALL-1) -------------------

use super::super::platform::{Bridge, BridgeJob};
use super::super::testing::platform;
use super::super::{IdlePolicy, VncManager};

/// A bridge parked in a write to a peer that stopped reading: it holds its input queue and never
/// takes a message from it.
struct ParkedBridge {
    queue: Mutex<Option<input_queue::InputRx>>,
}

impl Bridge for ParkedBridge {
    fn run(&self, job: BridgeJob) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let BridgeJob {
                cancel, input_rx, ..
            } = job;
            *self.queue.lock().unwrap() = Some(input_rx);
            cancel.cancelled().await;
        })
    }
}

/// E-STALL-1. While the bridge is parked in the write, `handle_input` keeps pushing every viewer
/// message (mouse moves, keys, microphone chunks) into the UNBOUNDED channel that feeds it: the
/// agent holds all of them until the session ends (the heartbeat goes quiet after 45 s, the
/// viewer cuts the stream at 120 s, the backend then stops the session). A viewer that sends fast
/// makes that as much memory as it likes. E-STALL-2 bounds it (`input_queue.rs`): a flood of mouse
/// moves is merged while the queue is deep, so the queue holds a few hundred of them, and the
/// stall limit and the backstop end a session whose queue still grows (a key-up is never dropped).
/// This was the `#[ignore]`d reproduction of E-STALL-1; it is part of the suite now.
#[tokio::test]
async fn a_bridge_parked_in_a_stalled_write_does_not_queue_the_viewers_input_without_bound() {
    const FLOOD: usize = 20_000;
    // generous: far more than the viewer's event rate over the 45 s the heartbeat takes to notice
    const BOUND: usize = 4_096;
    let bridge = Arc::new(ParkedBridge {
        queue: Mutex::new(None),
    });
    let (tx, _grpc) = mpsc::channel(64);
    let mgr = VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform()
            .0
            .with_bridge(bridge.clone())
            .with_rdp_bridge(true),
    );
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input(
        "s",
        br#"{"type":"rdp_login","username":"u","password":"p"}"#,
    )
    .await;
    for _ in 0..5000 {
        if bridge.queue.lock().unwrap().is_some() {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        bridge.queue.lock().unwrap().is_some(),
        "the bridge never started"
    );
    for i in 0..FLOOD {
        mgr.handle_input("s", &mouse_move((i % 1000) as u16)).await;
    }
    let queued = bridge.queue.lock().unwrap().as_ref().unwrap().len();
    assert!(
        queued <= BOUND,
        "{queued} viewer messages are held for a bridge that takes none (bound {BOUND})"
    );
    mgr.stop_session("s").await;
}

// ----- 6. the text of the split (what no double reaches) ----------------------------------------

fn production_source() -> Option<String> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vnc/rdp.rs"),
    )
    .ok()?
    .replace("\r\n", "\n");
    Some(text.split("#[cfg(test)]\nmod tests").next()?.to_owned())
}

fn squashed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `run_bridge` hands the connected stream to `run_session` and does nothing with the stream
/// afterwards: the socket is closed when `run_session` returns, and the host guard (the Remote
/// Desktop setting) is dropped after it, so the peer never waits for a restore that is still to
/// come, and the restore never waits for a socket that is still open.
#[test]
fn the_bridge_runs_the_session_and_then_releases_the_host() {
    let Some(text) = production_source() else {
        return;
    };
    let bridge = text
        .split("async fn run_bridge<H>(")
        .nth(1)
        .expect("run_bridge")
        .split("\n/// The session loop of a connected bridge")
        .next()
        .unwrap();
    let flat = squashed(bridge);
    assert!(
        flat.ends_with(
            "run_session(framed,result,&sid,&out,quality,fps,cancel,input_rx,cmd_rx,mic,progress,).await;tracing::info!(\"RDPbridge{}ended\",sid);drop(host);}"
        ) || flat.ends_with(
            "run_session(framed,result,&sid,&out,quality,fps,cancel,input_rx,cmd_rx,mic,progress).await;tracing::info!(\"RDPbridge{}ended\",sid);drop(host);}"
        ),
        "{flat}"
    );
    // the stream is not kept by `run_bridge`: it is MOVED into the session
    assert!(!bridge.contains("split_tokio_framed("));
    assert!(!bridge.contains("writer"));
}

/// `run_session` is the whole loop and ends with it: nothing after the loop touches the stream,
/// and the only wait in it that is not bounded by the cancel or a clock is the read of the main
/// `select!`, which has the cancel arm.
#[test]
fn the_session_ends_with_its_loop() {
    let Some(text) = production_source() else {
        return;
    };
    let session = text
        .split("async fn run_session<S>(")
        .nth(1)
        .expect("run_session");
    let flat = squashed(session);
    assert!(flat.contains("S:Send+Sync+Unpin+AsyncRead+AsyncWrite"));
    assert!(flat.contains("let(mutreader,mutwriter)=split_tokio_framed(framed);"));
    assert!(flat.ends_with("_=>{}}}}}"), "{}", &flat[flat.len() - 60..]);
    assert_eq!(session.matches("writer.write_all(").count(), 1);
    assert_eq!(session.matches("write_goodbye(").count(), 1);
}

// VEZHA-26 E-STALL QA: what the real-socket tests above did not try (a child, so it reuses their helpers).
#[cfg(test)]
#[path = "rdp_estall_qa_tests.rs"]
mod qa;

// VEZHA-26 E-STALL-2: F1 (a failed write is told to the viewer) and the bounds of the viewer's
// input (stall, backstop, message cap, merge of mouse moves), through the session and the manager.
#[cfg(test)]
#[path = "rdp_estall2_tests.rs"]
mod stall2;
