//! VEZHA-26 E-STALL: the session loop of the RDP bridge against a REAL loopback peer that stops
//! reading (F4c, never run against a socket before).
//!
//! R4a-4 proved the helpers (`write_to_server`, `write_goodbye`, `Out`) against `AsyncWrite` doubles
//! and pinned the text of the loop. A double answers `Pending` by construction; a socket does it
//! only when the kernel's send buffer and the peer's receive buffer are both full, a half-written
//! frame is what the kernel really took, and the close of the connection is a real FIN that the
//! peer sees. These tests run the whole session loop (`run_session`, the code `run_bridge` runs
//! after the connect) over a `TcpStream` on 127.0.0.1 whose peer is a plain socket that the test
//! keeps from reading: the buffers are filled with `try_write` until the kernel says `WouldBlock`,
//! one input event then makes the loop write a fast-path frame into the full buffers.
//!
//! No test asserts a wall-clock threshold. A stall is established by POLLING the session future
//! by hand (one `poll!` runs it until every branch waits, so "parked in the write" is a fact, not
//! a guess after a sleep); the bound of the goodbye is measured on tokio's PAUSED clock (virtual
//! time moves only when everything waits); a hang is caught by a generous guard (`within`) that
//! only ever fires for a defect. What a peer received is checked by content: the bytes the test
//! wrote, then at most a prefix of the frame that was being written, then the end of the stream.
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
/// What the test writes into the full buffers: no byte of an RDP frame is `0xAB` followed by the
/// frame start, and the content check tells the two apart by LENGTH, never by guessing.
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

/// Write into `stream` until the kernel refuses (`WouldBlock`): the send buffer is full and, since
/// nothing reads the peer, so is the peer's receive buffer. Returns the bytes taken. The last
/// rounds are one byte at a time, so that nothing a later write needs is left over.
async fn fill(stream: &TcpStream) -> usize {
    let mut taken = 0;
    for chunk in [1024usize, 1, 1, 1] {
        let bytes = vec![FILL; chunk];
        loop {
            match stream.try_write(&bytes) {
                Ok(n) => taken += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("filling the socket: {e}"),
            }
        }
        // let the kernel finish whatever it was doing with the bytes it has (acks, window)
        tokio::task::yield_now().await;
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
    input: mpsc::UnboundedSender<Vec<u8>>,
    /// the gRPC stream of the agent
    grpc: mpsc::Receiver<AgentToServer>,
    /// the handlers of the RDP channels hold this; dropped, the loop would spin on a closed channel
    _cmd: mpsc::UnboundedSender<Cmd>,
    session: Pin<Box<dyn Future<Output = ()>>>,
}

fn rig_over(
    stream: TcpStream,
    grpc_capacity: usize,
    tx: Option<mpsc::Sender<AgentToServer>>,
) -> Rig {
    let (own_tx, grpc) = mpsc::channel(grpc_capacity);
    let tx = tx.unwrap_or(own_tx);
    let cancel = CancellationToken::new();
    let (input, input_rx) = mpsc::unbounded_channel();
    let (_cmd, cmd_rx) = mpsc::unbounded_channel();
    let out = Out::new(tx, SID.to_owned(), cancel.clone());
    let session_cancel = cancel.clone();
    let session = Box::pin(async move {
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
    });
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
async fn read_to_the_end(mut peer: TcpStream) -> Vec<u8> {
    let mut got = Vec::new();
    within(10, peer.read_to_end(&mut got)).await.unwrap();
    got
}

/// `got` is exactly: `filled` bytes of [`FILL`], then at most a PREFIX of `frame` (the write the
/// cancel cut short), nothing else.
fn assert_fill_then_a_prefix_of(got: &[u8], filled: usize, frame: &[u8]) {
    assert!(got.len() >= filled, "the kernel lost bytes it had accepted");
    assert!(
        got[..filled].iter().all(|b| *b == FILL),
        "the bytes before the stalled write were altered"
    );
    let rest = &got[filled..];
    assert!(
        rest.len() < frame.len(),
        "a whole frame got through a full socket ({} bytes)",
        rest.len()
    );
    assert_eq!(rest, &frame[..rest.len()], "a mix of frames, not a prefix");
}

// ----- 1. a frame written to a peer that stopped reading --------------------------------------

#[tokio::test(start_paused = true)]
async fn a_write_to_a_peer_that_stopped_reading_blocks_and_only_the_cancel_ends_it() {
    let (client, peer) = pair().await;
    let filled = fill(&client).await;
    assert!(filled > 0, "the kernel took nothing");
    let mut rig = rig_over(client, 4, None);
    let message = mouse_move(10);
    rig.input.send(message.clone()).unwrap();

    // one poll runs the loop until every branch waits: the event is taken, the frame is built and
    // the write to the full socket is pending
    assert!(poll!(rig.session.as_mut()).is_pending());
    // the only thing sent to the viewer so far is the `rdp_connected` status of the start
    let connected = rig.grpc.try_recv().expect("the connected status");
    let Some(agent_to_server::Payload::VncData(sent)) = connected.payload else {
        panic!("not a VNC message");
    };
    assert_eq!(sent.data.first(), Some(&TAG_STATUS));
    // it stays so: the session does not end by itself and drops no frame (a mutant that gave the
    // write a short limit would end it here once the paused clock moves; this one stays parked)
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert!(poll!(rig.session.as_mut()).is_pending());
    assert!(rig.grpc.try_recv().is_err(), "nothing else was sent");

    // the cancel ends the write at once: no goodbye (the write was not the cancel arm's), so no
    // virtual time passes at all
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
    assert_fill_then_a_prefix_of(&got, filled, &frame_for(&message));
}

// ----- 2. the goodbye to a peer that stopped reading ------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_goodbye_to_a_peer_that_stopped_reading_ends_at_its_limit_and_the_socket_closes() {
    let (client, peer) = pair().await;
    let filled = fill(&client).await;
    let mut rig = rig_over(client, 4, None);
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
    let got = read_to_the_end(peer).await;
    assert_fill_then_a_prefix_of(&got, filled, &goodbye_frame());
}

// ----- 3. a slow peer is not a stalled one ------------------------------------------------------

#[tokio::test]
async fn a_peer_that_resumes_reading_gets_every_byte_in_order_and_the_session_goes_on() {
    let (client, mut peer) = pair().await;
    let filled = fill(&client).await;
    let mut rig = rig_over(client, 4, None);
    let first = mouse_move(20);
    let second = mouse_move(21);
    rig.input.send(first.clone()).unwrap();
    assert!(
        poll!(rig.session.as_mut()).is_pending(),
        "parked in the write"
    );
    rig.input.send(second.clone()).unwrap();

    // the peer comes back and reads everything: the session writes the first frame, then the
    // second, with nothing dropped or reordered (back-pressure, not loss)
    let (f1, f2) = (frame_for(&first), frame_for(&second));
    let total = filled + f1.len() + f2.len();
    let mut got = vec![0u8; total];
    {
        let mut session = rig.session.as_mut();
        tokio::select! {
            r = peer.read_exact(&mut got) => { r.unwrap(); }
            _ = &mut session => panic!("the session ended while the peer was only slow"),
        }
    }
    assert!(got[..filled].iter().all(|b| *b == FILL));
    assert_eq!(&got[filled..filled + f1.len()], &f1[..]);
    assert_eq!(&got[filled + f1.len()..], &f2[..]);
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
    input: mpsc::UnboundedSender<Vec<u8>>,
    ended: Arc<AtomicBool>,
    parked: std::sync::mpsc::Receiver<()>,
    peer: std::net::TcpStream,
    filled: usize,
    thread: std::thread::JoinHandle<()>,
}

fn spawn_bridge(tx: mpsc::Sender<AgentToServer>, stalled: bool) -> Threaded {
    let (setup_tx, setup_rx) = std::sync::mpsc::channel();
    let (parked_tx, parked) = std::sync::mpsc::channel();
    let ended = Arc::new(AtomicBool::new(false));
    let ended_by_thread = ended.clone();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (client, peer) = pair().await;
            let filled = if stalled { fill(&client).await } else { 0 };
            let mut rig = rig_over(client, 4, Some(tx));
            if stalled {
                // an event that leaves the loop parked in the write of its frame
                rig.input.send(mouse_move(30)).unwrap();
            }
            let peer = peer.into_std().unwrap();
            peer.set_nonblocking(false).unwrap();
            setup_tx
                .send((rig.cancel.clone(), rig.input.clone(), peer, filled))
                .unwrap();
            // the first poll: a stalled loop is parked in the write, a healthy one waits for input
            assert!(poll!(rig.session.as_mut()).is_pending());
            parked_tx.send(()).unwrap();
            rig.session.as_mut().await;
            ended_by_thread.store(true, Ordering::SeqCst);
        });
    });
    let (cancel, input, peer, filled) = setup_rx.recv().unwrap();
    Threaded {
        cancel,
        input,
        ended,
        parked,
        peer,
        filled,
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
    let message = mouse_move(40);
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
    healthy.thread.join().unwrap();
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, goodbye_frame());
    // meanwhile the stalled one is still where it was, and it was not touched by the other's end
    assert!(!stalled.ended.load(Ordering::SeqCst));

    // its own cancel ends it, with the socket closed
    stalled.cancel.cancel();
    stalled.thread.join().unwrap();
    assert!(stalled.ended.load(Ordering::SeqCst));
    let mut peer = stalled.peer;
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap(); // a hang guard only
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert_fill_then_a_prefix_of(&got, stalled.filled, &frame_for(&mouse_move(30)));
    drop(stalled.input);
}

// ----- 5. what a stalled bridge costs the agent in memory (finding E-STALL-1) -------------------

use super::super::platform::{Bridge, BridgeJob};
use super::super::testing::platform;
use super::super::{IdlePolicy, VncManager};

/// A bridge parked in a write to a peer that stopped reading: it holds its input queue and never
/// takes a message from it.
struct ParkedBridge {
    queue: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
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
/// makes that as much memory as it likes. The code does not bound this today; a bound has to
/// decide what to drop (a dropped key-up leaves a key held on the remote machine), which is a
/// design decision, so the test is a reproduction and is not part of the suite.
#[tokio::test]
#[ignore = "E-STALL-1: the input queue of a bridge parked in a stalled write is unbounded; needs a decision on what to drop (a key-up must not be lost)"]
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
