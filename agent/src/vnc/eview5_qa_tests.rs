//! VEZHA-26 E-VIEW-5 QA: the seams of the merge of the E-VIEW chain (route code typed on tokio's
//! unbounded channel) and the E-STALL-2 chain (the bounded input queue), and the removal paths of
//! the registry (E4-2) under interleaving.
//!
//! * `InputTx::is_closed` and `WeakInputTx`: what "closed" means for a queue that was only ENDED,
//!   and that a weak handle neither keeps the stream open nor leaks a sender count.
//! * The `raw` login that `start_rdp` replays into a bridge that is already running now goes through
//!   `deliver_to_bridge`: a refusal of the queue ends the session, once, with the right class.
//! * `bridge_ended` over the new queue: a session that the input queue ended is not given a capture
//!   loop back by the bridge that was cut.
//! * Liveness: replace, stop, reap, input-queue end, login and the end of a bridge all interleaved on
//!   a multi-thread runtime finish (no lock order cycle) and leave nothing running.
//!
//! No clock decides anything: every wait is a bounded poll of a state, never a duration compared to
//! a measured one.

use super::input_queue::{Limits, Refusal, Watch};
use super::testing::{scripted_platform, BridgeScript, ScriptedBridge};
use super::*;

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..5000 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("never happened: {what}");
}

async fn session_present(mgr: &VncManager, id: &str) -> bool {
    mgr.sessions.read().await.contains_key(id)
}

// ----- InputTx::is_closed -----------------------------------------------------------------------

/// "Closed" is "the bridge's end is gone", nothing else: a queue that was ENDED (a refusal, a stall)
/// is not a closed route (its session is being torn down by `end_for_input`, and a push says
/// `Closed`); the receiver's drop closes every clone.
#[test]
fn closed_means_the_receiver_is_gone_and_nothing_else() {
    let (tx, rx) = input_queue::channel();
    let clone = tx.clone();
    assert!(!tx.is_closed() && !clone.is_closed());
    // ended by a cause, receiver alive
    assert!(tx.downgrade().end());
    assert!(!tx.is_closed(), "an ended queue is not a closed route");
    assert_eq!(tx.push(b"x"), Err(Refusal::Closed));
    assert!(!tx.is_closed(), "a refused push does not close the route");
    drop(rx);
    assert!(tx.is_closed() && clone.is_closed());
}

/// A refusal is sticky but is not a closed route either (the QA's reading of `handle_input`: the
/// route filter must keep a queue that refused, so the one session end that follows finds it).
#[test]
fn a_queue_that_refused_for_good_is_still_the_route_until_its_session_is_gone() {
    let (tx, _rx) = input_queue::channel_with(Limits {
        messages: 1,
        ..Limits::exact()
    });
    assert!(tx.push(b"a").is_ok());
    assert_eq!(tx.push(b"b"), Err(Refusal::Backlog));
    assert!(!tx.is_closed());
    assert_eq!(tx.push(b"c"), Err(Refusal::Closed), "sticky: reported once");
}

/// The receiver dropped with messages waiting: the route reads closed and the queue is freed.
#[test]
fn dropping_the_receiver_closes_the_route_and_frees_what_waits() {
    let (tx, rx) = input_queue::channel();
    tx.push(b"abc").unwrap();
    assert_eq!((tx.len(), tx.bytes()), (1, 3));
    drop(rx);
    assert!(tx.is_closed());
    assert_eq!((tx.len(), tx.bytes()), (0, 0));
    assert_eq!(tx.push(b"x"), Err(Refusal::Closed));
}

// ----- WeakInputTx ------------------------------------------------------------------------------

/// A weak sender (held by `EndOfBridge`, the watchdog and the clearing of the route) never keeps
/// the stream open: when the last STRONG sender goes, the receiver sees the end after it took what
/// was queued, however many weak handles exist, and no handle can be upgraded any more.
#[tokio::test(flavor = "current_thread")]
async fn a_weak_sender_never_keeps_the_stream_open() {
    let (tx, mut rx) = input_queue::channel();
    let weak = tx.downgrade();
    let weak2 = weak.clone();
    // an upgrade that is dropped again leaves the sender count as it was
    drop(weak.upgrade().expect("alive"));
    drop(weak2.upgrade().expect("alive"));
    tx.push(b"a").unwrap();
    drop(tx);
    assert_eq!(rx.recv().await, Some(b"a".to_vec()));
    let end = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("the stream must end, not wait for a weak sender");
    assert_eq!(end, None);
    assert!(weak.upgrade().is_none() && weak2.upgrade().is_none());
    assert_eq!(weak.watch(Instant::now()), Watch::Gone);
}

/// An upgrade that is kept IS a sender: the stream stays open for it, and its drop (the last one)
/// ends the stream.
#[tokio::test(flavor = "current_thread")]
async fn an_upgraded_handle_is_a_real_sender() {
    let (tx, mut rx) = input_queue::channel();
    let kept = tx.downgrade().upgrade().expect("alive");
    drop(tx);
    assert!(!kept.is_closed());
    kept.push(b"late").unwrap();
    assert_eq!(rx.recv().await, Some(b"late".to_vec()));
    drop(kept);
    let end = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("end of stream");
    assert_eq!(end, None);
}

/// `points_to` is the identity of a queue, also across clones, and false for another queue.
#[test]
fn a_weak_sender_points_to_its_own_queue_only() {
    let (a, _ra) = input_queue::channel();
    let (b, _rb) = input_queue::channel();
    let wa = a.downgrade();
    assert!(wa.points_to(&a) && wa.points_to(&a.clone()));
    assert!(!wa.points_to(&b));
    assert!(a.same_channel(&a.clone()) && !a.same_channel(&b));
}

/// The upgrade of a weak handle after the receiver went but a strong sender lives still works (the
/// route is "closed", not "gone"): `clear_rdp_input` needs exactly this to recognise the bridge's own
/// route after its thread ended.
#[test]
fn a_weak_handle_still_upgrades_while_a_sender_lives_after_the_receiver_is_gone() {
    let (tx, rx) = input_queue::channel();
    let weak = tx.downgrade();
    drop(rx);
    let up = weak.upgrade().expect("a sender lives");
    assert!(up.is_closed() && up.same_channel(&tx));
}

// ----- the raw login replay (start_rdp -> deliver_to_bridge) --------------------------------------

struct Rig {
    mgr: VncManager,
    rx: mpsc::Receiver<AgentToServer>,
    bridge: Arc<ScriptedBridge>,
    capture: Arc<super::testing::RecordingCapture>,
}

/// A manager with a bridge that is connected and reads NO input (the scripted bridge holds the
/// receiver), so that the queue fills as the test pushes.
async fn rig_with_a_running_bridge(limits: Limits) -> Rig {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::ConnectsThenEnds, true);
    let (tx, rx) = mpsc::channel(4096);
    let mgr =
        VncManager::for_test_with(tx, IdlePolicy::default(), platform).with_input_limits(limits);
    mgr.start_session("s", 50, 10).await;
    mgr.handle_input("s", LOGIN).await;
    until("the bridge is connected", || bridge.is_connected()).await;
    Rig {
        mgr,
        rx,
        bridge,
        capture,
    }
}

fn frames_of(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<(i32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(d)) = m.payload {
            out.push((d.action, d.data));
        }
    }
    out
}

fn codes(frames: &[(i32, Vec<u8>)]) -> Vec<String> {
    frames
        .iter()
        .filter(|(_, d)| d.first() == Some(&0x03))
        .filter_map(|(_, d)| serde_json::from_slice::<serde_json::Value>(&d[1..]).ok())
        .filter_map(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_owned))
        .collect()
}

fn stopped(frames: &[(i32, Vec<u8>)]) -> usize {
    frames
        .iter()
        .filter(|(a, _)| *a == i32::from(VncAction::Stopped))
        .count()
}

/// A replayed login that the queue refuses (the backlog is full) ENDS the session, like any other
/// message the queue refuses: the viewer is told `input_backlog`, the backend gets one `Stopped`,
/// the registry entry is gone and the bridge is cancelled. (The merge made this call fallible; the
/// replay used to be an infallible `send`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_login_that_the_queue_refuses_ends_the_session() {
    let mut rig = rig_with_a_running_bridge(Limits {
        messages: 2,
        ..Limits::exact()
    })
    .await;
    let mgr = &rig.mgr;
    // two replays fill the queue (the bridge reads nothing) ...
    for _ in 0..2 {
        let login = rdp::parse_login(LOGIN).expect("login");
        mgr.start_rdp("s", login, LOGIN).await;
    }
    assert!(session_present(mgr, "s").await, "two messages fit");
    // ... the third is refused for good
    let login = rdp::parse_login(LOGIN).expect("login");
    mgr.start_rdp("s", login, LOGIN).await;
    until("the session was ended", || {
        // `session_present` is async: poll the registry through try_read
        mgr.sessions
            .try_read()
            .map(|m| !m.contains_key("s"))
            .unwrap_or(false)
    })
    .await;
    until("the bridge saw its cancel", || rig.bridge.ended() == 1).await;
    // let the end task send its two frames
    let mut frames = Vec::new();
    for _ in 0..200 {
        frames.extend(frames_of(&mut rig.rx));
        if stopped(&frames) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        codes(&frames),
        vec!["input_backlog".to_string()],
        "told once, with the class"
    );
    assert_eq!(stopped(&frames), 1, "one Stopped");
    // a fourth replay finds no session: nothing, no second ending
    let login = rdp::parse_login(LOGIN).expect("login");
    mgr.start_rdp("s", login, LOGIN).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    frames.extend(frames_of(&mut rig.rx));
    assert_eq!(stopped(&frames), 1);
    assert_eq!(
        rig.capture.starts(),
        1,
        "no capture loop for a session that was ended"
    );
}

/// The replay of an oversized message (a login of more than 64 KiB) ends the session with the
/// `input_too_large` class, not the backlog's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_login_over_the_message_limit_ends_the_session_as_too_large() {
    let mut rig = rig_with_a_running_bridge(Limits::exact()).await;
    let mgr = &rig.mgr;
    let big = format!(
        r#"{{"type":"rdp_login","username":"u","password":"{}"}}"#,
        "p".repeat(input_queue::MESSAGE_LIMIT)
    );
    let login = rdp::parse_login(LOGIN).expect("login");
    mgr.start_rdp("s", login, big.as_bytes()).await;
    until("the session was ended", || {
        mgr.sessions
            .try_read()
            .map(|m| !m.contains_key("s"))
            .unwrap_or(false)
    })
    .await;
    let mut frames = Vec::new();
    for _ in 0..200 {
        frames.extend(frames_of(&mut rig.rx));
        if stopped(&frames) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(codes(&frames), vec!["input_too_large".to_string()]);
}

/// A replay into a queue whose end was ALREADY reported (a stall that is being torn down) is
/// dropped without a second ending: one cause ends the session once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replay_into_an_ended_queue_does_not_end_the_session_twice() {
    let mut rig = rig_with_a_running_bridge(Limits::exact()).await;
    let mgr = &rig.mgr;
    // end the bridge's queue by hand, as the watchdog's `end_if_stalled` does, but do not run the
    // session ending yet: the window between the two
    let route = {
        let sessions = mgr.sessions.read().await;
        sessions
            .get("s")
            .and_then(|e| e.rdp_input.clone())
            .expect("route")
    };
    assert!(route.downgrade().end());
    let login = rdp::parse_login(LOGIN).expect("login");
    mgr.start_rdp("s", login, LOGIN).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        session_present(mgr, "s").await,
        "the replay alone ends nothing"
    );
    // the ending the watchdog would now run
    end_for_input(
        &mgr.sessions,
        &mgr.tx,
        "s".to_string(),
        route.downgrade(),
        rdp::InputEnd::Stalled,
    )
    .await;
    let frames = frames_of(&mut rig.rx);
    assert_eq!(stopped(&frames), 1);
    assert_eq!(codes(&frames), vec!["input_stalled".to_string()]);
}

// ----- bridge_ended over the new queue ----------------------------------------------------------

/// The bridge that was cut by the end of its session (its queue ended) hands nothing back to a
/// session that is gone: `bridge_ended` finds no entry. With a session that is still there but whose
/// token is cancelled it starts nothing either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_bridge_gives_no_desktop_stream_back_to_an_ended_session() {
    let rig = rig_with_a_running_bridge(Limits::exact()).await;
    let mgr = &rig.mgr;
    let route = {
        let sessions = mgr.sessions.read().await;
        sessions
            .get("s")
            .and_then(|e| e.rdp_input.clone())
            .expect("route")
    };
    let starts_before = rig.capture.starts();
    end_for_input(
        &mgr.sessions,
        &mgr.tx,
        "s".to_string(),
        route.downgrade(),
        rdp::InputEnd::Backlog,
    )
    .await;
    until("the bridge ended", || rig.bridge.ended() == 1).await;
    // the EndOfBridge guard of that bridge ran bridge_ended on the agent's runtime
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!session_present(mgr, "s").await);
    assert_eq!(
        rig.capture.starts(),
        starts_before,
        "no restart for an ended session"
    );
    assert_eq!(rig.capture.running(), 0);
}

// ----- liveness: every removal path and every start path at once ---------------------------------

/// replace / stop / reap / input-queue end / login / the end of a bridge, interleaved by six
/// workers on four runtime threads. It must finish (a deadlock fails the bounded wait), leave no
/// session with a bridge route that points at a dead bridge, and no capture loop running once the
/// last session is stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_removal_and_start_path_interleaved_finishes_and_leaves_nothing_running() {
    let (platform, capture, bridge) = scripted_platform(BridgeScript::NeverConnects, true);
    let (tx, mut rx) = mpsc::channel(1 << 16);
    // drain the uplink so that no notification waits for room
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let mgr = Arc::new(VncManager::for_test_with(
        tx,
        IdlePolicy::default(),
        platform,
    ));

    let work = async {
        let mut tasks = Vec::new();
        for worker in 0..6usize {
            let mgr = mgr.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..120usize {
                    let id = if (i + worker) % 3 == 0 { "a" } else { "b" };
                    match (worker + i) % 6 {
                        0 => mgr.start_session(id, 50, 10).await,
                        1 => mgr.stop_session(id).await,
                        2 => mgr.handle_input(id, LOGIN).await,
                        3 => {
                            let _ = reap_idle(
                                &mgr.sessions,
                                &mgr.tx,
                                Instant::now() + Duration::from_secs(7200),
                                Duration::from_secs(3600),
                            )
                            .await;
                        }
                        4 => {
                            // the end for the input queue of whatever bridge the session has now
                            let route = {
                                let s = mgr.sessions.read().await;
                                s.get(id).and_then(|e| e.rdp_input.clone())
                            };
                            if let Some(route) = route {
                                end_for_input(
                                    &mgr.sessions,
                                    &mgr.tx,
                                    id.to_string(),
                                    route.downgrade(),
                                    rdp::InputEnd::Stalled,
                                )
                                .await;
                            }
                        }
                        _ => mgr.start_session(id, 50, 10).await,
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }
        for t in tasks {
            t.await.expect("a worker panicked");
        }
    };
    tokio::time::timeout(Duration::from_secs(120), work)
        .await
        .expect("the interleaving deadlocked or livelocked");

    until("every bridge ended", || bridge.ended() == bridge.runs()).await;
    // the last cleanup: stop whatever is left
    mgr.stop_session("a").await;
    mgr.stop_session("b").await;
    // the ends of bridges that were still being handled have run by now
    for _ in 0..400 {
        if mgr.sessions.read().await.is_empty() && capture.running() == 0 {
            break;
        }
        mgr.stop_session("a").await;
        mgr.stop_session("b").await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(mgr.sessions.read().await.is_empty());
    assert_eq!(capture.running(), 0, "no capture loop left running");
    drop(mgr);
    drain.abort();
}

// ----- the hook covers the runtimes the agent builds: a guard against the next one ----------------------

/// Every tokio runtime the agent builds is either built by `thread_heap` (the stopping threads give
/// their allocator heap back) or is on this list of KNOWN UNHOOKED ones (three files, four builders,
/// all measured as leaking per thread on windows-gnu: see the QA section of TESTING.md). A new
/// `Builder::new_*` or `#[tokio::main]` anywhere else fails here: register `on_thread_stop` through
/// `thread_heap`, or add the site to the list with the reason it does not need it.
#[test]
fn every_runtime_builder_of_the_agent_is_hooked_or_on_the_known_unhooked_list() {
    const KNOWN_UNHOOKED: &[(&str, usize)] = &[
        ("adapters/declarative/net.rs", 1),
        ("metrics/streamweb.rs", 2),
        ("metrics/webstats.rs", 1),
    ];
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut found: Vec<(String, usize)> = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&src)
            .expect("under src")
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        // test files, the test kits, and the module that builds the hooked ones
        if name.ends_with("_tests.rs") || name.contains("testkit") || rel == "thread_heap.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("read");
        let n = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter(|l| {
                l.contains("Builder::new_multi_thread")
                    || l.contains("Builder::new_current_thread")
                    || l.contains("#[tokio::main")
            })
            .count();
        if n > 0 {
            found.push((rel, n));
        }
    }
    found.sort();
    let known: Vec<(String, usize)> = KNOWN_UNHOOKED
        .iter()
        .map(|(f, n)| (f.to_string(), *n))
        .collect();
    assert_eq!(
        found, known,
        "a tokio runtime that is neither built through `thread_heap` nor on the known-unhooked list \
         (it would leak a heap per thread on windows-gnu)"
    );
}
