//! VEZHA-26 R4a QA (run8-agent-r4a-qa): the heartbeat beyond the slice's own cases, and the
//! structural pins of the platform seam.
//!
//! The heartbeat tests run on tokio's paused clock like the slice's. The seam tests read the
//! SOURCE of the agent (`CARGO_MANIFEST_DIR/src`) and pin where the real machine may be named:
//! the slice replaced two text pins (`win_guard_tests.rs`) with a seam, and a seam only keeps a
//! test off the machine as long as nothing calls the door, so the door is pinned here.

use super::testing::{platform, service_platform};
use super::*;

async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

async fn pass(d: Duration) {
    tokio::time::advance(d).await;
    settle().await;
}

/// A manager on a machine with no screen (a Windows service): its sessions are RDP-bridge sessions
/// and carry the heartbeat (VEZHA-26 R4a-2, F4).
fn manager(capacity: usize) -> (VncManager, mpsc::Receiver<AgentToServer>) {
    let (tx, rx) = mpsc::channel(capacity);
    (VncManager::on_platform(tx, service_platform().0), rx)
}

/// (session id, action, payload length) of every VNC message waiting.
fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<(String, i32, usize)> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
            out.push((v.session_id, v.action, v.data.len()));
        }
    }
    out
}

fn is_beat(m: &(String, i32, usize)) -> bool {
    m.1 == i32::from(VncAction::Frame) && m.2 == 0
}

#[tokio::test(start_paused = true)]
async fn a_manager_with_no_session_sends_nothing_for_a_day() {
    let (_mgr, mut rx) = manager(16);
    settle().await;
    for _ in 0..24 {
        pass(Duration::from_secs(3600)).await;
    }
    assert!(drain(&mut rx).is_empty(), "an idle manager must be silent");
}

#[tokio::test(start_paused = true)]
async fn stop_all_ends_every_heartbeat() {
    let (mgr, mut rx) = manager(512);
    for i in 0..40 {
        mgr.start_session(&format!("s{i}"), 50, 10).await;
    }
    settle().await;
    pass(Duration::from_secs(15)).await;
    let before = drain(&mut rx);
    assert_eq!(before.iter().filter(|m| is_beat(m)).count(), 40);
    mgr.stop_all().await;
    settle().await;
    pass(Duration::from_secs(600)).await;
    assert!(
        drain(&mut rx).iter().all(|m| !is_beat(m)),
        "a beat after stop_all"
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_the_manager_ends_every_heartbeat() {
    let (mgr, mut rx) = manager(512);
    for i in 0..40 {
        mgr.start_session(&format!("s{i}"), 50, 10).await;
    }
    settle().await;
    drop(mgr);
    settle().await;
    let _ = drain(&mut rx);
    pass(Duration::from_secs(600)).await;
    assert!(
        drain(&mut rx).iter().all(|m| !is_beat(m)),
        "a beat after the manager was dropped (a gRPC stream that ended)"
    );
}

#[tokio::test(start_paused = true)]
async fn a_restarted_session_gets_a_fresh_period_not_the_old_phase() {
    let (mgr, mut rx) = manager(64);
    mgr.start_session("s", 50, 10).await;
    settle().await;
    pass(Duration::from_secs(10)).await; // 10 s into the first period
    mgr.stop_session("s").await;
    settle().await;
    mgr.start_session("s", 50, 10).await;
    settle().await;
    let _ = drain(&mut rx);
    pass(Duration::from_secs(14)).await;
    assert!(
        drain(&mut rx).iter().all(|m| !is_beat(m)),
        "the new session beat before its own 15 s"
    );
    pass(Duration::from_secs(1)).await;
    assert_eq!(drain(&mut rx).iter().filter(|m| is_beat(m)).count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_hundred_sessions_cost_a_hundred_small_messages_per_period() {
    let (mgr, mut rx) = manager(1024);
    for i in 0..100 {
        mgr.start_session(&format!("3f2b8c1e-5d47-4a90-9b1c-0e6d7a8f4c{i:02}"), 50, 10)
            .await;
    }
    settle().await;
    let _ = drain(&mut rx);
    pass(Duration::from_secs(15)).await;
    let beats: Vec<_> = drain(&mut rx).into_iter().filter(is_beat).collect();
    assert_eq!(beats.len(), 100);
    let mut ids: Vec<_> = beats.iter().map(|b| b.0.clone()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 100, "one beat per session, none twice");
}

#[tokio::test(start_paused = true)]
async fn a_token_that_fires_with_the_period_never_gets_one_more_beat() {
    // The token fires, then the clock passes the period. On the paused current-thread runtime the
    // task sees the cancel first whatever `biased` says (the timer is only processed when the
    // runtime is idle), so this does NOT tell a `biased` select from a random one: QA mutant R9
    // (remove `biased`) survives it, and only a multi-thread race could show the difference. It
    // pins the property itself (no beat once the token has fired), repeated sixty-four times.
    for round in 0..64 {
        let (tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let task = heartbeat::spawn(tx, "s".to_owned(), Duration::from_secs(15), cancel.clone());
        settle().await; // the timer is set
        cancel.cancel();
        tokio::time::advance(Duration::from_secs(15)).await;
        settle().await;
        assert!(task.is_finished(), "round {round}");
        assert!(
            drain(&mut rx).iter().all(|m| !is_beat(m)),
            "round {round}: a beat after the session's token fired"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_beat_moves_the_schedule_it_does_not_keep_the_old_grid() {
    // `Delay`: after a beat that came late the next one is a full period AFTER it. (`Skip` would
    // keep the original 15 s grid and send the next beat at once-per-grid, here 5 s later.)
    let (tx, mut rx) = mpsc::channel(16);
    let _task = heartbeat::spawn(
        tx,
        "s".to_owned(),
        Duration::from_secs(15),
        CancellationToken::new(),
    );
    settle().await;
    tokio::time::advance(Duration::from_secs(70)).await; // the beat due at 15 comes at 70
    settle().await;
    assert_eq!(drain(&mut rx).iter().filter(|m| is_beat(m)).count(), 1);
    pass(Duration::from_secs(10)).await; // t = 80: a Skip grid would have beaten at 75
    assert!(
        drain(&mut rx).iter().all(|m| !is_beat(m)),
        "the next beat is due at 85, a full period after the late one"
    );
    pass(Duration::from_secs(5)).await; // t = 85
    assert_eq!(drain(&mut rx).iter().filter(|m| is_beat(m)).count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_session_whose_capture_loop_is_dead_goes_quiet_so_the_viewers_watchdog_fires() {
    // QA F4, fixed in R4a-2 (this was `characterisation_a_session_whose_capture_is_dead_still_
    // delivers_a_message_every_period`, which pinned the defect). The doubles' capture never sends
    // a frame (a hung grabber) and, on a machine with a screen, reports that a loop is running: the
    // session has NO heartbeat, so the viewer hears nothing and its 15 s stall watchdog (the one of
    // a non-Windows server) closes and reopens the socket, as it did before R4a.
    let (tx, mut rx) = mpsc::channel(64);
    let mgr = VncManager::on_platform(tx, platform().0);
    mgr.start_session("s", 50, 10).await;
    settle().await;
    let _ = drain(&mut rx); // the Started frame
    for _ in 0..240 {
        pass(Duration::from_secs(5)).await;
        let got = drain(&mut rx);
        assert!(
            got.is_empty(),
            "a message from a dead capture loop: {got:?}"
        );
    }
}

// ----- the seam: where the real machine may be named -----------------------------------------

/// Every `.rs` file under `agent/src` as (path relative to `src`, text with comment-only lines and
/// the text after `//` on a code line removed), or None when the source is not on this machine
/// (a test executable built elsewhere and run here).
fn sources() -> Option<Vec<(String, String)>> {
    fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("source");
                let code: String = text
                    .replace("\r\n", "\n")
                    .lines()
                    .map(|l| l.split("//").next().unwrap_or("").to_owned())
                    .collect::<Vec<_>>()
                    .join("\n");
                let rel = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, code));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    if !root.join("vnc").join("platform.rs").exists() {
        return None;
    }
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    Some(out)
}

/// The files (relative to `src`) whose CODE contains `token`, with how often.
fn files_with(sources: &[(String, String)], token: &str) -> Vec<(String, usize)> {
    sources
        .iter()
        // this file names every token in its own strings
        .filter(|(path, _)| path != "vnc/r4aqa_tests.rs")
        .filter_map(|(path, code)| {
            let n = code.matches(token).count();
            (n > 0).then(|| (path.clone(), n))
        })
        .collect()
}

fn paths(found: &[(String, usize)]) -> Vec<&str> {
    found.iter().map(|(p, _)| p.as_str()).collect()
}

#[test]
fn the_door_to_the_real_machine_is_named_in_the_composition_point_and_nowhere_else() {
    let Some(src) = sources() else {
        eprintln!("agent/src is not on this machine: the seam pins run in the Linux job");
        return;
    };
    // the one call of the production platform outside tests
    let door = ["VncPlatform", "::production("].concat();
    let found = files_with(&src, &door);
    assert_eq!(
        paths(&found),
        // `platform_tests.rs`: two tests that BUILD it and never ask the host (see there)
        ["adapters/commands/mod.rs", "vnc/platform_tests.rs"],
        "the production platform is named in {found:?}"
    );
    let calls_in_commands = found
        .iter()
        .find(|(p, _)| p == "adapters/commands/mod.rs")
        .map(|(_, n)| *n);
    assert_eq!(calls_in_commands, Some(1));

    // the only caller of `commands::build` (which uses the door) is the stream
    let build = ["commands", "::build("].concat();
    assert_eq!(paths(&files_with(&src, &build)), ["grpc/stream.rs"]);

    // the real registry and service manager are built in rdp_host.rs and handed out by
    // `LocalHostProvider::real`, which only the platform calls (and one test that builds it)
    let real_system = "RealSystem";
    assert_eq!(paths(&files_with(&src, real_system)), ["vnc/rdp_host.rs"]);
    let real = ["LocalHostProvider", "::real("].concat();
    assert_eq!(
        paths(&files_with(&src, &real)),
        ["vnc/platform.rs", "vnc/rdp_host_marker_tests.rs"]
    );
    // the live capture is built by the platform and, as a service-mode probe, by its own test
    let found = files_with(&src, "LiveCapture");
    assert!(
        paths(&found)
            .iter()
            .all(|p| ["vnc/platform.rs", "vnc/platform_tests.rs"].contains(p)),
        "{found:?}"
    );
}

#[test]
fn the_start_up_restore_is_called_from_main_in_both_arms_before_anything_else() {
    let Some(src) = sources() else {
        return;
    };
    let main = &src.iter().find(|(p, _)| p == "main.rs").expect("main.rs").1;
    let call = ["vnc", "::restore_rdp_on_start()"].concat();
    assert_eq!(
        main.matches(&call).count(),
        2,
        "the run and the service arm"
    );
    // each call is the first statement of its arm: right after the arm's `{` / the cfg line
    let run_arm = main.find("Commands::Run {").expect("run arm");
    let service_arm = main.find("Commands::Service =>").expect("service arm");
    let first = main[run_arm..].find(&call).expect("call in run") + run_arm;
    let second = main[service_arm..].find(&call).expect("call in service") + service_arm;
    assert!(
        main[run_arm..first].find("run_agent(").is_none(),
        "run_agent comes before the restore in the run arm"
    );
    assert!(
        main[service_arm..second].find("run_as_service").is_none(),
        "the service starts before the restore"
    );
    // nowhere else (not in run_agent, which tests call)
    assert_eq!(
        paths(&files_with(&src, "restore_rdp_on_start")),
        ["main.rs", "vnc/mod.rs"]
    );
    assert_eq!(
        paths(&files_with(&src, "restore_on_start")),
        ["vnc/mod.rs", "vnc/rdp_host.rs"]
    );
}

#[test]
fn no_production_function_asks_whether_it_is_under_test() {
    let Some(src) = sources() else {
        return;
    };
    let token = ["cfg!(", "test"].concat();
    assert!(
        files_with(&src, &token).is_empty(),
        "a runtime `cfg!(test)` is back: {:?}",
        files_with(&src, &token)
    );
    let token = ["cfg!(all(", "test"].concat();
    assert!(files_with(&src, &token).is_empty());
}
