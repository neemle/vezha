//! VEZHA-26 E-VIEW-2 QA, NATIVE WINDOWS ONLY: the restart of the capture loop with the REAL GDI
//! capture loop (`capture::capture_loop`) and a scripted bridge (no RDP, no registry, no logon).
//! The two leak tests (the follower, the restart cycles) are normal tests since VEZHA-26 E-VIEW-3;
//! the long measurements (the burst, the keep-frame rhythm) stay `#[ignore]`d.
//!
//! It needs an interactive desktop (session 1), like `capture::smoke_tests`. The grabber reads the
//! screen of the host: the frames are counted and dropped in memory, only sizes, counts and
//! timings are printed; nothing is written or shown. It is not in the hosted Windows job's sets.
//!
//! Run by hand (not elevated), by the exact module path (the handle counts are per process):
//! `vezha-agent-tests.exe vnc::bridge_resume_win_qa_tests:: --nocapture --test-threads=1`
//! and with `--ignored` for the long ones.
//! Environment: `QAEVIEW2_CYCLES` (default 40; the QA's long run was 200), `QAEVIEW2_PACE_MS` (default 100: the time between
//! two sign-ins), `QAEVIEW2_STATIC_SECS` (default 60).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use super::platform::Capture;
use super::testing::{platform, BridgeScript, ScriptedBridge};
use super::*;

/// The agent's live capture as `platform.rs` builds it (the same `capture::capture_loop` on the
/// real GDI grabber, spawned on the runtime), WITHOUT naming that type: the seam pin
/// `r4aqa_tests::the_door_to_the_real_machine_is_named_in_the_composition_point_and_nowhere_else`
/// keeps its name out of every file but `platform.rs` and `platform_tests.rs`, and this file's
/// tests are `#[ignore]`d and native: they are the one place besides those that runs the real loop.
struct RealGdiCapture;

impl Capture for RealGdiCapture {
    fn start(
        &self,
        sid: String,
        tx: mpsc::Sender<AgentToServer>,
        quality: u8,
        fps: u32,
        cancel: CancellationToken,
    ) -> bool {
        tokio::spawn(async move {
            let _ = super::capture::capture_loop(&sid, tx, quality, fps, cancel).await;
        });
        true
    }
}

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    tid: u32,
    owner: u32,
    base_pri: i32,
    delta_pri: i32,
    flags: u32,
}

#[repr(C)]
struct ProcessMemoryCounters {
    cb: u32,
    page_faults: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged: usize,
    quota_paged: usize,
    quota_peak_non_paged: usize,
    quota_non_paged: usize,
    pagefile: usize,
    peak_pagefile: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetCurrentProcessId() -> u32;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Thread32First(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn K32GetProcessMemoryInfo(process: isize, c: *mut ProcessMemoryCounters, cb: u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetGuiResources(process: isize, flags: u32) -> u32;
}

/// What the process holds right now.
#[derive(Clone, Copy, Debug)]
struct Usage {
    handles: u32,
    gdi: u32,
    user: u32,
    threads: u32,
    working_set_mb: usize,
    peak_working_set_mb: usize,
}

fn usage() -> Usage {
    // SAFETY: the pseudo handle of this process, plain out-parameters that live across the calls
    unsafe {
        let me = GetCurrentProcess();
        let mut handles = 0u32;
        assert_ne!(GetProcessHandleCount(me, &mut handles), 0);
        let gdi = GetGuiResources(me, 0);
        let user = GetGuiResources(me, 1);
        let mut threads = 0;
        let snap = CreateToolhelp32Snapshot(0x4, 0); // TH32CS_SNAPTHREAD
        if snap != -1 {
            let pid = GetCurrentProcessId();
            let mut e: ThreadEntry32 = std::mem::zeroed();
            e.size = std::mem::size_of::<ThreadEntry32>() as u32;
            let mut ok = Thread32First(snap, &mut e);
            while ok != 0 {
                if e.owner == pid {
                    threads += 1;
                }
                e.size = std::mem::size_of::<ThreadEntry32>() as u32;
                ok = Thread32Next(snap, &mut e);
            }
            CloseHandle(snap);
        }
        let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        K32GetProcessMemoryInfo(me, &mut pmc, pmc.cb);
        Usage {
            handles,
            gdi,
            user,
            threads,
            working_set_mb: pmc.working_set >> 20,
            peak_working_set_mb: pmc.peak_working_set >> 20,
        }
    }
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

const LOGIN: &[u8] = br#"{"type":"rdp_login","username":"u","password":"p"}"#;

/// Counts the raw frames of the capture and the longest gap between two, and drops them.
struct Sink {
    frames: Arc<AtomicUsize>,
    bytes: Arc<AtomicU64>,
    max_gap_ms: Arc<AtomicU64>,
    last_ms: Arc<AtomicU64>,
    t0: Instant,
}

fn sink() -> (mpsc::Sender<AgentToServer>, Sink) {
    let (tx, mut rx) = mpsc::channel::<AgentToServer>(8);
    let s = Sink {
        frames: Arc::new(AtomicUsize::new(0)),
        bytes: Arc::new(AtomicU64::new(0)),
        max_gap_ms: Arc::new(AtomicU64::new(0)),
        last_ms: Arc::new(AtomicU64::new(0)),
        t0: Instant::now(),
    };
    let (frames, bytes, gap, last, t0) = (
        s.frames.clone(),
        s.bytes.clone(),
        s.max_gap_ms.clone(),
        s.last_ms.clone(),
        s.t0,
    );
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let Some(agent_to_server::Payload::VncData(v)) = msg.payload {
                if v.data.first() == Some(&0xFF) {
                    let now = t0.elapsed().as_millis() as u64;
                    let prev = last.swap(now, Ordering::SeqCst);
                    if prev != 0 {
                        gap.fetch_max(now - prev, Ordering::SeqCst);
                    }
                    frames.fetch_add(1, Ordering::SeqCst);
                    bytes.fetch_add(v.data.len() as u64, Ordering::SeqCst);
                    // the frame is dropped here: nothing keeps a picture of the screen
                }
            }
        }
    });
    (tx, s)
}

async fn manager(script: BridgeScript) -> (VncManager, Arc<ScriptedBridge>, Sink) {
    let base = platform().0;
    let bridge = ScriptedBridge::new(script);
    let platform = VncPlatform::new(Arc::new(RealGdiCapture), base.host.clone())
        .with_bridge(bridge.clone())
        .with_rdp_bridge(true);
    let (tx, sink) = sink();
    (
        VncManager::for_test_with(tx, IdlePolicy::default(), platform),
        bridge,
        sink,
    )
}

async fn wait_route_freed(mgr: &VncManager, id: &str) {
    for _ in 0..5000 {
        if mgr
            .sessions
            .read()
            .await
            .get(id)
            .is_some_and(|e| e.rdp_input.is_none())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("the bridge never ended");
}

async fn wait_frames(sink: &Sink, n: usize, secs: u64) -> bool {
    let from = sink.frames.load(Ordering::SeqCst);
    for _ in 0..secs * 100 {
        if sink.frames.load(Ordering::SeqCst) >= from + n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// Failed sign-ins with the real capture, paced (40 by default; `QAEVIEW2_CYCLES=200` is the
/// QA's long run): the process must not hold more handles, GDI objects or threads afterwards than
/// before, and every restart must produce a frame. It was red before VEZHA-26 E-VIEW-3 (QA F-QA-3:
/// +1.05 kernel handles per restart, the desktop handle of every capture loop that ended).
///
/// It counts the handles of the whole PROCESS, so it belongs in a run of this module alone (the
/// exact module path, as the other native tests here), not next to tests that open handles of
/// their own on other threads; the leak it looks for is 40 handles in 40 cycles against an
/// allowance of 8.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_restart_cycles_with_the_real_capture_do_not_leak() {
    let cycles = env_num("QAEVIEW2_CYCLES", 40) as usize;
    let pace = env_num("QAEVIEW2_PACE_MS", 100);
    let (mgr, bridge, sink) = manager(BridgeScript::NeverConnects).await;
    let idle = usage();
    println!("QAEVIEW2 idle      {idle:?}");
    mgr.start_session("s", 60, 10).await;
    assert!(wait_frames(&sink, 2, 20).await, "the real capture streams");
    let warm = usage();
    println!("QAEVIEW2 warm      {warm:?}");
    let mut worst_first_frame_ms = 0u128;
    let mut no_frame_cycles = 0usize;
    for i in 0..cycles {
        mgr.handle_input("s", LOGIN).await;
        wait_route_freed(&mgr, "s").await;
        // the restarted loop's first frame (its keep-frame timer starts expired)
        let t = Instant::now();
        if wait_frames(&sink, 1, 10).await {
            worst_first_frame_ms = worst_first_frame_ms.max(t.elapsed().as_millis());
        } else {
            no_frame_cycles += 1;
        }
        tokio::time::sleep(Duration::from_millis(pace)).await;
        if (i + 1) % 50 == 0 {
            println!("QAEVIEW2 cycle {:>4} {:?}", i + 1, usage());
        }
    }
    assert_eq!(bridge.runs(), cycles);
    let end_running = usage();
    println!("QAEVIEW2 end       {end_running:?}");
    mgr.stop_session("s").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after_stop = usage();
    println!("QAEVIEW2 after_stop {after_stop:?}");
    println!(
        "QAEVIEW2 summary cycles={cycles} frames={} bytes={} worst_first_frame_after_restart_ms={worst_first_frame_ms} cycles_without_a_frame={no_frame_cycles} max_gap_ms={}",
        sink.frames.load(Ordering::SeqCst),
        sink.bytes.load(Ordering::SeqCst),
        sink.max_gap_ms.load(Ordering::SeqCst)
    );
    println!(
        "QAEVIEW2 growth per cycle after stop: handles {:+.2} (since idle) {:+.2} (since the first loop), gdi {:+}, user {:+}, threads {:+}",
        (after_stop.handles as f64 - idle.handles as f64) / cycles as f64,
        (after_stop.handles as f64 - warm.handles as f64) / cycles as f64,
        after_stop.gdi as i64 - idle.gdi as i64,
        after_stop.user as i64 - idle.user as i64,
        after_stop.threads as i64 - idle.threads as i64,
    );
    assert_eq!(no_frame_cycles, 0, "every restart streams again");
    assert!(
        after_stop.gdi <= idle.gdi + 2,
        "GDI objects leaked: {idle:?} -> {after_stop:?}"
    );
    // Counted from the WARM state (the first loop has run: the runtime's blocking thread and the
    // first grabber have taken their one-off handles). The loops of the cycles are all over after
    // the stop, so what is left above `warm` is what they leaked: before VEZHA-26 E-VIEW-3 that
    // was 1.05 per restart (+42 over 40 cycles, +211 over 200), now it is the noise of a few.
    assert!(
        after_stop.handles <= warm.handles + 8,
        "handles leaked ({} per cycle since the first loop): {warm:?} -> {after_stop:?}",
        (after_stop.handles as f64 - warm.handles as f64) / cycles as f64
    );
    assert!(
        after_stop.threads <= idle.threads + 8,
        "threads leaked: {idle:?} -> {after_stop:?}"
    );
}

/// A burst: 25 sign-ins with NO pause (the old loop may still be running when the new one starts):
/// the peak memory stays bounded and everything settles back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native Windows, needs an interactive desktop: run by hand, see the module comment"]
async fn qa_a_burst_of_restarts_with_the_real_capture_stays_bounded() {
    let (mgr, bridge, sink) = manager(BridgeScript::NeverConnects).await;
    let before = usage();
    mgr.start_session("s", 60, 10).await;
    assert!(wait_frames(&sink, 2, 20).await);
    for _ in 0..25 {
        mgr.handle_input("s", LOGIN).await;
        wait_route_freed(&mgr, "s").await;
    }
    let burst = usage();
    println!("QAEVIEW2 burst before={before:?} at_end_of_burst={burst:?}");
    assert_eq!(bridge.runs(), 25);
    assert!(
        wait_frames(&sink, 2, 20).await,
        "one loop streams afterwards"
    );
    mgr.stop_session("s").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let after = usage();
    println!("QAEVIEW2 burst after_stop={after:?}");
    println!(
        "QAEVIEW2 burst growth: handles {:+}, gdi {:+}, threads {:+}, peak_working_set_mb {}",
        after.handles as i64 - before.handles as i64,
        after.gdi as i64 - before.gdi as i64,
        after.threads as i64 - before.threads as i64,
        after.peak_working_set_mb
    );
    assert!(after.gdi <= before.gdi + 2, "GDI objects leaked");
    assert!(
        after.peak_working_set_mb < 1500,
        "a burst of restarts held {} MB at its peak",
        after.peak_working_set_mb
    );
}

/// THE KEY RISK of the viewer's 15 s stall watch: a static desktop. The loop sends a frame at
/// least every 5 s (the keep-frame): the longest gap between two raw frames over the whole window
/// must stay well under the viewer's 15 s, wherever the desktop is static or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native Windows, needs an interactive desktop: run by hand, see the module comment"]
async fn qa_the_real_capture_sends_a_frame_at_least_every_few_seconds_on_a_static_desktop() {
    let secs = env_num("QAEVIEW2_STATIC_SECS", 60);
    let (mgr, _bridge, sink) = manager(BridgeScript::NeverConnects).await;
    mgr.start_session("s", 60, 10).await;
    assert!(wait_frames(&sink, 1, 20).await);
    let f0 = sink.frames.load(Ordering::SeqCst);
    sink.max_gap_ms.store(0, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(secs)).await;
    let n = sink.frames.load(Ordering::SeqCst) - f0;
    let gap = sink.max_gap_ms.load(Ordering::SeqCst);
    println!(
        "QAEVIEW2 static window={secs}s frames={n} max_gap_ms={gap} mean_gap_ms={}",
        secs * 1000 / (n.max(1) as u64)
    );
    mgr.stop_session("s").await;
    assert!(n >= 1);
    assert!(
        gap < 8_000,
        "the longest gap between two frames was {gap} ms"
    );
}

/// The same after a restart: the loop that came back keeps the keep-frame rhythm too (a new
/// grabber, a fresh dedup state).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native Windows, needs an interactive desktop: run by hand, see the module comment"]
async fn qa_the_loop_that_came_back_keeps_the_keep_frame_rhythm() {
    let secs = env_num("QAEVIEW2_STATIC_SECS", 60);
    let (mgr, _bridge, sink) = manager(BridgeScript::NeverConnects).await;
    mgr.start_session("s", 60, 10).await;
    assert!(wait_frames(&sink, 1, 20).await);
    mgr.handle_input("s", LOGIN).await;
    wait_route_freed(&mgr, "s").await;
    assert!(wait_frames(&sink, 1, 10).await);
    sink.max_gap_ms.store(0, Ordering::SeqCst);
    let f0 = sink.frames.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(secs)).await;
    let n = sink.frames.load(Ordering::SeqCst) - f0;
    let gap = sink.max_gap_ms.load(Ordering::SeqCst);
    println!("QAEVIEW2 static-after-restart window={secs}s frames={n} max_gap_ms={gap}");
    mgr.stop_session("s").await;
    assert!(
        gap < 8_000,
        "the longest gap between two frames was {gap} ms"
    );
}

/// QA finding F-QA-3 (low), fixed in VEZHA-26 E-VIEW-3: every capture loop that ended left ONE kernel
/// handle behind. The restart test above measured +1.05 handles per restart (GDI objects, threads and
/// memory were returned); this isolates the source: `DesktopFollower` (win_desktop.rs) keeps the
/// handle of the input desktop it attached its thread to (`OpenInputDesktop`) and had no `Drop`.
/// `CloseDesktop` of the desktop the thread is still attached to fails (busy), so the `Drop` moves
/// the thread back to the desktop it was born on first.
///
/// 50 followers dropped in a row: before the fix +52 handles. The allowance of 20 absorbs handles
/// that other tests of the same process open meanwhile (a run of this module alone sees +0).
#[test]
fn qa_a_dropped_desktop_follower_leaks_its_desktop_handle() {
    use super::win_desktop::DesktopFollower;
    let before = usage();
    for _ in 0..50 {
        let mut f = DesktopFollower::new();
        assert!(
            f.follow(),
            "an interactive desktop is needed (see the module comment)"
        );
        drop(f);
    }
    let after = usage();
    println!(
        "QAEVIEW2 follower before={before:?} after={after:?} handles_per_drop={:.2}",
        (after.handles as f64 - before.handles as f64) / 50.0
    );
    assert!(
        after.handles <= before.handles + 20,
        "50 dropped followers left {} handles behind",
        after.handles as i64 - before.handles as i64
    );
}

#[link(name = "user32")]
extern "system" {
    fn GetThreadDesktop(thread_id: u32) -> isize;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThreadId() -> u32;
}

/// The other half of the fix, per thread and so immune to what other tests do: while a follower
/// is attached the thread sits on the follower's desktop handle, and dropping the follower puts it
/// back on the desktop it was born on (a `Drop` that closed the handle without moving the thread
/// first would fail with "busy", and one that moved it nowhere would leave it on a closed handle).
/// A follower that never attached has nothing to give back.
#[test]
fn a_dropped_desktop_follower_puts_its_thread_back_where_it_was() {
    use super::win_desktop::DesktopFollower;
    // SAFETY: plain queries about the calling thread
    let tid = unsafe { GetCurrentThreadId() };
    let born_on = unsafe { GetThreadDesktop(tid) };
    assert_ne!(born_on, 0, "the test thread has a desktop");
    drop(DesktopFollower::new());
    assert_eq!(
        unsafe { GetThreadDesktop(tid) },
        born_on,
        "a follower that never attached moves nothing"
    );

    let mut f = DesktopFollower::new();
    assert!(
        f.follow(),
        "an interactive desktop is needed (see the module comment)"
    );
    let attached = unsafe { GetThreadDesktop(tid) };
    assert_ne!(
        attached, born_on,
        "the follower attached the thread to a handle of its own"
    );
    assert!(!f.follow(), "the same desktop again changes nothing");
    assert_eq!(unsafe { GetThreadDesktop(tid) }, attached);
    drop(f);
    assert_eq!(
        unsafe { GetThreadDesktop(tid) },
        born_on,
        "the thread is back on its own desktop"
    );
}
