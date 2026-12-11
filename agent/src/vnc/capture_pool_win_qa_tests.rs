//! VEZHA-26 E-VIEW-4 QA, NATIVE WINDOWS ONLY: the kept capture threads (`capture::CaptureThreads`,
//! F-QA-13's fix) against the real GDI capture, and the alternatives to the pool.
//!
//! Needs an interactive desktop (session 1), like `capture::smoke_tests`. The grabber reads the
//! screen of the host: frames are counted and dropped in memory, only counts are printed. Run by
//! hand (not elevated), by the exact module path, one thread (the handle counts are per process):
//! `vezha-agent-tests.exe vnc::capture_pool_win_qa_tests:: --nocapture --test-threads=1`
//! and the long ones with `--ignored` (`QAEV4_MEM_LOOPS`, default 100; `QAEV4_BURSTS`, default
//! `1,5,20,50,50,5`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use super::capture::{run_capture, CaptureThreads};

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn GetCurrentThreadId() -> u32;
    fn K32GetProcessMemoryInfo(process: isize, c: *mut ProcessMemoryCounters, cb: u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetThreadDesktop(thread_id: u32) -> isize;
    fn GetGuiResources(process: isize, flags: u32) -> u32;
}

extern "C" {
    /// mimalloc's own thread-exit hook (the exe links mimalloc as the global allocator).
    fn mi_thread_done();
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

fn handles() -> u32 {
    let mut n = 0u32;
    // SAFETY: the pseudo handle of this process and an out-parameter that lives across the call
    assert_ne!(
        unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) },
        0
    );
    n
}

fn gdi_objects() -> u32 {
    // SAFETY: plain query about this process
    unsafe { GetGuiResources(GetCurrentProcess(), 0) }
}

fn my_desktop() -> isize {
    // SAFETY: plain query about the calling thread
    unsafe { GetThreadDesktop(GetCurrentThreadId()) }
}

/// (working set, private commit) in KiB.
fn memory_kib() -> (usize, usize) {
    // SAFETY: the pseudo handle of this process, an out-structure that lives across the call
    unsafe {
        let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
        (pmc.working_set >> 10, pmc.pagefile >> 10)
    }
}

fn mem_loops() -> usize {
    std::env::var("QAEV4_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize)
}

/// The result of a loop on the pool (the bound only turns a lost thread into a failure).
fn run<R: Send + 'static>(
    pool: &CaptureThreads,
    f: impl FnOnce() -> R + Send + 'static,
) -> std::thread::Result<R> {
    wait(pool.spawn(f).unwrap(), 600_000)
}

fn wait<R>(mut done: tokio::sync::oneshot::Receiver<R>, millis: u32) -> R {
    for _ in 0..millis {
        match done.try_recv() {
            Ok(result) => return result,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                std::thread::sleep(std::time::Duration::from_millis(1))
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                panic!("the capture thread ended without a result")
            }
        }
    }
    panic!("the loop never ended");
}

/// One real capture loop that sends its first frame and stops.
fn one_capture() {
    let cancel = CancellationToken::new();
    let _ = run_capture(50, 10, &cancel, |_| false);
}

/// Slope of the private commit per call of `one`, sampled every 25 calls (a warm-up call first).
fn commit_slope(label: &str, n: usize, one: impl Fn()) -> i64 {
    one();
    let mut samples = Vec::new();
    for i in 1..=n {
        one();
        if i % 25 == 0 {
            let (ws, commit) = memory_kib();
            println!(
                "QAEV4 {label} loop {i}: working set {} MiB, private commit {} MiB, handles {}, GDI {}",
                ws >> 10,
                commit >> 10,
                handles(),
                gdi_objects()
            );
            samples.push(commit);
        }
    }
    if samples.len() < 2 {
        return 0;
    }
    let per_loop =
        (*samples.last().unwrap() as i64 - samples[0] as i64) / (25 * (samples.len() as i64 - 1));
    println!("QAEV4 {label}: {per_loop} KiB of private commit per loop");
    per_loop
}

// ---- thread-local state on a reused thread ------------------------------------------------------

/// The desktop of a pool thread is the one it was born on after EVERY kind of end of a real capture
/// loop (normal stop, a token cancelled before the start, a sink that panics: the follower of the
/// loop is dropped on the way out, in the unwind too), and 30 panicking loops leave no handle and
/// lose no thread: the follower is back before the thread is handed the next loop, because the
/// result is published only after the loop's closure has returned.
#[test]
fn a_pooled_thread_is_back_on_its_desktop_after_every_kind_of_loop_end() {
    let pool = CaptureThreads::new();
    let (tid, birth) = run(&pool, || (std::thread::current().id(), my_desktop())).unwrap();
    // warm-up: the one-off handles of the first capture
    run(&pool, one_capture).unwrap();
    let (h0, g0) = (handles(), gdi_objects());
    let check = |what: &str| {
        let (id, now) = run(&pool, || (std::thread::current().id(), my_desktop())).unwrap();
        assert_eq!(id, tid, "{what}: another thread took the next loop");
        assert_eq!(
            now, birth,
            "{what}: the pool thread is not on its birth desktop"
        );
    };
    for round in 0..5 {
        run(&pool, one_capture).unwrap();
        check(&format!("stop, round {round}"));
        run(&pool, || {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let _ = run_capture(50, 10, &cancel, |_| true);
        })
        .unwrap();
        check(&format!("cancelled before the start, round {round}"));
    }
    for round in 0..30 {
        let outcome = run(&pool, || {
            let cancel = CancellationToken::new();
            let _ = run_capture(50, 10, &cancel, |_| panic!("the sink panics (a QA test)"));
        });
        assert!(outcome.is_err(), "the capture really panicked");
        if round % 10 == 0 {
            check(&format!("panic, round {round}"));
        }
    }
    check("after the panics");
    let (h1, g1) = (handles(), gdi_objects());
    println!(
        "QAEV4 pooled thread: handles {h0}->{h1}, GDI objects {g0}->{g1}, threads started {}",
        pool.spawned()
    );
    assert_eq!(pool.spawned(), 1);
    assert!(h1 <= h0 + 4, "{} handles left", h1 as i64 - h0 as i64);
    // F-QA-14 (older, E-VIEW-3 QA): an unwind leaves GDI objects of the grabber behind: printed, not asserted
}

// ---- the growth bound: a burst of concurrent real loops -----------------------------------------

/// A burst of N concurrent REAL capture loops (each holds its thread until the burst is released),
/// then the commit after they all ended; the same sizes again; then idle. What does the pool cost in
/// steady state with N sessions: the commit after the burst must stay at the level of the peak
/// concurrency and not grow with the number of bursts, and an idle pool does not give it back (the
/// idle samples show whether mimalloc's purge lowers the commit).
#[test]
#[ignore = "native measurement of the pool's growth bound, long, by hand"]
fn characterise_bursts_of_concurrent_real_capture_loops() {
    let bursts: Vec<usize> = std::env::var("QAEV4_BURSTS")
        .unwrap_or_else(|_| "1,5,20,50,50,5".to_string())
        .split(',')
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    let pool = CaptureThreads::new();
    let (ws, commit) = memory_kib();
    println!(
        "QAEV4 burst start: working set {} MiB, private commit {} MiB, handles {}",
        ws >> 10,
        commit >> 10,
        handles()
    );
    for n in bursts {
        let frames = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let rxs: Vec<_> = (0..n)
            .map(|_| {
                let (frames, cancel) = (frames.clone(), cancel.clone());
                pool.spawn(move || {
                    let mut first = true;
                    let _ = run_capture(50, 10, &cancel, move |_| {
                        if first {
                            first = false;
                            frames.fetch_add(1, Ordering::SeqCst);
                        }
                        true
                    });
                })
                .unwrap()
            })
            .collect();
        // all N loops have sent their first frame: they all run at once (bounded)
        for _ in 0..300_000 {
            if frames.load(Ordering::SeqCst) >= n {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let at_peak = frames.load(Ordering::SeqCst);
        let (ws_p, commit_p) = memory_kib();
        cancel.cancel();
        for rx in rxs {
            wait(rx, 600_000).unwrap();
        }
        let (ws_a, commit_a) = memory_kib();
        println!(
            "QAEV4 burst of {n}: {at_peak} loops at once; at the peak: working set {} MiB, commit {} MiB; after: working set {} MiB, commit {} MiB, handles {}, threads kept {} (idle {})",
            ws_p >> 10,
            commit_p >> 10,
            ws_a >> 10,
            commit_a >> 10,
            handles(),
            pool.spawned(),
            pool.idle()
        );
    }
    for i in 1..=6 {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let (ws, commit) = memory_kib();
        println!(
            "QAEV4 idle {} s: working set {} MiB, commit {} MiB",
            i * 5,
            ws >> 10,
            commit >> 10
        );
    }
}

// ---- the alternatives to the pool (what is the simplest fix?) ----------------------------------------

struct ThreadDone;
impl Drop for ThreadDone {
    fn drop(&mut self) {
        // SAFETY: the allocator's own hook, at the end of the work of a thread
        unsafe { mi_thread_done() };
    }
}

fn short_lived_runtime(stop_hook: bool) -> tokio::runtime::Runtime {
    let mut b = tokio::runtime::Builder::new_multi_thread();
    b.worker_threads(2)
        .thread_keep_alive(std::time::Duration::ZERO)
        .enable_all();
    if stop_hook {
        b.on_thread_stop(|| {
            // SAFETY: the allocator's own hook, as the last thing a runtime thread does
            unsafe { mi_thread_done() };
        });
    }
    b.build().unwrap()
}

/// CONTROL: the capture loop on a tokio blocking thread that ends at once (the shape of the code
/// before E-VIEW-4: `spawn_blocking`, the pool ends an idle thread after 10 s).
#[test]
#[ignore = "alternative to the pool: the control (spawn_blocking, threads that end), by hand"]
fn alt0_spawn_blocking_threads_that_end() {
    let rt = short_lived_runtime(false);
    commit_slope("alt0-spawn-blocking", mem_loops(), || {
        rt.block_on(async { tokio::task::spawn_blocking(one_capture).await.unwrap() })
    });
}

/// ALTERNATIVE 1: the same, with `mi_thread_done()` from a drop guard at the end of the blocking
/// closure (the simplest change: no pool).
#[test]
#[ignore = "alternative to the pool: mi_thread_done in a guard at the end of the closure, by hand"]
fn alt1_spawn_blocking_with_a_guard_calling_mi_thread_done() {
    let rt = short_lived_runtime(false);
    commit_slope("alt1-guard-in-closure", mem_loops(), || {
        rt.block_on(async {
            tokio::task::spawn_blocking(|| {
                let _done = ThreadDone;
                one_capture()
            })
            .await
            .unwrap()
        })
    });
}

/// ALTERNATIVE 2: `Builder::on_thread_stop` of the runtime calls `mi_thread_done()` (covers every
/// blocking thread of the runtime, no change at the call sites).
#[test]
#[ignore = "alternative to the pool: on_thread_stop of the runtime, by hand"]
fn alt2_runtime_on_thread_stop_calls_mi_thread_done() {
    let rt = short_lived_runtime(true);
    commit_slope("alt2-on-thread-stop", mem_loops(), || {
        rt.block_on(async { tokio::task::spawn_blocking(one_capture).await.unwrap() })
    });
}

/// ALTERNATIVE 3: a fresh `std::thread` per loop with the guard (what the RDP bridge's thread could
/// do without the pool).
#[test]
#[ignore = "alternative to the pool: a fresh std thread with the guard, by hand"]
fn alt3_fresh_std_thread_with_a_guard() {
    commit_slope("alt3-std-thread-guard", mem_loops(), || {
        std::thread::spawn(|| {
            let _done = ThreadDone;
            one_capture()
        })
        .join()
        .unwrap()
    });
}

/// ALTERNATIVE 4 / control: a fresh `std::thread` per loop, nothing else (F-QA-13 as found); run it
/// with `MIMALLOC_*` options in the environment to see whether an allocator setting is a fix.
#[test]
#[ignore = "alternative to the pool: the plain fresh thread (run with MIMALLOC_* env), by hand"]
fn alt4_fresh_std_thread_plain() {
    commit_slope("alt4-std-thread-plain", mem_loops(), || {
        std::thread::spawn(one_capture).join().unwrap()
    });
}

// ---- the end of the process --------------------------------------------------------------------------

/// The process exits while a REAL capture loop runs on a pool thread (the loop never stops by
/// itself: its sink keeps going and nobody cancels): the harness exits with the thread running.
#[test]
fn the_process_exits_while_a_real_capture_loop_runs_on_a_pool_thread() {
    static POOL: CaptureThreads = CaptureThreads::new();
    if std::env::var("QAEV4_EXIT_CHILD").is_ok() {
        let frames = Arc::new(AtomicUsize::new(0));
        let seen = frames.clone();
        let _running = POOL
            .spawn(move || {
                let cancel = CancellationToken::new();
                let _ = run_capture(50, 10, &cancel, move |_| {
                    seen.fetch_add(1, Ordering::SeqCst);
                    true
                });
            })
            .unwrap();
        for _ in 0..30_000 {
            if frames.load(Ordering::SeqCst) > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(frames.load(Ordering::SeqCst) > 0, "no frame was grabbed");
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut child = std::process::Command::new(exe)
        .args([
            "--exact",
            "vnc::capture_pool_win_qa_tests::the_process_exits_while_a_real_capture_loop_runs_on_a_pool_thread",
            "--test-threads=1",
        ])
        .env("QAEV4_EXIT_CHILD", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut status = None;
    for _ in 0..60_000 {
        if let Some(s) = child.try_wait().unwrap() {
            status = Some(s);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("the process did not exit with a capture loop running on a pool thread");
    };
    assert!(status.success(), "the child exited with {status:?}");
}
