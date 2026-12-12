//! VEZHA-26 E-VIEW-5 (E4-1), NATIVE WINDOWS ONLY: the heap hook (`crate::thread_heap`) against the
//! real GDI capture. It replaced E-VIEW-4's pool of kept capture threads (the E-VIEW-4 QA's
//! `capture_pool_win_qa_tests`; the alternatives `alt0`..`alt4` of that file are kept below as
//! controls, `alt2` is now the production shape).
//!
//! Needs an interactive desktop (session 1), like `capture::smoke_tests`. The grabber reads the
//! screen of the host: frames are counted and dropped in memory, only counts are printed. Run by
//! hand (not elevated), by the exact module path, one thread (the handle counts are per process):
//! `vezha-agent-tests.exe vnc::heap_hook_win_qa_tests:: --nocapture --test-threads=1 --ignored`
//! (`EV5_MEM_LOOPS`, default 100; `EV5_BURSTS`, default `50,50,50,50,50,50`).
//!
//! What each test is:
//! * `hooked_runtime_capture_loops_are_flat` - ACCEPTANCE: the real `capture::capture_loop` on the
//!   runtime the agent builds (`thread_heap::multi_thread_builder`), whose blocking threads end at
//!   once: the private commit is flat. Its control, `unhooked_runtime_capture_loops_leak`, is the
//!   same loop on a runtime built without the hook (the shape before E-VIEW-4): it leaks.
//! * `bridge_threads_with_the_hook_are_flat` - ACCEPTANCE for the RDP bridge's thread: the real
//!   `spawn_bridge_thread` with a real JPEG encode; its control with a hook that does nothing leaks.
//!   (No RDP login of any kind is made: the bridge future is the encode, not a connection.)
//! * `bursts_of_concurrent_real_capture_loops_do_not_plateau` - six bursts of 50 loops held at once:
//!   the commit after each burst does not climb to the 530 MiB the kept-thread pool plateaued at.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use super::capture::run_capture;
use super::testing::{scripted_platform, BridgeScript};
use super::*;

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn K32GetProcessMemoryInfo(process: isize, c: *mut ProcessMemoryCounters, cb: u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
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
    std::env::var("EV5_MEM_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100usize)
}

/// One real capture loop that sends its first frame and stops.
fn one_capture() {
    let cancel = CancellationToken::new();
    let _ = run_capture(50, 10, &cancel, |_| false);
}

/// Slope of the private commit per call of `one`, sampled every 25 calls (a warm-up call first).
/// Returns KiB per loop.
fn commit_slope(label: &str, n: usize, one: impl Fn()) -> i64 {
    one();
    let mut samples = Vec::new();
    for i in 1..=n {
        one();
        if i % 25 == 0 {
            let (ws, commit) = memory_kib();
            println!(
                "EV5 {label} loop {i}: working set {} MiB, private commit {} MiB, handles {}, GDI {}",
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
    println!("EV5 {label}: {per_loop} KiB of private commit per loop");
    per_loop
}

// ---- the capture loop on the agent's runtime -----------------------------------------------------

/// A runtime whose blocking threads end at once (so that every loop gets a fresh thread, the worst
/// case of tokio's 10 s idle bound), built the way the agent builds its own, or without the hook.
fn short_lived_runtime(hooked: bool) -> tokio::runtime::Runtime {
    let mut b = if hooked {
        crate::thread_heap::multi_thread_builder()
    } else {
        let mut b = tokio::runtime::Builder::new_multi_thread();
        b.enable_all();
        b
    };
    b.worker_threads(2)
        .thread_keep_alive(std::time::Duration::ZERO);
    b.build().unwrap()
}

/// One real `capture_loop` on `rt`: the real GDI grab, the first frame, the sink says stop (the
/// receiver of the channel is gone).
fn capture_loop_once(rt: &tokio::runtime::Runtime) {
    rt.block_on(async {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let outcome = super::capture::capture_loop("s", tx, 50, 10, CancellationToken::new()).await;
        assert!(outcome.is_ok(), "{outcome:?}");
    });
}

/// ACCEPTANCE (E4-1): the production runtime builder keeps the private commit flat over many real
/// capture loops, each on a fresh blocking thread.
#[test]
#[ignore = "native acceptance measurement of the E-VIEW-5 heap hook, long, by hand"]
fn hooked_runtime_capture_loops_are_flat() {
    let rt = short_lived_runtime(true);
    let before = handles();
    let slope = commit_slope("hooked-runtime-capture-loop", mem_loops(), || {
        capture_loop_once(&rt)
    });
    println!(
        "EV5 hooked-runtime-capture-loop: handles {before}->{}, GDI objects {}",
        handles(),
        gdi_objects()
    );
    assert!(
        slope < 1_000,
        "{slope} KiB of private commit per capture loop"
    );
}

/// CONTROL of the acceptance test: the same loops on a runtime built WITHOUT the hook (the shape
/// before E-VIEW-4): the private commit climbs by about 10 MiB per loop. Not asserted: it is the
/// planted mutation "the runtime builder has no `on_thread_stop`", measured.
#[test]
#[ignore = "native control (the leak itself), long, by hand"]
fn unhooked_runtime_capture_loops_leak() {
    let rt = short_lived_runtime(false);
    let slope = commit_slope("unhooked-runtime-capture-loop", mem_loops(), || {
        capture_loop_once(&rt)
    });
    println!("EV5 control slope {slope} KiB per loop (expected: thousands)");
}

// ---- the thread of an RDP bridge -------------------------------------------------------------------

/// A bridge thread started the way `start_rdp` starts it, running `work` as its bridge future (a real
/// JPEG-encoding capture, or nothing), and joined. The agent's runtime is a running one (as in the
/// agent): the end of the bridge is handed to it and handled, not queued for ever.
fn bridge_thread_once(heap_done: fn(), agent_rt: &tokio::runtime::Handle, work: fn()) {
    let (platform, _capture, _b) = scripted_platform(BridgeScript::NeverConnects, true);
    let (queue, _rx) = input_queue::channel();
    let end = EndOfBridge {
        agent_rt: agent_rt.clone(),
        sessions: Arc::new(RwLock::new(HashMap::new())),
        sid: "s".to_owned(),
        bridge: queue.downgrade(),
        capture: platform.capture.clone(),
        tx: tokio::sync::mpsc::channel(1).0,
    };
    spawn_bridge_thread(end, heap_done, move || async move { work() })
        .unwrap()
        .join()
        .unwrap();
}

fn nothing() {}

fn agent_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

/// ACCEPTANCE (E4-1): bridge threads with the production hook keep the private commit flat.
#[test]
#[ignore = "native acceptance measurement of the E-VIEW-5 heap hook on the bridge thread, long, by hand"]
fn bridge_threads_with_the_hook_are_flat() {
    let agent = agent_runtime();
    let handle = agent.handle().clone();
    let slope = commit_slope("bridge-thread-hooked", mem_loops(), || {
        bridge_thread_once(
            crate::thread_heap::release_thread_heap,
            &handle,
            one_capture,
        )
    });
    assert!(
        slope < 1_000,
        "{slope} KiB of private commit per bridge thread"
    );
}

/// CONTROL: the same bridge threads with a hook that does nothing (the guard and the runtime hook
/// both call it): the leak of a fresh thread, about 10 MiB each. Not asserted.
#[test]
#[ignore = "native control (the leak itself), long, by hand"]
fn bridge_threads_without_a_hook_leak() {
    let agent = agent_runtime();
    let handle = agent.handle().clone();
    let slope = commit_slope("bridge-thread-unhooked", mem_loops(), || {
        bridge_thread_once(nothing, &handle, one_capture)
    });
    println!("EV5 control slope {slope} KiB per loop (expected: thousands)");
}

/// BASELINE of the two above: the same bridge threads with the production hook and NOTHING encoded
/// (the bridge future is empty): what the thread, its runtime, the guard and the handover of the end
/// cost on their own.
#[test]
#[ignore = "native baseline (no encode), long, by hand"]
fn bridge_threads_that_encode_nothing_baseline() {
    let agent = agent_runtime();
    let handle = agent.handle().clone();
    let slope = commit_slope("bridge-thread-no-encode", mem_loops(), || {
        bridge_thread_once(crate::thread_heap::release_thread_heap, &handle, nothing)
    });
    println!("EV5 baseline slope {slope} KiB per loop");
}

// ---- the growth bound: bursts of concurrent real loops ---------------------------------------------

/// Bursts of N concurrent REAL capture loops (each holds its thread until the burst is released) on
/// the production runtime builder, then the commit after they all ended. The kept-thread pool
/// plateaued at 530 MiB after six bursts of 50; with the hook the threads end and give their heap
/// back, so the commit after a burst stays near where it started.
#[test]
#[ignore = "native measurement of bursts, long, by hand"]
fn bursts_of_concurrent_real_capture_loops_do_not_plateau() {
    let bursts: Vec<usize> = std::env::var("EV5_BURSTS")
        .unwrap_or_else(|_| "50,50,50,50,50,50".to_string())
        .split(',')
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    let rt = short_lived_runtime(true);
    let (_, start_commit) = memory_kib();
    println!(
        "EV5 burst start: private commit {} MiB, handles {}",
        start_commit >> 10,
        handles()
    );
    let mut after = Vec::new();
    for n in bursts {
        let frames = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let tasks: Vec<_> = (0..n)
            .map(|_| {
                let (frames, cancel) = (frames.clone(), cancel.clone());
                rt.spawn_blocking(move || {
                    let mut first = true;
                    let _ = run_capture(50, 10, &cancel, move |_| {
                        if first {
                            first = false;
                            frames.fetch_add(1, Ordering::SeqCst);
                        }
                        true
                    });
                })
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
        let (_, commit_peak) = memory_kib();
        cancel.cancel();
        rt.block_on(async {
            for t in tasks {
                t.await.unwrap();
            }
        });
        // the blocking threads end at once (keep-alive zero) and the hook runs as each stops: let
        // the last ones finish (the bound only turns a thread that never stops into a failure)
        std::thread::sleep(std::time::Duration::from_millis(500));
        let (ws_a, commit_a) = memory_kib();
        println!(
            "EV5 burst of {n}: {at_peak} loops at once; peak commit {} MiB; after: working set {} MiB, commit {} MiB, handles {}",
            commit_peak >> 10,
            ws_a >> 10,
            commit_a >> 10,
            handles()
        );
        after.push(commit_a);
    }
    let worst = *after.iter().max().unwrap_or(&0);
    println!(
        "EV5 bursts: private commit after each burst (MiB): {:?}; at the start {} MiB",
        after.iter().map(|c| c >> 10).collect::<Vec<_>>(),
        start_commit >> 10
    );
    assert!(
        worst < start_commit + 200 * 1024,
        "the commit after a burst climbed to {} MiB (start {} MiB): the pool plateaued at 530",
        worst >> 10,
        start_commit >> 10
    );
}

// ---- the alternatives measured by the E-VIEW-4 QA (controls, by hand) ----------------------------------

struct ThreadDone;
impl Drop for ThreadDone {
    fn drop(&mut self) {
        // SAFETY: the allocator's own hook, at the end of the work of a thread
        unsafe { mi_thread_done() };
    }
}

/// CONTROL: the capture loop on a tokio blocking thread that ends at once (the shape before E-VIEW-4:
/// `spawn_blocking`, the pool ends an idle thread after 10 s), no hook.
#[test]
#[ignore = "alternative: the control (spawn_blocking, threads that end), by hand"]
fn alt0_spawn_blocking_threads_that_end() {
    let rt = short_lived_runtime(false);
    commit_slope("alt0-spawn-blocking", mem_loops(), || {
        rt.block_on(async { tokio::task::spawn_blocking(one_capture).await.unwrap() })
    });
}

/// ALTERNATIVE 1: the same, with `mi_thread_done()` from a drop guard at the end of the blocking
/// closure (2 KiB per loop in the E-VIEW-4 QA).
#[test]
#[ignore = "alternative: mi_thread_done in a guard at the end of the closure, by hand"]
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

/// ALTERNATIVE 2 (now the production shape): `Builder::on_thread_stop` of the runtime calls
/// `mi_thread_done()`.
#[test]
#[ignore = "alternative: on_thread_stop of the runtime, by hand"]
fn alt2_runtime_on_thread_stop_calls_mi_thread_done() {
    let rt = short_lived_runtime(true);
    commit_slope("alt2-on-thread-stop", mem_loops(), || {
        rt.block_on(async { tokio::task::spawn_blocking(one_capture).await.unwrap() })
    });
}

/// ALTERNATIVE 3: a fresh `std::thread` per loop with the guard.
#[test]
#[ignore = "alternative: a fresh std thread with the guard, by hand"]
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
#[ignore = "alternative: the plain fresh thread (run with MIMALLOC_* env), by hand"]
fn alt4_fresh_std_thread_plain() {
    commit_slope("alt4-std-thread-plain", mem_loops(), || {
        std::thread::spawn(one_capture).join().unwrap()
    });
}
