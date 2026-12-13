//! VEZHA-26 E-VIEW-5 QA, NATIVE WINDOWS ONLY: the thread-end hook (`crate::thread_heap`) against the
//! threads the dev did not measure, and the safety of calling `mi_thread_done` from more than one
//! place. No RDP login of any kind is made and nothing outside this process is touched: the work is
//! allocation, threads and runtimes; the handle test uses the desktop APIs the capture follower uses
//! and nothing else.
//!
//! Run by hand, not elevated, one thread (the counts are per process), by the exact module path:
//! `vezha-agent-tests.exe vnc::eview5_qa_win_tests:: --nocapture --test-threads=1 [--ignored]`
//! (`EV5QA_LOOPS`, default 60; `EV5QA_KIB`, default 256).
//!
//! * `qa_unhooked_thread_with_a_runtime_*`: the shape of `streamweb.rs`, `webstats.rs` and
//!   `declarative/net.rs` (a std thread that builds its own current-thread runtime, the agent's
//!   hook NOT registered): does a thread of that kind leak its heap, for which sizes of work?
//! * `qa_hooked_blocking_pool_*`: a runtime of the agent's shape whose blocking pool GROWS (a burst
//!   of concurrent blocking tasks) and SHRINKS (the keep-alive expires, the idle threads stop and
//!   call the hook): the commit after each burst, against the same runtime without the hook.
//! * `qa_runtime_recreated_*`: a runtime built, used and dropped again, many times.
//! * `qa_mi_thread_done_*`: the hook, the guard and a manual call all on one thread, in a row and
//!   with other threads freeing what it allocated; allocation after the call; a process that exits
//!   (`process::exit`) while threads allocate and call the hook (a child process of this test exe).
//! * `qa_two_followers_*`: the pre-existing native failure of `bridge_guard_win_qa_tests`
//!   (`characterise_two_followers_on_one_thread_dropped_oldest_first`: handles 163 -> 165 against a
//!   tolerance of one), taken apart: are the extra handles the followers', or the thread's own?

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use crate::thread_heap::{self, ThreadHeap};

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn K32GetProcessMemoryInfo(process: isize, c: *mut ProcessMemoryCounters, cb: u32) -> i32;
}

extern "C" {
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

/// Private commit in KiB.
fn commit_kib() -> usize {
    // SAFETY: the pseudo handle of this process, an out-structure that lives across the call
    unsafe {
        let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
        pmc.pagefile >> 10
    }
}

fn loops() -> usize {
    std::env::var("EV5QA_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
}

fn work_kib() -> usize {
    std::env::var("EV5QA_KIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256)
}

/// Grow a vector by appending (so that the allocator's size classes and the reallocations of a real
/// frame buffer are exercised), touch it, drop it.
fn grow(kib: usize) {
    let mut v: Vec<u8> = Vec::new();
    while v.len() < kib * 1024 {
        v.extend_from_slice(&[1u8; 4096]);
    }
    std::hint::black_box(&v);
}

/// KiB of commit per call of `one` over `n` calls (a warm-up of 5 calls first, then the commit at
/// call 10 and at call n).
fn slope(label: &str, n: usize, one: impl Fn()) -> i64 {
    for _ in 0..5 {
        one();
    }
    let mut at10 = 0usize;
    for i in 1..=n {
        one();
        if i == 10 {
            at10 = commit_kib();
        }
    }
    let end = commit_kib();
    let per = (end as i64 - at10 as i64) / (n as i64 - 10).max(1);
    println!(
        "EV5QA {label}: n={n} commit at 10 = {} MiB, at end = {} MiB, {per} KiB per loop, handles {}",
        at10 >> 10,
        end >> 10,
        handles()
    );
    per
}

// ---- threads of the runtimes the agent does not hook --------------------------------------------

/// The shape of `streamweb::spawn_stream_web_collector` and friends: a std thread with a
/// current-thread runtime, nothing registered, doing `work_kib()` of growing allocations.
fn plain_thread_with_runtime() {
    let kib = work_kib();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async move { grow(kib) });
    })
    .join()
    .expect("thread");
}

/// The same thread with the guard and a hooked runtime (what the bridge thread has).
fn guarded_thread_with_runtime() {
    let kib = work_kib();
    std::thread::spawn(move || {
        let _heap = ThreadHeap::with(thread_heap::release_thread_heap);
        let rt = thread_heap::current_thread_builder_with(thread_heap::release_thread_heap)
            .build()
            .expect("runtime");
        rt.block_on(async move { grow(kib) });
    })
    .join()
    .expect("thread");
}

#[test]
#[ignore = "native measurement of an unhooked thread, by hand"]
fn qa_unhooked_thread_with_a_runtime_per_thread_cost() {
    for kib in [16usize, 256, 3072] {
        std::env::set_var("EV5QA_KIB", kib.to_string());
        slope(
            &format!("unhooked std thread + current-thread runtime, {kib} KiB of work"),
            loops(),
            plain_thread_with_runtime,
        );
    }
    std::env::remove_var("EV5QA_KIB");
}

#[test]
#[ignore = "native measurement of a guarded thread (control), by hand"]
fn qa_guarded_thread_with_a_runtime_per_thread_cost() {
    for kib in [16usize, 256, 3072] {
        std::env::set_var("EV5QA_KIB", kib.to_string());
        slope(
            &format!("guarded std thread + hooked runtime, {kib} KiB of work"),
            loops(),
            guarded_thread_with_runtime,
        );
    }
    std::env::remove_var("EV5QA_KIB");
}

/// A plain `std::thread::spawn` thread (the shape of the integrity scans, the pty readers, the
/// forensic scan): no runtime, no guard.
#[test]
#[ignore = "native measurement of a plain std thread, by hand"]
fn qa_plain_std_thread_per_thread_cost() {
    for kib in [16usize, 256, 3072] {
        slope(
            &format!("plain std thread, {kib} KiB of work"),
            loops(),
            || {
                std::thread::spawn(move || grow(kib))
                    .join()
                    .expect("thread");
            },
        );
    }
}

// ---- the blocking pool of a hooked runtime that grows and shrinks --------------------------------

/// A runtime of the agent's shape with a SHORT keep-alive (so the pool shrinks within the test), the
/// hook registered or not.
fn pool_runtime(hooked: bool) -> tokio::runtime::Runtime {
    let mut b = if hooked {
        thread_heap::multi_thread_builder()
    } else {
        let mut b = tokio::runtime::Builder::new_multi_thread();
        b.enable_all();
        b
    };
    b.worker_threads(2)
        .thread_keep_alive(Duration::from_millis(40));
    b.build().expect("runtime")
}

/// One burst: `width` blocking tasks that all hold `kib` of heap at the same time, then end; then
/// wait until the idle threads have expired (the pool shrinks and the stopping threads call the hook).
fn burst(rt: &tokio::runtime::Runtime, width: usize, kib: usize) {
    let barrier = Arc::new(Barrier::new(width));
    rt.block_on(async {
        let mut tasks = Vec::new();
        for _ in 0..width {
            let barrier = barrier.clone();
            tasks.push(tokio::task::spawn_blocking(move || {
                let mut v: Vec<u8> = Vec::new();
                while v.len() < kib * 1024 {
                    v.extend_from_slice(&[1u8; 4096]);
                }
                barrier.wait(); // every task holds its heap at the same moment
                std::hint::black_box(&v);
            }));
        }
        for t in tasks {
            t.await.expect("task");
        }
        // the keep-alive is 40 ms: after 600 ms every idle blocking thread has stopped
        tokio::time::sleep(Duration::from_millis(600)).await;
    });
}

fn bursts(hooked: bool) {
    let rt = pool_runtime(hooked);
    burst(&rt, 4, 512); // warm-up
    let base = commit_kib();
    println!(
        "EV5QA pool hooked={hooked}: start commit {} MiB, handles {}",
        base >> 10,
        handles()
    );
    let mut last = base;
    for i in 1..=6 {
        burst(&rt, 32, 3072);
        let c = commit_kib();
        println!(
            "EV5QA pool hooked={hooked}: after burst {i} of 32 x 3 MiB: commit {} MiB ({:+} MiB), handles {}",
            c >> 10,
            (c as i64 - last as i64) >> 10,
            handles()
        );
        last = c;
    }
    println!(
        "EV5QA pool hooked={hooked}: total growth over six bursts {} MiB",
        (last as i64 - base as i64) >> 10
    );
}

#[test]
#[ignore = "native measurement: the hooked pool grows and shrinks, by hand"]
fn qa_hooked_blocking_pool_gives_its_heaps_back_when_it_shrinks() {
    bursts(true);
}

#[test]
#[ignore = "native control: the same pool without the hook, by hand"]
fn qa_unhooked_blocking_pool_control() {
    bursts(false);
}

// ---- a runtime dropped and recreated ----------------------------------------------------------------

fn recreate(hooked: bool) {
    let rt = if hooked {
        let mut b = thread_heap::multi_thread_builder();
        b.worker_threads(2);
        b.build().expect("runtime")
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    };
    rt.block_on(async {
        let mut tasks = Vec::new();
        for _ in 0..4 {
            tasks.push(tokio::task::spawn_blocking(|| grow(1024)));
        }
        for _ in 0..2 {
            tasks.push(tokio::spawn(async { grow(256) }));
        }
        for t in tasks {
            t.await.expect("task");
        }
    });
    drop(rt); // joins the workers and the blocking threads: each calls the hook as it stops
}

#[test]
#[ignore = "native measurement: a runtime recreated many times, hooked, by hand"]
fn qa_runtime_recreated_with_the_hook_is_flat() {
    slope("runtime built, used and dropped, hooked", loops(), || {
        recreate(true)
    });
}

#[test]
#[ignore = "native control: a runtime recreated many times, unhooked, by hand"]
fn qa_runtime_recreated_without_the_hook_control() {
    slope("runtime built, used and dropped, unhooked", loops(), || {
        recreate(false)
    });
}

// ---- safety of the call ---------------------------------------------------------------------------------

/// The hook, the guard and a manual call all on one thread, repeatedly; allocation and free on that
/// thread after each call; what the thread allocated is freed by ANOTHER thread after it ended. No
/// crash, and the commit does not climb.
#[test]
fn qa_mi_thread_done_called_many_times_and_from_every_place_is_safe() {
    let freed = Arc::new(AtomicUsize::new(0));
    let one = {
        let freed = freed.clone();
        move || {
            let (tx, rx) = std::sync::mpsc::channel::<Vec<Box<[u8; 96]>>>();
            let t = std::thread::spawn(move || {
                let _heap = ThreadHeap::with(thread_heap::release_thread_heap);
                let rt = thread_heap::current_thread_builder_with(thread_heap::release_thread_heap)
                    .build()
                    .expect("runtime");
                let mut keep: Vec<Box<[u8; 96]>> = Vec::new();
                for _ in 0..500 {
                    keep.push(Box::new([7u8; 96]));
                }
                rt.block_on(async {
                    tokio::task::spawn_blocking(|| grow(64))
                        .await
                        .expect("task");
                });
                // the hook, by hand, more than once, with live allocations of this thread
                thread_heap::release_thread_heap();
                // SAFETY: documented as safe to call at any time, also twice
                unsafe { mi_thread_done() };
                thread_heap::release_thread_heap();
                // and the thread goes on allocating and freeing after it
                for _ in 0..2000 {
                    let b: Box<[u8; 200]> = Box::new([1u8; 200]);
                    std::hint::black_box(&b);
                }
                tx.send(keep).expect("send");
                drop(rt);
                // _heap drops last: a fourth call
            });
            t.join().expect("thread");
            let kept = rx.recv().expect("recv");
            // freed here, by a thread that is not the one that allocated them
            freed.fetch_add(kept.len(), Ordering::SeqCst);
            drop(kept);
        }
    };
    let per = slope(
        "hook + guard + manual calls, cross-thread frees",
        loops().max(60),
        one,
    );
    assert!(freed.load(Ordering::SeqCst) >= 500 * 60);
    assert!(per < 1500, "the commit climbs {per} KiB per loop");
}

/// The workers of a hooked multi-thread runtime stop (the runtime is dropped) while tasks they ran
/// are still referenced elsewhere and are freed afterwards, from this thread.
#[test]
fn qa_workers_of_a_hooked_runtime_stop_with_cross_thread_allocations_alive() {
    for _ in 0..40 {
        let rt = thread_heap::multi_thread_builder()
            .worker_threads(3)
            .build()
            .expect("runtime");
        let made: Vec<Vec<Vec<u8>>> = rt.block_on(async {
            let mut tasks = Vec::new();
            for _ in 0..6 {
                tasks.push(tokio::spawn(async {
                    (0..200).map(|i| vec![i as u8; 300]).collect::<Vec<_>>()
                }));
            }
            let mut out = Vec::new();
            for t in tasks {
                out.push(t.await.expect("task"));
            }
            out
        });
        drop(rt); // workers stop, hook runs, heaps are abandoned
                  // allocated by the workers, freed here after they are gone
        let n: usize = made.iter().map(|v| v.len()).sum();
        assert_eq!(n, 1200);
        drop(made);
    }
}

fn child_mode() -> Option<String> {
    std::env::var("EV5QA_CHILD").ok()
}

/// What the child process of `qa_process_exit_modes` does, from `EV5QA_CHILD` =
/// `hook=<0|1>,busy=<0|1>,where=<main|worker|blocking|std|return>`: a runtime of the agent's shape
/// (the hook registered or not), optionally with blocking tasks and std threads that allocate and
/// call the hook in a loop, and then the process ends from the named place with `process::exit(7)`
/// (`return`: the runtime is shut down with its tasks running and the test returns).
#[test]
#[ignore = "run by qa_process_exit_modes in a child process"]
fn qa_child_entry() {
    let Some(mode) = child_mode() else { return };
    let get = |key: &str| -> String {
        mode.split(',')
            .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
            .unwrap_or("")
            .to_string()
    };
    let (hook, busy, place) = (get("hook") == "1", get("busy") == "1", get("where"));
    let stop = Arc::new(AtomicBool::new(false));
    let rt = if hook {
        let mut b = thread_heap::multi_thread_builder();
        b.worker_threads(2);
        b.build().expect("runtime")
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    };
    if busy {
        for _ in 0..4 {
            let stop = stop.clone();
            rt.spawn_blocking(move || {
                while !stop.load(Ordering::Relaxed) {
                    grow(64);
                    if hook {
                        thread_heap::release_thread_heap();
                    }
                }
            });
        }
        for _ in 0..4 {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let _heap = hook.then(|| ThreadHeap::with(thread_heap::release_thread_heap));
                while !stop.load(Ordering::Relaxed) {
                    grow(64);
                }
            });
        }
    }
    std::thread::sleep(Duration::from_millis(300));
    match place.as_str() {
        "main" => std::process::exit(7),
        "worker" => {
            // (the spawn must happen INSIDE `block_on`: outside it there is no runtime to spawn on)
            let _ = rt.block_on(async {
                tokio::spawn(async {
                    std::process::exit(7);
                })
                .await
            });
        }
        "blocking" => {
            let _ = rt.block_on(async {
                tokio::task::spawn_blocking(|| {
                    std::process::exit(7);
                })
                .await
            });
        }
        "std" => {
            std::thread::spawn(|| std::process::exit(7));
            std::thread::sleep(Duration::from_secs(120));
        }
        // the runtime is shut down with its blocking tasks still running, the test returns and the
        // harness ends the process
        "return" => {
            rt.shutdown_timeout(Duration::from_millis(200));
        }
        other => panic!("unknown place {other}"),
    }
}

/// Run the child; `None` = it hung and was killed (this child only: the handle of the process this
/// test started).
fn run_child(mode: &str) -> Option<i32> {
    let exe = std::env::current_exe().expect("exe");
    let mut child = std::process::Command::new(&exe)
        .args([
            "vnc::eview5_qa_win_tests::qa_child_entry",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("EV5QA_CHILD", mode)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn the child");
    let started = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status.code();
        }
        if started.elapsed() > Duration::from_secs(40) {
            let _ = child.kill();
            let _ = child.wait();
            println!("EV5QA child {mode}: HUNG for 40 s, killed");
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    println!(
        "EV5QA child {mode}: exit code {code:?} after {:?}",
        started.elapsed()
    );
    code
}

/// A child process of this test executable ends the process from each kind of thread while the
/// threads of a runtime allocate and call `mi_thread_done`. The hook must not change the outcome:
/// every (busy, where) pair must end the same with the hook as without it. (The matrix is printed
/// whole: a hang that the hook-less control shows too is a property of the gnu build, not of the hook.)
#[test]
fn qa_process_exit_modes() {
    let mut differ = Vec::new();
    for busy in ["0", "1"] {
        for place in ["main", "worker", "blocking", "std", "return"] {
            let with = run_child(&format!("hook=1,busy={busy},where={place}"));
            let without = run_child(&format!("hook=0,busy={busy},where={place}"));
            if with != without {
                differ.push(format!(
                    "busy={busy} where={place}: hook {with:?}, no hook {without:?}"
                ));
            }
        }
    }
    assert!(
        differ.is_empty(),
        "the hook changes how the process ends: {differ:?}"
    );
}

// ---- the pre-existing native failure, taken apart -----------------------------------------------------

#[link(name = "user32")]
extern "system" {
    fn GetThreadDesktop(thread_id: u32) -> *mut core::ffi::c_void;
    fn GetSystemMetrics(index: i32) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThreadId() -> u32;
}

/// One round of the sequence of `characterise_two_followers_on_one_thread_dropped_oldest_first`'s
/// second half, on a fresh thread, printing the process handle count at every step. Returns
/// (count inside the thread at its start, count inside at its end, whether it was interactive).
fn two_followers_round() -> (u32, u32, bool) {
    use super::win_desktop::DesktopFollower;
    std::thread::spawn(|| {
        let h0 = handles();
        let mut a = DesktopFollower::new();
        let ok_a = a.follow();
        let h_a = handles();
        let mut b = DesktopFollower::new();
        let ok_b = b.follow();
        let h_b = handles();
        drop(b);
        let h_drop_b = handles();
        drop(a);
        let h_drop_a = handles();
        println!(
            "EV5QA two followers, fresh thread: follow a={ok_a} b={ok_b}; handles start {h0}, after a {h_a}, after b {h_b}, after drop b {h_drop_b}, after drop a {h_drop_a}"
        );
        (h0, h_drop_a, ok_a && ok_b)
    })
    .join()
    .expect("thread")
}

/// `characterise_two_followers_on_one_thread_dropped_oldest_first` fails on this host with handles
/// 163 -> 165 against a tolerance of one, MEASURED INSIDE a freshly spawned thread. This takes the
/// number apart: (1) a thread that only calls user32 (no follower) already gains handles inside
/// itself; (2) the sequence is repeated on fresh threads: if the followers leaked, the PROCESS count
/// would climb by the same amount every round; the first round may add the one-time handles of the
/// process's first use of user32 (window station and desktop), later rounds must add none.
#[test]
fn qa_two_followers_handle_delta_is_the_threads_own_not_the_followers() {
    let first_touch = std::thread::spawn(|| {
        let h0 = handles();
        // SAFETY: plain queries
        unsafe {
            GetSystemMetrics(0);
            GetThreadDesktop(GetCurrentThreadId());
        }
        let h1 = handles();
        println!("EV5QA a fresh thread that only calls GetSystemMetrics + GetThreadDesktop: handles {h0} -> {h1} inside the thread");
        h1 as i64 - h0 as i64
    })
    .join()
    .expect("thread");
    println!("EV5QA first touch of user32 by a fresh thread costs {first_touch} inside the thread");
    let mut after = Vec::new();
    let mut interactive = true;
    let mut inside_deltas = Vec::new();
    for round in 1..=6 {
        let (h0, h_end, ok) = two_followers_round();
        interactive &= ok;
        inside_deltas.push(h_end as i64 - h0 as i64);
        std::thread::sleep(Duration::from_millis(250));
        let h = handles();
        println!("EV5QA round {round}: process handles after the thread was joined: {h}");
        after.push(h);
    }
    println!("EV5QA handles inside a fresh thread (end - start) per round: {inside_deltas:?}; process count after each round: {after:?}");
    if interactive {
        // rounds 2..6 add nothing: the followers leave no handle behind
        assert!(
            after[1..].windows(2).all(|w| w[1] <= w[0]) && after[5] <= after[1],
            "the process handle count climbs round after round: {after:?}"
        );
    }
}
