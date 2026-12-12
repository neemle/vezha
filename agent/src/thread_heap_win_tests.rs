//! VEZHA-26 E-VIEW-6 (E5-1), NATIVE WINDOWS ONLY: the helpers of `thread_heap` against the thread
//! shapes that E-VIEW-5's QA measured as leaking on windows-gnu (plain `std::thread` 648 KiB to
//! 13.5 MiB per thread, a std thread with a runtime of its own 2.4 to 14.7 MiB, an unhooked blocking
//! pool +423 MiB per burst of 32). Each curve here must be FLAT: the commit per thread is under
//! `FLAT_KIB_PER_THREAD`, and a burst of 32 blocking threads does not grow the process.
//!
//! The controls (the same shapes built by hand, as the agent built them before) are the QA's
//! `vnc::eview5_qa_win_tests::qa_*` measurements and `ev6_control_*` here; the real lookup thread of
//! the agent is in `win_real_tests`.
//!
//! Run by hand, not elevated, ONE test thread (the commit is per process), by the exact module path:
//! `vezha-agent-tests.exe thread_heap::win_tests:: --ignored --nocapture --test-threads=1`
//! (`EV6_LOOPS`, default 60). No network, no RDP, nothing outside this process is touched.

use super::win_real_tests::{commit_kib, grow, handles, loops, slope, FLAT_KIB_PER_THREAD};
use super::{runtime_builder, spawn, spawn_named, spawn_scoped};
use std::sync::{Arc, Barrier};
use std::time::Duration;

const WORK_KIB: [usize; 3] = [16, 256, 3072];

fn assert_flat(label: &str, per: i64) {
    assert!(
        per <= FLAT_KIB_PER_THREAD,
        "{label}: {per} KiB per thread left behind (flat is at most {FLAT_KIB_PER_THREAD})"
    );
}

/// `thread_heap::spawn`: the shape of the integrity scans, the pty readers, the forensic scan, the
/// collector threads of `process` and `services`.
#[test]
#[ignore = "native measurement of thread_heap::spawn, by hand"]
fn ev6_spawn_is_flat_for_every_size_of_work() {
    for kib in WORK_KIB {
        let per = slope(
            &format!("thread_heap::spawn, {kib} KiB of work"),
            loops(),
            || {
                spawn(move || grow(kib)).join().expect("thread");
            },
        );
        assert_flat(&format!("spawn, {kib} KiB"), per);
    }
}

/// `thread_heap::spawn_named`: the lookup thread, the statsd listener, the restore retry.
#[test]
#[ignore = "native measurement of thread_heap::spawn_named, by hand"]
fn ev6_spawn_named_is_flat_for_every_size_of_work() {
    for kib in WORK_KIB {
        let per = slope(
            &format!("thread_heap::spawn_named, {kib} KiB of work"),
            loops(),
            || {
                spawn_named("vezha-ev6", move || grow(kib))
                    .expect("spawn")
                    .join()
                    .expect("thread");
            },
        );
        assert_flat(&format!("spawn_named, {kib} KiB"), per);
    }
}

/// `thread_heap::spawn_scoped`: the checks of a probe source, side by side.
#[test]
#[ignore = "native measurement of thread_heap::spawn_scoped, by hand"]
fn ev6_spawn_scoped_is_flat_for_every_size_of_work() {
    for kib in WORK_KIB {
        let per = slope(
            &format!("thread_heap::spawn_scoped, {kib} KiB of work"),
            loops(),
            || {
                std::thread::scope(|scope| {
                    let a = spawn_scoped(scope, move || grow(kib));
                    let b = spawn_scoped(scope, move || grow(kib));
                    a.join().expect("thread");
                    b.join().expect("thread");
                });
            },
        );
        // two threads per call
        assert_flat(&format!("spawn_scoped, {kib} KiB"), per / 2);
    }
}

/// The shape of `streamweb.rs` (the discovery thread, the collector thread of every start): a thread
/// started by `thread_heap::spawn` that builds `runtime_builder()` and runs the work on it.
#[test]
#[ignore = "native measurement of the streamweb shape, by hand"]
fn ev6_thread_with_its_own_runtime_is_flat_for_every_size_of_work() {
    for kib in WORK_KIB {
        let per = slope(
            &format!("spawn + runtime_builder (streamweb shape), {kib} KiB of work"),
            loops(),
            || {
                spawn(move || {
                    let rt = runtime_builder().build().expect("runtime");
                    rt.block_on(async move { grow(kib) });
                })
                .join()
                .expect("thread");
            },
        );
        assert_flat(&format!("streamweb shape, {kib} KiB"), per);
    }
}

/// One burst: `width` blocking tasks that all hold `kib` of heap at the same time, then end; then
/// wait until the idle threads have expired (the pool shrinks).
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
                barrier.wait();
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

fn bursts(label: &str, rt: &tokio::runtime::Runtime) -> i64 {
    burst(rt, 4, 512); // warm-up
    let base = commit_kib();
    let mut last = base;
    for i in 1..=6 {
        burst(rt, 32, 3072);
        let c = commit_kib();
        println!(
            "EV6 {label}: after burst {i} of 32 x 3 MiB: commit {} MiB ({:+} MiB), handles {}",
            c >> 10,
            (c as i64 - last as i64) >> 10,
            handles()
        );
        last = c;
    }
    let growth = (last as i64 - base as i64) >> 10;
    println!("EV6 {label}: growth over six bursts {growth} MiB");
    growth
}

/// The blocking pool of a runtime of `runtime_builder()` (the runtime of `declarative::net::run`, of
/// the Stream Web threads, of the Web Stats docker discovery) grows to 32 threads and shrinks: the
/// process does not grow with it (the same pool unhooked: +423 MiB per burst).
#[test]
#[ignore = "native measurement of the blocking pool of runtime_builder(), by hand"]
fn ev6_blocking_pool_of_runtime_builder_is_flat() {
    let mut b = runtime_builder();
    b.thread_keep_alive(Duration::from_millis(40));
    let rt = b.build().expect("runtime");
    let growth = bursts("runtime_builder() pool", &rt);
    assert!(
        growth <= 32,
        "the blocking pool of runtime_builder() grew the process by {growth} MiB over six bursts"
    );
}

/// CONTROL, the same pool built as the agent built it before E-VIEW-6 (a bare current-thread runtime).
#[test]
#[ignore = "native control: the same pool unhooked, by hand"]
fn ev6_control_unhooked_current_thread_pool() {
    let mut b = tokio::runtime::Builder::new_current_thread();
    b.enable_all().thread_keep_alive(Duration::from_millis(40));
    let rt = b.build().expect("runtime");
    bursts("unhooked current-thread pool (control)", &rt);
}

/// CONTROL, the streamweb shape as it was: a plain thread and a bare runtime.
#[test]
#[ignore = "native control: the streamweb shape unhooked, by hand"]
fn ev6_control_unhooked_thread_with_its_own_runtime() {
    for kib in WORK_KIB {
        slope(
            &format!("plain std thread + bare runtime (control), {kib} KiB of work"),
            loops(),
            || {
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("runtime");
                    rt.block_on(async move { grow(kib) });
                })
                .join()
                .expect("thread");
            },
        );
    }
}

/// CONTROL, the plain thread as it was.
#[test]
#[ignore = "native control: a plain std thread, by hand"]
fn ev6_control_unhooked_plain_thread() {
    for kib in WORK_KIB {
        slope(
            &format!("plain std::thread::spawn (control), {kib} KiB of work"),
            loops(),
            || {
                std::thread::spawn(move || grow(kib))
                    .join()
                    .expect("thread");
            },
        );
    }
}
