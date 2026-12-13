//! VEZHA-26 E-VIEW-6 QA, NATIVE WINDOWS ONLY: what the guard of `thread_heap` does NOT cover, measured
//! on windows-gnu, and edge shapes of the helpers themselves.
//!
//! * third-party code that works on a thread of the agent (`sysinfo` with its `rayon` pool, the child
//!   processes `std::process::Command` starts): per call, is anything left behind? and does the number
//!   of threads of the process stay flat?
//! * a runtime dropped while a blocking task is still running, blocking tasks that panic, the shape of
//!   the Windows service (a named thread that builds the agent's multi-thread runtime), and a hooked
//!   runtime built on a blocking thread of another hooked runtime (what `net::run` is).
//!
//! Run by hand, not elevated, ONE test thread, by the exact module path:
//! `vezha-agent-tests.exe thread_heap::win_qa_tests:: --ignored --nocapture --test-threads=1`
//! (`EV6_LOOPS`, default 60). Nothing outside this process is touched except short `cmd.exe /C echo`
//! children (no network, no RDP).

use super::win_real_tests::{commit_kib, grow, handles, loops, slope, FLAT_KIB_PER_THREAD};
use super::{multi_thread_builder, runtime_builder, spawn, spawn_named};
use std::time::Duration;

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_process_id: u32,
    base_pri: i32,
    delta_pri: i32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Thread32First(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn CloseHandle(h: isize) -> i32;
    fn GetCurrentProcessId() -> u32;
}

/// How many threads this process has now (a toolhelp snapshot of the threads, filtered by pid).
fn threads() -> usize {
    const TH32CS_SNAPTHREAD: u32 = 4;
    // SAFETY: a snapshot handle that is closed before return and an entry struct that lives across the calls
    unsafe {
        let me = GetCurrentProcessId();
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        assert_ne!(snap, -1, "toolhelp snapshot");
        let mut e: ThreadEntry32 = std::mem::zeroed();
        e.size = std::mem::size_of::<ThreadEntry32>() as u32;
        let mut n = 0;
        let mut ok = Thread32First(snap, &mut e);
        while ok != 0 {
            if e.owner_process_id == me {
                n += 1;
            }
            ok = Thread32Next(snap, &mut e);
        }
        CloseHandle(snap);
        n
    }
}

/// Commit per call and threads gained, for `n` calls of `one` made on ONE helper thread of the agent
/// (`thread_heap::spawn`, which is how the collectors run): a warm-up first (the rayon pool, the
/// first allocations), then the slope.
fn on_a_collector_thread(label: &str, n: usize, one: impl Fn() + Send + 'static) -> (i64, i64) {
    let (tx, rx) = std::sync::mpsc::channel::<(i64, i64)>();
    let label = label.to_string();
    spawn(move || {
        for _ in 0..8 {
            one();
        }
        let t0 = threads();
        let c0 = commit_kib();
        for _ in 0..n {
            one();
        }
        let per = (commit_kib() as i64 - c0 as i64) / n as i64;
        let dt = threads() as i64 - t0 as i64;
        println!(
            "QAEV6 {label}: {n} calls on one thread: {per} KiB per call, threads {t0} -> {} ({dt:+}), handles {}",
            threads(),
            handles()
        );
        let _ = tx.send((per, dt));
    })
    .join()
    .expect("helper thread");
    rx.recv().expect("result")
}

/// `sysinfo` (default features: `rayon`): the process collector's `refresh_processes` on its long-lived
/// thread. The rayon pool is created once; nothing is left behind per refresh and no thread is added
/// after the warm-up.
#[test]
#[ignore = "native measurement: sysinfo refresh on a collector thread, by hand"]
fn qa_sysinfo_refresh_on_a_collector_thread_is_flat() {
    let (per, dt) = on_a_collector_thread("sysinfo System::refresh_processes", loops(), {
        let sys = std::sync::Mutex::new(sysinfo::System::new_all());
        move || {
            let mut s = sys.lock().unwrap();
            s.refresh_processes();
            std::hint::black_box(s.processes().len());
        }
    });
    assert!(per <= FLAT_KIB_PER_THREAD * 8, "{per} KiB per refresh");
    assert!(dt <= 2, "{dt} threads gained after the warm-up");
}

/// `std::process::Command::output()` on Windows (what the agent does for docker, powershell, reg):
/// no thread of ours is started by the standard library for it and nothing stays behind per call.
#[test]
#[ignore = "native measurement: child process output() per call, by hand"]
fn qa_command_output_per_call_is_flat() {
    let (per, dt) = on_a_collector_thread("Command::output (cmd /C echo)", loops().min(60), || {
        let out = std::process::Command::new("cmd.exe")
            .args(["/C", "echo", "x"])
            .output()
            .expect("cmd.exe");
        assert!(out.status.success());
    });
    assert!(per <= FLAT_KIB_PER_THREAD, "{per} KiB per call");
    assert!(dt <= 1, "{dt} threads gained");
}

/// A `runtime_builder()` runtime that is dropped while a blocking task still holds 3 MiB and runs: the
/// drop waits for the task, and the blocking thread gives its heap back after it (a runtime built and
/// dropped per call is what `net::run` does).
#[test]
#[ignore = "native measurement: runtime dropped with a blocking task running, by hand"]
fn qa_runtime_dropped_with_a_blocking_task_running_is_flat() {
    let per = slope(
        "runtime_builder, dropped with a 3 MiB blocking task running",
        loops().min(40),
        || {
            let rt = runtime_builder().build().expect("runtime");
            rt.block_on(async {
                tokio::task::spawn_blocking(|| {
                    grow(3072);
                    std::thread::sleep(Duration::from_millis(30));
                });
                tokio::time::sleep(Duration::from_millis(5)).await;
            });
            drop(rt);
        },
    );
    assert!(per <= FLAT_KIB_PER_THREAD, "{per} KiB per runtime");
}

/// Blocking tasks that PANIC (tokio catches it and the thread goes on): bursts of 32 x 3 MiB, three
/// of them, on a `runtime_builder()` pool: the process does not grow.
#[test]
#[ignore = "native measurement: panicking blocking tasks, by hand"]
fn qa_panicking_blocking_tasks_leave_nothing_behind() {
    let mut b = runtime_builder();
    b.thread_keep_alive(Duration::from_millis(40));
    let rt = b.build().expect("runtime");
    let burst = |rt: &tokio::runtime::Runtime| {
        rt.block_on(async {
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(32));
            let mut tasks = Vec::new();
            for _ in 0..32 {
                let barrier = barrier.clone();
                tasks.push(tokio::task::spawn_blocking(move || {
                    grow(3072);
                    barrier.wait();
                    panic!("QA: a blocking task that panics (expected)");
                }));
            }
            for t in tasks {
                assert!(t.await.is_err());
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
        });
    };
    burst(&rt); // warm-up
    let base = commit_kib();
    for _ in 0..3 {
        burst(&rt);
    }
    let growth = (commit_kib() as i64 - base as i64) >> 10;
    println!(
        "QAEV6 panicking blocking tasks: growth over three bursts {growth} MiB, handles {}",
        handles()
    );
    assert!(growth <= 32, "grew by {growth} MiB");
}

/// The shape of the Windows service: a NAMED thread (`spawn_named`) builds the agent's multi-thread
/// runtime, runs a blocking-heavy task on it and drops it, repeatedly (the real one runs once; this is
/// the worst case: every start of the agent in one process).
#[test]
#[ignore = "native measurement: the service shape (named thread + multi-thread runtime), by hand"]
fn qa_service_shape_named_thread_with_the_agent_runtime_is_flat() {
    let per = slope(
        "spawn_named + multi_thread_builder (service shape)",
        loops().min(30),
        || {
            spawn_named("vezha-agent", || {
                let mut b = multi_thread_builder();
                b.worker_threads(2);
                let rt = b.build().expect("runtime");
                rt.block_on(async {
                    let mut tasks = Vec::new();
                    for _ in 0..4 {
                        tasks.push(tokio::task::spawn_blocking(|| grow(3072)));
                    }
                    for t in tasks {
                        t.await.unwrap();
                    }
                });
                drop(rt);
            })
            .expect("spawn")
            .join()
            .expect("thread");
        },
    );
    assert!(per <= FLAT_KIB_PER_THREAD * 4, "{per} KiB per start");
}

/// A hooked current-thread runtime built ON a blocking thread of another hooked runtime (what
/// `declarative::net::run` is: the scheduler's blocking thread builds a runtime per call): flat.
#[test]
#[ignore = "native measurement: a runtime built on a blocking thread of another runtime, by hand"]
fn qa_runtime_built_on_a_blocking_thread_of_the_agent_runtime_is_flat() {
    let mut b = multi_thread_builder();
    b.worker_threads(2)
        .thread_keep_alive(Duration::from_millis(40));
    let outer = b.build().expect("outer runtime");
    let per = slope(
        "net::run shape: runtime per call on a blocking thread",
        loops().min(60),
        || {
            outer.block_on(async {
                tokio::task::spawn_blocking(|| {
                    let rt = runtime_builder().build().expect("inner runtime");
                    rt.block_on(async {
                        tokio::task::spawn_blocking(|| grow(1024)).await.unwrap();
                    });
                })
                .await
                .unwrap();
            });
        },
    );
    assert!(per <= FLAT_KIB_PER_THREAD * 2, "{per} KiB per call");
}
