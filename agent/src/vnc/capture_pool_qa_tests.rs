//! VEZHA-26 E-VIEW-4 QA: attacks on `capture::CaptureThreads` (the kept capture threads, F-QA-13's
//! fix) that the dev's `capture_thread_tests` do not make: the growth bound (a burst of concurrent
//! loops, threads that are never released), a loop that never returns, a panic whose payload is
//! gone before it is dropped, nested use, back-to-back reuse under noise, and the end of the process
//! with a pool thread busy.
//!
//! Every wait is bounded only to turn a pool that lost a thread into a failure instead of a hang;
//! nothing here measures a time.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::ThreadId;

use super::capture::CaptureThreads;

fn wait_for<R>(mut done: tokio::sync::oneshot::Receiver<R>) -> R {
    for _ in 0..30_000 {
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

fn run<R: Send + 'static>(
    pool: &CaptureThreads,
    f: impl FnOnce() -> R + Send + 'static,
) -> std::thread::Result<R> {
    wait_for(pool.spawn(f).unwrap())
}

/// THE GROWTH BOUND, characterised: the pool keeps as many threads as ever ran at the SAME time
/// (here a burst of 50 concurrent loops: 50 threads), never releases one, and a later burst of the
/// same size (or smaller) starts none. So the steady state of a pool is `peak concurrency` threads,
/// each with the heap its largest loop grew; it is bounded by the peak, not by the number of loops.
#[test]
fn a_burst_of_fifty_concurrent_loops_keeps_fifty_threads_and_later_bursts_start_none() {
    let pool = CaptureThreads::new();
    let burst = |n: usize| -> Vec<ThreadId> {
        let gate = Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
        let release = Arc::new(AtomicBool::new(false));
        let rxs: Vec<_> = (0..n)
            .map(|_| {
                let (gate, release) = (gate.clone(), release.clone());
                pool.spawn(move || {
                    {
                        let (m, cv) = &*gate;
                        *m.lock().unwrap() += 1;
                        cv.notify_all();
                    }
                    // hold the thread until the whole burst runs at once (bounded)
                    for _ in 0..30_000 {
                        if release.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    std::thread::current().id()
                })
                .unwrap()
            })
            .collect();
        {
            let (m, cv) = &*gate;
            let mut started = m.lock().unwrap();
            let mut rounds = 0;
            while *started < n {
                let (g, _) = cv
                    .wait_timeout(started, std::time::Duration::from_millis(100))
                    .unwrap();
                started = g;
                rounds += 1;
                assert!(rounds < 600, "only {} of {n} loops started", *started);
            }
        }
        release.store(true, Ordering::SeqCst);
        rxs.into_iter().map(|rx| wait_for(rx).unwrap()).collect()
    };
    let ids = burst(50);
    let distinct: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), 50, "50 concurrent loops share threads?");
    assert_eq!(pool.spawned(), 50);
    // every thread of the burst is idle again once its result was seen (the pool's own promise)
    assert_eq!(pool.idle(), 50);
    for n in [50, 10, 1, 50] {
        burst(n);
        assert_eq!(pool.spawned(), 50, "a burst of {n} started a new thread");
    }
}

/// A loop that never returns holds its own thread and nothing else: the next loops get threads of
/// their own (the pool is unbounded, so a hung loop costs one thread, not the pool), and the hung
/// loop's thread is taken again as soon as it does return.
#[test]
fn a_loop_that_blocks_for_a_long_time_holds_one_thread_and_the_pool_goes_on() {
    let pool = CaptureThreads::new();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let hung = pool
        .spawn(move || {
            started_tx.send(()).unwrap();
            let _ = release_rx.recv();
        })
        .unwrap();
    started_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the hung loop never started");
    for _ in 0..10 {
        run(&pool, || ()).unwrap();
    }
    assert_eq!(pool.spawned(), 2, "later loops queued behind the hung one");
    release_tx.send(()).unwrap();
    wait_for(hung).unwrap();
    assert_eq!(pool.idle(), 2);
    run(&pool, || ()).unwrap();
    assert_eq!(pool.spawned(), 2);
}

/// A loop that panics when nobody waits for its result any more (the receiver is dropped: the RDP
/// bridge's `spawn` result is dropped at once, and a capture loop whose future was cancelled has no
/// receiver either): the thread stays and takes the next loop.
#[test]
fn a_panic_whose_receiver_is_gone_keeps_the_thread() {
    let pool = CaptureThreads::new();
    for _ in 0..20 {
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let rx = pool
            .spawn(move || {
                let _ = go_rx.recv();
                panic!("a loop that panics after its receiver is gone (expected in this test)");
            })
            .unwrap();
        drop(rx);
        go_tx.send(()).unwrap();
        // nobody holds the result, so the only way to know the thread is idle again is the pool's
        // own count (bounded, a lost thread is a failure)
        for _ in 0..30_000 {
            if pool.idle() == pool.spawned() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(pool.idle(), pool.spawned(), "the thread never came back");
        let id = run(&pool, || std::thread::current().id()).unwrap();
        let again = run(&pool, || std::thread::current().id()).unwrap();
        assert_eq!(id, again);
    }
    assert_eq!(pool.spawned(), 1);
}

struct PanicsOnDrop;
impl Drop for PanicsOnDrop {
    fn drop(&mut self) {
        eprintln!(
            "QAEV4 PanicsOnDrop::drop on {:?}, panicking {}",
            std::thread::current().name(),
            std::thread::panicking()
        );
        if !std::thread::panicking() {
            panic!("the payload panics when it is dropped (expected in this test)");
        }
    }
}

/// FINDING (INFO): the worker drops the result of a loop whose receiver is gone INSIDE `publish`,
/// under the pool lock and outside the `catch_unwind`. A panic payload whose `Drop` panics (not a
/// string, a type of the loop's own) then unwinds the WORKER thread: the thread is gone, but it was
/// already counted idle, so the next `spawn` reserves a job for a thread that does not exist and the
/// loop never starts. Nothing in the agent panics with such a payload; the repro is ignored.
#[test]
#[ignore = "RED repro of QA E-VIEW-4 F-QA-15 (INFO): a payload whose Drop panics, dropped by the worker under the lock, kills the thread that is counted idle; the next loop is lost"]
fn a_payload_whose_drop_panics_does_not_lose_the_thread() {
    let pool = CaptureThreads::new();
    let rx = pool
        .spawn(|| {
            std::panic::panic_any(PanicsOnDrop);
        })
        .unwrap();
    drop(rx); // nobody to hand the payload to: the worker drops it
    for _ in 0..50 {
        // give the worker the time to run its publish
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let next = pool.spawn(|| 7u32).unwrap();
    // bounded wait: a lost loop is a failure, not a hang
    let mut next = next;
    let mut got = None;
    for _ in 0..3_000 {
        match next.try_recv() {
            Ok(v) => {
                got = Some(v);
                break;
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                std::thread::sleep(std::time::Duration::from_millis(1))
            }
            Err(_) => break,
        }
    }
    assert!(
        matches!(got, Some(Ok(7))),
        "the loop after the payload was lost: {got:?}, spawned {}, idle {}",
        pool.spawned(),
        pool.idle()
    );
}

/// A loop may start another loop on the same pool and wait for it (the bridge's end handler starts
/// the capture loop that comes back while the bridge thread is still unwinding): the nested loop
/// gets a thread of its own, nothing waits for the thread that is waiting.
#[test]
fn a_loop_that_starts_and_awaits_another_loop_on_its_own_pool_does_not_deadlock() {
    static POOL: CaptureThreads = CaptureThreads::new();
    let outer = POOL
        .spawn(|| {
            let inner = POOL.spawn(|| 41u32 + 1).unwrap();
            wait_for(inner).unwrap()
        })
        .unwrap();
    assert_eq!(wait_for(outer).unwrap(), 42);
    assert_eq!(POOL.spawned(), 2);
    assert_eq!(POOL.idle(), 2);
}

/// Back-to-back loops, as fast as the machine runs them, with the CPU busy with noise threads: the
/// thread that returned the result is idle by the time the caller sees it, so no loop ever starts a
/// second thread. Kills a worker that publishes the result BEFORE it takes the lock and counts
/// itself idle (the order the dev's survivor P8 only changed INSIDE the lock, which no test can
/// see: inside one critical section the order is not observable).
#[test]
fn back_to_back_loops_under_noise_never_start_a_second_thread() {
    let stop = Arc::new(AtomicBool::new(false));
    let noise: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(x);
                }
            })
        })
        .collect();
    let pool = CaptureThreads::new();
    for i in 0..20_000 {
        run(&pool, || ()).unwrap();
        assert_eq!(pool.spawned(), 1, "loop {i} started a second thread");
    }
    stop.store(true, Ordering::Relaxed);
    for n in noise {
        n.join().unwrap();
    }
}

/// Many threads submit loops at once (the sessions of several viewers starting together): every
/// loop runs exactly once, the pool never starts more threads than the loops that overlapped, and
/// a lost wake-up would be a loop that never ends.
#[test]
fn loops_submitted_from_many_threads_each_run_once() {
    let pool = Arc::new(CaptureThreads::new());
    let ran = Arc::new(AtomicUsize::new(0));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (pool, ran) = (pool.clone(), ran.clone());
            std::thread::spawn(move || {
                for _ in 0..500 {
                    let ran = ran.clone();
                    run(&pool, move || {
                        ran.fetch_add(1, Ordering::SeqCst);
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(ran.load(Ordering::SeqCst), 4_000);
    assert!(
        pool.spawned() <= 8,
        "{} threads for 8 submitters",
        pool.spawned()
    );
    assert_eq!(pool.idle(), pool.spawned());
}

/// The end of the process with a pool thread blocked for ever: the process still exits (a kept
/// thread is a detached one: the exit does not wait for it). The test runs itself again as a child
/// process (the test executable, this one test, `QAEV4_EXIT_CHILD` set); the child starts a loop
/// that never returns on a static pool and returns from the test, so the harness exits with it
/// still running.
#[test]
fn the_process_exits_while_a_pool_thread_is_blocked_for_ever() {
    static POOL: CaptureThreads = CaptureThreads::new();
    if std::env::var("QAEV4_EXIT_CHILD").is_ok() {
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let _hung = POOL
            .spawn(move || {
                started_tx.send(()).unwrap();
                // blocked for ever: nothing releases it
                loop {
                    std::thread::park();
                }
            })
            .unwrap();
        started_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the hung loop never started");
        return; // the harness exits the process with the pool thread still blocked
    }
    let exe = std::env::current_exe().unwrap();
    let mut child = std::process::Command::new(exe)
        .args([
            "--exact",
            "vnc::capture_pool_qa_tests::the_process_exits_while_a_pool_thread_is_blocked_for_ever",
            "--test-threads=1",
        ])
        .env("QAEV4_EXIT_CHILD", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // bounded wait: a process that does not exit is a failure (and is killed), not a hang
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
        panic!("the process did not exit with a pool thread blocked");
    };
    assert!(status.success(), "the child exited with {status:?}");
}
