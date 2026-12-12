//! VEZHA-26 E-VIEW-5 (E4-1): the threads of the agent give their allocator heap back when they end.
//!
//! Off Windows the production hook is a no-op, so every test here passes a hook of its own that
//! records the thread it ran on. What is pinned: the runtime builders call the hook as their
//! blocking threads stop (the runtime joins them when it is dropped, so no clock is involved), the
//! guard calls it once, on the thread that drops it, also in an unwind; and the production code
//! really goes through them (text pins: main, the service's runtime, the capture loop, the bridge).
//! The leak itself, and its fix, are measured natively by `vnc::heap_hook_win_qa_tests`.

use super::*;
use std::sync::Mutex;
use std::thread::ThreadId;

fn id() -> ThreadId {
    std::thread::current().id()
}

/// A multi-thread runtime of the agent: the blocking thread that ran a task has called the hook by
/// the time the runtime is gone (a runtime joins its blocking threads when it is dropped).
#[test]
fn the_multi_thread_runtime_calls_the_hook_as_a_blocking_thread_stops() {
    static STOPPED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        STOPPED.lock().unwrap().push(id());
    }
    let mut builder = multi_thread_builder_with(record);
    builder.worker_threads(2);
    // no thread idles out during the test: the hook must not have run before the drop
    builder.thread_keep_alive(std::time::Duration::from_secs(3600));
    let rt = builder.build().unwrap();
    let blocking = rt.block_on(async { tokio::task::spawn_blocking(id).await.unwrap() });
    assert!(
        !STOPPED.lock().unwrap().contains(&blocking),
        "the hook ran before the thread stopped"
    );
    drop(rt);
    let stopped = STOPPED.lock().unwrap().clone();
    assert!(
        stopped.contains(&blocking),
        "the blocking thread {blocking:?} stopped without the hook: {stopped:?}"
    );
    // the two workers stop through it as well
    assert!(stopped.len() >= 3, "{stopped:?}");
}

/// The runtime of a bridge thread (current thread): its blocking threads stop through the hook.
#[test]
fn the_current_thread_runtime_calls_the_hook_as_a_blocking_thread_stops() {
    static STOPPED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        STOPPED.lock().unwrap().push(id());
    }
    let rt = current_thread_builder_with(record).build().unwrap();
    let blocking = rt.block_on(async { tokio::task::spawn_blocking(id).await.unwrap() });
    drop(rt);
    assert!(
        STOPPED.lock().unwrap().contains(&blocking),
        "the blocking thread of a current-thread runtime stopped without the hook"
    );
}

/// The builders really enable the drivers of the runtime they replace (`#[tokio::main]` and the
/// service's builder had `enable_all`): time and I/O work on a runtime built by them.
#[test]
fn the_builders_keep_the_drivers_of_the_runtimes_they_replace() {
    fn nothing() {}
    for rt in [
        multi_thread_builder_with(nothing).build().unwrap(),
        current_thread_builder_with(nothing).build().unwrap(),
    ] {
        rt.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            assert!(listener.local_addr().is_ok());
        });
    }
}

/// The guard of a thread of the agent's own: the hook runs once, on the thread that drops it, and
/// not before.
#[test]
fn the_guard_calls_the_hook_once_on_the_thread_that_drops_it() {
    static CALLED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        CALLED.lock().unwrap().push(id());
    }
    let thread = std::thread::spawn(|| {
        let guard = ThreadHeap::with(record);
        assert!(CALLED.lock().unwrap().is_empty(), "called before the drop");
        drop(guard);
        id()
    });
    let thread_id = thread.join().unwrap();
    assert_eq!(*CALLED.lock().unwrap(), vec![thread_id]);
}

/// A thread that panics gives its heap back too (the guard runs in the unwind).
#[test]
fn the_guard_calls_the_hook_in_an_unwind() {
    static CALLED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        CALLED.lock().unwrap().push(id());
    }
    let joined = std::thread::spawn(|| {
        let _guard = ThreadHeap::with(record);
        panic!("a thread that panics (expected in this test)");
    })
    .join();
    assert!(joined.is_err());
    assert_eq!(CALLED.lock().unwrap().len(), 1);
}

// ----- the production code goes through the hook (text pins) --------------------------------------

/// `main` builds the agent's runtime with the hook (it was `#[tokio::main]`, which builds a plain one).
#[test]
fn main_builds_its_runtime_through_the_hooked_builder() {
    let main = include_str!("main.rs");
    assert!(
        main.contains("thread_heap::multi_thread_builder()"),
        "main.rs does not build its runtime with `thread_heap::multi_thread_builder()`"
    );
    assert!(
        !main.lines().any(|line| line.trim() == "#[tokio::main]"),
        "main.rs builds an unhooked runtime again (`#[tokio::main]`)"
    );
}

/// The runtime of the Windows service (the one the capture loops run on in service mode).
#[test]
fn the_service_runtime_is_built_through_the_hooked_builder() {
    let service = include_str!("service/windows.rs");
    assert!(
        service.contains("crate::thread_heap::multi_thread_builder()"),
        "service/windows.rs does not use `thread_heap::multi_thread_builder()`"
    );
    assert!(
        !service.contains("Builder::new_multi_thread()"),
        "service/windows.rs builds an unhooked runtime"
    );
}

/// The capture loop runs on a blocking thread of the agent's runtime (the hooked one): no thread of
/// its own, no pool of its own (E-VIEW-4's `CaptureThreads` is gone).
#[test]
fn the_capture_loop_runs_on_a_blocking_thread_of_the_agents_runtime() {
    let capture = include_str!("vnc/capture.rs");
    let start = capture
        .find("pub async fn capture_loop(")
        .expect("capture_loop");
    let end = capture[start..]
        .find("pub fn run_capture(")
        .expect("run_capture");
    let body = &capture[start..start + end];
    assert!(body.contains("tokio::task::spawn_blocking("), "{body}");
    assert!(!body.contains("std::thread"), "{body}");
    assert!(
        !capture.contains("CaptureThreads"),
        "a capture thread pool is back"
    );
}

/// The bridge's thread goes through `spawn_bridge_thread` with the manager's hook, and the manager
/// starts with the production one.
#[test]
fn the_bridge_thread_is_started_with_the_managers_hook() {
    let vnc = include_str!("vnc/mod.rs");
    assert!(
        vnc.contains("spawn_bridge_thread(end, self.heap_done,"),
        "start_rdp does not start the bridge thread through `spawn_bridge_thread` with the hook"
    );
    assert!(
        vnc.contains("heap_done: thread_heap::release_thread_heap,"),
        "the manager does not start with the production hook"
    );
}
