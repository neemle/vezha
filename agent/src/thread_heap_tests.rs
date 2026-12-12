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

// ----- E-VIEW-6 (E5-1): every thread and runtime of the agent goes through this module -------------

/// A value that logs its drop, to see the order of "what the thread owned is gone" and "the heap
/// went back".
struct Noisy(&'static Mutex<Vec<&'static str>>);

impl Drop for Noisy {
    fn drop(&mut self) {
        self.0.lock().unwrap().push("captured value dropped");
    }
}

/// `spawn`: the PRODUCTION hook runs once, on the new thread, and not before the thread ends.
#[test]
fn spawn_gives_the_heap_back_once_on_its_own_thread() {
    seen_in_tests::start();
    let thread = spawn(|| {
        let me = id();
        assert_eq!(
            seen_in_tests::calls_on(me),
            0,
            "called before the thread ended"
        );
        me
    });
    let me = thread.join().unwrap();
    assert_eq!(seen_in_tests::calls_on(me), 1);
    assert_ne!(me, id());
}

/// `spawn_named`: the name is the one asked for, and the production hook runs once on the thread.
#[test]
fn spawn_named_names_the_thread_and_gives_the_heap_back() {
    seen_in_tests::start();
    let (me, name) = spawn_named("vezha-test-thread", || {
        (id(), std::thread::current().name().map(str::to_string))
    })
    .unwrap()
    .join()
    .unwrap();
    assert_eq!(name.as_deref(), Some("vezha-test-thread"));
    assert_eq!(seen_in_tests::calls_on(me), 1);
}

/// `spawn_scoped` (`std::thread::scope`): each scoped thread gives its heap back before the scope
/// returns.
#[test]
fn spawn_scoped_gives_the_heap_back_before_the_scope_ends() {
    seen_in_tests::start();
    let mut ids = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..3).map(|_| spawn_scoped(scope, id)).collect();
        for h in handles {
            ids.push(h.join().unwrap());
        }
    });
    assert_eq!(ids.len(), 3);
    for me in ids {
        assert_eq!(seen_in_tests::calls_on(me), 1, "{me:?}");
    }
}

/// The hook comes after everything the closure owned: a captured value is dropped by the call of the
/// closure, and only then does the heap go back (the first local of the thread drops last).
#[test]
fn the_heap_goes_back_after_what_the_closure_owned_is_dropped() {
    static ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    fn record() {
        ORDER.lock().unwrap().push("heap back");
    }
    let noisy = Noisy(&ORDER);
    spawn_guarded(record, move || {
        let _noisy = noisy;
        ORDER.lock().unwrap().push("closure body");
    })
    .join()
    .unwrap();
    assert_eq!(
        *ORDER.lock().unwrap(),
        vec!["closure body", "captured value dropped", "heap back"]
    );
}

/// An unwinding thread of the agent gives its heap back too, through each helper.
#[test]
fn a_helper_thread_that_panics_gives_the_heap_back() {
    static CALLED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        CALLED.lock().unwrap().push(id());
    }
    let r = spawn_guarded(record, || {
        panic!("a thread that panics (expected in this test)")
    })
    .join();
    assert!(r.is_err());
    let r = spawn_named_guarded("vezha-test-panic", record, || {
        panic!("a named thread that panics (expected in this test)")
    })
    .unwrap()
    .join();
    assert!(r.is_err());
    let scoped = std::thread::scope(|scope| {
        spawn_scoped_guarded(scope, record, || {
            panic!("a scoped thread that panics (expected in this test)")
        })
        .join()
    });
    assert!(scoped.is_err());
    assert_eq!(CALLED.lock().unwrap().len(), 3);
}

/// `runtime_builder`: a current-thread runtime of the agent whose blocking thread gives its heap back
/// through the PRODUCTION hook when the runtime is dropped, with the drivers of `#[tokio::main]` on.
#[test]
fn runtime_builder_hooks_the_blocking_threads_of_a_current_thread_runtime() {
    seen_in_tests::start();
    let rt = runtime_builder().build().unwrap();
    let blocking = rt.block_on(async {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        tokio::task::spawn_blocking(id).await.unwrap()
    });
    drop(rt);
    assert_eq!(
        seen_in_tests::calls_on(blocking),
        1,
        "the blocking thread of `runtime_builder()` stopped without the production hook"
    );
}

/// `multi_thread_builder`: the same through the production hook.
#[test]
fn multi_thread_builder_hooks_the_blocking_threads_with_the_production_hook() {
    seen_in_tests::start();
    let mut builder = multi_thread_builder();
    builder.worker_threads(2);
    let rt = builder.build().unwrap();
    let blocking = rt.block_on(async { tokio::task::spawn_blocking(id).await.unwrap() });
    drop(rt);
    assert_eq!(seen_in_tests::calls_on(blocking), 1);
}

// ----- the source of the agent: nothing starts a thread or a runtime on its own --------------------

/// The constructs that start a thread or a runtime without the hook. A line that holds one, outside
/// `thread_heap.rs`, tests and test kits, is a thread whose heap windows-gnu never gets back.
const UNHOOKED: &[&str] = &[
    "thread::spawn",
    "thread::Builder",
    "scope.spawn(",
    "s.spawn(",
    ".spawn_scoped(",
    "Builder::new_current_thread",
    "Builder::new_multi_thread",
    "Runtime::new(",
    "tokio::main",
];

/// The lines of `text` that are production code: no comment lines, and no `#[cfg(test)] mod ... {}`
/// block (found by its indentation: the block ends at the first line that is the closing brace at
/// the indentation of the `mod`). Returns the 1-based line number with the line.
fn production_lines(text: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.trim_start().starts_with("#[cfg(test)]") {
            // the item it applies to: the next line that is not another attribute
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim_start().starts_with("#[") {
                j += 1;
            }
            let item = lines.get(j).copied().unwrap_or("");
            let t = item.trim_start();
            let is_mod = t.starts_with("mod ")
                || t.starts_with("pub mod ")
                || t.starts_with("pub(crate) mod ")
                || t.starts_with("pub(super) mod ");
            if is_mod && t.trim_end().ends_with('{') {
                let indent = item.len() - t.len();
                let mut k = j + 1;
                while k < lines.len() {
                    let l = lines[k];
                    if l.trim_end() == "}" && l.len() - l.trim_start().len() == indent {
                        break;
                    }
                    k += 1;
                }
                i = k + 1;
                continue;
            }
        }
        if !line.trim_start().starts_with("//") {
            out.push((i + 1, line));
        }
        i += 1;
    }
    out
}

/// The sites in `text` that start a thread or a runtime without going through `thread_heap`.
fn unhooked_sites(text: &str) -> Vec<(usize, String)> {
    production_lines(text)
        .into_iter()
        .filter(|(_, l)| UNHOOKED.iter().any(|p| l.contains(p)))
        .map(|(n, l)| (n, l.trim().to_string()))
        .collect()
}

/// Test code and test kits (files and directories), and the module this is about.
fn is_test_or_kit(rel: &str) -> bool {
    rel == "thread_heap.rs"
        || rel.split('/').any(|part| {
            part.ends_with("_tests.rs")
                || part.ends_with("_tests")
                || part == "tests.rs"
                || part.starts_with("testkit")
                || part == "doubles.rs"
        })
}

/// E-VIEW-6, E5-1: the whole agent. No thread and no runtime is started anywhere but in
/// `thread_heap`, so a new one that forgets the hook fails here. (E-VIEW-5's QA version of this test
/// listed three files with four known unhooked builders; the list is empty now.)
#[test]
fn no_thread_or_runtime_of_the_agent_is_started_outside_thread_heap() {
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
    // `VEZHA_AGENT_SRC`: where the source is at RUN time, for a test executable that was cross-built
    // (the compile-time path is the builder's, and does not exist on the machine that runs it)
    let src = std::env::var_os("VEZHA_AGENT_SRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut scanned = 0;
    let mut found = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&src)
            .expect("under src")
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if is_test_or_kit(&rel) {
            continue;
        }
        scanned += 1;
        let text = std::fs::read_to_string(&file).expect("read");
        for (n, line) in unhooked_sites(&text) {
            found.push(format!("{rel}:{n}: {line}"));
        }
    }
    assert!(
        scanned > 100,
        "the scan saw only {scanned} files: the walk is broken"
    );
    assert!(
        found.is_empty(),
        "a thread or a runtime that does not give its allocator heap back on windows-gnu (start it \
         through `thread_heap::spawn`, `spawn_named`, `spawn_scoped` or `runtime_builder`):\n{}",
        found.join("\n")
    );
}

/// The scanner itself: it flags every construct it is meant to, and passes the hooked helpers, the
/// comments and the `#[cfg(test)]` modules (so the test above cannot go blind or cry wolf).
#[test]
fn the_scanner_flags_each_unhooked_construct_and_passes_the_hooked_ones() {
    for bad in [
        "std::thread::spawn(move || {});",
        "let h = thread::spawn(|| 1);",
        "std::thread::Builder::new().name(\"x\".into()).spawn(f);",
        "scope.spawn(move || {});",
        "s.spawn(|| ());",
        "b.spawn_scoped(scope, f);",
        "let rt = tokio::runtime::Builder::new_current_thread().build();",
        "let rt = Builder::new_multi_thread().enable_all().build();",
        "let rt = tokio::runtime::Runtime::new().unwrap();",
        "#[tokio::main]",
        "#[tokio::main(flavor = \"current_thread\")]",
    ] {
        assert_eq!(unhooked_sites(bad).len(), 1, "not flagged: {bad}");
    }
    for good in [
        "crate::thread_heap::spawn(move || {});",
        "thread_heap::spawn_named(\"x\", f)?;",
        "thread_heap::spawn_scoped(scope, f);",
        "let rt = crate::thread_heap::runtime_builder().build();",
        "let rt = thread_heap::multi_thread_builder().build();",
        "    // std::thread::spawn in a comment",
        "/// `std::thread::spawn` in a doc comment",
        "std::thread::sleep(d);",
        "std::thread::scope(|scope| {",
        "tokio::task::spawn_blocking(f);",
    ] {
        assert!(unhooked_sites(good).is_empty(), "flagged: {good}");
    }
    let with_test_mod = [
        "fn a() { thread_heap::spawn(f); }",
        "",
        "#[cfg(test)]",
        "mod tests {",
        "    fn t() {",
        "        std::thread::spawn(|| {});",
        "    }",
        "}",
        "",
        "fn b() { std::thread::spawn(|| {}); }",
    ]
    .join("\n");
    let sites = unhooked_sites(&with_test_mod);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(
        sites[0].0, 10,
        "the site after the test module is the one flagged"
    );
    // an attribute between `#[cfg(test)]` and `mod` does not change where the module ends
    let with_attr = [
        "#[cfg(test)]",
        "#[allow(dead_code)]",
        "mod tests {",
        "    fn t() { std::thread::spawn(|| {}); }",
        "}",
        "fn z() { std::thread::spawn(|| {}); }",
    ]
    .join("\n");
    assert_eq!(unhooked_sites(&with_attr).len(), 1);
    // `#[cfg(test)]` on a function hides nothing after it
    let on_fn = [
        "#[cfg(test)]",
        "fn only_in_tests() {}",
        "fn z() { std::thread::spawn(|| {}); }",
    ]
    .join("\n");
    assert_eq!(unhooked_sites(&on_fn).len(), 1);
}

// VEZHA-26 E-VIEW-6 QA: attacks on the scanner above (declared here so that it can call the private scanner).
#[path = "thread_heap_qa_tests.rs"]
mod qa;
