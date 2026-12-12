//! Handing a thread's allocator heap back when the thread ends (VEZHA-26 E-VIEW-5, E4-1; the
//! measurement is E-VIEW-4's, QA F-QA-13).
//!
//! In the Windows build the agent's global allocator is mimalloc, and in the windows-gnu
//! `+crt-static` build nothing tells mimalloc that a thread has ended: the thread's own heap, and
//! everything the JPEG encode of a capture loop (or of an RDP bridge) grew it to, stays committed
//! for good. Measured natively: a capture loop on a fresh thread leaves about 10.5 MiB of private
//! commit behind (300 loops: 276 MiB to 3.1 GiB); calling `mi_thread_done()` at the end of the
//! thread leaves 0 to 2 KiB per loop. This module is the one place that call is made from:
//!
//! * every tokio runtime of the agent is built by [`multi_thread_builder`] (the agent's own) or
//!   [`runtime_builder`] (a small current-thread runtime of a thread or a collector), which register
//!   the hook as `on_thread_stop` of the runtime: it runs at the end of every worker thread and every
//!   blocking thread (a capture loop runs on a blocking thread; so do `dirwatch`, `forensics`, the
//!   scheduler and the MCP server, which would leak the same way when they grow a buffer on a thread
//!   that ends);
//! * every thread the agent starts itself is started by [`spawn`], [`spawn_named`],
//!   [`spawn_named_guarded`] or [`spawn_scoped`], which hold a [`ThreadHeap`] guard declared first in
//!   the closure of the thread, so it is dropped last (VEZHA-26 E-VIEW-6, E5-1: before that only the
//!   RDP bridge's thread did it, and every other thread of the agent left its heap behind: the DNS
//!   lookup of a declarative collector, an integrity scan, a pty reader, the Stream Web threads).
//!
//! The rule is held by clippy (VEZHA-26 E-VIEW-7): `disallowed-methods` in `agent/clippy.toml` lists
//! `std::thread::spawn`, `Builder::spawn`, `spawn_scoped`, `spawn_unchecked`, `Scope::spawn`, the tokio
//! `Builder::new_current_thread` / `new_multi_thread` and `Runtime::new`, and `Cargo.toml` denies the lint,
//! so new code that starts a thread or a runtime any other way fails `cargo clippy` (the path of the call
//! is resolved: a renamed import or a line break does not hide it). It lists `Builder::on_thread_stop` too:
//! the hook is a field of the builder and that method REPLACES it, so a runtime built from one of the
//! builders below with an `on_thread_stop` of its own would never hand a heap back (extend
//! [`release_thread_heap`] instead); and the raw OS thread starters (`libc::pthread_create`, `CreateThread`,
//! `_beginthread`, `_beginthreadex`; VEZHA-26 E-VIEW-8). The five functions below carry the
//! only `#[allow(clippy::disallowed_methods)]` of the agent (test code has one more, in `main.rs`; both
//! are pinned by a test; the `--force-warn` run of `scripts/ci/check-agent-thread-lint.sh` is what sees
//! through every other allow, a lint-group one included). A text scan of the whole source
//! (`no_thread_or_runtime_of_the_agent_is_started_outside_thread_heap`, in `thread_heap_tests.rs`) is the
//! backstop for code of another `cfg` than the one clippy was run for.
//!
//! Elsewhere (Linux, macOS, the tests) the allocator is the system one and the call is a no-op. The
//! hook is a parameter of the `_with` constructors so that a test can see when it runs.

#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use std::io;
use std::thread::{Builder as ThreadBuilder, JoinHandle, Scope, ScopedJoinHandle};
use tokio::runtime::Builder;

#[cfg(windows)]
extern "C" {
    /// mimalloc's hook for a thread it did not see end: hands the thread's heap back to the
    /// process. Safe to call more than once on a thread.
    fn mi_thread_done();
}

/// The production hook: give the heap of the CURRENT thread back (Windows, where mimalloc is the
/// global allocator; nothing elsewhere).
pub(crate) fn release_thread_heap() {
    #[cfg(test)]
    seen_in_tests::record();
    #[cfg(windows)]
    // SAFETY: `mi_thread_done` has no preconditions; mimalloc is linked into every Windows build
    // (it is the global allocator, `main.rs`).
    unsafe {
        mi_thread_done();
    }
}

/// A guard that gives the heap of the thread it is dropped on back. Declare it FIRST in the body of
/// a thread so that it drops last, after the runtime and everything else the thread allocated.
pub(crate) struct ThreadHeap {
    done: fn(),
}

impl ThreadHeap {
    /// A guard that calls `done` when it is dropped (a test passes a recorder).
    pub(crate) fn with(done: fn()) -> Self {
        Self { done }
    }
}

impl Drop for ThreadHeap {
    fn drop(&mut self) {
        (self.done)();
    }
}

/// The multi-thread runtime of the agent (what `#[tokio::main]` builds, with every driver on):
/// `release_thread_heap` runs as every thread of it stops.
pub(crate) fn multi_thread_builder() -> Builder {
    multi_thread_builder_with(release_thread_heap)
}

/// [`multi_thread_builder`] with a hook of the caller's.
#[allow(clippy::disallowed_methods)]
pub(crate) fn multi_thread_builder_with(done: fn()) -> Builder {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all().on_thread_stop(done);
    builder
}

/// The current-thread runtime of a thread the agent starts itself (the RDP bridge's), with a hook:
/// the blocking threads it spawns call it as they stop (production passes `release_thread_heap`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn current_thread_builder_with(done: fn()) -> Builder {
    let mut builder = Builder::new_current_thread();
    builder.enable_all().on_thread_stop(done);
    builder
}

/// The current-thread runtime of a thread or a collector of the agent, with every driver on and the
/// hook registered (production: `release_thread_heap`). The thread that runs `block_on` on it is a
/// plain thread: start it with [`spawn`] (or build the runtime on a thread that a hooked runtime
/// owns, which gives its heap back by itself).
pub(crate) fn runtime_builder() -> Builder {
    current_thread_builder_with(release_thread_heap)
}

/// `std::thread::spawn` for the agent: the thread gives its heap back when it ends.
pub(crate) fn spawn<F, T>(f: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    spawn_guarded(release_thread_heap, f)
}

/// [`spawn`] with the hook of the caller's (a test passes a recorder). The guard is the first local
/// of the thread: it drops last, after everything `f` allocated and dropped, also in an unwind.
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_guarded<F, T>(done: fn(), f: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::spawn(guarded(done, f))
}

/// `std::thread::Builder::new().name(name).spawn(f)` for the agent.
pub(crate) fn spawn_named<F, T>(name: &str, f: F) -> io::Result<JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    spawn_named_guarded(name, release_thread_heap, f)
}

/// [`spawn_named`] with the hook of the caller's (the bridge thread passes its own, a test a
/// recorder): the one place a `std::thread::Builder` of the agent is spawned.
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_named_guarded<F, T>(name: &str, done: fn(), f: F) -> io::Result<JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    ThreadBuilder::new()
        .name(name.to_string())
        .spawn(guarded(done, f))
}

/// `scope.spawn` for the agent (`std::thread::scope`): the scoped thread gives its heap back.
pub(crate) fn spawn_scoped<'scope, 'env, F, T>(
    scope: &'scope Scope<'scope, 'env>,
    f: F,
) -> ScopedJoinHandle<'scope, T>
where
    F: FnOnce() -> T + Send + 'scope,
    T: Send + 'scope,
{
    spawn_scoped_guarded(scope, release_thread_heap, f)
}

/// [`spawn_scoped`] with the hook of the caller's.
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_scoped_guarded<'scope, 'env, F, T>(
    scope: &'scope Scope<'scope, 'env>,
    done: fn(),
    f: F,
) -> ScopedJoinHandle<'scope, T>
where
    F: FnOnce() -> T + Send + 'scope,
    T: Send + 'scope,
{
    scope.spawn(guarded(done, f))
}

/// `f` run under a [`ThreadHeap`] guard that is declared before `f` is called.
fn guarded<F, T>(done: fn(), f: F) -> impl FnOnce() -> T
where
    F: FnOnce() -> T,
{
    move || {
        let _heap = ThreadHeap::with(done);
        f()
    }
}

/// What a test can see of the PRODUCTION hook (`release_thread_heap`), which is a no-op off Windows:
/// once a test has asked ([`start`]), every call is logged with the thread it ran on. A thread id is
/// never reused in a process, so a test looks up its own thread and nothing else's.
#[cfg(test)]
pub(crate) mod seen_in_tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::thread::ThreadId;

    static ON: AtomicBool = AtomicBool::new(false);
    static CALLS: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

    /// Start logging (idempotent; the log is only filled from here on, so call it first).
    pub(crate) fn start() {
        ON.store(true, Ordering::SeqCst);
    }

    pub(super) fn record() {
        if ON.load(Ordering::SeqCst) {
            CALLS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(std::thread::current().id());
        }
    }

    /// How many times the production hook ran on `thread`.
    pub(crate) fn calls_on(thread: ThreadId) -> usize {
        CALLS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|t| **t == thread)
            .count()
    }
}

#[cfg(test)]
#[path = "thread_heap_tests.rs"]
mod tests;

// E-VIEW-6 (E5-1), native Windows only: the real `vezha-lookup` thread, and the helpers against the
// thread shapes that leaked (the first file uses production code only, so that it also builds on the
// tree before the slice: the "before" column of the table).
#[cfg(all(test, windows))]
#[path = "thread_heap_win_real_tests.rs"]
mod win_real_tests;
#[cfg(all(test, windows))]
#[path = "thread_heap_win_tests.rs"]
mod win_tests;
// E-VIEW-6 QA, native Windows only: what the guard does not cover (third-party threads) and edge shapes.
#[cfg(all(test, windows))]
#[path = "thread_heap_win_qa_tests.rs"]
mod win_qa_tests;
