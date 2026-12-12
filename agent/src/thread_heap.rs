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
//! * every tokio runtime of the agent is built by [`multi_thread_builder`] or
//!   [`current_thread_builder_with`], which register it as `on_thread_stop` of the runtime: it runs at
//!   the end of every worker thread and every blocking thread (a capture loop runs on a blocking
//!   thread; so do `dirwatch`, `forensics`, the scheduler and the MCP server, which would leak the
//!   same way when they grow a buffer on a thread that ends);
//! * a thread the agent starts itself (the RDP bridge's) holds a [`ThreadHeap`] guard declared first
//!   in its closure, so it is dropped last.
//!
//! Elsewhere (Linux, macOS, the tests) the allocator is the system one and the call is a no-op. The
//! hook is a parameter of the `_with` constructors so that a test can see when it runs.

#![cfg_attr(not(any(windows, test)), allow(dead_code))]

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
pub(crate) fn multi_thread_builder_with(done: fn()) -> Builder {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all().on_thread_stop(done);
    builder
}

/// The current-thread runtime of a thread the agent starts itself (the RDP bridge's), with a hook:
/// the blocking threads it spawns call it as they stop (production passes `release_thread_heap`).
pub(crate) fn current_thread_builder_with(done: fn()) -> Builder {
    let mut builder = Builder::new_current_thread();
    builder.enable_all().on_thread_stop(done);
    builder
}

#[cfg(test)]
#[path = "thread_heap_tests.rs"]
mod tests;
