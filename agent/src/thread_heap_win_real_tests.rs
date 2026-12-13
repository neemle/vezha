//! VEZHA-26 E-VIEW-6 (E5-1), NATIVE WINDOWS ONLY: the threads the agent really starts, measured as
//! they are, through production code only (no helper of `thread_heap` is named here, so this file
//! compiles on the tree before E-VIEW-6 too: that is how the "before" column of the table in
//! TESTING.md was measured).
//!
//! Run by hand, not elevated, ONE test thread (the commit is per process), by the exact module path:
//! `vezha-agent-tests.exe thread_heap::win_real_tests:: --ignored --nocapture --test-threads=1`
//! (`EV6_LOOPS`, default 60). Nothing outside this process is touched; no network is used (the
//! resolver of the lookup test is a closure that allocates).
//!
//! * `ev6_real_lookup_thread_*`: the `vezha-lookup` thread that EVERY DNS lookup of the declarative
//!   collectors starts (`adapters::declarative::net::Lookups::resolve`), with a resolver that grows
//!   `kib` of heap the way `getaddrinfo` and the answer do. Before E-VIEW-6 each lookup left its
//!   thread's heap behind (648 KiB to 13.5 MiB measured for a plain thread of that work).

use crate::adapters::declarative::net::Lookups;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetProcessHandleCount(process: isize, count: *mut u32) -> i32;
    fn K32GetProcessMemoryInfo(process: isize, c: *mut ProcessMemoryCounters, cb: u32) -> i32;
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

pub(super) fn handles() -> u32 {
    let mut n = 0u32;
    // SAFETY: the pseudo handle of this process and an out-parameter that lives across the call
    assert_ne!(
        unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) },
        0
    );
    n
}

/// Private commit in KiB.
pub(super) fn commit_kib() -> usize {
    // SAFETY: the pseudo handle of this process, an out-structure that lives across the call
    unsafe {
        let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
        pmc.pagefile >> 10
    }
}

pub(super) fn loops() -> usize {
    std::env::var("EV6_LOOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
}

/// Grow a vector by appending (so that the allocator's size classes and the reallocations of a real
/// buffer are exercised), touch it, drop it.
pub(super) fn grow(kib: usize) {
    let mut v: Vec<u8> = Vec::new();
    while v.len() < kib * 1024 {
        v.extend_from_slice(&[1u8; 4096]);
    }
    std::hint::black_box(&v);
}

/// KiB of commit per call of `one` over `n` calls (a warm-up of 5 calls first, then the commit at
/// call 10 and at call n). Printed with the `EV6` prefix, one line per curve.
pub(super) fn slope(label: &str, n: usize, one: impl Fn()) -> i64 {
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
        "EV6 {label}: n={n} commit at 10 = {} MiB, at end = {} MiB, {per} KiB per call, handles {}",
        at10 >> 10,
        end >> 10,
        handles()
    );
    per
}

/// The least that a thread whose heap is NOT given back leaves behind for 16 KiB of work (QA of
/// E-VIEW-5: 648 KiB); a thread that gives it back is under a tenth of that.
pub(super) const FLAT_KIB_PER_THREAD: i64 = 64;

/// One real DNS lookup through the production `Lookups::resolve`: the resolver closure runs on the
/// `vezha-lookup` thread the production code starts, and grows `kib` of heap there.
fn one_lookup(lookups: &Lookups) {
    let found = lookups
        .resolve("lookup.vezha-test.invalid", 80, Duration::from_secs(30))
        .expect("the scripted resolver answers");
    assert_eq!(found.len(), 1);
}

fn scripted(kib: usize) -> Lookups {
    Lookups::scripted(move |_, port| {
        grow(kib);
        Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
    })
}

/// The `vezha-lookup` thread of a lookup that does `kib` of work: the commit per lookup.
#[test]
#[ignore = "native measurement of the real vezha-lookup thread, by hand"]
fn ev6_real_lookup_thread_per_lookup_cost() {
    let mut worst = 0i64;
    for kib in [16usize, 256, 3072] {
        let lookups = scripted(kib);
        let per = slope(
            &format!("real vezha-lookup thread, {kib} KiB of work"),
            loops(),
            || one_lookup(&lookups),
        );
        worst = worst.max(per);
    }
    println!("EV6 real vezha-lookup thread: worst {worst} KiB per lookup");
    assert!(
        worst <= FLAT_KIB_PER_THREAD,
        "each lookup leaves {worst} KiB behind: the lookup thread does not give its heap back"
    );
}
