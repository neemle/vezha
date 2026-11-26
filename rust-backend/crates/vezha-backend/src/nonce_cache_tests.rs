//! Unit tests of the hello replay memory (VEZHA-159). The pure cache, with an injected clock: no
//! database, no sleeping. The ingress behaviour (replay on a second connection, the race, the
//! flood of invalid proofs) is `grpc_ingress_tests` (database tier).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use uuid::Uuid;

use super::nonce_cache::{
    Counters, IDENTITY_WINDOW_SECS, MAX_ENTRIES, MAX_PER_SERVER, NonceCache, Replayed,
    SAFETY_MARGIN_SECS,
};

const T0: i64 = 1_800_000_000;

/// A cache with the production bounds and a clock the test moves.
fn cache_at(start: i64) -> (NonceCache, Arc<AtomicI64>) {
    cache_with(MAX_ENTRIES, MAX_PER_SERVER, start)
}

fn cache_with(max_entries: usize, per_server: usize, start: i64) -> (NonceCache, Arc<AtomicI64>) {
    let now = Arc::new(AtomicI64::new(start));
    let clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    (NonceCache::with_clock(max_entries, per_server, clock), now)
}

fn server(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn nonce(n: usize) -> String {
    format!("{n:032x}")
}

#[test]
fn the_documented_bounds_are_the_agreed_numbers() {
    // a change of a bound is a decision (memory, and how long a captured hello stays refused),
    // not an accident: this test and the module documentation change together
    assert_eq!(IDENTITY_WINDOW_SECS, 120);
    assert_eq!(SAFETY_MARGIN_SECS, 30);
    assert_eq!(MAX_ENTRIES, 200_000);
    assert_eq!(MAX_PER_SERVER, 512);
}

#[test]
fn a_nonce_is_accepted_once_and_refused_the_second_time() {
    let (cache, _) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Err(Replayed));
    // still refused, and the refusals do not change what is held
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Err(Replayed));
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache.counters(),
        Counters {
            replays_refused: 2,
            evicted_live: 0
        }
    );
}

#[test]
fn a_different_nonce_of_the_same_server_is_accepted() {
    let (cache, _) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    assert_eq!(cache.remember(server(1), &nonce(2), T0), Ok(()));
    assert_eq!(cache.len(), 2);
}

#[test]
fn the_same_nonce_of_another_server_is_accepted() {
    let (cache, _) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    assert_eq!(cache.remember(server(2), &nonce(1), T0), Ok(()));
    // each server's own pair is refused the second time
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Err(Replayed));
    assert_eq!(cache.remember(server(2), &nonce(1), T0), Err(Replayed));
}

#[test]
fn the_nonce_is_compared_as_sent() {
    // the proof covers the nonce's text byte for byte, so a different text is a different nonce
    let (cache, _) = cache_at(T0);
    assert_eq!(cache.remember(server(1), "AbCd", T0), Ok(()));
    assert_eq!(cache.remember(server(1), "abcd", T0), Ok(()));
    assert_eq!(cache.remember(server(1), "AbCd", T0), Err(Replayed));
    assert_eq!(cache.remember(server(1), "", T0), Ok(()));
    assert_eq!(cache.remember(server(1), "", T0), Err(Replayed));
}

#[test]
fn a_nonce_stays_refused_until_the_window_that_could_accept_it_has_closed() {
    // timestamp = now: the server accepts that hello until T0 + 120; the memory holds until
    // T0 + 120 + 30
    let last_refused = IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS - 1;
    let (cache, now) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    for offset in [1, 60, IDENTITY_WINDOW_SECS, last_refused] {
        now.store(T0 + offset, Ordering::SeqCst);
        assert_eq!(
            cache.remember(server(1), &nonce(1), T0),
            Err(Replayed),
            "{offset} s after the first use"
        );
    }
    // the first second at which it is forgotten (the server's own window shut 30 s before)
    now.store(T0 + last_refused + 1, Ordering::SeqCst);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
}

#[test]
fn the_memory_is_measured_from_the_hello_timestamp_not_from_its_arrival() {
    // a proof dated 100 s in the FUTURE is accepted by the server until timestamp + 120, that is
    // 220 s from now: remembering it for `now + 150` would let it be played once more
    let future = T0 + 100;
    let (cache, now) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), future), Ok(()));
    now.store(future + IDENTITY_WINDOW_SECS, Ordering::SeqCst);
    assert_eq!(
        cache.remember(server(1), &nonce(1), future),
        Err(Replayed),
        "the last second the server accepts this timestamp"
    );
    now.store(
        future + IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS,
        Ordering::SeqCst,
    );
    assert_eq!(cache.remember(server(1), &nonce(1), future), Ok(()));

    // a proof dated 100 s in the PAST is accepted until now + 20 and forgotten 30 s later
    let (cache, now) = cache_at(T0);
    let past = T0 - 100;
    assert_eq!(cache.remember(server(1), &nonce(1), past), Ok(()));
    now.store(T0 + 49, Ordering::SeqCst);
    assert_eq!(cache.remember(server(1), &nonce(1), past), Err(Replayed));
    now.store(T0 + 50, Ordering::SeqCst);
    assert_eq!(cache.remember(server(1), &nonce(1), past), Ok(()));
}

#[test]
fn a_timestamp_outside_the_window_cannot_make_an_entry_that_outlives_it() {
    // the caller has checked the window; a caller that did not cannot park an entry for years
    let (cache, now) = cache_at(T0);
    assert_eq!(
        cache.remember(server(1), &nonce(1), T0 + 1_000_000_000),
        Ok(())
    );
    now.store(
        T0 + 2 * IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS,
        Ordering::SeqCst,
    );
    assert_eq!(
        cache.remember(server(1), &nonce(1), T0),
        Ok(()),
        "forgotten"
    );
    // and a timestamp of 0 is clamped to the other side
    let (cache, now) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), 0), Ok(()));
    now.store(T0 + SAFETY_MARGIN_SECS, Ordering::SeqCst);
    assert_eq!(
        cache.remember(server(1), &nonce(1), T0),
        Ok(()),
        "forgotten"
    );
}

#[test]
fn expired_entries_are_purged_when_the_next_one_is_added() {
    let (cache, now) = cache_at(T0);
    for n in 0..100 {
        assert_eq!(cache.remember(server(1), &nonce(n), T0), Ok(()));
    }
    assert_eq!(cache.len(), 100);
    now.store(
        T0 + IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS,
        Ordering::SeqCst,
    );
    assert_eq!(cache.remember(server(2), &nonce(0), T0 + 150), Ok(()));
    assert_eq!(cache.len(), 1, "the 100 expired entries are gone");
    assert_eq!(cache.counters().evicted_live, 0, "expired is not evicted");
}

#[test]
fn a_server_cannot_hold_more_than_its_cap_and_loses_its_oldest_nonce() {
    let (cache, _) = cache_with(1_000, 4, T0);
    for n in 0..4 {
        assert_eq!(cache.remember(server(1), &nonce(n), T0), Ok(()));
    }
    // another server's entry is not touched by the first server's cap
    assert_eq!(cache.remember(server(2), &nonce(0), T0), Ok(()));
    assert_eq!(cache.remember(server(1), &nonce(4), T0), Ok(()));
    assert_eq!(cache.len(), 5, "4 + 1: the cap of server 1 held");
    assert_eq!(cache.counters().evicted_live, 1);
    // the oldest of server 1 was dropped (its replay is accepted: the documented weakening) ...
    assert_eq!(cache.remember(server(1), &nonce(4), T0), Err(Replayed));
    assert_eq!(cache.remember(server(1), &nonce(3), T0), Err(Replayed));
    assert_eq!(cache.remember(server(2), &nonce(0), T0), Err(Replayed));
    assert_eq!(cache.remember(server(1), &nonce(0), T0), Ok(()));
}

#[test]
fn a_full_cache_drops_the_entry_that_expires_first() {
    let (cache, _) = cache_with(3, 3, T0);
    // different servers, so that only the global cap acts; timestamps decide who expires first
    assert_eq!(cache.remember(server(1), &nonce(1), T0 - 10), Ok(()));
    assert_eq!(cache.remember(server(2), &nonce(2), T0 + 10), Ok(()));
    assert_eq!(cache.remember(server(3), &nonce(3), T0), Ok(()));
    assert_eq!(cache.remember(server(4), &nonce(4), T0), Ok(()));
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.counters().evicted_live, 1);
    // the one dated T0 - 10 expired first and is the one that was dropped
    assert_eq!(cache.remember(server(2), &nonce(2), T0 + 10), Err(Replayed));
    assert_eq!(cache.remember(server(3), &nonce(3), T0), Err(Replayed));
    assert_eq!(cache.remember(server(4), &nonce(4), T0), Err(Replayed));
    assert_eq!(cache.remember(server(1), &nonce(1), T0 - 10), Ok(()));
}

#[test]
fn one_server_flooding_with_valid_nonces_is_held_at_its_cap() {
    // 100 000 distinct nonces that all passed their proof (a holder of the secret, or a bug of an
    // agent that reconnects in a loop): the memory stays at the per-server cap
    let (cache, _) = cache_at(T0);
    for n in 0..100_000 {
        assert_eq!(cache.remember(server(1), &nonce(n), T0), Ok(()));
    }
    assert_eq!(cache.len(), MAX_PER_SERVER);
    assert_eq!(
        cache.counters().evicted_live,
        (100_000 - MAX_PER_SERVER) as u64
    );
    // and the newest are the ones remembered
    assert_eq!(cache.remember(server(1), &nonce(99_999), T0), Err(Replayed));
}

#[test]
fn many_servers_together_are_held_at_the_global_cap() {
    // 600 servers x 500 nonces = 300 000 distinct verified pairs, each server below its own cap:
    // only the global bound can act
    let (cache, _) = cache_at(T0);
    for s in 0..600u128 {
        for n in 0..500 {
            assert_eq!(cache.remember(server(s), &nonce(n), T0), Ok(()));
        }
    }
    assert_eq!(cache.len(), MAX_ENTRIES);
    assert_eq!(cache.counters().evicted_live, 300_000 - MAX_ENTRIES as u64);
}

#[test]
fn of_many_identical_hellos_at_once_exactly_one_is_remembered_first() {
    let (cache, _) = cache_at(T0);
    let cache = Arc::new(cache);
    let barrier = Arc::new(std::sync::Barrier::new(32));
    let handles: Vec<_> = (0..32)
        .map(|_| {
            let cache = cache.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                cache.remember(server(1), &nonce(7), T0)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(results.iter().filter(|r| **r == Err(Replayed)).count(), 31);
    assert_eq!(cache.len(), 1);
}

// ---- VEZHA-159 QA: cost, memory, clock, nonce text, the shared layer -----------------------

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::nonce_cache::ReplayGuard;
use super::redis_stub::RedisStub;

/// `count` inserts of fresh nonces (numbered from `first`) spread over `servers` servers; returns
/// how long they took (reported only: no assertion reads it, a wall-clock bound is a statement
/// about the host, see the note on the next test).
fn timed_inserts(cache: &NonceCache, servers: u128, first: usize, count: usize) -> Duration {
    let started = Instant::now();
    for n in first..first + count {
        assert_eq!(
            cache.remember(server(n as u128 % servers), &nonce(n), T0),
            Ok(())
        );
    }
    started.elapsed()
}

/// The cost of an insert is asserted as the number of entries the cache TOUCHED (removed by a purge
/// or an eviction, or examined by the scan of a server at its cap: `NonceCache::work`), never as
/// seconds. A count does not move with the load of the host; the wall-clock bounds these tests had
/// (an absolute 5 s and 20 s, and a ratio plus a second) failed on a host at a load average of
/// 50 to 120 although the code was fine. What they proved is kept: the cost per insert is
/// constant for a cache whose every insert evicts, it does not follow the size of the cache
/// (a 200 times larger one here), and a server at its cap pays for ITS entries only.
#[test]
fn an_insert_into_a_full_cache_costs_what_an_insert_into_a_small_one_costs() {
    // The CPU DoS to rule out: a purge or an eviction that walks the cache would make every hello
    // cost O(entries). Both caches evict on every insert here (every entry is live), one at 1 000
    // entries and one at the production 200 000.
    let (small, _) = cache_with(1_000, MAX_PER_SERVER, T0);
    timed_inserts(&small, 100, 0, 1_000);
    let small_before = small.work();
    let small_time = timed_inserts(&small, 100, 1_000, 3_000);
    let small_work = small.work() - small_before;
    assert_eq!(small.len(), 1_000);

    let (full, _) = cache_at(T0);
    // 1 000 servers x 200: each below its own cap, so the global cap is the one that acts
    timed_inserts(&full, 1_000, 0, MAX_ENTRIES);
    assert_eq!(full.len(), MAX_ENTRIES);
    let full_before = full.work();
    let full_time = timed_inserts(&full, 1_000, MAX_ENTRIES, 3_000);
    let full_work = full.work() - full_before;
    assert_eq!(full.len(), MAX_ENTRIES);
    assert_eq!(full.counters().evicted_live, 3_000);
    eprintln!(
        "MEASURED (debug build, loaded host): 3 000 inserts with an eviction each: {full_time:?} \
         ({full_work} entries touched) at {MAX_ENTRIES} entries, {small_time:?} ({small_work} \
         touched) at 1 000"
    );
    // exactly one entry evicted per insert, in a cache of either size
    assert_eq!(
        small_work, 3_000,
        "one eviction per insert at 1 000 entries"
    );
    assert_eq!(full_work, 3_000, "one eviction per insert at the full cap");
}

#[test]
fn a_whole_generation_of_expired_entries_is_dropped_once_and_costs_nothing_after() {
    let (cache, now) = cache_at(T0);
    for n in 0..100_000 {
        assert_eq!(
            cache.remember(server(n as u128 % 400), &nonce(n), T0),
            Ok(())
        );
    }
    let late = T0 + IDENTITY_WINDOW_SECS + SAFETY_MARGIN_SECS;
    now.store(late, Ordering::SeqCst);
    let before = cache.work();
    assert_eq!(cache.remember(server(1), &nonce(0), late), Ok(()));
    assert_eq!(cache.len(), 1, "one purge dropped all 100 000");
    assert_eq!(
        cache.work() - before,
        100_000,
        "the purge removed each expired entry once"
    );
    assert_eq!(cache.counters().evicted_live, 0);
    // the nonce of the first generation is forgotten, as it should be; the next inserts are plain:
    // nothing is purged, evicted or scanned (a cost counted, not timed)
    let after_purge = cache.work();
    // (spread over servers, so that no server reaches its own cap: that scan is another test)
    for n in 1..10_000 {
        assert_eq!(
            cache.remember(server(1 + n as u128), &nonce(n), late),
            Ok(())
        );
    }
    assert_eq!(
        cache.work(),
        after_purge,
        "the inserts after the purge touched nothing"
    );
}

#[test]
fn one_server_at_its_cap_pays_a_bounded_scan_per_insert() {
    // the per-server eviction looks at that server's own entries only (at most MAX_PER_SERVER),
    // whatever the rest of the cache holds: the same 50 000 inserts of one server touch exactly
    // the same number of entries in a cache that holds 100 000 others and in an empty one
    let others = {
        let (cache, _) = cache_at(T0);
        timed_inserts(&cache, 1_000, 0, 100_000);
        cache
    };
    let alone = cache_at(T0).0;
    let flood = |cache: &NonceCache| {
        let before = cache.work();
        let started = Instant::now();
        for n in 1_000_000..1_050_000 {
            assert_eq!(cache.remember(server(7), &nonce(n), T0), Ok(()));
        }
        eprintln!(
            "MEASURED (debug build, loaded host): 50 000 inserts of one server at its cap: {:?}",
            started.elapsed()
        );
        cache.work() - before
    };
    let in_big = flood(&others);
    let in_empty = flood(&alone);
    // server 7 already held 100 entries in the big cache (1 000 servers): it reaches its cap there
    // sooner, so count the scans, not the first inserts: both are bounded by the same per-insert
    // scan of MAX_PER_SERVER entries plus the one eviction
    let per_insert_bound = (MAX_PER_SERVER as u64 + 1) * 50_000;
    assert!(
        in_big <= per_insert_bound,
        "{in_big} touched in the big cache"
    );
    assert!(
        in_empty <= per_insert_bound,
        "{in_empty} touched in the empty cache"
    );
    // a scan of the whole cache would be 100 000 entries per insert: 5 billion
    assert!(
        in_big.abs_diff(in_empty) <= 2 * (MAX_PER_SERVER as u64 + 1) * 100,
        "the work follows the cache, not the server: {in_big} against {in_empty}"
    );
    assert!(others.len() <= 100_000 + MAX_PER_SERVER);
}

#[test]
fn a_hundred_rounds_of_identical_hellos_each_have_exactly_one_winner() {
    let (cache, _) = cache_at(T0);
    let cache = Arc::new(cache);
    let threads = 16usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let cache = cache.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut won = Vec::new();
                for round in 0..100usize {
                    barrier.wait();
                    // the same pair for every thread of the round, another pair each round and
                    // another server every other round
                    if cache
                        .remember(server((round % 2) as u128), &nonce(round), T0)
                        .is_ok()
                    {
                        won.push(round);
                    }
                }
                won
            })
        })
        .collect();
    let mut wins = vec![0u32; 100];
    for handle in handles {
        for round in handle.join().unwrap() {
            wins[round] += 1;
        }
    }
    assert!(wins.iter().all(|w| *w == 1), "{wins:?}");
    assert_eq!(cache.len(), 100);
}

#[test]
fn many_threads_inserting_different_nonces_stay_inside_the_bounds_and_do_not_wait_long() {
    // 1 000 hellos a second is the load to survive: 8 threads x 25 000 distinct verified nonces
    // through the one Mutex is 200 000 inserts; the cap of each server evicts, the cache stays
    // inside its bounds, and no thread starves
    let (cache, _) = cache_at(T0);
    let cache = Arc::new(cache);
    let started = Instant::now();
    let handles: Vec<_> = (0..8u128)
        .map(|t| {
            let cache = cache.clone();
            std::thread::spawn(move || {
                for n in 0..25_000usize {
                    assert_eq!(cache.remember(server(t), &nonce(n), T0), Ok(()));
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(cache.len(), 8 * MAX_PER_SERVER);
    eprintln!(
        "MEASURED (debug build, loaded host): 200 000 inserts from 8 threads through the one Mutex: {:?} ({:?} each)",
        started.elapsed(),
        started.elapsed() / 200_000
    );
    // no time bound: a wall-clock limit on a shared host is a flake (it failed at 37 s on a host
    // at load 50), and the cost of one insert is what `an_insert_into_a_full_cache...` guards
}

#[test]
fn nonce_texts_that_differ_in_any_byte_are_different_nonces() {
    // the proof covers the text byte for byte, so the cache must not fold case, whitespace or
    // Unicode forms: two texts that digest differently are two nonces, and each is refused on its
    // own second use
    let texts = [
        "ab",
        "AB",
        "Ab",
        "ab ",
        " ab",
        "ab\n",
        "ab\r\n",
        "ab\0",
        "a\0b",
        "\u{e9}",           // e acute, composed
        "e\u{301}",         // e + combining acute: the same letter, decomposed
        "\u{ff41}\u{ff42}", // full-width "ab"
        "a\u{200b}b",       // zero-width space
        "a|b",
        "",
    ];
    let (cache, _) = cache_at(T0);
    for text in texts {
        assert_eq!(cache.remember(server(1), text, T0), Ok(()), "{text:?}");
    }
    assert_eq!(cache.len(), texts.len());
    for text in texts {
        assert_eq!(
            cache.remember(server(1), text, T0),
            Err(Replayed),
            "{text:?}"
        );
    }
    assert_eq!(cache.len(), texts.len());
}

/// Counts, per thread, the bytes this thread allocated minus the bytes it freed: what the code
/// under test RETAINS, exactly, whatever the other tests of the process do at the same time.
/// (Test binary only; it forwards every call to the system allocator.)
struct ThreadNetBytes;

thread_local! {
    static NET_BYTES: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

// SAFETY: every method forwards to `System` unchanged; the counter is a const-initialised
// `Cell` without a destructor, so touching it from the allocator cannot allocate.
unsafe impl std::alloc::GlobalAlloc for ThreadNetBytes {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = NET_BYTES.try_with(|n| n.set(n.get() + layout.size() as isize));
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        let _ = NET_BYTES.try_with(|n| n.set(n.get() - layout.size() as isize));
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = NET_BYTES.try_with(|n| n.set(n.get() + layout.size() as isize));
        unsafe { std::alloc::System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new_size: usize) -> *mut u8 {
        let _ = NET_BYTES.try_with(|n| n.set(n.get() + new_size as isize - layout.size() as isize));
        unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: ThreadNetBytes = ThreadNetBytes;

/// Bytes this thread holds now that it allocated (see [`ThreadNetBytes`]).
fn held_bytes() -> isize {
    NET_BYTES.with(std::cell::Cell::get)
}

#[test]
fn the_cache_at_its_global_cap_holds_about_the_documented_memory() {
    // The module documents 200 000 entries as about 26 MB. Measured here with the counting
    // allocator: heap bytes held by the cache, with the entries spread the way a fleet of
    // 1 000 servers would (200 nonces each), and in the worst shape the global cap allows for
    // the per-server maps: 200 000 servers with ONE nonce each.
    let (cache, _) = cache_at(T0);
    let before = held_bytes();
    for n in 0..MAX_ENTRIES {
        assert_eq!(
            cache.remember(server(n as u128 % 1_000), &nonce(n), T0),
            Ok(())
        );
    }
    let spread = (held_bytes() - before) as f64 / MAX_ENTRIES as f64;
    eprintln!("MEASURED: 200 000 entries over 1 000 servers: {spread:.0} bytes per entry");
    assert!(
        spread < 160.0,
        "{spread} bytes per entry: the documented ~130 B (26 MB) no longer holds"
    );
    drop(cache);

    let (cache, _) = cache_at(T0);
    let before = held_bytes();
    for n in 0..MAX_ENTRIES {
        assert_eq!(cache.remember(server(n as u128), &nonce(n), T0), Ok(()));
    }
    let worst = (held_bytes() - before) as f64 / MAX_ENTRIES as f64;
    eprintln!("MEASURED: 200 000 entries over 200 000 servers: {worst:.0} bytes per entry");
    assert!(
        worst * (MAX_ENTRIES as f64) < 100.0 * 1024.0 * 1024.0,
        "{worst} bytes per entry with one nonce per server"
    );
}

#[test]
fn a_huge_nonce_is_kept_as_a_digest_and_never_as_its_text() {
    // a holder of the secret may send a nonce of any length (up to the 4 MiB of one gRPC message):
    // only the 16 byte digest may be stored. 20 different 5 MiB nonces would be 100 MiB if the
    // text were kept.
    let mut big = vec![b'x'; 5 * 1024 * 1024];
    let (cache, _) = cache_at(T0);
    let before = held_bytes();
    for n in 0..20u8 {
        big[0] = b'a' + n;
        let text = std::str::from_utf8(&big).unwrap();
        assert_eq!(cache.remember(server(1), text, T0), Ok(()));
    }
    // one more: a repeat of the first is refused (the length does not hide it) and the last byte
    // makes a different nonce
    big[0] = b'a';
    assert_eq!(
        cache.remember(server(1), std::str::from_utf8(&big).unwrap(), T0),
        Err(Replayed)
    );
    let last = big.len() - 1;
    big[last] = b'y';
    assert_eq!(
        cache.remember(server(1), std::str::from_utf8(&big).unwrap(), T0),
        Ok(())
    );
    assert_eq!(cache.len(), 21);
    let retained = held_bytes() - before;
    assert!(
        retained < 64 * 1024,
        "the cache retains {retained} bytes for 21 nonces of 5 MiB: the text is being kept"
    );
}

#[test]
fn a_clock_stepped_back_neither_frees_an_entry_early_nor_keeps_it_for_ever() {
    // an entry is remembered until an ABSOLUTE second (timestamp + 150): the clock that steps back
    // (an NTP correction) cannot shorten that, and the entry is gone once the clock has come back
    // up to that second, so it is never immortal
    let (cache, now) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    for back in [1, 60, 3_600, 86_400] {
        now.store(T0 - back, Ordering::SeqCst);
        assert_eq!(
            cache.remember(server(1), &nonce(1), T0),
            Err(Replayed),
            "{back} s back"
        );
    }
    // the clock catches up again: refused until the second the entry was made for, then forgotten
    for at in [T0, T0 + 100, T0 + 149] {
        now.store(at, Ordering::SeqCst);
        assert_eq!(cache.remember(server(1), &nonce(1), T0), Err(Replayed));
    }
    now.store(T0 + 150, Ordering::SeqCst);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    // a clock that steps FORWARD past the entry frees it at once (the server's own window moved
    // with it: the old timestamp is refused by the proof check before it reaches the cache)
    let (cache, now) = cache_at(T0);
    assert_eq!(cache.remember(server(1), &nonce(1), T0), Ok(()));
    now.store(T0 + 10_000, Ordering::SeqCst);
    assert_eq!(cache.remember(server(2), &nonce(2), T0 + 10_000), Ok(()));
    assert_eq!(cache.len(), 1);
}

#[test]
fn an_entry_made_while_the_clock_is_stepped_back_is_measured_on_that_clock() {
    // the hello was checked against the same (stepped back) clock, so its window is on it too
    let (cache, now) = cache_at(T0);
    now.store(T0 - 3_600, Ordering::SeqCst);
    assert_eq!(cache.remember(server(1), &nonce(1), T0 - 3_600), Ok(()));
    now.store(T0 - 3_600 + 149, Ordering::SeqCst);
    assert_eq!(
        cache.remember(server(1), &nonce(1), T0 - 3_600),
        Err(Replayed)
    );
    now.store(T0 - 3_600 + 150, Ordering::SeqCst);
    assert_eq!(cache.remember(server(1), &nonce(1), T0 - 3_600), Ok(()));
}

// ---- the shared (Redis) layer ---------------------------------------------------------------

/// A guard with a clock the test moves and a connection to `stub`.
async fn guard_on(stub: &RedisStub, start: i64) -> (ReplayGuard, Arc<AtomicI64>) {
    let (cache, now) = cache_at(start);
    let redis = super::connect_redis_at(stub.url())
        .await
        .expect("a Redis connection to the stub");
    (ReplayGuard::with_cache(cache, Some(redis)), now)
}

/// The key the guard writes for `(server, nonce)`.
fn redis_key(server: Uuid, nonce: &str) -> String {
    let digest = Sha256::digest(nonce.as_bytes());
    format!("vezha:hello-nonce:{server}:{}", hex::encode(&digest[..16]))
}

#[tokio::test]
async fn the_redis_key_names_the_server_and_a_digest_and_the_ttl_is_the_seconds_left() {
    let stub = RedisStub::start().await;
    let (guard, _) = guard_on(&stub, T0).await;
    // (hello timestamp, seconds the nonce is remembered from now): now + 150 for a hello of
    // now; a hello dated 100 s ahead is accepted for 220 s so 250 from now; a hello at either end
    // of the window; and timestamps no caller should pass, which are clamped (never 0 or
    // negative: `EX 0` is an error in Redis)
    let cases = [
        (T0, 150u64),
        (T0 + 100, 250),
        (T0 - 100, 50),
        (T0 - 119, 31),
        (T0 + 120, 270),
        (T0 - 120, 30),
        (T0 - 10_000, 30),
        (T0 + 10_000, 270),
        (0, 30),
        (i64::MAX, 270),
        (i64::MIN, 30),
    ];
    for (n, (timestamp, seconds)) in cases.into_iter().enumerate() {
        let text = nonce(n);
        assert_eq!(guard.admit(server(5), &text, timestamp).await, Ok(()));
        let key = redis_key(server(5), &text);
        let written = stub.nx_keys();
        let found = written.iter().find(|(k, _)| *k == key);
        assert_eq!(
            found.map(|(_, ttl)| *ttl),
            Some(Some(seconds)),
            "timestamp {timestamp}: {written:?}"
        );
        assert!(
            !key.contains(&text),
            "the key must not carry the nonce text"
        );
    }
    assert_eq!(guard.redis_counters(), (0, 0));
}

#[tokio::test]
async fn local_new_and_redis_seen_is_refused_and_local_seen_does_not_ask_redis() {
    let stub = RedisStub::start().await;
    let (replica_a, _) = guard_on(&stub, T0).await;
    let (replica_b, _) = guard_on(&stub, T0).await;
    let key = redis_key(server(1), &nonce(1));
    assert_eq!(replica_a.admit(server(1), &nonce(1), T0).await, Ok(()));
    assert_eq!(stub.set_count(&key), 1);
    // replica B: its own memory is empty (local says new), Redis has the pair: refused
    assert_eq!(
        replica_b.admit(server(1), &nonce(1), T0).await,
        Err(Replayed)
    );
    assert_eq!(stub.set_count(&key), 2);
    assert_eq!(replica_b.redis_counters(), (1, 0));
    // again on B and on A: the local memory answers, Redis is not touched
    assert_eq!(
        replica_b.admit(server(1), &nonce(1), T0).await,
        Err(Replayed)
    );
    assert_eq!(
        replica_a.admit(server(1), &nonce(1), T0).await,
        Err(Replayed)
    );
    assert_eq!(
        stub.set_count(&key),
        2,
        "a local replay never reaches Redis"
    );
    assert_eq!(replica_b.redis_counters(), (1, 0));
    assert_eq!(replica_a.redis_counters(), (0, 0));
    // the same nonce of another server is another key
    assert_eq!(replica_b.admit(server(2), &nonce(1), T0).await, Ok(()));
}

#[tokio::test]
async fn a_redis_error_fails_open_pauses_the_layer_and_asks_again_after_the_pause() {
    let stub = RedisStub::start().await;
    let (guard, _) = guard_on(&stub, T0).await;
    stub.error_sets();
    // the answer is an error (not nil): admitted, counted, and the layer is paused
    assert_eq!(guard.admit(server(1), &nonce(1), T0).await, Ok(()));
    assert_eq!(guard.redis_counters(), (0, 1));
    assert_eq!(stub.set_count(&redis_key(server(1), &nonce(1))), 1);
    // paused: no further SET reaches Redis, every hello still passes the local cache
    for n in 2..6 {
        assert_eq!(guard.admit(server(1), &nonce(n), T0).await, Ok(()));
        assert_eq!(stub.set_count(&redis_key(server(1), &nonce(n))), 0, "{n}");
    }
    assert_eq!(guard.redis_counters(), (0, 5));
    assert_eq!(
        guard.admit(server(1), &nonce(1), T0).await,
        Err(Replayed),
        "the local cache holds while Redis is down"
    );
    // after the pause Redis is asked again (and, still failing, pauses again)
    tokio::time::sleep(super::nonce_cache::REDIS_PAUSE + Duration::from_millis(300)).await;
    assert_eq!(guard.admit(server(1), &nonce(9), T0).await, Ok(()));
    assert_eq!(stub.set_count(&redis_key(server(1), &nonce(9))), 1);
    assert_eq!(guard.redis_counters(), (0, 6));
}

// ---- the calls that fail CLOSED (VEZHA-178 TL F7) -----------------------------------------------

use super::nonce_cache::Refused;

/// The renewal and the acknowledgement of an identity rotation hand out a private key and the live
/// pending secret, so their replay memory is `admit_closed`: a shared layer that answers with an
/// error, or never answers, REFUSES the call (the Hello's `admit` admits it on the local cache
/// alone, unchanged). Planted failure: `admit_closed` that admits on a Redis error makes the first
/// assertion fail.
#[tokio::test]
async fn a_redis_error_or_hang_refuses_a_call_that_fails_closed_and_still_admits_a_hello() {
    // an error
    let stub = RedisStub::start().await;
    let (guard, _) = guard_on(&stub, T0).await;
    stub.error_sets();
    assert_eq!(
        guard.admit_closed(server(1), &nonce(1), T0).await,
        Err(Refused::SharedLayerUnavailable)
    );
    assert_eq!(guard.redis_fail_closed(), 1);
    assert_eq!(
        guard.redis_counters(),
        (0, 0),
        "not counted as a hello that failed open"
    );
    assert_eq!(stub.set_count(&redis_key(server(1), &nonce(1))), 1);
    // the pause a failed step starts is not honoured by a call that fails closed: Redis is asked
    // again at once (so a recovered layer is used at once), and still refuses
    assert_eq!(
        guard.admit_closed(server(1), &nonce(2), T0).await,
        Err(Refused::SharedLayerUnavailable)
    );
    assert_eq!(stub.set_count(&redis_key(server(1), &nonce(2))), 1);
    assert_eq!(guard.redis_fail_closed(), 2);
    // the hello is unchanged: during the pause it is admitted on the local cache
    assert_eq!(guard.admit(server(1), &nonce(3), T0).await, Ok(()));
    assert_eq!(guard.redis_counters(), (0, 1));
    // a proof the local cache holds is a replay, whatever the shared layer says
    assert_eq!(
        guard.admit_closed(server(1), &nonce(3), T0).await,
        Err(Refused::Replayed)
    );

    // a Redis that accepts the command and never answers: refused at the bound
    let stalled = RedisStub::start().await;
    let (guard, _) = guard_on(&stalled, T0).await;
    stalled.stall_sets();
    guard.set_redis_bound(Duration::from_millis(300));
    assert_eq!(
        guard.admit_closed(server(2), &nonce(1), T0).await,
        Err(Refused::SharedLayerUnavailable)
    );
    assert_eq!(guard.redis_fail_closed(), 1);
}

/// A healthy shared layer: the first use is admitted, a use on another replica is a replay, and a
/// guard with no shared layer at all (a deployment without Redis) keeps the local cache alone.
#[tokio::test]
async fn a_healthy_shared_layer_admits_once_for_a_call_that_fails_closed() {
    let stub = RedisStub::start().await;
    let (replica_a, _) = guard_on(&stub, T0).await;
    let (replica_b, _) = guard_on(&stub, T0).await;
    assert_eq!(
        replica_a.admit_closed(server(1), &nonce(1), T0).await,
        Ok(())
    );
    assert_eq!(
        replica_b.admit_closed(server(1), &nonce(1), T0).await,
        Err(Refused::Replayed)
    );
    assert_eq!(
        replica_a.redis_fail_closed() + replica_b.redis_fail_closed(),
        0
    );

    let (cache, _) = cache_at(T0);
    let local_only = super::nonce_cache::ReplayGuard::with_cache(cache, None);
    assert_eq!(
        local_only.admit_closed(server(1), &nonce(1), T0).await,
        Ok(())
    );
    assert_eq!(
        local_only.admit_closed(server(1), &nonce(1), T0).await,
        Err(Refused::Replayed)
    );
}
