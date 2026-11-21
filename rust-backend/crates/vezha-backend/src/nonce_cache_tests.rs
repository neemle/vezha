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
