//! The ingress protection of VEZHA-170 without a server: the per-peer table, the permit that
//! gives its slot back on every way out, the peer key (the trusted-proxy rule), and the numbers.
//! The same rules through the real ingress server, on the paused clock, are in
//! `grpc_ingress_tests` (the database tier).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tonic::metadata::{MetadataMap, MetadataValue};

use crate::ingress_guard::{
    HELLO_TIMEOUT, IngressGuard, IngressLimits, IngressStats, MAX_STREAMS_KEY,
    MAX_STREAMS_PER_PEER, MAX_UNAUTHENTICATED_KEY, MAX_UNAUTHENTICATED_STREAMS_PER_PEER,
    REJECT_LINGER, Refusal,
};

fn limits(max_unauthenticated: usize, max_streams: usize) -> IngressLimits {
    IngressLimits {
        max_unauthenticated,
        max_streams,
        ..IngressLimits::default()
    }
}

fn guard(max_unauthenticated: usize, max_streams: usize) -> Arc<IngressGuard> {
    Arc::new(IngressGuard::new(
        limits(max_unauthenticated, max_streams),
        0,
    ))
}

fn key(text: &str) -> Option<String> {
    Some(text.to_string())
}

fn metadata(forwarded_for: &[&str]) -> MetadataMap {
    let mut map = MetadataMap::new();
    for line in forwarded_for {
        map.append(
            "x-forwarded-for",
            MetadataValue::try_from(*line).expect("a metadata value"),
        );
    }
    map
}

fn remote(ip: &str) -> Option<SocketAddr> {
    let text = if ip.contains(':') {
        format!("[{ip}]:50000")
    } else {
        format!("{ip}:50000")
    };
    Some(text.parse().expect("a socket address"))
}

fn idle(guard: &IngressGuard) {
    assert_eq!(guard.stats().open_streams, 0, "{:?}", guard.stats());
    assert_eq!(guard.stats().unauthenticated_streams, 0);
    assert_eq!(
        guard.tracked_peers(),
        0,
        "the table keeps no entry of a peer with no stream"
    );
}

#[test]
fn the_documented_numbers_are_the_defaults() {
    assert_eq!(HELLO_TIMEOUT, Duration::from_secs(10));
    assert_eq!(REJECT_LINGER, Duration::from_secs(3));
    assert_eq!(MAX_UNAUTHENTICATED_STREAMS_PER_PEER, 32);
    assert_eq!(MAX_STREAMS_PER_PEER, 512);
    let defaults = IngressLimits::default();
    assert_eq!(defaults.hello_timeout, HELLO_TIMEOUT);
    assert_eq!(defaults.reject_linger, REJECT_LINGER);
    assert_eq!(defaults.max_unauthenticated, 32);
    assert_eq!(defaults.max_streams, 512);
    // the linger is bounded to "a few seconds" and is shorter than the hello deadline
    assert!(REJECT_LINGER <= Duration::from_secs(5) && REJECT_LINGER < HELLO_TIMEOUT);
}

#[test]
fn the_environment_changes_the_two_counts_and_nothing_else() {
    let from = |pairs: &'static [(&'static str, &'static str)]| {
        IngressLimits::from_lookup(&|name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string())
        })
    };
    assert_eq!(from(&[]), Ok(IngressLimits::default()));
    assert_eq!(
        from(&[(MAX_UNAUTHENTICATED_KEY, "  "), (MAX_STREAMS_KEY, "")]),
        Ok(IngressLimits::default()),
        "blank is unset"
    );
    let changed = from(&[(MAX_UNAUTHENTICATED_KEY, "5"), (MAX_STREAMS_KEY, "0")]).expect("valid");
    assert_eq!(changed.max_unauthenticated, 5);
    assert_eq!(changed.max_streams, 0, "0 = no limit");
    assert_eq!(changed.hello_timeout, HELLO_TIMEOUT);
    assert_eq!(changed.reject_linger, REJECT_LINGER);
    for bad in ["-1", "ten", "1.5", "1000001", "5 6"] {
        let error = IngressLimits::from_lookup(&|name: &str| {
            (name == MAX_STREAMS_KEY).then(|| bad.to_string())
        })
        .expect_err(bad);
        assert!(error.contains(MAX_STREAMS_KEY), "{error}");
    }
}

#[test]
fn a_peer_over_the_unauthenticated_limit_is_refused_and_its_slots_come_back() {
    let guard = guard(3, 100);
    let a = guard.admit(key("203.0.113.7")).expect("1");
    let b = guard.admit(key("203.0.113.7")).expect("2");
    let c = guard.admit(key("203.0.113.7")).expect("3");
    assert_eq!(
        guard.admit(key("203.0.113.7")).err(),
        Some(Refusal::TooManyUnauthenticated),
        "the 4th"
    );
    assert_eq!(guard.stats().refused_unauthenticated, 1);
    assert_eq!(
        guard.peer_streams("203.0.113.7"),
        (3, 3),
        "a refusal takes no slot"
    );
    drop(b);
    let d = guard.admit(key("203.0.113.7")).expect("a slot came back");
    assert!(guard.admit(key("203.0.113.7")).is_err());
    drop((a, c, d));
    idle(&guard);
}

#[test]
fn the_refusal_is_resource_exhausted_with_a_fixed_message() {
    for (refusal, text) in [
        (Refusal::TooManyUnauthenticated, "unauthenticated streams"),
        (Refusal::TooManyStreams, "too many streams"),
    ] {
        let status = refusal.status();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        assert!(status.message().contains(text), "{}", status.message());
        assert!(
            status.message().starts_with("[0x000C00"),
            "{}",
            status.message()
        );
    }
}

#[test]
fn an_admitted_stream_leaves_the_unauthenticated_count_but_not_the_total() {
    let guard = guard(2, 100);
    let mut a = guard.admit(key("a")).expect("a");
    let b = guard.admit(key("a")).expect("b");
    assert!(guard.admit(key("a")).is_err(), "two unauthenticated: full");
    a.authenticate(false).expect("admitted");
    assert!(a.is_authenticated());
    assert_eq!(guard.peer_streams("a"), (2, 1));
    let c = guard
        .admit(key("a"))
        .expect("the admitted stream gave its unauthenticated slot back");
    assert!(
        guard.admit(key("a")).is_err(),
        "b and c are still unauthenticated"
    );
    assert_eq!(guard.stats().unauthenticated_streams, 2);
    assert_eq!(guard.stats().open_streams, 3);
    drop((a, b, c));
    idle(&guard);
}

#[test]
fn two_peers_do_not_share_a_limit() {
    let guard = guard(2, 2);
    let _a1 = guard.admit(key("198.51.100.1")).expect("a 1");
    let _a2 = guard.admit(key("198.51.100.1")).expect("a 2");
    assert!(guard.admit(key("198.51.100.1")).is_err(), "a is full");
    let _b1 = guard
        .admit(key("198.51.100.2"))
        .expect("b is a different peer");
    let mut b2 = guard.admit(key("198.51.100.2")).expect("b 2");
    b2.authenticate(false).expect("b 2 admitted");
    assert_eq!(guard.peer_streams("198.51.100.1"), (2, 2));
    assert_eq!(guard.peer_streams("198.51.100.2"), (2, 1));
    assert_eq!(guard.tracked_peers(), 2);
}

#[test]
fn a_peer_over_the_total_limit_is_refused_when_admitted_unless_it_replaces_a_live_stream() {
    let guard = guard(100, 2);
    let mut first = guard.admit(key("p")).expect("1");
    let mut second = guard.admit(key("p")).expect("2");
    let mut third = guard
        .admit(key("p"))
        .expect("3 (not admitted yet: only the admitted count)");
    first.authenticate(false).expect("1 admitted");
    second.authenticate(false).expect("2 admitted");
    assert_eq!(
        third.authenticate(false),
        Err(Refusal::TooManyStreams),
        "the peer already has 2 admitted streams"
    );
    assert_eq!(guard.stats().refused_streams, 1);
    assert!(
        !third.is_authenticated(),
        "a refused stream stays unauthenticated until it ends"
    );
    // the same server again (an agent reconnecting before its old stream is gone): let through
    third
        .authenticate(true)
        .expect("a hello that replaces a live stream is not refused");
    assert!(third.is_authenticated());
    assert_eq!(guard.peer_streams("p"), (3, 0));
    drop((first, second, third));
    idle(&guard);
}

#[test]
fn a_refused_admission_gives_its_slots_back_when_the_stream_ends() {
    let guard = guard(100, 1);
    let mut held = guard.admit(key("p")).expect("held");
    held.authenticate(false).expect("admitted");
    let mut refused = guard.admit(key("p")).expect("arrives");
    assert!(refused.authenticate(false).is_err());
    drop(refused); // the handler returns the status: its permit is dropped
    assert_eq!(guard.peer_streams("p"), (1, 0));
    drop(held);
    idle(&guard);
}

#[test]
fn a_limit_of_zero_is_no_limit() {
    let guard = guard(0, 0);
    let mut permits: Vec<_> = (0..200)
        .map(|_| guard.admit(key("p")).expect("no limit"))
        .collect();
    for permit in permits.iter_mut() {
        permit.authenticate(false).expect("no limit");
    }
    assert_eq!(guard.stats().open_streams, 200);
    drop(permits);
    idle(&guard);
}

#[test]
fn a_caller_that_cannot_be_told_apart_has_no_per_peer_limit_but_is_counted() {
    let guard = guard(1, 1);
    let permits: Vec<_> = (0..5)
        .map(|_| guard.admit(None).expect("no key, no per-peer limit"))
        .collect();
    assert_eq!(guard.stats().open_streams, 5);
    assert_eq!(guard.stats().unauthenticated_streams, 5);
    assert_eq!(guard.tracked_peers(), 0, "nothing is tracked per peer");
    drop(permits);
    idle(&guard);
}

#[test]
fn the_slot_is_given_back_on_every_way_out() {
    let guard = guard(10, 10);
    // 1. a hello that never came (the permit is dropped with the handler)
    drop(guard.admit(key("p")).expect("admit"));
    idle(&guard);
    // 2. admitted, then the registered stream ends
    let mut permit = guard.admit(key("p")).expect("admit");
    permit.authenticate(false).expect("admitted");
    assert_eq!(guard.stats().unauthenticated_streams, 0);
    drop(permit);
    idle(&guard);
    // 3. refused at the total limit: dropped without ever being admitted
    let tight = self::guard(10, 1);
    let mut held = tight.admit(key("p")).expect("held");
    held.authenticate(false).expect("admitted");
    let mut over = tight.admit(key("p")).expect("over");
    assert!(over.authenticate(false).is_err());
    drop(over);
    drop(held);
    idle(&tight);
    // 4. moved into another thread and dropped by a panic (the stream task of an agent that
    //    panics): the slot still comes back, the table lock is not left poisoned
    let permit = guard.admit(key("p")).expect("admit");
    let result = std::thread::spawn(move || {
        let _permit = permit;
        panic!("the stream task panics");
    })
    .join();
    assert!(result.is_err());
    idle(&guard);
    let again = guard
        .admit(key("p"))
        .expect("the table is usable after a panic");
    drop(again);
    idle(&guard);
    // 5. an unauthenticated permit that is moved (the rejected stream's linger task) and ended by
    //    the task finishing
    let permit = guard.admit(key("p")).expect("admit");
    std::thread::spawn(move || {
        let _held = permit;
    })
    .join()
    .expect("joined");
    idle(&guard);
}

#[test]
fn many_threads_leave_the_counters_at_zero() {
    let guard = guard(8, 16);
    let mut threads = Vec::new();
    for thread in 0..8usize {
        let guard = guard.clone();
        threads.push(std::thread::spawn(move || {
            for round in 0..500usize {
                let peer = format!("peer-{}", (thread + round) % 3);
                if let Ok(mut permit) = guard.admit(Some(peer)) {
                    if round % 2 == 0 {
                        let _ = permit.authenticate(round % 4 == 0);
                    }
                    if round % 7 == 0 {
                        std::thread::yield_now();
                    }
                }
            }
        }));
    }
    for thread in threads {
        thread.join().expect("no panic");
    }
    idle(&guard);
}

#[test]
fn the_counters_say_what_happened() {
    let guard = guard(1, 1);
    assert_eq!(guard.stats(), IngressStats::default());
    guard.note_hello_timeout(Some("p"));
    guard.note_hello_timeout(None);
    guard.note_reject_closed_by_linger();
    let _held = guard.admit(key("p")).expect("held");
    assert!(guard.admit(key("p")).is_err());
    let stats = guard.stats();
    assert_eq!(stats.hello_timeouts, 2);
    assert_eq!(stats.rejects_closed_by_linger, 1);
    assert_eq!(stats.refused_unauthenticated, 1);
    assert_eq!(stats.open_streams, 1);
}

// ---------------------------------------------------------------------------
// The peer: the existing trusted-proxy handling
// ---------------------------------------------------------------------------

fn guard_behind(proxies: usize) -> IngressGuard {
    IngressGuard::new(IngressLimits::default(), proxies)
}

#[test]
fn without_a_proxy_the_peer_is_the_tcp_address() {
    let guard = guard_behind(0);
    assert_eq!(
        guard.peer_key(&metadata(&[]), remote("203.0.113.9")),
        key("203.0.113.9")
    );
    assert_eq!(
        guard.peer_key(&metadata(&[]), remote("::ffff:203.0.113.9")),
        key("203.0.113.9"),
        "an IPv4-mapped address is the IPv4 address"
    );
    assert_eq!(
        guard.peer_key(&metadata(&[]), None),
        None,
        "no address, no key"
    );
}

#[test]
fn an_ipv6_peer_is_its_slash_64() {
    let guard = guard_behind(0);
    let a = guard.peer_key(&metadata(&[]), remote("2001:db8:1:2:aaaa::1"));
    let b = guard.peer_key(&metadata(&[]), remote("2001:db8:1:2:bbbb::2"));
    let c = guard.peer_key(&metadata(&[]), remote("2001:db8:1:3::1"));
    assert_eq!(a, b, "one /64 is one peer");
    assert_ne!(a, c);
    assert_eq!(a, key("2001:db8:1:2::/64"));
}

#[test]
fn with_no_trusted_proxy_a_forwarded_header_means_the_callers_cannot_be_told_apart() {
    // a proxy is evidently in front and the setting is missing: the TCP peer is the proxy, shared
    // by every client, so no per-peer limit (the same decision as the enrolment limit, VEZHA-230)
    let guard = guard_behind(0);
    assert_eq!(
        guard.peer_key(&metadata(&["198.51.100.4"]), remote("10.0.0.1")),
        None
    );
}

#[test]
fn behind_a_trusted_proxy_the_peer_is_the_entry_the_proxy_wrote() {
    let guard = guard_behind(1);
    // the proxy appends the address it received the call from: the LAST entry. What the client
    // wrote to its left is not trusted, so it cannot choose its own bucket
    let honest = guard.peer_key(&metadata(&["198.51.100.4"]), remote("10.0.0.1"));
    let spoofed = guard.peer_key(&metadata(&["1.1.1.1, 198.51.100.4"]), remote("10.0.0.1"));
    let other = guard.peer_key(
        &metadata(&["198.51.100.4, 198.51.100.5"]),
        remote("10.0.0.1"),
    );
    assert_eq!(honest, key("198.51.100.4"));
    assert_eq!(spoofed, honest, "a forged left entry changes nothing");
    assert_eq!(other, key("198.51.100.5"));
    // two proxies: the second from the right
    let guard = guard_behind(2);
    assert_eq!(
        guard.peer_key(
            &metadata(&["9.9.9.9, 198.51.100.4, 10.0.0.7"]),
            remote("10.0.0.1")
        ),
        key("198.51.100.4")
    );
}

#[test]
fn the_ingress_mode_builds_its_guard_from_the_environment_and_refuses_a_typo() {
    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string())
        }
    }
    let guard = crate::ingress_guard_from_lookup(&env(&[
        (MAX_UNAUTHENTICATED_KEY, "7"),
        ("TRUSTED_PROXY_COUNT", "1"),
    ]))
    .expect("valid");
    assert_eq!(guard.limits().max_unauthenticated, 7);
    assert_eq!(guard.limits().max_streams, MAX_STREAMS_PER_PEER);
    // the count it was given is the one that decides the peer: one proxy, the last entry
    assert_eq!(
        guard.peer_key(&metadata(&["1.1.1.1, 198.51.100.4"]), remote("10.0.0.1")),
        key("198.51.100.4")
    );
    let unset = crate::ingress_guard_from_lookup(&env(&[])).expect("defaults");
    assert_eq!(unset.limits(), IngressLimits::default());
    assert_eq!(
        unset.peer_key(&metadata(&[]), remote("203.0.113.9")),
        key("203.0.113.9"),
        "no TRUSTED_PROXY_COUNT: the TCP peer"
    );
    let typos: [&'static [(&'static str, &'static str)]; 4] = [
        &[("TRUSTED_PROXY_COUNT", "one")],
        &[("TRUSTED_PROXY_COUNT", "17")],
        &[(MAX_STREAMS_KEY, "many")],
        &[(MAX_UNAUTHENTICATED_KEY, "-1")],
    ];
    for typo in typos {
        assert!(
            crate::ingress_guard_from_lookup(&env(typo)).is_err(),
            "{typo:?}"
        );
    }
}

#[test]
fn behind_a_trusted_proxy_a_call_without_the_entry_has_no_per_peer_limit() {
    // never the TCP peer: it is the proxy, the same for everybody
    let guard = guard_behind(1);
    assert_eq!(guard.peer_key(&metadata(&[]), remote("10.0.0.1")), None);
    assert_eq!(
        guard.peer_key(&metadata(&["not an address"]), remote("10.0.0.1")),
        None
    );
    let guard = guard_behind(2);
    assert_eq!(
        guard.peer_key(&metadata(&["198.51.100.4"]), remote("10.0.0.1")),
        None,
        "fewer entries than hops"
    );
}

#[tokio::test]
async fn a_task_that_is_aborted_or_panics_while_holding_a_permit_gives_the_slot_back() {
    // the registered stream's task owns the permit: the runtime aborts it at shutdown, an agent
    // task may panic (VEZHA-170 QA)
    let guard = guard(10, 10);
    let mut admitted = guard.admit(key("p")).expect("admit");
    admitted.authenticate(false).expect("admitted");
    let waiting = guard.admit(key("p")).expect("admit");
    let aborted = tokio::spawn(async move {
        let _admitted = admitted;
        std::future::pending::<()>().await;
    });
    let lingering = tokio::spawn(async move {
        let _waiting = waiting;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    assert_eq!(guard.stats().open_streams, 2);
    aborted.abort();
    lingering.abort();
    assert!(aborted.await.expect_err("aborted").is_cancelled());
    assert!(lingering.await.expect_err("aborted").is_cancelled());
    idle(&guard);
    let permit = guard.admit(key("p")).expect("admit");
    let panicked = tokio::spawn(async move {
        let _permit = permit;
        panic!("the stream task panics");
    });
    assert!(panicked.await.expect_err("panicked").is_panic());
    idle(&guard);
    drop(
        guard
            .admit(key("p"))
            .expect("the table is usable after a panic"),
    );
    idle(&guard);
}

#[test]
fn a_thousand_peers_and_cycles_leave_an_empty_table() {
    // the table holds an entry only while a peer has a stream: 1000 peers that come and go, in
    // every order and by every exit, do not grow it (VEZHA-170 QA: the memory of the table)
    let guard = guard(4, 4);
    let mut held = Vec::new();
    for peer in 0..1000usize {
        let mut permit = guard
            .admit(Some(format!("198.51.100.{}-{peer}", peer % 7)))
            .expect("admit");
        match peer % 3 {
            0 => drop(permit),
            1 => {
                permit.authenticate(false).expect("admitted");
                held.push(permit);
            }
            _ => held.push(permit),
        }
    }
    assert_eq!(guard.tracked_peers(), held.len());
    // dropped in reverse order
    while let Some(permit) = held.pop() {
        drop(permit);
    }
    idle(&guard);
}
