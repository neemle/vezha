//! VEZHA-36 O0 QA: the scenarios the contract suites of `contract.rs` do not make, written so that the SAME function runs against the
//! in-memory double (on `exec::block_on`, the clock moved by hand) and against a real server behind a thin adapter (NATS, Redis; on
//! the adapter's runtime, a real `sleep`). What the original suites leave out is exactly what a broken double or adapter gets
//! away with: expiry (the whole point of the replay guard), the token rules of `>` and `*`, a message published before the
//! subscription, a delivery twice.
//!
//! Like `contract.rs`, each suite is an `async fn` that panics with the line of the contract. They use no timer of their own: a
//! caller that must wait for a TTL passes `wait`.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use crate::cache::{CacheStore, NonceClaim};
use crate::event_bus::EventBus;
use crate::subjects::{Subject, SubjectPattern};

/// How a suite lets time pass: the double moves its `ManualClock`, a real adapter sleeps.
pub type Wait<'a> = &'a (dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ()>>> + 'a);

fn subject(text: &str) -> Subject {
    Subject::new(text).expect("the contract's subject is valid")
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).expect("the contract's pattern is valid")
}

/// The token rules and the delivery guarantees of a bus that `port_contract_event_bus` does not check. `prefix` as there.
///
/// Every "nothing arrives" check is made with a SENTINEL published afterwards (a bus delivers in order per subscription), so no
/// suite waits for a message that must not come.
pub async fn port_contract_event_bus_edges(bus: &dyn EventBus, prefix: &str) {
    let p = prefix;

    // `>` takes ONE OR MORE tokens: `a.>` does not match `a`
    let mut gt = bus
        .subscribe(&pattern(&format!("{p}.gt.>")))
        .await
        .expect("bus: subscribe >");
    bus.publish(&subject(&format!("{p}.gt")), Bytes::from_static(b"zero"))
        .await
        .expect("bus: publish");
    bus.publish(&subject(&format!("{p}.gt.a")), Bytes::from_static(b"one"))
        .await
        .expect("bus: publish");
    bus.publish(
        &subject(&format!("{p}.gt.a.b.c")),
        Bytes::from_static(b"deep"),
    )
    .await
    .expect("bus: publish");
    assert_eq!(
        gt.next().await.expect("bus: > delivers").payload.as_ref(),
        b"one",
        "bus: `a.>` does not match `a` (it needs at least one more token)"
    );
    assert_eq!(
        gt.next().await.expect("bus: > delivers").payload.as_ref(),
        b"deep",
        "bus: `a.>` matches any depth"
    );

    // `*` takes exactly ONE token, in the middle as well
    let mut mid = bus
        .subscribe(&pattern(&format!("{p}.mid.*.z")))
        .await
        .expect("bus: subscribe * in the middle");
    for (tail, body) in [
        ("mid.z", &b"zero"[..]),
        ("mid.a.b.z", &b"two"[..]),
        ("mid.a.y", &b"wrong"[..]),
        ("mid.a.z", &b"hit"[..]),
    ] {
        bus.publish(
            &subject(&format!("{p}.{tail}")),
            Bytes::copy_from_slice(body),
        )
        .await
        .expect("bus: publish");
    }
    assert_eq!(
        mid.next().await.expect("bus: * delivers").payload.as_ref(),
        b"hit",
        "bus: `a.*.z` matches `a.b.z` only (not zero, not two tokens, not another tail)"
    );

    // a subject that is not the subscription's is not delivered; the subject is compared case-sensitively
    let mut exact = bus
        .subscribe(&pattern(&format!("{p}.Case")))
        .await
        .expect("bus: subscribe");
    for tail in ["case", "Case.x", "CASE", "Case"] {
        bus.publish(
            &subject(&format!("{p}.{tail}")),
            Bytes::from(tail.as_bytes().to_vec()),
        )
        .await
        .expect("bus: publish");
    }
    let got = exact.next().await.expect("bus: exact delivers");
    assert_eq!(
        (got.subject.as_str(), got.payload.as_ref()),
        (format!("{p}.Case").as_str(), &b"Case"[..]),
        "bus: an exact pattern matches that subject only, and case counts"
    );

    // a message published BEFORE the subscription is never delivered (no history); a message is delivered ONCE
    bus.publish(&subject(&format!("{p}.hist")), Bytes::from_static(b"old"))
        .await
        .expect("bus: publish");
    let mut hist = bus
        .subscribe(&pattern(&format!("{p}.hist")))
        .await
        .expect("bus: subscribe");
    for n in 1..=4u8 {
        bus.publish(&subject(&format!("{p}.hist")), Bytes::from(vec![n]))
            .await
            .expect("bus: publish");
    }
    bus.publish(&subject(&format!("{p}.hist")), Bytes::from_static(b"end"))
        .await
        .expect("bus: publish");
    for n in 1..=4u8 {
        assert_eq!(
            hist.next().await.expect("bus: delivers").payload.as_ref(),
            [n],
            "bus: nothing from before the subscription, every message once, in order"
        );
    }
    assert_eq!(
        hist.next().await.expect("bus: delivers").payload.as_ref(),
        b"end",
        "bus: no message is delivered twice (the sentinel follows the last one)"
    );

    // the payload is bytes: empty, with NULs and 0xff, and a large one, arrive intact
    let mut raw = bus
        .subscribe(&pattern(&format!("{p}.raw")))
        .await
        .expect("bus: subscribe");
    let big: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 251) as u8).collect();
    for body in [Vec::new(), vec![0u8, 255, 0, 10, 13], big] {
        bus.publish(&subject(&format!("{p}.raw")), Bytes::from(body.clone()))
            .await
            .expect("bus: publish");
        assert_eq!(
            raw.next().await.expect("bus: delivers").payload.as_ref(),
            body.as_slice(),
            "bus: the payload is opaque bytes, whatever they are"
        );
    }

    // the subscription of a client that also publishes sees its own message (echo), as every other subscriber
    let mut echo = bus
        .subscribe(&pattern(&format!("{p}.echo")))
        .await
        .expect("bus: subscribe");
    bus.publish(&subject(&format!("{p}.echo")), Bytes::from_static(b"me"))
        .await
        .expect("bus: publish");
    assert_eq!(
        echo.next().await.expect("bus: echo").payload.as_ref(),
        b"me",
        "bus: a publisher that subscribes to its own subject hears itself"
    );
}

/// Expiry and the atomic claim over time: the contract that makes a cache a cache. `wait` lets the stated time pass (the double
/// advances its clock, an adapter sleeps; it is called with whole seconds). The suite waits about 11 s of (real) time in all.
pub async fn port_contract_cache_expiry(cache: &dyn CacheStore, wait: Wait<'_>) {
    let a = Uuid::from_u128(0xa1e1);

    // a sample is gone once its time to live has passed
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"short"), Duration::from_secs(1))
        .await
        .expect("cache: write");
    let now = cache.latest_telemetry(a).await;
    assert_eq!(
        now.expect("cache: read").as_deref(),
        Some(&b"short"[..]),
        "cache: a sample is there within its time to live"
    );
    wait(Duration::from_secs(2)).await;
    assert_eq!(
        cache.latest_telemetry(a).await.expect("cache: read"),
        None,
        "cache: a sample past its time to live is gone"
    );

    // a zero time to live is not an error and not a sample that is gone before it is read (one second at least)
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"zero"), Duration::ZERO)
        .await
        .expect("cache: a zero ttl is accepted (rounded up to one second)");
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(&b"zero"[..]),
        "cache: the time to live is one second at least"
    );

    // an empty sample is a sample (not "none"), and the bytes are opaque
    let all: Vec<u8> = (0..=255u8).collect();
    cache
        .put_latest_telemetry(a, Bytes::new(), Duration::from_secs(5))
        .await
        .expect("cache: write");
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(&b""[..]),
        "cache: an empty sample is read back as empty, not as none"
    );
    cache
        .put_latest_telemetry(a, Bytes::from(all.clone()), Duration::from_secs(5))
        .await
        .expect("cache: write");
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(all.as_slice()),
        "cache: every byte value survives"
    );

    // a time to live of a second and a half is rounded UP (`EX` takes whole seconds): the sample is still there at 1.2 s (QA of O2: a floor
    // to one second passed the whole suite on the double)
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"round"), Duration::from_millis(1500))
        .await
        .expect("cache: write");
    wait(Duration::from_millis(1200)).await;
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(&b"round"[..]),
        "cache: a time to live is rounded up to whole seconds (1.5 s is 2 s, the sample is there at 1.2 s)"
    );

    // a newer put replaces the time to live as well as the value (Redis `SET .. EX`)
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"x"), Duration::from_secs(2))
        .await
        .expect("cache: write");
    wait(Duration::from_secs(1)).await;
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"y"), Duration::from_secs(3))
        .await
        .expect("cache: write");
    wait(Duration::from_secs(2)).await;
    assert_eq!(
        cache
            .latest_telemetry(a)
            .await
            .expect("cache: read")
            .as_deref(),
        Some(&b"y"[..]),
        "cache: a rewrite gives a new time to live (3 s from the second write, 2 s have passed)"
    );

    // the nonce: a claim lasts its time, a replay does NOT extend it (`SET .. NX` leaves the old key and its expiry alone),
    // and after it the nonce is free again
    let digest = [9u8; 32];
    assert_eq!(
        cache
            .claim_hello_nonce(a, &digest, Duration::from_secs(2))
            .await
            .expect("cache: claim"),
        NonceClaim::Fresh,
        "cache: a nonce nobody holds is claimed"
    );
    wait(Duration::from_secs(1)).await;
    // (QA of O2: the replay asks for 10 s, not for the same 2 s. With 2 s an implementation that EXTENDS the claim on a replay would
    // expire it at exactly the instant this suite looks again (1 + 2 = 3 = 1 + 2), and the mutant passed on the double.)
    assert_eq!(
        cache
            .claim_hello_nonce(a, &digest, Duration::from_secs(10))
            .await
            .expect("cache: claim"),
        NonceClaim::Replayed,
        "cache: a claim within its time is a replay"
    );
    wait(Duration::from_secs(2)).await;
    assert_eq!(
        cache
            .claim_hello_nonce(a, &digest, Duration::from_secs(2))
            .await
            .expect("cache: claim"),
        NonceClaim::Fresh,
        "cache: once the claim has expired (and the replay did not extend it) the nonce is free again"
    );
    // a zero time to live claims for one second, atomically (not "already expired", not an error)
    let zero = [3u8; 32];
    assert_eq!(
        cache
            .claim_hello_nonce(a, &zero, Duration::ZERO)
            .await
            .expect("cache: a zero ttl claim is accepted"),
        NonceClaim::Fresh,
        "cache: the first claim with a zero ttl is fresh"
    );
    assert_eq!(
        cache
            .claim_hello_nonce(a, &zero, Duration::ZERO)
            .await
            .expect("cache: claim"),
        NonceClaim::Replayed,
        "cache: a claim with a zero ttl lasts one second, not nothing"
    );
}
