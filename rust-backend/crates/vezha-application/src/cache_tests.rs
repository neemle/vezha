use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{InMemoryCache, ManualClock, block_on, port_contract_cache};
use crate::{CacheError, CacheStore, NonceClaim};

fn cache() -> (Arc<ManualClock>, InMemoryCache) {
    let clock = Arc::new(ManualClock::at_unix(1_000_000));
    let cache = InMemoryCache::new(clock.clone());
    (clock, cache)
}

#[test]
fn the_double_passes_the_cache_contract() {
    let (_clock, cache) = cache();
    block_on(port_contract_cache(&cache));
}

#[test]
fn a_telemetry_sample_expires_when_the_clock_passes_its_ttl() {
    let (clock, cache) = cache();
    let server = Uuid::from_u128(1);
    block_on(async {
        cache
            .put_latest_telemetry(server, Bytes::from_static(b"s"), Duration::from_secs(30))
            .await
            .unwrap();
        clock.advance_seconds(29);
        assert!(cache.latest_telemetry(server).await.unwrap().is_some());
        clock.advance_seconds(1);
        assert_eq!(
            cache.latest_telemetry(server).await.unwrap(),
            None,
            "the deadline itself is expired (Redis EX n)"
        );
    });
    assert_eq!(cache.stored().0, 0, "an expired entry is dropped on read");
}

#[test]
fn a_rewrite_restarts_the_ttl() {
    let (clock, cache) = cache();
    let server = Uuid::from_u128(1);
    block_on(async {
        let put = |bytes: &'static [u8]| {
            cache.put_latest_telemetry(server, Bytes::from_static(bytes), Duration::from_secs(30))
        };
        put(b"a").await.unwrap();
        clock.advance_seconds(20);
        put(b"b").await.unwrap();
        clock.advance_seconds(20);
        assert_eq!(
            cache.latest_telemetry(server).await.unwrap().as_deref(),
            Some(&b"b"[..])
        );
    });
}

#[test]
fn a_ttl_is_rounded_up_to_whole_seconds_and_is_one_second_at_least() {
    let (clock, cache) = cache();
    let server = Uuid::from_u128(1);
    block_on(async {
        cache
            .put_latest_telemetry(
                server,
                Bytes::from_static(b"s"),
                Duration::from_millis(1500),
            )
            .await
            .unwrap();
        clock.advance_seconds(1);
        assert!(
            cache.latest_telemetry(server).await.unwrap().is_some(),
            "1.5 s lives 2 s"
        );
        clock.advance_seconds(1);
        assert!(cache.latest_telemetry(server).await.unwrap().is_none());

        cache
            .put_latest_telemetry(server, Bytes::from_static(b"s"), Duration::ZERO)
            .await
            .unwrap();
        assert!(
            cache.latest_telemetry(server).await.unwrap().is_some(),
            "a zero ttl is one second, not none"
        );
        clock.advance_seconds(1);
        assert!(cache.latest_telemetry(server).await.unwrap().is_none());
    });
}

#[test]
fn a_nonce_can_be_claimed_again_once_its_claim_has_expired() {
    let (clock, cache) = cache();
    let server = Uuid::from_u128(9);
    let ttl = Duration::from_secs(60);
    block_on(async {
        assert_eq!(
            cache.claim_hello_nonce(server, b"n", ttl).await.unwrap(),
            NonceClaim::Fresh
        );
        clock.advance_seconds(59);
        assert_eq!(
            cache.claim_hello_nonce(server, b"n", ttl).await.unwrap(),
            NonceClaim::Replayed
        );
        clock.advance_seconds(1);
        assert_eq!(
            cache.claim_hello_nonce(server, b"n", ttl).await.unwrap(),
            NonceClaim::Fresh,
            "the claim lapsed"
        );
        assert_eq!(
            cache.claim_hello_nonce(server, b"n", ttl).await.unwrap(),
            NonceClaim::Replayed
        );
    });
}

#[test]
fn a_replay_does_not_extend_the_claim() {
    let (clock, cache) = cache();
    let server = Uuid::from_u128(9);
    let ttl = Duration::from_secs(60);
    block_on(async {
        cache.claim_hello_nonce(server, b"n", ttl).await.unwrap();
        clock.advance_seconds(50);
        assert_eq!(
            cache.claim_hello_nonce(server, b"n", ttl).await.unwrap(),
            NonceClaim::Replayed
        );
        clock.advance_seconds(10);
        assert_eq!(
            cache.claim_hello_nonce(server, b"n", ttl).await.unwrap(),
            NonceClaim::Fresh,
            "SET NX that finds the key does not touch its expiry"
        );
    });
}

#[test]
fn an_unavailable_cache_fails_every_call_and_keeps_what_it_held() {
    let (_clock, cache) = cache();
    let server = Uuid::from_u128(1);
    block_on(async {
        cache
            .put_latest_telemetry(server, Bytes::from_static(b"s"), Duration::from_secs(30))
            .await
            .unwrap();
        cache.set_unavailable(Some("timeout"));
        let down = CacheError::Unavailable("timeout".to_string());
        assert_eq!(cache.latest_telemetry(server).await, Err(down.clone()));
        assert_eq!(
            cache
                .put_latest_telemetry(server, Bytes::new(), Duration::from_secs(1))
                .await,
            Err(down.clone())
        );
        assert_eq!(
            cache
                .claim_hello_nonce(server, b"n", Duration::from_secs(1))
                .await,
            Err(down)
        );
        cache.set_unavailable(None);
        assert!(
            cache.latest_telemetry(server).await.unwrap().is_some(),
            "not flushed, only unreachable"
        );
    });
}

#[test]
fn cache_errors_read_as_text() {
    assert_eq!(
        CacheError::NotConfigured.to_string(),
        "no cache is configured"
    );
    assert_eq!(
        CacheError::Unavailable("x".to_string()).to_string(),
        "cache unavailable: x"
    );
}

#[test]
fn a_huge_time_to_live_is_clamped_and_never_panics() {
    // VEZHA-36 O0 QA F11: `Duration::MAX` and anything past the year 9999 made `datetime::plus_seconds` panic; Redis answers
    // `ERR invalid expire time` there, so the port says: clamp (an adapter clamps to what Redis holds).
    let (clock, cache) = cache();
    let server = Uuid::from_u128(1);
    block_on(async {
        for (n, ttl) in [
            Duration::MAX,
            Duration::from_secs(u64::MAX / 2),
            Duration::from_secs(u64::MAX),
            Duration::new(u64::MAX, 999_999_999),
        ]
        .into_iter()
        .enumerate()
        {
            cache
                .put_latest_telemetry(server, Bytes::from_static(b"s"), ttl)
                .await
                .expect("a huge ttl is clamped, not refused");
            assert!(cache.latest_telemetry(server).await.unwrap().is_some());
            let nonce = [u8::try_from(n).unwrap()];
            assert_eq!(
                cache.claim_hello_nonce(server, &nonce, ttl).await.unwrap(),
                NonceClaim::Fresh
            );
            assert_eq!(
                cache.claim_hello_nonce(server, &nonce, ttl).await.unwrap(),
                NonceClaim::Replayed
            );
        }
        // clamped to a century, not to "for ever": it is still there after a year and gone after a hundred and one
        clock.advance_seconds(365 * 24 * 3600);
        assert!(cache.latest_telemetry(server).await.unwrap().is_some());
        clock.advance_seconds(100 * 365 * 24 * 3600);
        assert_eq!(cache.latest_telemetry(server).await.unwrap(), None);
    });
}
