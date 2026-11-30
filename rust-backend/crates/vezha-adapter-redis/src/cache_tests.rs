//! The time to live and the constants of the adapter (what needs no connection). The commands themselves are tested through a
//! real `ConnectionManager` in `tests/model_redis.rs` and `tests/real_redis.rs`.

use std::time::Duration;

use crate::cache::{DEFAULT_COMMAND_TIMEOUT, MAX_TTL_SECONDS, RedisCache, ttl_seconds};

#[test]
fn a_time_to_live_is_rounded_up_to_whole_seconds_with_one_second_at_least() {
    for (given, expected) in [
        (Duration::ZERO, 1),
        (Duration::from_nanos(1), 1),
        (Duration::from_millis(1), 1),
        (Duration::from_millis(999), 1),
        (Duration::from_millis(1000), 1),
        (Duration::from_millis(1001), 2),
        (Duration::from_millis(1500), 2),
        (Duration::from_secs(2), 2),
        (Duration::new(2, 1), 3),
        (Duration::from_secs(30), 30),
        (Duration::from_millis(59_999), 60),
        (Duration::from_secs(150), 150),
        (Duration::from_secs(86_400), 86_400),
    ] {
        assert_eq!(ttl_seconds(given), expected, "{given:?}");
    }
}

#[test]
fn rounding_up_agrees_with_integer_arithmetic_over_a_range() {
    for millis in (0u64..=5_000).step_by(7) {
        let expected = millis.div_ceil(1000).max(1);
        assert_eq!(
            ttl_seconds(Duration::from_millis(millis)),
            expected,
            "{millis} ms"
        );
    }
}

#[test]
fn a_huge_time_to_live_is_clamped_and_never_panics() {
    assert_eq!(MAX_TTL_SECONDS, 3_153_600_000, "a century of 365 days");
    assert_eq!(
        ttl_seconds(Duration::from_secs(MAX_TTL_SECONDS)),
        MAX_TTL_SECONDS
    );
    assert_eq!(
        ttl_seconds(Duration::from_secs(MAX_TTL_SECONDS + 1)),
        MAX_TTL_SECONDS
    );
    assert_eq!(
        ttl_seconds(Duration::new(MAX_TTL_SECONDS, 1)),
        MAX_TTL_SECONDS,
        "a nanosecond over the maximum rounds up and is clamped"
    );
    assert_eq!(ttl_seconds(Duration::from_secs(u64::MAX)), MAX_TTL_SECONDS);
    assert_eq!(ttl_seconds(Duration::MAX), MAX_TTL_SECONDS);
}

#[test]
fn the_clamp_is_the_one_of_the_in_memory_double() {
    assert_eq!(
        MAX_TTL_SECONDS,
        vezha_application::testing::cache::MAX_TTL_SECONDS,
        "the double and the adapter hold a time for the same century"
    );
}

#[test]
fn the_backstop_bound_is_the_longest_of_the_callers_bounds() {
    // the callers: TELEMETRY_REDIS_TIMEOUT 2 s, REDIS_PUBLISH_BOUND 1.5 s, REDIS_BOUND 500 ms (pinned against the backend's own
    // source in tests/backend_literals.rs)
    assert_eq!(DEFAULT_COMMAND_TIMEOUT, Duration::from_secs(2));
}

#[test]
fn the_cache_can_be_shared_between_tasks() {
    fn is_send_sync_clone<T: Send + Sync + Clone + 'static>() {}
    is_send_sync_clone::<RedisCache>();
    let port: Option<std::sync::Arc<dyn vezha_application::CacheStore>> = None;
    assert!(port.is_none());
}
