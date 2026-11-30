//! VEZHA-36 O2b QA: the SEAM of the differential (the tip: the call sites hold the cache port). The OLD tree has the twin of this file with
//! `Option<redis::aio::ConnectionManager>`: the differential's test file is the same text in both trees.

/// What the call sites hold.
pub(super) type Cache = crate::SharedCache;

/// The cache the process builds for `url` (`RedisCache::connect`: one bounded attempt, a background retry).
pub(super) async fn connect(url: &str) -> Cache {
    crate::redis_stub::cache_at(url.to_string()).await
}

/// The deployment with no `REDIS_CONNECTION`.
pub(super) fn none() -> Cache {
    crate::redis_stub::disabled_cache()
}

/// What `cache_from_addr` / `connect_redis_at` made of an address, in words: "connected", "not-connected" (a cache that answers
/// `unavailable` and retries), "disabled" (no cache), or "unavailable:<text>".
pub(super) async fn state_of(addr: &str) -> String {
    let cache = crate::bootstrap::config::cache_from_addr(Some(addr.to_string())).await;
    match cache.latest_telemetry(uuid::Uuid::nil()).await {
        Ok(_) => "connected".to_string(),
        Err(vezha_application::CacheError::NotConfigured) => "disabled".to_string(),
        Err(vezha_application::CacheError::Unavailable(text)) => {
            if text == "not connected" {
                "not-connected".to_string()
            } else {
                format!("unavailable:{text}")
            }
        }
        Err(_) => "other-error".to_string(),
    }
}
