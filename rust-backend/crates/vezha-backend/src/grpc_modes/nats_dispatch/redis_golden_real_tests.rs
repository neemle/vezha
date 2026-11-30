//! VEZHA-36 O2b: the golden of the three Redis call sites against a REAL Redis (the plain golden, `redis_golden_tests.rs`, runs against
//! the scripted server). Every test is `#[ignore]`d and its name carries `real_redis`, which the database tier skips
//! (`scripts/ci/backend-tests.sh`, `--skip real_redis`): they are run by `scripts/ci/adapter-redis-tests.sh`, which starts from a
//! DISPOSABLE server in `VEZHA_TEST_REDIS_URL`.
//!
//! Written on the code BEFORE the call sites moved onto the port: what a real Redis 7 holds after each call site has run. The raw
//! client of these tests is the dev-dependency `redis` of the backend (the one use the guard allows it).

use super::*;
use crate::nonce_cache::{NonceCache, ReplayGuard};
use redis::AsyncCommands;

/// The disposable server (database 0: the keys carry random server ids).
fn url() -> String {
    std::env::var("VEZHA_TEST_REDIS_URL")
        .expect("needs VEZHA_TEST_REDIS_URL (disposable Redis, see rust-backend/TESTING.md)")
        .trim_end_matches('/')
        .to_string()
}

async fn raw() -> redis::aio::ConnectionManager {
    redis::aio::ConnectionManager::new(redis::Client::open(url()).expect("a redis URL"))
        .await
        .expect("connect to the disposable Redis")
}

/// THE SEAM (see `redis_golden_tests.rs`): the cache the call sites hold (before O2b an `Option<redis::aio::ConnectionManager>`).
type Cache = crate::SharedCache;

async fn cache() -> Cache {
    crate::redis_stub::cache_at(url()).await
}

const T0: i64 = 1_800_000_000;

fn guard_over(cache: Cache) -> ReplayGuard {
    ReplayGuard::with_cache(
        NonceCache::with_clock(10_000, 1_000, Arc::new(|| T0)),
        cache,
    )
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_redis_golden_the_telemetry_write_leaves_the_key_the_bytes_and_a_ttl_of_30() {
    use prost::Message;
    let mut raw = raw().await;
    let cache = cache().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let sample = grpc::TelemetrySample {
        server_id: server.to_string(),
        seq: 9,
        ..Default::default()
    };
    publish_telemetry_to_redis(&hub, &cache, server, &sample).await;
    let key = format!("vezha:telemetry:{server}");
    let stored: Vec<u8> = raw.get(&key).await.expect("GET");
    assert_eq!(stored, sample.encode_to_vec());
    let ttl: i64 = raw.ttl(&key).await.expect("TTL");
    assert!((29..=30).contains(&ttl), "ttl {ttl}");
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_redis_golden_the_telemetry_read_hits_a_sample_and_a_miss_is_the_empty_sample() {
    use prost::Message;
    let mut raw = raw().await;
    let cache = cache().await;
    let server = Uuid::new_v4();
    let sample = grpc::TelemetrySample {
        server_id: server.to_string(),
        seq: 77,
        ..Default::default()
    };
    let _: () = raw
        .set_ex(
            format!("vezha:telemetry:{server}"),
            sample.encode_to_vec(),
            30,
        )
        .await
        .expect("SET");
    assert_eq!(
        crate::read_telemetry_from_redis(&cache, server).await,
        Some(sample)
    );
    // F-J (the integration batch, restoring the golden of the code before O2b): a miss reads as the EMPTY sample: a real Redis answers nil
    // and the read decoded the EMPTY vector (`Some(TelemetrySample::default())`). The adapter answers `None` for it; the call site maps it back
    assert_eq!(
        crate::read_telemetry_from_redis(&cache, Uuid::new_v4()).await,
        Some(crate::proto::v1::TelemetrySample::default()),
        "F-J"
    );
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_redis_golden_the_claim_leaves_a_key_with_the_seconds_left_and_a_second_replica_is_refused()
 {
    use crate::nonce_cache::Refused;
    let mut raw = raw().await;
    let a = guard_over(cache().await);
    let b = guard_over(cache().await);
    let server = Uuid::new_v4();
    let nonce = format!("nonce-{server}");
    assert_eq!(a.admit(server, &nonce, T0).await, Ok(()));
    // the key is the first 16 bytes of the SHA-256 of the nonce, in lower-case hex (the digest of the vector table of the plain golden
    // is computed the same way): look the key up through the server's own SCAN, not through this code's formatting
    let pattern = format!("vezha:hello-nonce:{server}:*");
    let found: Vec<String> = {
        let mut keys = Vec::new();
        let mut iter: redis::AsyncIter<String> = raw.scan_match(&pattern).await.expect("SCAN");
        while let Some(key) = iter.next_item().await {
            keys.push(key);
        }
        keys
    };
    assert_eq!(found.len(), 1, "{found:?}");
    let digest = found[0].rsplit(':').next().unwrap();
    assert_eq!(digest.len(), 32);
    assert!(
        digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    let value: String = raw.get(&found[0]).await.expect("GET");
    assert_eq!(value, "1");
    let ttl: i64 = raw.ttl(&found[0]).await.expect("TTL");
    assert!((148..=150).contains(&ttl), "ttl {ttl}");
    // another replica: refused, in both modes; the first claim's time to live is not extended
    assert_eq!(
        b.admit(server, &nonce, T0).await,
        Err(crate::nonce_cache::Replayed)
    );
    assert_eq!(
        b.admit_closed(server, &nonce, T0).await,
        Err(Refused::Replayed)
    );
    assert_eq!(b.redis_counters().0, 1);
    let ttl_after: i64 = raw.ttl(&found[0]).await.expect("TTL");
    assert!(ttl_after <= ttl, "{ttl_after} > {ttl}");
}
