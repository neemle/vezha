//! VEZHA-36 O2: `RedisCache` against a REAL Redis. Every test is `#[ignore]`d (the plain tier runs no server): run them with
//!
//! ```text
//! VEZHA_TEST_REDIS_URL=redis://<host>:6379 scripts/ci/adapter-redis-tests.sh
//! ```
//!
//! against a DISPOSABLE server (`docker run --rm --name r8o2-redis --network vezha165-net redis:7-alpine`; the recipe is in
//! `rust-backend/TESTING.md`, `## VEZHA-36 O2`): the contract tests flush their database, and every test writes keys under the real
//! prefixes (`vezha:telemetry:`, `vezha:hello-nonce:`). The URL carries no database: the two contract suites (which use FIXED server ids,
//! and whose claims would still be held on a second run within their time) take a database of their own (1 and 2) and flush it first; the
//! other tests use random ids in database 0.
//!
//! What runs here: the model check (`support::conformance`: the in-process server of the plain tests is held to THIS server), the contract
//! suites of `vezha-application` through the adapter (`port_contract_cache`, `port_contract_cache_expiry` with a real sleep), the keys,
//! values and times to live read back with a raw client, F5 (the miss, characterized against today's read), the clamp, the atomic
//! claim across connections, the classification of a real server error, and the bound and the recovery through a TCP proxy that can
//! swallow or cut the traffic.

mod support;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use redis::aio::ConnectionManager;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vezha_adapter_redis::{MAX_TTL_SECONDS, RedisCache, keys};
use vezha_application::testing::{port_contract_cache, port_contract_cache_expiry};
use vezha_application::{CacheError, CacheStore, NonceClaim};

const NEEDS: &str = "needs VEZHA_TEST_REDIS_URL (disposable Redis, see rust-backend/TESTING.md)";

fn base() -> String {
    let url = std::env::var("VEZHA_TEST_REDIS_URL").expect(NEEDS);
    url.trim_end_matches('/').to_string()
}

fn url_of(db: u8) -> String {
    format!("{}/{db}", base())
}

/// How long the whole test binary may run (the expiry contract sleeps about 11 s): a wedged call would otherwise hold the run for ever.
const WHOLE_BINARY_BOUND: Duration = Duration::from_secs(280);

fn arm_watchdog() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(WHOLE_BINARY_BOUND);
            eprintln!("real_redis: still running after {WHOLE_BINARY_BOUND:?}: a call is wedged; aborting the run");
            std::process::exit(101);
        });
    });
}

async fn manager_at(url: &str) -> ConnectionManager {
    arm_watchdog();
    let client = redis::Client::open(url.to_string()).expect("a redis URL");
    ConnectionManager::new(client)
        .await
        .expect("connect to the disposable Redis")
}

async fn raw_conn() -> ConnectionManager {
    manager_at(&url_of(0)).await
}

async fn cache_at(db: u8) -> RedisCache {
    arm_watchdog();
    RedisCache::connect(&url_of(db))
        .await
        .expect("connect to the disposable Redis")
}

async fn cache() -> RedisCache {
    cache_at(0).await
}

fn fresh_id() -> Uuid {
    Uuid::new_v4()
}

/// The hyphenated lower-case form of an id, written out from its bytes (independent of `Uuid`'s `Display`, which the adapter uses).
fn by_hand(id: Uuid) -> String {
    let b = id.as_bytes();
    let hex = |s: &[u8]| s.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16])
    )
}

fn sleeper() -> impl Fn(Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    |by| Box::pin(tokio::time::sleep(by))
}

fn unavailable_text<T: std::fmt::Debug>(r: Result<T, CacheError>) -> String {
    match r {
        Err(CacheError::Unavailable(text)) => text,
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

// ------------------------------------------------------------------------------------------------------ the model

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn the_semantics_the_plain_tests_model_are_the_real_servers() {
    let mut c = raw_conn().await;
    support::conformance(&mut c, &format!("o2conf:{}", fresh_id().simple())).await;
}

// -------------------------------------------------------------------------------------------------------- contracts

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn the_cache_contract_holds_on_a_real_redis() {
    let mut c = manager_at(&url_of(1)).await;
    support::ok::<()>(&mut c, &["FLUSHDB"]).await;
    let cache = cache_at(1).await;
    port_contract_cache(&cache).await;
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn the_expiry_contract_holds_on_a_real_redis_with_a_real_sleep() {
    let mut c = manager_at(&url_of(2)).await;
    support::ok::<()>(&mut c, &["FLUSHDB"]).await;
    let cache = cache_at(2).await;
    let wait = sleeper();
    port_contract_cache_expiry(&cache, &wait).await;
}

// ------------------------------------------------------------------------------------------------ keys, values, times

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_telemetry_write_leaves_the_key_the_value_and_the_time_a_raw_client_expects() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let id = fresh_id();
    let key = format!("vezha:telemetry:{}", by_hand(id));
    cache
        .put_latest_telemetry(
            id,
            Bytes::from_static(b"sample-bytes"),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert_eq!(
        support::ok::<Vec<u8>>(&mut c, &["GET", &key]).await,
        b"sample-bytes"
    );
    assert_eq!(
        support::ok::<String>(&mut c, &["TYPE", &key]).await,
        "string"
    );
    let ttl: i64 = support::ok(&mut c, &["TTL", &key]).await;
    assert!((28..=30).contains(&ttl), "EX 30: {ttl}");
    assert_eq!(keys::telemetry_key(id), key);
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_nonce_claim_leaves_the_key_the_value_one_and_the_time_a_raw_client_expects() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let id = fresh_id();
    let digest: Vec<u8> = (0xf0u8..=0xff).collect();
    let key = format!(
        "vezha:hello-nonce:{}:f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        by_hand(id)
    );
    assert_eq!(
        cache
            .claim_hello_nonce(id, &digest, Duration::from_secs(150))
            .await
            .unwrap(),
        NonceClaim::Fresh
    );
    assert_eq!(support::ok::<Vec<u8>>(&mut c, &["GET", &key]).await, b"1");
    let ttl: i64 = support::ok(&mut c, &["TTL", &key]).await;
    assert!((148..=150).contains(&ttl), "EX 150: {ttl}");
    assert_eq!(keys::hello_nonce_key(id, &digest), key);
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn only_the_expected_keys_exist_for_a_server_after_every_operation() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let id = fresh_id();
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"x"), Duration::from_secs(30))
        .await
        .unwrap();
    cache.latest_telemetry(id).await.unwrap();
    cache
        .claim_hello_nonce(id, &[1, 2, 3], Duration::from_secs(30))
        .await
        .unwrap();
    cache
        .claim_hello_nonce(id, &[1, 2, 3], Duration::from_secs(30))
        .await
        .unwrap();
    let mut found: Vec<String> =
        support::ok(&mut c, &["KEYS", &format!("*{}*", by_hand(id))]).await;
    found.sort();
    assert_eq!(
        found,
        vec![
            format!("vezha:hello-nonce:{}:010203", by_hand(id)),
            format!("vezha:telemetry:{}", by_hand(id)),
        ]
    );
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn the_time_to_live_is_whole_seconds_rounded_up_and_never_less_than_one() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    for (ttl, low_ms, high_ms) in [
        (Duration::ZERO, 1, 1000),
        (Duration::from_millis(1), 1, 1000),
        (Duration::from_millis(1000), 1, 1000),
        (Duration::from_millis(1001), 1001, 2000),
        (Duration::from_millis(2500), 2001, 3000),
        (Duration::from_secs(60), 59_000, 60_000),
    ] {
        let id = fresh_id();
        cache
            .put_latest_telemetry(id, Bytes::from_static(b"x"), ttl)
            .await
            .unwrap_or_else(|e| panic!("{ttl:?}: {e}"));
        let pttl: i64 = support::ok(&mut c, &["PTTL", &keys::telemetry_key(id)]).await;
        assert!((low_ms..=high_ms).contains(&pttl), "{ttl:?}: PTTL {pttl}");
        cache
            .claim_hello_nonce(id, b"n", ttl)
            .await
            .unwrap_or_else(|e| panic!("{ttl:?}: {e}"));
        let pttl: i64 = support::ok(&mut c, &["PTTL", &keys::hello_nonce_key(id, b"n")]).await;
        assert!(
            (low_ms..=high_ms).contains(&pttl),
            "claim {ttl:?}: PTTL {pttl}"
        );
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_zero_time_is_refused_by_redis_and_accepted_by_the_adapter_which_is_the_clamp() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let id = fresh_id();
    let key = keys::telemetry_key(id);
    // the reason for the clamp, from the server itself
    let error = support::fails(&mut c, &["SET", &key, "x", "EX", "0"]).await;
    assert_eq!(error.kind(), redis::ErrorKind::ResponseError);
    assert!(
        error
            .to_string()
            .to_ascii_lowercase()
            .contains("invalid expire time"),
        "{error}"
    );
    // and the adapter is not an error
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"x"), Duration::ZERO)
        .await
        .expect("a zero ttl is one second");
    assert!(cache.latest_telemetry(id).await.unwrap().is_some());
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_huge_time_is_clamped_to_a_century_and_redis_holds_it() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    for ttl in [
        Duration::MAX,
        Duration::from_secs(u64::MAX),
        Duration::from_secs(MAX_TTL_SECONDS + 1),
        Duration::from_secs(MAX_TTL_SECONDS),
    ] {
        let id = fresh_id();
        cache
            .put_latest_telemetry(id, Bytes::from_static(b"x"), ttl)
            .await
            .unwrap_or_else(|e| panic!("{ttl:?}: {e}"));
        let seconds: i64 = support::ok(&mut c, &["TTL", &keys::telemetry_key(id)]).await;
        assert!(
            (3_153_599_990..=3_153_600_000).contains(&seconds),
            "{ttl:?}: TTL {seconds}"
        );
        assert_eq!(
            cache.claim_hello_nonce(id, b"n", ttl).await.unwrap(),
            NonceClaim::Fresh
        );
    }
}

// ----------------------------------------------------------------------------------------------------------- F5

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn f5_todays_read_cannot_tell_a_miss_from_an_empty_sample_and_the_adapter_can() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let (missing, empty) = (fresh_id(), fresh_id());
    cache
        .put_latest_telemetry(empty, Bytes::new(), Duration::from_secs(30))
        .await
        .unwrap();

    // TODAY (`read_telemetry_from_redis`): the reply of GET is read as a `Vec<u8>`: a miss and an empty value are the same empty vector,
    // and `TelemetrySample::decode(&[])` succeeds, so a miss reads as `Some(empty sample)` and the live stream sends an empty event
    let legacy_miss: Vec<u8> = redis::cmd("GET")
        .arg(keys::telemetry_key(missing))
        .query_async(&mut c)
        .await
        .expect("a miss is Ok");
    let legacy_empty: Vec<u8> = redis::cmd("GET")
        .arg(keys::telemetry_key(empty))
        .query_async(&mut c)
        .await
        .expect("an empty value is Ok");
    assert_eq!(
        legacy_miss,
        Vec::<u8>::new(),
        "F5: a miss read as Vec<u8> is empty, not an error"
    );
    assert_eq!(
        legacy_miss, legacy_empty,
        "F5: today the two cannot be told apart"
    );

    // THE ADAPTER (the port): a miss is None, an empty value is a sample
    assert_eq!(cache.latest_telemetry(missing).await.unwrap(), None);
    assert_eq!(
        cache.latest_telemetry(empty).await.unwrap(),
        Some(Bytes::new())
    );
}

// ------------------------------------------------------------------------------------------------- atomicity, replay

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn of_many_concurrent_claims_across_two_connections_exactly_one_is_fresh() {
    // two caches = two connections = two replicas of the ingress
    let caches = Arc::new([cache().await, cache().await]);
    for round in 0..5u8 {
        let id = fresh_id();
        let mut tasks = Vec::new();
        for n in 0..64usize {
            let caches = caches.clone();
            tasks.push(tokio::spawn(async move {
                caches[n % 2]
                    .claim_hello_nonce(id, &[round], Duration::from_secs(30))
                    .await
                    .unwrap()
            }));
        }
        let mut fresh = 0;
        for task in tasks {
            if task.await.unwrap() == NonceClaim::Fresh {
                fresh += 1;
            }
        }
        assert_eq!(fresh, 1, "round {round}");
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_replay_leaves_the_time_of_the_first_claim_alone() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let id = fresh_id();
    let key = keys::hello_nonce_key(id, b"n");
    assert_eq!(
        cache
            .claim_hello_nonce(id, b"n", Duration::from_secs(100))
            .await
            .unwrap(),
        NonceClaim::Fresh
    );
    assert_eq!(
        cache
            .claim_hello_nonce(id, b"n", Duration::from_secs(5000))
            .await
            .unwrap(),
        NonceClaim::Replayed
    );
    let ttl: i64 = support::ok(&mut c, &["TTL", &key]).await;
    assert!(ttl <= 100, "a replay must not extend the claim: {ttl}");
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn digests_of_any_length_are_claims_of_their_own() {
    let cache = cache().await;
    let id = fresh_id();
    for digest in [
        Vec::new(),
        vec![0u8],
        vec![7u8; 16],
        vec![9u8; 32],
        vec![1u8; 1000],
    ] {
        assert_eq!(
            cache
                .claim_hello_nonce(id, &digest, Duration::from_secs(30))
                .await
                .unwrap(),
            NonceClaim::Fresh,
            "{}",
            digest.len()
        );
        assert_eq!(
            cache
                .claim_hello_nonce(id, &digest, Duration::from_secs(30))
                .await
                .unwrap(),
            NonceClaim::Replayed,
            "{}",
            digest.len()
        );
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn the_two_families_of_one_server_do_not_collide() {
    let cache = cache().await;
    let id = fresh_id();
    cache
        .put_latest_telemetry(
            id,
            Bytes::from_static(b"telemetry"),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert_eq!(
        cache
            .claim_hello_nonce(id, b"", Duration::from_secs(30))
            .await
            .unwrap(),
        NonceClaim::Fresh
    );
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap().as_deref(),
        Some(&b"telemetry"[..])
    );
}

// ------------------------------------------------------------------------------------------------- values, concurrency

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_binary_value_of_a_megabyte_round_trips_as_one_argument() {
    let cache = cache().await;
    let id = fresh_id();
    let big: Vec<u8> = (0..1_048_576usize)
        .map(|i| u8::try_from(i * 7 % 256).unwrap())
        .collect();
    cache
        .put_latest_telemetry(id, Bytes::from(big.clone()), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap().as_deref(),
        Some(big.as_slice())
    );
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn many_tasks_writing_and_reading_their_own_servers_see_their_own_samples() {
    let cache = Arc::new(cache().await);
    let mut tasks = Vec::new();
    for n in 0..16u32 {
        let cache = cache.clone();
        tasks.push(tokio::spawn(async move {
            let id = fresh_id();
            for i in 0..40u32 {
                let value = Bytes::from(format!("sample-{n}-{i}"));
                cache
                    .put_latest_telemetry(id, value.clone(), Duration::from_secs(30))
                    .await
                    .unwrap();
                assert_eq!(cache.latest_telemetry(id).await.unwrap(), Some(value));
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn calls_cancelled_at_random_points_leave_the_connection_consistent() {
    let cache = cache().await;
    let witness = fresh_id();
    for i in 0..300u64 {
        let id = fresh_id();
        let call =
            cache.put_latest_telemetry(id, Bytes::from(vec![7u8; 4096]), Duration::from_secs(30));
        // a caller's own bound firing at a different point of the call each time (some before it is sent, some after the reply)
        let _ = tokio::time::timeout(Duration::from_micros(i * 13 % 900), call).await;
    }
    // replies of the cancelled commands are discarded: a new pair still gets its own answers
    cache
        .put_latest_telemetry(
            witness,
            Bytes::from_static(b"witness"),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert_eq!(
        cache.latest_telemetry(witness).await.unwrap().as_deref(),
        Some(&b"witness"[..])
    );
    assert_eq!(cache.latest_telemetry(fresh_id()).await.unwrap(), None);
}

// ----------------------------------------------------------------------------------------------- a real server error

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_key_of_the_wrong_type_is_unavailable_by_its_code_word_and_says_nothing_else() {
    let cache = cache().await;
    let mut c = raw_conn().await;
    let id = fresh_id();
    support::ok::<i64>(
        &mut c,
        &["RPUSH", &keys::telemetry_key(id), "SECRET-LIST-ITEM"],
    )
    .await;
    let text = unavailable_text(cache.latest_telemetry(id).await);
    assert_eq!(text, "the server answered with the error WRONGTYPE");
    assert!(
        !text.contains("SECRET") && !text.contains("vezha"),
        "{text}"
    );
    // a plain SET replaces any type, so the write works over it; a claim finds the key and is a replay
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"now text"), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap().as_deref(),
        Some(&b"now text"[..])
    );
    let nonce_key = keys::hello_nonce_key(id, b"n");
    support::ok::<i64>(&mut c, &["RPUSH", &nonce_key, "x"]).await;
    assert_eq!(
        cache
            .claim_hello_nonce(id, b"n", Duration::from_secs(30))
            .await
            .unwrap(),
        NonceClaim::Replayed
    );
}

// ----------------------------------------------------------------------------------------------------- connection

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn both_address_forms_connect_and_a_database_in_the_url_is_selected() {
    let id = fresh_id();
    let bare = base().trim_start_matches("redis://").to_string();
    for addr in [bare, base(), url_of(0)] {
        let cache = RedisCache::connect(&addr)
            .await
            .unwrap_or_else(|| panic!("{addr}"));
        cache
            .put_latest_telemetry(id, Bytes::from_static(b"x"), Duration::from_secs(30))
            .await
            .unwrap();
    }
    // a different database does not see it
    let other = cache_at(3).await;
    assert_eq!(
        other.latest_telemetry(id).await.unwrap(),
        None,
        "database 3 is not database 0"
    );
    assert!(cache().await.latest_telemetry(id).await.unwrap().is_some());
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn nothing_listening_is_a_cache_that_is_not_connected_and_says_unavailable() {
    // without the bound of the attempt this call would wait minutes (the client retries a refused connection inside the call: connect.rs)
    let started = Instant::now();
    let cache = RedisCache::connect("127.0.0.1:1")
        .await
        .expect("a cache, not connected");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(!cache.is_connected());
    assert_eq!(
        unavailable_text(cache.latest_telemetry(fresh_id()).await),
        "not connected"
    );
}

// ------------------------------------------------------------------------------- the bound and the recovery (a proxy)

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Forward,
    /// Accept, read and discard: the server "accepted the command and never answers".
    Blackhole,
}

struct Proxy {
    port: u16,
    mode: Arc<Mutex<Mode>>,
    connections: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept: JoinHandle<()>,
}

fn upstream() -> String {
    base().trim_start_matches("redis://").to_string()
}

impl Proxy {
    async fn start() -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the proxy");
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(Mutex::new(Mode::Forward));
        let connections: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let (m, conns) = (mode.clone(), connections.clone());
        let accept = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let task = tokio::spawn(pipe(client, m.clone()));
                conns
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(task);
            }
        });
        Proxy {
            port,
            mode,
            connections,
            accept,
        }
    }

    fn url(&self) -> String {
        format!("redis://127.0.0.1:{}", self.port)
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner) = mode;
    }

    /// Closes every connection through the proxy; new ones are accepted.
    fn cut(&self) {
        for task in self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.cut();
        self.accept.abort();
    }
}

async fn pipe(client: TcpStream, mode: Arc<Mutex<Mode>>) {
    let Ok(server) = TcpStream::connect(upstream()).await else {
        return;
    };
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let m1 = mode.clone();
    let up = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = cr.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            if *m1.lock().unwrap_or_else(PoisonError::into_inner) == Mode::Forward
                && sw.write_all(&buf[..n]).await.is_err()
            {
                return;
            }
        }
    };
    let down = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = sr.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            if *mode.lock().unwrap_or_else(PoisonError::into_inner) == Mode::Forward
                && cw.write_all(&buf[..n]).await.is_err()
            {
                return;
            }
        }
    };
    tokio::select! { () = up => {}, () = down => {} }
}

async fn through(proxy: &Proxy) -> RedisCache {
    arm_watchdog();
    RedisCache::connect(&proxy.url())
        .await
        .expect("connect through the proxy")
        .with_timeout(Duration::from_millis(400))
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_real_redis_that_stops_answering_is_unavailable_at_the_bound() {
    let proxy = Proxy::start().await;
    let cache = through(&proxy).await;
    let id = fresh_id();
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"ok"), Duration::from_secs(30))
        .await
        .unwrap();
    proxy.set(Mode::Blackhole);
    for what in 0..3 {
        let started = Instant::now();
        // the test bounds the call itself: an adapter with no bound of its own would wait for ever on a server that never answers
        let bound = Duration::from_secs(10);
        let text = match what {
            0 => unavailable_text(
                tokio::time::timeout(
                    bound,
                    cache.put_latest_telemetry(
                        id,
                        Bytes::from_static(b"x"),
                        Duration::from_secs(30),
                    ),
                )
                .await
                .expect("the call held the caller: no bound"),
            ),
            1 => unavailable_text(
                tokio::time::timeout(bound, cache.latest_telemetry(id))
                    .await
                    .expect("the call held the caller: no bound"),
            ),
            _ => unavailable_text(
                tokio::time::timeout(
                    bound,
                    cache.claim_hello_nonce(id, b"n", Duration::from_secs(30)),
                )
                .await
                .expect("the call held the caller: no bound"),
            ),
        };
        let took = started.elapsed();
        assert_eq!(text, "the command did not answer within its bound");
        assert!(
            took >= Duration::from_millis(380) && took < Duration::from_millis(2500),
            "call {what}: {took:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn a_real_redis_connection_that_is_cut_is_unavailable_and_the_cache_recovers_on_its_own() {
    let proxy = Proxy::start().await;
    let cache = through(&proxy).await;
    let id = fresh_id();
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"kept"), Duration::from_secs(30))
        .await
        .unwrap();
    proxy.cut();
    // the first call after the cut may fail (the connection is dead) or already ride the manager's reconnect; within a few calls the
    // data the server kept is read again, with no restart (the reason the backend uses a ConnectionManager)
    let mut failures = 0;
    let mut got = None;
    for _ in 0..60 {
        match cache.latest_telemetry(id).await {
            Ok(v) => {
                got = Some(v);
                break;
            }
            Err(CacheError::Unavailable(text)) => {
                failures += 1;
                assert!(!text.is_empty());
            }
            Err(other) => panic!("{other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        got.expect("the manager reconnected").as_deref(),
        Some(&b"kept"[..]),
        "after {failures} failures"
    );
}
