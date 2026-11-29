//! VEZHA-36 O2b, plain tier (no Redis, real sockets, real time): what the start of a cache does when nothing useful answers at the other end.
//!
//! The four listeners of the F1 measurement (`## VEZHA-36 O2 QA and TL review`, section (3): 473 s, 478 s, 1415 s and "never" with the
//! client's default `ConnectionManager::new`) rebuilt with `tokio::net`:
//!
//! | listener | what the dependency did | what the cache does now |
//! |---|---|---|
//! | a refused port | 473 s | returns at once |
//! | an unresolvable host | 478 s | returns within the bound of one attempt |
//! | a blackholed address (a listener whose accept queue is full: the SYN is dropped) | 1415 s | returns at the bound of one attempt |
//! | a server that accepts and never answers | never | returns at the bound of one attempt |
//!
//! "Returns" means: `RedisCache::connect` gives back a cache that is NOT connected, every call on it is `Unavailable("not connected")`
//! with no wait, and the background task keeps trying (it connects when the server starts: `model_redis.rs`, `real_redis_startup.rs`).
//! The bound of one attempt is `ConnectPolicy::attempt_timeout` (2 s by default) plus its margin of 500 ms for what the client's own
//! timeouts do not cover (a resolver that never answers).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use uuid::Uuid;
use vezha_adapter_redis::{ATTEMPT_MARGIN, ConnectPolicy, RedisCache};
use vezha_application::{CacheError, CacheStore};

/// Starts a cache with the DEFAULT policy at `addr` and checks what every one of the four rows promises.
async fn start_and_check(addr: &str, at_least: Duration, at_most: Duration) -> RedisCache {
    let policy = ConnectPolicy::default();
    assert!(
        at_most <= policy.attempt_timeout + ATTEMPT_MARGIN + Duration::from_secs(1),
        "the bound under test is the policy's"
    );
    let started = Instant::now();
    let cache = tokio::time::timeout(Duration::from_secs(20), RedisCache::connect(addr))
        .await
        .expect("the start-up held the caller for 20 s: it is not bounded")
        .expect("an address the client can parse is a cache");
    let took = started.elapsed();
    eprintln!("startup_o2b: {addr}: the start-up returned after {took:?}");
    assert!(
        took >= at_least && took <= at_most,
        "{addr}: the start-up took {took:?}, expected {at_least:?}..={at_most:?}"
    );
    assert!(!cache.is_connected(), "{addr}");
    // every call is unavailable at once
    let calls = Instant::now();
    for _ in 0..3 {
        match cache.latest_telemetry(Uuid::new_v4()).await {
            Err(CacheError::Unavailable(text)) => assert_eq!(text, "not connected"),
            other => panic!("{addr}: {other:?}"),
        }
        match cache
            .claim_hello_nonce(Uuid::new_v4(), b"n", Duration::from_secs(30))
            .await
        {
            Err(CacheError::Unavailable(text)) => assert_eq!(text, "not connected"),
            other => panic!("{addr}: {other:?}"),
        }
    }
    assert!(
        calls.elapsed() < Duration::from_millis(500),
        "{addr}: six calls on a cache with no connection took {:?}",
        calls.elapsed()
    );
    cache
}

#[tokio::test]
async fn a_refused_port_starts_at_once() {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    start_and_check(
        &format!("127.0.0.1:{port}"),
        Duration::ZERO,
        Duration::from_millis(1500),
    )
    .await;
}

#[tokio::test]
async fn an_unresolvable_host_starts_within_the_bound_of_one_attempt() {
    // `.invalid` never resolves (RFC 6761); a resolver that is slow or mute is cut at the outer bound
    start_and_check(
        "no-such-host.vezha-o2b.invalid:6379",
        Duration::ZERO,
        ConnectPolicy::default().attempt_timeout + ATTEMPT_MARGIN + Duration::from_secs(1),
    )
    .await;
}

/// A listener whose accept queue is full, so that the next SYN is dropped: a blackholed address (Linux; the F1 measurement used the
/// same). Returns the listener (keep it alive), the connections that fill the queue and the address.
async fn blackhole() -> (TcpListener, Vec<std::net::TcpStream>, String) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let addr = listener.local_addr().unwrap();
    // fill the queue (and the SYN queue behind it): connections nobody accepts
    let mut fillers = Vec::new();
    for _ in 0..4 {
        // a connect that gives up after 300 ms: once the queue is full the SYN is not answered
        let attempt = tokio::task::spawn_blocking(move || {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300))
        })
        .await
        .unwrap();
        if let Ok(stream) = attempt {
            fillers.push(stream);
        }
    }
    (listener, fillers, addr.to_string())
}

#[tokio::test]
async fn a_blackholed_address_starts_at_the_bound_of_one_attempt() {
    let (_listener, _fillers, addr) = blackhole().await;
    // prove first that it IS a blackhole: a plain connect does not complete
    let probe = TcpStream::connect(&addr);
    assert!(
        tokio::time::timeout(Duration::from_millis(400), probe)
            .await
            .is_err(),
        "the address accepts connections: this is not a blackhole"
    );
    let policy = ConnectPolicy::default();
    start_and_check(
        &addr,
        policy.attempt_timeout - Duration::from_millis(100),
        policy.attempt_timeout + ATTEMPT_MARGIN + Duration::from_secs(1),
    )
    .await;
}

#[tokio::test]
async fn a_server_that_accepts_and_never_answers_starts_at_the_bound_of_one_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = held.clone();
    let accept = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            keep.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(stream);
        }
    });
    let policy = ConnectPolicy::default();
    start_and_check(
        &addr,
        policy.attempt_timeout - Duration::from_millis(100),
        policy.attempt_timeout + ATTEMPT_MARGIN + Duration::from_secs(1),
    )
    .await;
    assert!(
        !held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "the attempt did reach the server"
    );
    accept.abort();
}
