//! VEZHA-36 O2b: the start-up and the reconnect of the cache against a REAL Redis. Every test is `#[ignore]`d (run them with
//! `scripts/ci/adapter-redis-tests.sh`, `VEZHA_TEST_REDIS_URL` naming a DISPOSABLE server).
//!
//! The scenarios of decision (1) of O2b, each with a bound the test fails at (the F2 finding was 122 s for an outage of 4 s):
//!
//! * Redis starts LATER than the cache (the redeploy that starts the backend first): the cache is `unavailable` at once, then usable
//!   within one pause and one attempt, with no restart;
//! * Redis is cut mid-run and comes back (a restart of the server, as the client sees it: the listener closes and every connection is
//!   cut, then the same address answers again): every call during the outage is `unavailable` and takes no wait, and the first call
//!   after the return that is made succeeds within the bound;
//! * `CLIENT KILL` (the server drops the connection and stays up): the cache recovers within a call or two;
//! * the recovery does not depend on the traffic being steady (one call every 700 ms) and a Redis that flaps three times is used each time.
//!
//! The listener that can be closed and opened again on the same port is a TCP proxy in front of the real server (a test cannot restart
//! the container; the container restart itself was measured by hand and is in `## VEZHA-36 O2b`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vezha_adapter_redis::RedisCache;
use vezha_application::{CacheError, CacheStore};

const NEEDS: &str = "needs VEZHA_TEST_REDIS_URL (disposable Redis, see rust-backend/TESTING.md)";

fn upstream() -> String {
    std::env::var("VEZHA_TEST_REDIS_URL")
        .expect(NEEDS)
        .trim_end_matches('/')
        .trim_start_matches("redis://")
        .to_string()
}

/// How long the whole test binary may run: a wedged call would otherwise hold the run for ever.
const WHOLE_BINARY_BOUND: Duration = Duration::from_secs(280);

fn arm_watchdog() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(WHOLE_BINARY_BOUND);
            eprintln!("real_redis_startup: still running after {WHOLE_BINARY_BOUND:?}: a call is wedged; aborting the run");
            std::process::exit(101);
        });
    });
}

/// A TCP proxy to the real server that can be taken DOWN (the listener closes, every connection is cut: the port is refused) and UP
/// again on the same port.
struct Proxy {
    port: u16,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    accept: Option<JoinHandle<()>>,
    connections: Vec<JoinHandle<()>>,
}

impl Proxy {
    /// A proxy on a port of its own, UP.
    async fn up() -> Proxy {
        arm_watchdog();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let proxy = Proxy {
            port,
            state: Arc::new(Mutex::new(State::default())),
        };
        proxy.serve(listener);
        proxy
    }

    /// A proxy that is DOWN from the start (a port nothing listens on: refused).
    async fn down() -> Proxy {
        let proxy = Proxy::up().await;
        proxy.stop();
        proxy
    }

    fn serve(&self, listener: TcpListener) {
        let state = self.state.clone();
        let accepting = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let task = tokio::spawn(pipe(client));
                state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .connections
                    .push(task);
            }
        });
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accept = Some(accepting);
    }

    fn url(&self) -> String {
        format!("redis://127.0.0.1:{}", self.port)
    }

    /// The server goes away: the listener is closed and every connection is cut.
    fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(accept) = state.accept.take() {
            accept.abort();
        }
        for task in state.connections.drain(..) {
            task.abort();
        }
    }

    /// The server is back on the same address.
    async fn restart(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match TcpListener::bind(("127.0.0.1", self.port)).await {
                Ok(listener) => {
                    self.serve(listener);
                    return;
                }
                Err(error) => {
                    assert!(
                        Instant::now() < deadline,
                        "cannot bind the port again: {error}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn pipe(client: TcpStream) {
    let Ok(server) = TcpStream::connect(upstream()).await else {
        return;
    };
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let up = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = cr.read(&mut buf).await.unwrap_or(0);
            if n == 0 || sw.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    };
    let down = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = sr.read(&mut buf).await.unwrap_or(0);
            if n == 0 || cw.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    };
    tokio::select! { () = up => {}, () = down => {} }
}

fn unavailable(r: &Result<impl std::fmt::Debug, CacheError>) -> bool {
    matches!(r, Err(CacheError::Unavailable(_)))
}

/// One write that must succeed for the cache to count as usable.
async fn put(cache: &RedisCache, id: Uuid) -> Result<(), CacheError> {
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"o2b"), Duration::from_secs(30))
        .await
}

/// Calls `put` every `every` until one succeeds; returns how long that took and how many calls failed first. Fails at `bound`.
async fn until_usable(cache: &RedisCache, every: Duration, bound: Duration) -> (Duration, u32) {
    let started = Instant::now();
    let id = Uuid::new_v4();
    let mut failures = 0;
    loop {
        let call = Instant::now();
        match put(cache, id).await {
            Ok(()) => return (started.elapsed(), failures),
            Err(CacheError::Unavailable(_)) => failures += 1,
            Err(other) => panic!("{other:?}"),
        }
        assert!(
            started.elapsed() < bound,
            "still unusable after {:?} ({failures} calls failed, the last took {:?})",
            started.elapsed(),
            call.elapsed()
        );
        tokio::time::sleep(every).await;
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_a_redis_that_starts_later_is_used_without_a_restart_within_a_pause_and_an_attempt() {
    let proxy = Proxy::down().await;
    let started = Instant::now();
    let cache = RedisCache::connect(&proxy.url()).await.expect("a cache");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    assert!(!cache.is_connected());
    // let the background task reach its longest pause, then bring the server up
    tokio::time::sleep(Duration::from_secs(4)).await;
    let calls = Instant::now();
    assert!(unavailable(&put(&cache, Uuid::new_v4()).await));
    assert!(calls.elapsed() < Duration::from_millis(100));
    proxy.restart().await;
    let (took, failures) =
        until_usable(&cache, Duration::from_millis(50), Duration::from_secs(8)).await;
    eprintln!(
        "real_redis_startup: a Redis that started later was usable after {took:?} ({failures} calls failed first)"
    );
    // one pause of 2 s at the most and one attempt (1.8 s measured); the bound is three times that, for a runner under CPU burners; the
    // failure it catches is 118 s
    assert!(took < Duration::from_millis(6000), "{took:?}");
    assert!(cache.is_connected());
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_a_redis_that_is_restarted_mid_run_is_usable_again_within_seconds_not_minutes() {
    let proxy = Proxy::up().await;
    let cache = RedisCache::connect(&proxy.url()).await.expect("a cache");
    assert!(cache.is_connected());
    put(&cache, Uuid::new_v4()).await.expect("a healthy Redis");
    // the outage: 4 s, the length F2 measured (122 s to recover with the client's defaults)
    proxy.stop();
    let outage = Instant::now();
    let mut slowest = Duration::ZERO;
    let mut failed = 0;
    while outage.elapsed() < Duration::from_secs(4) {
        let call = Instant::now();
        assert!(unavailable(&put(&cache, Uuid::new_v4()).await));
        slowest = slowest.max(call.elapsed());
        failed += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!(
        "real_redis_startup: {failed} calls during an outage of 4 s, the slowest took {slowest:?}"
    );
    // a call during the outage costs no wait (the old manager made every call wait for its reconnect, up to the 2 s backstop)
    assert!(slowest < Duration::from_millis(1500), "{slowest:?}");
    proxy.restart().await;
    let (took, failures) =
        until_usable(&cache, Duration::from_millis(100), Duration::from_secs(10)).await;
    eprintln!(
        "real_redis_startup: usable {took:?} after the server came back ({failures} calls failed first)"
    );
    assert!(took < Duration::from_secs(6), "{took:?}");
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_a_server_that_kills_the_connection_is_used_again_on_the_next_call_or_two() {
    let cache = RedisCache::connect(&format!("redis://{}", upstream()))
        .await
        .expect("a cache");
    let mut admin = redis::aio::ConnectionManager::new(
        redis::Client::open(format!("redis://{}", upstream())).unwrap(),
    )
    .await
    .expect("an admin connection");
    for round in 0..4 {
        put(&cache, Uuid::new_v4()).await.expect("healthy");
        // kill every OTHER normal client (the cache's connection among them), keep this one
        let killed: i64 = redis::cmd("CLIENT")
            .arg("KILL")
            .arg("TYPE")
            .arg("normal")
            .arg("SKIPME")
            .arg("yes")
            .query_async(&mut admin)
            .await
            .expect("CLIENT KILL");
        assert!(killed >= 1, "round {round}: nothing was killed");
        let (took, failures) =
            until_usable(&cache, Duration::from_millis(20), Duration::from_secs(6)).await;
        eprintln!(
            "real_redis_startup: CLIENT KILL round {round}: usable after {took:?} ({failures} calls failed)"
        );
        assert!(failures <= 10, "round {round}: {failures} calls failed");
    }
}

#[tokio::test]
#[ignore = "needs a real Redis: VEZHA_TEST_REDIS_URL"]
async fn real_a_redis_that_flaps_three_times_is_used_each_time_with_sparse_traffic() {
    let proxy = Proxy::up().await;
    let cache = RedisCache::connect(&proxy.url()).await.expect("a cache");
    put(&cache, Uuid::new_v4()).await.expect("healthy");
    for flap in 0..3 {
        proxy.stop();
        // sparse traffic: one call every 700 ms, so the recovery cannot lean on a busy loop
        for _ in 0..3 {
            assert!(
                unavailable(&put(&cache, Uuid::new_v4()).await),
                "flap {flap}"
            );
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        proxy.restart().await;
        let (took, failures) =
            until_usable(&cache, Duration::from_millis(700), Duration::from_secs(12)).await;
        eprintln!(
            "real_redis_startup: flap {flap}: usable {took:?} after the return ({failures} calls failed)"
        );
        assert!(took < Duration::from_millis(6000), "flap {flap}: {took:?}");
    }
}
