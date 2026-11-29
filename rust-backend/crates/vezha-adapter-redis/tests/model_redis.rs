//! VEZHA-36 O2, plain tier: the adapter through a REAL `redis` `ConnectionManager` against an in-process RESP server (`Model`) that
//! behaves like Redis 7 on the commands the adapter uses (`SET [NX] [EX]`, `GET`, `TTL`, `RPUSH`, the client's handshake) and whose
//! clock the test moves by hand, so a time to live is exercised without sleeping. The model is held to a real server by
//! `support::conformance`, which `tests/real_redis.rs` runs against Redis itself.
//!
//! What this file proves that the units cannot: the bytes of every command the adapter sends (names, argument order, the binary
//! value as ONE argument, the time in seconds), the reading of each reply (`+OK`, nil, bulk, an error, a reply of the wrong type),
//! the contract suites of the application crate through the adapter, the bound on a command that never answers, the recovery after
//! a dropped connection, and that a call can be cancelled without harming the next one.

mod support;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vezha_adapter_redis::{
    ConnectPolicy, DEFAULT_COMMAND_TIMEOUT, DisabledCache, MAX_TTL_SECONDS, RedisCache, keys,
};
use vezha_application::testing::{port_contract_cache, port_contract_cache_expiry};
use vezha_application::{CacheError, CacheStore, NonceClaim};

// ------------------------------------------------------------------------------------------------------------- the model

enum Value {
    Text(Vec<u8>),
    List(Vec<Vec<u8>>),
}

struct Entry {
    value: Value,
    /// The millisecond (of the model's clock) after which the key is gone.
    expires_ms: Option<i64>,
}

/// What the model does to the next data commands (`SET`, `GET`, `RPUSH`, `TTL`; the handshake is never touched).
#[derive(Clone)]
enum Fault {
    None,
    /// Read the command and never answer.
    Stall,
    /// Close the connection after reading the command.
    Close,
    /// Answer these bytes instead of the real answer.
    Raw(Vec<u8>),
    /// Answer after this long (in order: the connection is blocked meanwhile).
    Delay(Duration),
}

struct Shared {
    keys: Mutex<HashMap<Vec<u8>, Entry>>,
    now_ms: AtomicU64,
    fault: Mutex<Fault>,
    log: Mutex<Vec<Vec<Vec<u8>>>>,
    connections: AtomicUsize,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

struct Model {
    port: u16,
    shared: Arc<Shared>,
}

fn simple(text: &str) -> Vec<u8> {
    format!("+{text}\r\n").into_bytes()
}

fn error(text: &str) -> Vec<u8> {
    format!("-{text}\r\n").into_bytes()
}

fn int(n: i64) -> Vec<u8> {
    format!(":{n}\r\n").into_bytes()
}

fn bulk(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("${}\r\n", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

const NIL: &[u8] = b"$-1\r\n";
const SYNTAX: &str = "ERR syntax error";
const NOT_INT: &str = "ERR value is not an integer or out of range";
const WRONGTYPE: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";

impl Shared {
    fn now(&self) -> i64 {
        i64::try_from(self.now_ms.load(Ordering::SeqCst)).unwrap()
    }

    /// The live entry of `key`: a key past its time is deleted when it is looked at (Redis: expired when `now > when`).
    fn live<'a>(&self, keys: &'a mut HashMap<Vec<u8>, Entry>, key: &[u8]) -> Option<&'a mut Entry> {
        let gone = keys
            .get(key)
            .is_some_and(|e| e.expires_ms.is_some_and(|at| self.now() > at));
        if gone {
            keys.remove(key);
        }
        keys.get_mut(key)
    }

    fn execute(&self, args: &[Vec<u8>]) -> Vec<u8> {
        let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        match name.as_str() {
            "SET" => self.set(&mut keys, args),
            "GET" if args.len() == 2 => match self.live(&mut keys, &args[1]) {
                None => NIL.to_vec(),
                Some(Entry {
                    value: Value::Text(bytes),
                    ..
                }) => bulk(bytes),
                Some(_) => error(WRONGTYPE),
            },
            "TTL" if args.len() == 2 => match self.live(&mut keys, &args[1]) {
                None => int(-2),
                Some(Entry {
                    expires_ms: None, ..
                }) => int(-1),
                Some(Entry {
                    expires_ms: Some(at),
                    ..
                }) => int((*at - self.now() + 500) / 1000),
            },
            "RPUSH" if args.len() >= 3 => {
                let entry = self.live(&mut keys, &args[1]);
                match entry {
                    Some(Entry {
                        value: Value::List(items),
                        ..
                    }) => {
                        items.extend_from_slice(&args[2..]);
                        int(i64::try_from(items.len()).unwrap())
                    }
                    Some(_) => error(WRONGTYPE),
                    None => {
                        let items = args[2..].to_vec();
                        let len = items.len();
                        keys.insert(
                            args[1].clone(),
                            Entry {
                                value: Value::List(items),
                                expires_ms: None,
                            },
                        );
                        int(i64::try_from(len).unwrap())
                    }
                }
            }
            "CLIENT" | "SELECT" | "AUTH" => simple("OK"),
            "PING" => simple("PONG"),
            other => error(&format!(
                "ERR unknown command '{other}', with args beginning with: "
            )),
        }
    }

    fn set(&self, keys: &mut HashMap<Vec<u8>, Entry>, args: &[Vec<u8>]) -> Vec<u8> {
        if args.len() < 3 {
            return error("ERR wrong number of arguments for 'set' command");
        }
        let (mut nx, mut xx) = (false, false);
        let mut expiry: Option<(bool, i64)> = None; // (seconds?, amount)
        let mut i = 3;
        while i < args.len() {
            match String::from_utf8_lossy(&args[i])
                .to_ascii_uppercase()
                .as_str()
            {
                "NX" if !xx => nx = true,
                "XX" if !nx => xx = true,
                unit @ ("EX" | "PX") if expiry.is_none() => {
                    i += 1;
                    let Some(raw) = args.get(i) else {
                        return error(SYNTAX);
                    };
                    let Ok(amount) = String::from_utf8_lossy(raw).parse::<i64>() else {
                        return error(NOT_INT);
                    };
                    expiry = Some((unit == "EX", amount));
                }
                _ => return error(SYNTAX),
            }
            i += 1;
        }
        let expires_ms = match expiry {
            None => None,
            Some((seconds, amount)) => {
                let invalid = error("ERR invalid expire time in 'set' command");
                if amount <= 0 {
                    return invalid;
                }
                let Some(ms) = (if seconds {
                    amount.checked_mul(1000)
                } else {
                    Some(amount)
                }) else {
                    return invalid;
                };
                let Some(at) = ms.checked_add(self.now()) else {
                    return invalid;
                };
                Some(at)
            }
        };
        let exists = self.live(keys, &args[1]).is_some();
        if (nx && exists) || (xx && !exists) {
            return NIL.to_vec();
        }
        keys.insert(
            args[1].clone(),
            Entry {
                value: Value::Text(args[2].clone()),
                expires_ms,
            },
        );
        simple("OK")
    }
}

async fn read_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Option<String> {
    let mut line = String::new();
    match reader.read_line(&mut line).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end().to_string()),
    }
}

async fn read_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Option<Vec<Vec<u8>>> {
    let header = read_line(reader).await?;
    let count: usize = header.strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let len: usize = read_line(reader).await?.strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; len + 2];
        reader.read_exact(&mut buf).await.ok()?;
        buf.truncate(len);
        args.push(buf);
    }
    Some(args)
}

async fn serve(shared: Arc<Shared>, stream: TcpStream) {
    shared.connections.fetch_add(1, Ordering::SeqCst);
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    while let Some(args) = read_command(&mut reader).await {
        shared
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(args.clone());
        let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        let data = matches!(name.as_str(), "SET" | "GET" | "RPUSH" | "TTL");
        let fault = if data {
            shared
                .fault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        } else {
            Fault::None
        };
        let reply = match fault {
            Fault::None => shared.execute(&args),
            Fault::Stall => continue,
            Fault::Close => return,
            Fault::Raw(bytes) => bytes,
            Fault::Delay(pause) => {
                let reply = shared.execute(&args);
                tokio::time::sleep(pause).await;
                reply
            }
        };
        if write.write_all(&reply).await.is_err() {
            return;
        }
    }
}

impl Model {
    async fn start() -> Model {
        Model::start_on(0).await
    }

    /// The model on a given port (0: any), so that a server can come up LATER on the address a cache was told about.
    async fn start_on(port: u16) -> Model {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind the model");
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            keys: Mutex::new(HashMap::new()),
            now_ms: AtomicU64::new(1_800_000_000_000),
            fault: Mutex::new(Fault::None),
            log: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            tasks: Mutex::new(Vec::new()),
        });
        let accepting = shared.clone();
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let task = tokio::spawn(serve(accepting.clone(), stream));
                accepting
                    .tasks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(task);
            }
        });
        shared
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(accept);
        Model { port, shared }
    }

    fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The server goes away: the listener and every connection are closed.
    fn shutdown(&self) {
        for task in self
            .shared
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
    }

    fn advance(&self, by: Duration) {
        self.shared
            .now_ms
            .fetch_add(u64::try_from(by.as_millis()).unwrap(), Ordering::SeqCst);
    }

    fn fault(&self, fault: Fault) {
        *self
            .shared
            .fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fault;
    }

    /// The commands received so far, the client's own handshake left out, as text (binary arguments lossy).
    fn data_commands(&self) -> Vec<Vec<String>> {
        self.shared
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|c| !matches!(c[0].as_slice(), b"CLIENT" | b"SELECT" | b"AUTH" | b"PING"))
            .map(|c| {
                c.iter()
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect()
            })
            .collect()
    }

    /// The raw arguments of the last data command.
    fn last_command(&self) -> Vec<Vec<u8>> {
        self.shared
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rfind(|c| !matches!(c[0].as_slice(), b"CLIENT" | b"SELECT" | b"AUTH" | b"PING"))
            .cloned()
            .expect("a data command was sent")
    }

    fn key_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .shared
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .collect();
        names.sort();
        names
    }

    fn value_of(&self, key: &str) -> Option<Vec<u8>> {
        match self
            .shared
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key.as_bytes())
        {
            Some(Entry {
                value: Value::Text(bytes),
                ..
            }) => Some(bytes.clone()),
            _ => None,
        }
    }

    async fn cache(&self) -> RedisCache {
        RedisCache::connect(&self.addr())
            .await
            .expect("connect to the model")
    }

    async fn manager(&self) -> redis::aio::ConnectionManager {
        let client = redis::Client::open(format!("redis://{}", self.addr())).unwrap();
        redis::aio::ConnectionManager::new(client)
            .await
            .expect("connect to the model")
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn server(n: u128) -> Uuid {
    Uuid::from_u128(0x5e17_0000_0000_0000_0000_0000_0000_0000 | n)
}

/// A call that must give up by itself: an adapter with no bound would wait for ever on a server that never answers, so the TEST
/// bounds the call and fails with the reason instead of hanging.
async fn within<T>(call: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .expect("the call held the caller for 10 s: the adapter has no bound of its own")
}

fn is_unavailable(r: &Result<impl std::fmt::Debug, CacheError>) -> bool {
    matches!(r, Err(CacheError::Unavailable(_)))
}

fn unavailable_text<T: std::fmt::Debug>(r: Result<T, CacheError>) -> String {
    match r {
        Err(CacheError::Unavailable(text)) => text,
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

// ----------------------------------------------------------------------------------------------- the model is a Redis

#[tokio::test]
async fn the_model_behaves_like_redis_on_what_the_adapter_depends_on() {
    let model = Model::start().await;
    let mut c = model.manager().await;
    support::conformance(&mut c, "model").await;
}

#[tokio::test]
async fn the_model_expires_a_key_when_its_clock_passes_the_time() {
    let model = Model::start().await;
    let mut c = model.manager().await;
    support::ok::<()>(&mut c, &["SET", "k", "v", "EX", "10"]).await;
    model.advance(Duration::from_secs(10));
    assert_eq!(
        support::ok::<Option<Vec<u8>>>(&mut c, &["GET", "k"]).await,
        Some(b"v".to_vec()),
        "at the instant: still there"
    );
    model.advance(Duration::from_millis(1));
    assert_eq!(
        support::ok::<Option<Vec<u8>>>(&mut c, &["GET", "k"]).await,
        None,
        "one millisecond later: gone"
    );
}

// -------------------------------------------------------------------------------------------------- the contract suites

#[tokio::test]
async fn the_cache_contract_holds_through_the_adapter() {
    let model = Model::start().await;
    let cache = model.cache().await;
    port_contract_cache(&cache).await;
}

#[tokio::test]
async fn the_expiry_contract_holds_through_the_adapter_on_the_models_clock() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let wait = |by: Duration| -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
        model.advance(by);
        Box::pin(async {})
    };
    port_contract_cache_expiry(&cache, &wait).await;
}

// ----------------------------------------------------------------------------------------------- the bytes on the wire

#[tokio::test]
async fn a_telemetry_write_is_set_key_value_ex_seconds() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(1);
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"sample"), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        model.data_commands(),
        vec![vec![
            "SET".to_string(),
            "vezha:telemetry:5e170000-0000-0000-0000-000000000001".to_string(),
            "sample".to_string(),
            "EX".to_string(),
            "30".to_string()
        ]]
    );
    assert_eq!(
        model
            .value_of("vezha:telemetry:5e170000-0000-0000-0000-000000000001")
            .as_deref(),
        Some(&b"sample"[..])
    );
}

#[tokio::test]
async fn a_binary_sample_is_one_argument_and_arrives_intact() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(2);
    let all: Vec<u8> = (0..=255u8).chain((0..=255u8).rev()).collect();
    cache
        .put_latest_telemetry(id, Bytes::from(all.clone()), Duration::from_secs(30))
        .await
        .unwrap();
    let sent = model.last_command();
    assert_eq!(
        sent.len(),
        5,
        "SET key value EX n: the value is one argument"
    );
    assert_eq!(sent[2], all);
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap().as_deref(),
        Some(all.as_slice())
    );
}

#[tokio::test]
async fn an_empty_sample_is_still_one_argument() {
    let model = Model::start().await;
    let cache = model.cache().await;
    cache
        .put_latest_telemetry(server(3), Bytes::new(), Duration::from_secs(30))
        .await
        .unwrap();
    let sent = model.last_command();
    assert_eq!(
        sent.len(),
        5,
        "an empty value is an argument, not a missing one"
    );
    assert_eq!(sent[2], Vec::<u8>::new());
}

#[tokio::test]
async fn a_telemetry_read_is_get_key_and_nothing_else() {
    let model = Model::start().await;
    let cache = model.cache().await;
    assert_eq!(cache.latest_telemetry(server(4)).await.unwrap(), None);
    assert_eq!(
        model.data_commands(),
        vec![vec![
            "GET".to_string(),
            "vezha:telemetry:5e170000-0000-0000-0000-000000000004".to_string()
        ]]
    );
}

#[tokio::test]
async fn a_nonce_claim_is_set_key_one_nx_ex_seconds_in_that_order() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let digest: Vec<u8> = (0u8..16).collect();
    let got = cache
        .claim_hello_nonce(server(5), &digest, Duration::from_secs(150))
        .await
        .unwrap();
    assert_eq!(got, NonceClaim::Fresh);
    assert_eq!(
        model.data_commands(),
        vec![vec![
            "SET".to_string(),
            "vezha:hello-nonce:5e170000-0000-0000-0000-000000000005:000102030405060708090a0b0c0d0e0f".to_string(),
            "1".to_string(),
            "NX".to_string(),
            "EX".to_string(),
            "150".to_string()
        ]]
    );
}

#[tokio::test]
async fn the_time_to_live_goes_out_in_whole_seconds_rounded_up_one_at_least_a_century_at_most() {
    let model = Model::start().await;
    let cache = model.cache().await;
    for (ttl, sent) in [
        (Duration::ZERO, "1"),
        (Duration::from_millis(1), "1"),
        (Duration::from_millis(1000), "1"),
        (Duration::from_millis(1001), "2"),
        (Duration::from_millis(2500), "3"),
        (Duration::from_secs(30), "30"),
        (Duration::from_secs(MAX_TTL_SECONDS), "3153600000"),
        (Duration::from_secs(MAX_TTL_SECONDS + 1), "3153600000"),
        (Duration::from_secs(u64::MAX), "3153600000"),
        (Duration::MAX, "3153600000"),
    ] {
        cache
            .put_latest_telemetry(server(6), Bytes::from_static(b"x"), ttl)
            .await
            .unwrap_or_else(|e| panic!("{ttl:?}: {e}"));
        assert_eq!(model.last_command()[4], sent.as_bytes(), "put {ttl:?}");
        cache
            .claim_hello_nonce(server(6), b"d", ttl)
            .await
            .unwrap_or_else(|e| panic!("{ttl:?}: {e}"));
        assert_eq!(model.last_command()[5], sent.as_bytes(), "claim {ttl:?}");
        model.advance(Duration::from_secs(MAX_TTL_SECONDS + 10));
    }
}

#[tokio::test]
async fn only_the_two_key_families_are_ever_written() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let (a, b) = (server(7), server(8));
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"1"), Duration::from_secs(30))
        .await
        .unwrap();
    cache
        .put_latest_telemetry(b, Bytes::from_static(b"2"), Duration::from_secs(30))
        .await
        .unwrap();
    cache
        .claim_hello_nonce(a, &[0xde, 0xad], Duration::from_secs(5))
        .await
        .unwrap();
    cache.latest_telemetry(a).await.unwrap();
    assert_eq!(
        model.key_names(),
        vec![
            keys::hello_nonce_key(a, &[0xde, 0xad]),
            keys::telemetry_key(a),
            keys::telemetry_key(b),
        ]
    );
    assert_eq!(
        keys::hello_nonce_key(a, &[0xde, 0xad]),
        "vezha:hello-nonce:5e170000-0000-0000-0000-000000000007:dead"
    );
    for name in model.key_names() {
        assert!(
            name.starts_with("vezha:telemetry:") || name.starts_with("vezha:hello-nonce:"),
            "{name}"
        );
    }
}

// ----------------------------------------------------------------------------------------------- the replies, read

#[tokio::test]
async fn a_miss_is_none_and_an_empty_value_is_some_empty() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(9);
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap(),
        None,
        "F5: a miss is None"
    );
    cache
        .put_latest_telemetry(id, Bytes::new(), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap(),
        Some(Bytes::new()),
        "a stored empty value is a sample, not a miss"
    );
    model.advance(Duration::from_secs(31));
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap(),
        None,
        "an expired sample is a miss"
    );
}

#[tokio::test]
async fn a_newer_sample_replaces_the_older_and_servers_are_independent() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let (a, b) = (server(10), server(11));
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"old"), Duration::from_secs(30))
        .await
        .unwrap();
    cache
        .put_latest_telemetry(a, Bytes::from_static(b"new"), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.latest_telemetry(a).await.unwrap().as_deref(),
        Some(&b"new"[..])
    );
    assert_eq!(cache.latest_telemetry(b).await.unwrap(), None);
}

#[tokio::test]
async fn a_nonce_is_fresh_once_a_replay_after_and_free_again_when_its_time_has_passed() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let (a, b) = (server(12), server(13));
    let ttl = Duration::from_secs(150);
    assert_eq!(
        cache.claim_hello_nonce(a, b"n", ttl).await.unwrap(),
        NonceClaim::Fresh
    );
    assert_eq!(
        cache.claim_hello_nonce(a, b"n", ttl).await.unwrap(),
        NonceClaim::Replayed
    );
    assert_eq!(
        cache.claim_hello_nonce(b, b"n", ttl).await.unwrap(),
        NonceClaim::Fresh,
        "another server"
    );
    assert_eq!(
        cache.claim_hello_nonce(a, b"m", ttl).await.unwrap(),
        NonceClaim::Fresh,
        "another digest"
    );
    model.advance(Duration::from_secs(100));
    assert_eq!(
        cache.claim_hello_nonce(a, b"n", ttl).await.unwrap(),
        NonceClaim::Replayed,
        "the replay did not extend the claim"
    );
    model.advance(Duration::from_secs(51));
    assert_eq!(
        cache.claim_hello_nonce(a, b"n", ttl).await.unwrap(),
        NonceClaim::Fresh,
        "150 s after the FIRST claim"
    );
}

#[tokio::test]
async fn of_many_concurrent_claims_of_one_nonce_exactly_one_is_fresh() {
    let model = Model::start().await;
    let cache = Arc::new(model.cache().await);
    let id = server(14);
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let cache = cache.clone();
        tasks.push(tokio::spawn(async move {
            cache
                .claim_hello_nonce(id, b"same", Duration::from_secs(150))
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
    assert_eq!(fresh, 1);
}

#[tokio::test]
async fn concurrent_writers_and_readers_each_see_their_own_server() {
    let model = Model::start().await;
    let cache = Arc::new(model.cache().await);
    let mut tasks = Vec::new();
    for n in 0..32u128 {
        let cache = cache.clone();
        tasks.push(tokio::spawn(async move {
            let id = server(100 + n);
            let value = Bytes::from(format!("sample-{n}"));
            cache
                .put_latest_telemetry(id, value.clone(), Duration::from_secs(30))
                .await
                .unwrap();
            assert_eq!(cache.latest_telemetry(id).await.unwrap(), Some(value));
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

// ----------------------------------------------------------------------------------------------- failures, classified

#[tokio::test]
async fn a_server_error_is_unavailable_with_its_code_word_and_nothing_of_the_key_or_the_value() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(20);
    for (reply, word) in [
        ("-ERR something SECRET-VALUE vezha:telemetry:x\r\n", "ERR"),
        ("-OOM command not allowed SECRET-VALUE\r\n", "OOM"),
        ("-LOADING Redis is loading SECRET-VALUE\r\n", "LOADING"),
        ("-READONLY read only SECRET-VALUE\r\n", "READONLY"),
        ("-MISCONF cannot persist SECRET-VALUE\r\n", "MISCONF"),
    ] {
        model.fault(Fault::Raw(reply.as_bytes().to_vec()));
        let put = unavailable_text(
            cache
                .put_latest_telemetry(
                    id,
                    Bytes::from_static(b"SECRET-VALUE"),
                    Duration::from_secs(30),
                )
                .await,
        );
        let get = unavailable_text(cache.latest_telemetry(id).await);
        let claim = unavailable_text(
            cache
                .claim_hello_nonce(id, b"SECRET-VALUE", Duration::from_secs(30))
                .await,
        );
        for text in [put, get, claim] {
            assert_eq!(text, format!("the server answered with the error {word}"));
        }
    }
}

#[tokio::test]
async fn wrongtype_on_the_telemetry_key_is_unavailable_and_a_claim_on_such_a_key_is_a_replay() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let mut c = model.manager().await;
    let id = server(21);
    support::ok::<i64>(&mut c, &["RPUSH", &keys::telemetry_key(id), "SECRET-VALUE"]).await;
    let text = unavailable_text(cache.latest_telemetry(id).await);
    assert_eq!(text, "the server answered with the error WRONGTYPE");
    let list_key = keys::hello_nonce_key(id, b"n");
    support::ok::<i64>(&mut c, &["RPUSH", &list_key, "x"]).await;
    assert_eq!(
        cache
            .claim_hello_nonce(id, b"n", Duration::from_secs(5))
            .await
            .unwrap(),
        NonceClaim::Replayed
    );
}

#[tokio::test]
async fn a_reply_of_the_wrong_type_is_unavailable_and_does_not_echo_the_reply() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(22);
    // a GET answered with an array: not a string, not nil
    model.fault(Fault::Raw(
        b"*2\r\n$13\r\nSECRET-VALUE!\r\n$1\r\nx\r\n".to_vec(),
    ));
    let text = unavailable_text(cache.latest_telemetry(id).await);
    assert!(!text.contains("SECRET"), "{text}");
    assert_eq!(text, "type error");
}

#[tokio::test]
async fn a_connection_that_closes_on_a_command_is_unavailable_and_the_next_call_works() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(23);
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"kept"), Duration::from_secs(30))
        .await
        .unwrap();
    model.fault(Fault::Close);
    let r = cache.latest_telemetry(id).await;
    assert!(is_unavailable(&r), "{r:?}");
    model.fault(Fault::None);
    // the manager reconnects on its own: within a few calls it works again, with the data the server kept
    let mut got = None;
    for _ in 0..40 {
        if let Ok(v) = cache.latest_telemetry(id).await {
            got = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        got.expect("the manager reconnected").as_deref(),
        Some(&b"kept"[..])
    );
    assert!(
        model.shared.connections.load(Ordering::SeqCst) >= 2,
        "a new connection was made"
    );
}

#[tokio::test]
async fn a_server_that_is_gone_is_unavailable_within_the_bound() {
    let model = Model::start().await;
    let cache = model.cache().await.with_timeout(Duration::from_millis(400));
    cache.latest_telemetry(server(24)).await.unwrap();
    model.shutdown();
    let started = Instant::now();
    let r = cache.latest_telemetry(server(24)).await;
    assert!(is_unavailable(&r), "{r:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

// ----------------------------------------------------------------------------------------------------- the bound

#[tokio::test]
async fn a_command_that_never_answers_is_unavailable_at_the_bound_not_before_not_much_after() {
    let model = Model::start().await;
    let cache = model.cache().await.with_timeout(Duration::from_millis(300));
    model.fault(Fault::Stall);
    for what in ["put", "get", "claim"] {
        let started = Instant::now();
        let text = match what {
            "put" => unavailable_text(
                within(cache.put_latest_telemetry(
                    server(30),
                    Bytes::from_static(b"x"),
                    Duration::from_secs(30),
                ))
                .await,
            ),
            "get" => unavailable_text(within(cache.latest_telemetry(server(30))).await),
            _ => unavailable_text(
                within(cache.claim_hello_nonce(server(30), b"n", Duration::from_secs(30))).await,
            ),
        };
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(290),
            "{what} gave up early: {took:?}"
        );
        assert!(
            took < Duration::from_millis(1500),
            "{what} held the caller: {took:?}"
        );
        assert_eq!(text, "the command did not answer within its bound");
    }
}

#[tokio::test]
async fn the_default_bound_is_two_seconds() {
    let model = Model::start().await;
    let cache = model.cache().await;
    assert_eq!(cache.timeout(), DEFAULT_COMMAND_TIMEOUT);
    assert_eq!(cache.timeout(), Duration::from_secs(2));
    model.fault(Fault::Stall);
    let started = Instant::now();
    let r = within(cache.latest_telemetry(server(31))).await;
    let took = started.elapsed();
    assert!(is_unavailable(&r), "{r:?}");
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_millis(4000),
        "{took:?}"
    );
}

#[tokio::test]
async fn a_zero_bound_fails_a_call_that_cannot_be_answered_at_once() {
    let model = Model::start().await;
    let cache = model.cache().await.with_timeout(Duration::ZERO);
    model.fault(Fault::Stall);
    let started = Instant::now();
    let r = within(cache.latest_telemetry(server(32))).await;
    assert!(is_unavailable(&r), "{r:?}");
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn a_slow_answer_inside_the_bound_is_an_answer() {
    let model = Model::start().await;
    let cache = model
        .cache()
        .await
        .with_timeout(Duration::from_millis(1500));
    model.fault(Fault::Delay(Duration::from_millis(250)));
    cache
        .put_latest_telemetry(
            server(33),
            Bytes::from_static(b"slow"),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    model.fault(Fault::None);
    assert_eq!(
        cache.latest_telemetry(server(33)).await.unwrap().as_deref(),
        Some(&b"slow"[..])
    );
}

#[tokio::test]
async fn a_call_dropped_in_flight_does_not_harm_the_next_one() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let id = server(34);
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"first"), Duration::from_secs(30))
        .await
        .unwrap();
    // the model answers a command after 300 ms; the caller's own timeout cancels the call after 50 ms
    model.fault(Fault::Delay(Duration::from_millis(300)));
    let outer = tokio::time::timeout(
        Duration::from_millis(50),
        cache.put_latest_telemetry(
            id,
            Bytes::from_static(b"cancelled"),
            Duration::from_secs(30),
        ),
    )
    .await;
    assert!(outer.is_err(), "the caller's bound fired first");
    model.fault(Fault::None);
    // the late reply of the cancelled command is read and discarded: the next call gets ITS OWN answer
    tokio::time::sleep(Duration::from_millis(400)).await;
    let got = cache.latest_telemetry(id).await.unwrap();
    assert_eq!(
        got.as_deref(),
        Some(&b"cancelled"[..]),
        "the cancelled SET reached the server (a dropped call is not an undo)"
    );
    cache
        .put_latest_telemetry(id, Bytes::from_static(b"after"), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.latest_telemetry(id).await.unwrap().as_deref(),
        Some(&b"after"[..])
    );
}

// ----------------------------------------------------------------------------------------------------- the ports

#[tokio::test]
async fn the_cache_is_usable_as_the_port() {
    let model = Model::start().await;
    let port: Arc<dyn CacheStore> = Arc::new(model.cache().await);
    port.put_latest_telemetry(
        server(40),
        Bytes::from_static(b"via port"),
        Duration::from_secs(30),
    )
    .await
    .unwrap();
    assert_eq!(
        port.latest_telemetry(server(40)).await.unwrap().as_deref(),
        Some(&b"via port"[..])
    );
}

#[tokio::test]
async fn the_cache_does_not_print_its_connection() {
    let model = Model::start().await;
    let cache = model.cache().await;
    let shown = format!("{cache:?}");
    assert!(shown.contains("RedisCache"), "{shown}");
    assert!(!shown.contains("127.0.0.1"), "{shown}");
    assert!(!shown.contains(&model.port.to_string()), "{shown}");
}

#[tokio::test]
async fn both_address_forms_connect() {
    let model = Model::start().await;
    let bare = RedisCache::connect(&model.addr()).await;
    let url = RedisCache::connect(&format!("redis://{}", model.addr())).await;
    for cache in [bare.expect("host:port"), url.expect("a redis:// URL")] {
        assert_eq!(cache.latest_telemetry(server(41)).await.unwrap(), None);
    }
}

#[tokio::test]
async fn a_connect_to_a_server_that_is_there_is_one_attempt_and_no_pause() {
    let model = Model::start().await;
    let started = Instant::now();
    let cache = RedisCache::connect(&model.addr()).await;
    assert!(cache.is_some());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "no 1 s pause on a first-attempt success"
    );
}

/// CHARACTERIZATION of the dependency, the reason `ConnectPolicy` has a bound on an attempt: `ConnectionManager::new` does not fail on a
/// refused connection, it retries inside the call (6 times; the waits are about 1 s and then 60 s, see the module doc of `connect.rs`), so
/// today's `connect_redis_at` of the backend blocks for minutes when Redis is down at start-up. If a redis upgrade makes this test fail the
/// call now returns an error quickly: the default policy can take an attempt bound of its own.
#[tokio::test]
async fn a_refused_connect_does_not_fail_within_three_seconds_in_the_current_client() {
    let client = redis::Client::open("redis://127.0.0.1:1").unwrap();
    let started = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(3),
        redis::aio::ConnectionManager::new(client),
    )
    .await;
    assert!(
        r.is_err(),
        "the connect returned within 3 s: {:?}",
        r.map(|x| x.map(|_| ()))
    );
    assert!(started.elapsed() >= Duration::from_secs(3));
}

/// The policy of the tests below: the numbers of the default, shortened so that a test does not wait seconds.
fn quick() -> ConnectPolicy {
    ConnectPolicy {
        attempt_timeout: Duration::from_millis(250),
        first_pause: Duration::from_millis(50),
        max_pause: Duration::from_millis(200),
        ..ConnectPolicy::default()
    }
}

#[tokio::test]
async fn a_refused_connect_returns_a_cache_that_is_not_connected_at_once() {
    let started = Instant::now();
    let cache = within(RedisCache::connect_with_policy("127.0.0.1:1", &quick()))
        .await
        .expect("a cache, not connected");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "a refusal is instant: {:?}",
        started.elapsed()
    );
    assert!(!cache.is_connected());
}

#[tokio::test]
async fn a_server_that_accepts_and_never_answers_ends_the_attempt_at_its_bound_and_the_attempts_go_on()
 {
    // the handshake of the client is never answered: without a bound the attempt would wait for ever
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
    let started = Instant::now();
    let cache = within(RedisCache::connect_with_policy(&addr, &quick()))
        .await
        .expect("a cache, not connected");
    let took = started.elapsed();
    assert!(!cache.is_connected());
    assert!(
        took >= Duration::from_millis(240) && took < Duration::from_secs(3),
        "one attempt of 250 ms (and its margin at the most): {took:?}"
    );
    // the background task makes another attempt after the pause: a second connection arrives
    let deadline = Instant::now() + Duration::from_secs(5);
    while held.lock().unwrap_or_else(PoisonError::into_inner).len() < 2 {
        assert!(Instant::now() < deadline, "no second attempt in 5 s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // and a call is unavailable at once
    let call = Instant::now();
    assert!(matches!(
        cache.latest_telemetry(server(53)).await,
        Err(CacheError::Unavailable(_))
    ));
    assert!(
        call.elapsed() < Duration::from_millis(500),
        "{:?}",
        call.elapsed()
    );
    accept.abort();
}

#[tokio::test]
async fn a_redis_that_starts_later_is_used_without_a_restart_within_a_pause_and_an_attempt() {
    // nothing listens on the port the cache is told about
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let cache = within(RedisCache::connect_with_policy(
        &format!("127.0.0.1:{port}"),
        &quick(),
    ))
    .await
    .expect("a cache, not connected");
    assert!(!cache.is_connected());
    assert!(matches!(
        cache.latest_telemetry(server(54)).await,
        Err(CacheError::Unavailable(_))
    ));
    // the server comes up
    let model = Model::start_on(port).await;
    let up = Instant::now();
    loop {
        match cache.latest_telemetry(server(54)).await {
            Ok(None) => break,
            Ok(other) => panic!("{other:?}"),
            Err(_) => {
                assert!(
                    up.elapsed() < Duration::from_secs(8),
                    "still unusable 3 s after the server came up"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    // one pause (200 ms at the most) and one attempt, plus the margin of a loaded runner
    assert!(up.elapsed() < Duration::from_secs(5), "{:?}", up.elapsed());
    assert!(cache.is_connected());
    // and it is a full cache from then on
    cache
        .put_latest_telemetry(
            server(54),
            Bytes::from_static(b"late"),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert_eq!(
        model.value_of(&keys::telemetry_key(server(54))),
        Some(b"late".to_vec())
    );
}

#[tokio::test]
async fn a_default_policy_connects_to_a_server_that_is_there_on_the_first_attempt() {
    let model = Model::start().await;
    let policy = ConnectPolicy::default();
    let started = Instant::now();
    let cache = RedisCache::connect_with_policy(&model.addr(), &policy)
        .await
        .expect("connect");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "no pause on a first-attempt success"
    );
    assert_eq!(cache.latest_telemetry(server(52)).await.unwrap(), None);
}

#[tokio::test]
async fn the_disabled_cache_is_not_configured_on_every_call() {
    let cache = DisabledCache;
    assert_eq!(
        cache
            .put_latest_telemetry(
                server(50),
                Bytes::from_static(b"x"),
                Duration::from_secs(30)
            )
            .await,
        Err(CacheError::NotConfigured)
    );
    assert_eq!(
        cache.latest_telemetry(server(50)).await,
        Err(CacheError::NotConfigured)
    );
    assert_eq!(
        cache
            .claim_hello_nonce(server(50), b"n", Duration::from_secs(30))
            .await,
        Err(CacheError::NotConfigured)
    );
    // and it stays that: nothing is remembered
    assert_eq!(
        cache.latest_telemetry(server(50)).await,
        Err(CacheError::NotConfigured)
    );
}

#[tokio::test]
async fn the_unwired_and_the_disabled_cache_are_different_answers() {
    // the port says which is which: `NotWired` is a bug of the composition root, `NotConfigured` is a deployment without Redis
    let disabled = DisabledCache.latest_telemetry(server(51)).await;
    assert!(matches!(disabled, Err(CacheError::NotConfigured)));
    assert!(!matches!(disabled, Err(CacheError::NotWired(_))));
}
