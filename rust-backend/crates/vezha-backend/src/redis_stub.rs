//! TEST-ONLY in-process Redis stub (VEZHA-47).
//!
//! The alert evaluator kept its sliding window per (cluster, server, metric,
//! dimensions) in a Redis hash (`HMGET` / `HSET` / `EXPIRE`, see
//! `alert_window::legacy`, now the oracle of the VEZHA-21 equivalence tests;
//! the live telemetry read still uses `GET`). This stub speaks RESP2 on
//! `127.0.0.1:0` well enough for the real `redis` client's `ConnectionManager`
//! and implements exactly the commands the evaluator (and the live telemetry
//! read, `GET`) uses; everything else answers `+OK` for the client's own
//! handshake commands (`CLIENT`, `SELECT`, `PING`) or `-ERR unknown command`.
//! The hashes are kept in memory and readable by the test
//! ([`RedisStub::hash`], [`RedisStub::expiry`], [`RedisStub::commands`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::stub_net::{StubTask, accept_loop, bind_loopback};

#[derive(Default)]
struct Data {
    hashes: HashMap<String, HashMap<String, String>>,
    /// `EXPIRE key seconds` as received (the stub never expires anything).
    expiries: HashMap<String, u64>,
    /// Every `SET key value ...` as received, in order: the key only (the ingress publishes its
    /// telemetry samples with `SET vezha:telemetry:<server> <protobuf> EX 30`, VEZHA-175).
    sets: Vec<String>,
    /// Values a test put under a key, as bytes: what `GET key` answers (VEZHA-215: the sample of
    /// another node's agent, which the live-telemetry stream reads from Redis).
    blobs: HashMap<String, Vec<u8>>,
    /// When set, a `SET` is received (and recorded) but never answered (VEZHA-171: a Redis that
    /// accepted the command and hangs; the real connection manager has no response timeout).
    stall_sets: bool,
    /// When set, a `SET` is recorded and answered with an error (VEZHA-159).
    error_sets: bool,
    /// Keys written by `SET .. NX` and the `EX` they were given (VEZHA-159).
    nx_keys: HashMap<String, Option<u64>>,
    /// The name of every command received, in order (VEZHA-21: the legacy window issued three per sample).
    commands: Vec<String>,
    /// Every command as received, argument by argument, as BYTES (VEZHA-36 O2b: the golden of the three call sites pins the exact
    /// arguments, and a telemetry sample is a protobuf, not text).
    raw: Vec<Vec<Vec<u8>>>,
    /// When set, a `GET` is received (and recorded) but never answered (a Redis that accepts the read and hangs).
    stall_gets: bool,
    /// When set, a `GET` is answered with an error.
    error_gets: bool,
}

/// The cache of a deployment with no `REDIS_CONNECTION` (VEZHA-36 O2b: what `redis_conn: None` was).
pub(crate) fn disabled_cache() -> crate::SharedCache {
    Arc::new(vezha_adapter_redis::DisabledCache)
}

/// A cache over a Redis (the stub's [`RedisStub::url`], or any server) as the process builds it (`RedisCache::connect`).
pub(crate) async fn cache_at(url: String) -> crate::SharedCache {
    Arc::new(
        vezha_adapter_redis::RedisCache::connect(&url)
            .await
            .expect("an address the client can parse"),
    )
}

pub(crate) struct RedisStub {
    data: Arc<Mutex<Data>>,
    port: u16,
    // Held for its drop: aborts the accept loop.
    _task: StubTask,
}

fn bulk(value: Option<&str>) -> Vec<u8> {
    match value {
        Some(v) => format!("${}\r\n{v}\r\n", v.len()).into_bytes(),
        None => b"$-1\r\n".to_vec(),
    }
}

fn execute(data: &mut Data, args: &[String]) -> Vec<u8> {
    let name = args
        .first()
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    data.commands.push(name.clone());
    match name.as_str() {
        "HMGET" if args.len() >= 3 => {
            let hash = data.hashes.get(&args[1]);
            let mut out = format!("*{}\r\n", args.len() - 2).into_bytes();
            for field in &args[2..] {
                out.extend(bulk(hash.and_then(|h| h.get(field)).map(String::as_str)));
            }
            out
        }
        "HSET" if args.len() >= 4 && args.len() % 2 == 0 => {
            let hash = data.hashes.entry(args[1].clone()).or_default();
            let mut added = 0;
            for pair in args[2..].chunks(2) {
                if hash.insert(pair[0].clone(), pair[1].clone()).is_none() {
                    added += 1;
                }
            }
            format!(":{added}\r\n").into_bytes()
        }
        "EXPIRE" if args.len() >= 3 => {
            data.expiries
                .insert(args[1].clone(), args[2].parse().unwrap_or(0));
            b":1\r\n".to_vec()
        }
        "SET" if args.len() >= 3 => {
            data.sets.push(args[1].clone());
            if data.error_sets {
                return b"-ERR simulated failure\r\n".to_vec();
            }
            // `SET key value NX [EX n]` (VEZHA-159, the hello nonce memory): a key that exists
            // is answered with nil and left as it is; the stub never expires anything
            let nx = args[3..].iter().any(|a| a.eq_ignore_ascii_case("NX"));
            if nx {
                if data.nx_keys.contains_key(&args[1]) {
                    return bulk(None);
                }
                let ttl = args
                    .iter()
                    .position(|a| a.eq_ignore_ascii_case("EX"))
                    .and_then(|i| args.get(i + 1))
                    .and_then(|n| n.parse().ok());
                data.nx_keys.insert(args[1].clone(), ttl);
            }
            b"+OK\r\n".to_vec()
        }
        // `redis::cmd("GET")` of a telemetry key: what a test put there, else nothing stored.
        "GET" if data.error_gets => b"-ERR simulated failure\r\n".to_vec(),
        "GET" => match args.get(1).and_then(|key| data.blobs.get(key)) {
            Some(bytes) => {
                let mut out = format!("${}\r\n", bytes.len()).into_bytes();
                out.extend(bytes);
                out.extend(b"\r\n");
                out
            }
            None => bulk(None),
        },
        "PING" => b"+PONG\r\n".to_vec(),
        "CLIENT" | "SELECT" | "AUTH" => b"+OK\r\n".to_vec(),
        other => format!("-ERR unknown command '{other}'\r\n").into_bytes(),
    }
}

async fn serve(data: Arc<Mutex<Data>>, stream: TcpStream) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let mut line = String::new();
    loop {
        line.clear();
        if read.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let header = line.trim_end();
        let Some(count) = header
            .strip_prefix('*')
            .and_then(|n| n.parse::<usize>().ok())
        else {
            continue;
        };
        let mut args = Vec::with_capacity(count);
        let mut raw_args: Vec<Vec<u8>> = Vec::with_capacity(count);
        for _ in 0..count {
            line.clear();
            if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let Some(len) = line
                .trim_end()
                .strip_prefix('$')
                .and_then(|n| n.parse::<usize>().ok())
            else {
                return;
            };
            let mut buf = vec![0u8; len + 2];
            if read.read_exact(&mut buf).await.is_err() {
                return;
            }
            args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
            raw_args.push(buf[..len].to_vec());
        }
        let (reply, stalled) = {
            let mut data = data.lock().unwrap();
            data.raw.push(raw_args);
            let reply = execute(&mut data, &args);
            let is_set = args.first().is_some_and(|c| c.eq_ignore_ascii_case("SET"));
            let is_get = args.first().is_some_and(|c| c.eq_ignore_ascii_case("GET"));
            (
                reply,
                (is_set && data.stall_sets) || (is_get && data.stall_gets),
            )
        };
        if stalled {
            continue;
        }
        if write.write_all(&reply).await.is_err() {
            return;
        }
    }
}

impl RedisStub {
    pub(crate) async fn start() -> RedisStub {
        let (listener, addr) = bind_loopback("Redis").await;
        let port = addr.port();
        let data = Arc::new(Mutex::new(Data::default()));
        let accept_data = data.clone();
        let task = accept_loop(listener, move |stream| {
            tokio::spawn(serve(accept_data.clone(), stream));
        });
        RedisStub {
            data,
            port,
            _task: task,
        }
    }

    /// `redis://127.0.0.1:<port>`.
    pub(crate) fn url(&self) -> String {
        format!("redis://127.0.0.1:{}", self.port)
    }

    /// The fields of the hash `key`, if it exists.
    pub(crate) fn hash(&self, key: &str) -> Option<HashMap<String, String>> {
        self.data.lock().unwrap().hashes.get(key).cloned()
    }

    /// How many `SET`s of `key` the stub has received.
    pub(crate) fn set_count(&self, key: &str) -> usize {
        self.data
            .lock()
            .unwrap()
            .sets
            .iter()
            .filter(|set| set.as_str() == key)
            .count()
    }

    /// From now on a `SET` is received but never answered (VEZHA-171). The connection's replies
    /// are matched to commands in order, so use a stalled stub for that test only.
    pub(crate) fn stall_sets(&self) {
        self.data.lock().unwrap().stall_sets = true;
    }

    /// From now on every `SET` is answered with an error (VEZHA-159).
    pub(crate) fn error_sets(&self) {
        self.data.lock().unwrap().error_sets = true;
    }

    /// From now on a `GET` is received but never answered (the replies of a connection are matched to commands in order: use a
    /// stub for that test only).
    pub(crate) fn stall_gets(&self) {
        self.data.lock().unwrap().stall_gets = true;
    }

    /// From now on every `GET` is answered with an error.
    pub(crate) fn error_gets(&self) {
        self.data.lock().unwrap().error_gets = true;
    }

    /// Every command received so far, argument by argument, as bytes, in order, WITHOUT the client's own handshake commands
    /// (`CLIENT`, `SELECT`, `AUTH`, `HELLO`, `PING`): what the call sites sent.
    pub(crate) fn recorded(&self) -> Vec<Vec<Vec<u8>>> {
        self.data
            .lock()
            .unwrap()
            .raw
            .iter()
            .filter(|args| {
                !args.first().is_some_and(|name| {
                    ["CLIENT", "SELECT", "AUTH", "HELLO", "PING"]
                        .iter()
                        .any(|handshake| name.eq_ignore_ascii_case(handshake.as_bytes()))
                })
            })
            .cloned()
            .collect()
    }

    /// The keys `SET .. NX` wrote, with the `EX` each was given, sorted (VEZHA-159).
    pub(crate) fn nx_keys(&self) -> Vec<(String, Option<u64>)> {
        let mut keys: Vec<_> = self
            .data
            .lock()
            .unwrap()
            .nx_keys
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        keys.sort();
        keys
    }

    /// Makes `GET key` answer `bytes`.
    pub(crate) fn put_blob(&self, key: &str, bytes: Vec<u8>) {
        self.data
            .lock()
            .unwrap()
            .blobs
            .insert(key.to_string(), bytes);
    }

    /// The names of the commands received so far, in order, uppercased (the client's own
    /// handshake commands included).
    pub(crate) fn commands(&self) -> Vec<String> {
        self.data.lock().unwrap().commands.clone()
    }

    /// The `EXPIRE` seconds recorded for `key`.
    pub(crate) fn expiry(&self, key: &str) -> Option<u64> {
        self.data.lock().unwrap().expiries.get(key).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_real_connection_manager_can_use_the_hash_commands() {
        let stub = RedisStub::start().await;
        let client = redis::Client::open(stub.url()).unwrap();
        let mut conn = redis::aio::ConnectionManager::new(client)
            .await
            .expect("connect to the stub");
        let empty: Vec<Option<String>> = redis::cmd("HMGET")
            .arg("k")
            .arg("a")
            .arg("b")
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(empty, vec![None, None]);
        redis::cmd("HSET")
            .arg("k")
            .arg("a")
            .arg("1")
            .arg("b")
            .arg("2")
            .query_async::<()>(&mut conn)
            .await
            .unwrap();
        redis::cmd("EXPIRE")
            .arg("k")
            .arg(600_u32)
            .query_async::<()>(&mut conn)
            .await
            .unwrap();
        let both: Vec<Option<String>> = redis::cmd("HMGET")
            .arg("k")
            .arg("b")
            .arg("missing")
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(both, vec![Some("2".to_string()), None]);
        assert_eq!(stub.hash("k").unwrap()["a"], "1");
        assert_eq!(stub.expiry("k"), Some(600));
    }
}
