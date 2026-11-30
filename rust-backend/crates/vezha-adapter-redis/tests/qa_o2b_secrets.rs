//! VEZHA-36 O2b QA: planted secrets through EVERY path of the adapter, with a subscriber that records every event at TRACE (the adapter's
//! own and the lines of anything below it that goes through `tracing`), and every error text a call returns.
//!
//! What is planted: a password, a query and a fragment in the ADDRESS (userinfo `user:QASECRET-pw`); a secret in the server's error replies
//! (the code word, the text, 64 KiB of it), in a reply of the wrong type and in a status line; a secret in the VALUE of a telemetry sample;
//! the key families themselves (`vezha:telemetry:`, `vezha:hello-nonce:`) and the nonce digest. The paths: a connect that works, that is
//! refused, that goes mute, that is refused a password (the background loop logs at powers of two of failures, so the run is long enough for
//! eight failures and the log is read after the lines of the loop), every command against every reply, a timeout, a dropped connection,
//! garbage. Nothing of it may reach a line or an error text: the vocabulary of `classify` and the allow-list of server codes are the only
//! words of the server that are ever repeated.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use uuid::Uuid;
use vezha_adapter_redis::RedisCache;
use vezha_application::{CacheError, CacheStore};

const SECRET: &str = "QASECRET";

// ------------------------------------------------------------------------------------------------ the recorder

static LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn lines() -> &'static Mutex<Vec<String>> {
    LINES.get_or_init(Default::default)
}

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={:?} ", field.name(), value));
    }
}

struct Recorder;

impl tracing::Subscriber for Recorder {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut f = Fields(String::new());
        attrs.record(&mut f);
        lines()
            .lock()
            .unwrap()
            .push(format!("SPAN {} {}", attrs.metadata().name(), f.0));
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut f = Fields(String::new());
        values.record(&mut f);
        lines().lock().unwrap().push(format!("SPAN-RECORD {}", f.0));
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut f = Fields(String::new());
        event.record(&mut f);
        lines().lock().unwrap().push(format!(
            "{} {} {}",
            event.metadata().level(),
            event.metadata().target(),
            f.0
        ));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn install() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        tracing::subscriber::set_global_default(Recorder)
            .expect("the only global subscriber of this test binary");
    });
}

// ------------------------------------------------------------------------------------------ the scripted server

#[derive(Clone)]
enum Reply {
    Raw(Vec<u8>),
    Mute,
    Close,
}

struct Server {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(reply: Reply, handshake: Option<Vec<u8>>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let reply = reply.clone();
                let handshake = handshake.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut read = BufReader::new(read);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let Some(count) = line
                            .trim_end()
                            .strip_prefix('*')
                            .and_then(|n| n.parse::<usize>().ok())
                        else {
                            continue;
                        };
                        let mut name = String::new();
                        for n in 0..count {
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
                            if n == 0 {
                                name = String::from_utf8_lossy(&buf[..len]).to_ascii_uppercase();
                            }
                        }
                        if ["CLIENT", "SELECT", "AUTH", "HELLO", "PING"].contains(&name.as_str()) {
                            let out = handshake.clone().unwrap_or_else(|| b"+OK\r\n".to_vec());
                            if write.write_all(&out).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        match &reply {
                            Reply::Raw(bytes) => {
                                if write.write_all(bytes).await.is_err() {
                                    return;
                                }
                            }
                            Reply::Mute => {}
                            Reply::Close => return,
                        }
                    }
                });
            }
        });
        Server { port, task }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn raw(s: &str) -> Reply {
    Reply::Raw(s.as_bytes().to_vec())
}

fn long(code: &str, bytes: usize) -> Reply {
    let mut out = format!("-{code} {SECRET}-in-64k ").into_bytes();
    out.extend(std::iter::repeat_n(b'x', bytes));
    out.extend(b"\r\n");
    Reply::Raw(out)
}

// ------------------------------------------------------------------------------------------------ the checks

fn since(mark: usize) -> Vec<String> {
    lines().lock().unwrap()[mark..].to_vec()
}

fn mark() -> usize {
    lines().lock().unwrap().len()
}

/// Everything a call returned, as text, plus every line logged since `from`.
fn assert_clean(what: &str, from: usize, returned: &[String], password: &str) {
    let logged = since(from);
    let all: Vec<&String> = logged.iter().chain(returned.iter()).collect();
    for text in all {
        for needle in [
            SECRET,
            password,
            "vezha:telemetry",
            "vezha:hello-nonce",
            "user:",
            "?password",
            "#frag",
        ] {
            assert!(
                !text.contains(needle),
                "{what}: `{needle}` reached a line or an error text: {text}"
            );
        }
    }
}

fn texts(results: Vec<Result<(), CacheError>>) -> Vec<String> {
    results
        .into_iter()
        .filter_map(|r| r.err())
        .map(|e| format!("{e} / {e:?}"))
        .collect()
}

async fn three_calls(cache: &RedisCache) -> Vec<String> {
    let server = Uuid::new_v4();
    let value = Bytes::from(format!("{SECRET}-the-value-of-a-sample").into_bytes());
    let digest = [0xabu8; 16];
    let results = vec![
        cache
            .put_latest_telemetry(server, value, Duration::from_secs(30))
            .await,
        cache.latest_telemetry(server).await.map(|_| ()),
        cache
            .claim_hello_nonce(server, &digest, Duration::from_secs(150))
            .await
            .map(|_| ()),
    ];
    texts(results)
}

#[tokio::test]
async fn qa_o2b_no_planted_secret_reaches_a_log_line_or_an_error_text_on_any_path() {
    install();
    let password = "QASECRET-pw-user-1";
    let userinfo = format!("user:{password}");

    // ---- every command against every reply of a server
    let replies: Vec<(&str, Reply)> = vec![
        ("err-generic", raw(&format!("-ERR {SECRET}-text-1\r\n"))),
        (
            "err-wrongpass",
            raw(&format!(
                "-WRONGPASS invalid username-password pair {SECRET}-2\r\n"
            )),
        ),
        (
            "err-noauth",
            raw(&format!("-NOAUTH Authentication required. {SECRET}-3\r\n")),
        ),
        (
            "err-unknown-code",
            raw(&format!("-{SECRET}-CODE some text {SECRET}-4\r\n")),
        ),
        (
            "err-code-with-digits",
            raw("-SKLIVEABC123DEF4567X token\r\n"),
        ),
        ("err-lowercase", raw(&format!("-err {SECRET}-5\r\n"))),
        (
            "err-unicode",
            Reply::Raw(format!("-\u{c9}RR \u{2603} {SECRET}-6\r\n").into_bytes()),
        ),
        ("err-64k", long("ERR", 65_536)),
        ("err-64k-unknown", long(SECRET, 65_536)),
        ("status-secret", raw(&format!("+{SECRET}-status\r\n"))),
        (
            "bulk-secret",
            raw(&format!(
                "${}\r\n{SECRET}-bulk-reply\r\n",
                SECRET.len() + 11
            )),
        ),
        ("int", raw(&format!(":{}\r\n", 12345))),
        (
            "array-secret",
            raw(&format!(
                "*1\r\n${}\r\n{SECRET}-in-an-array\r\n",
                SECRET.len() + 12
            )),
        ),
        (
            "garbage",
            Reply::Raw(format!("@@@ {SECRET} not resp\r\n").into_bytes()),
        ),
        (
            "garbage-binary",
            Reply::Raw(b"\x00\x01\x02QASECRET-bin".to_vec()),
        ),
        ("close", Reply::Close),
    ];
    for (name, reply) in replies {
        let server = Server::start(reply, None).await;
        let from = mark();
        let addr = format!(
            "redis://{userinfo}@127.0.0.1:{}/3?password={password}#frag",
            server.port
        );
        let cache = RedisCache::connect(&addr)
            .await
            .expect("an address that parses");
        let returned = three_calls(&cache).await;
        assert_clean(name, from, &returned, password);
        // the Debug of the cache itself
        let debug = format!("{cache:?}");
        assert!(
            !debug.contains(password) && !debug.contains("127.0.0.1"),
            "{debug}"
        );
    }

    // ---- a mute server on a command (the timeout text), with a short bound
    let server = Server::start(Reply::Mute, None).await;
    let from = mark();
    let addr = format!("redis://{userinfo}@127.0.0.1:{}", server.port);
    let cache = RedisCache::connect(&addr)
        .await
        .unwrap()
        .with_timeout(Duration::from_millis(300));
    let returned = three_calls(&cache).await;
    assert_clean("mute", from, &returned, password);

    // ---- the connect itself: a handshake that refuses the password (the reply holds a secret), a refused port, a mute server
    let wrongpass = Server::start(
        raw("+OK\r\n"),
        Some(
            format!("-WRONGPASS invalid username-password pair {SECRET}-handshake\r\n")
                .into_bytes(),
        ),
    )
    .await;
    let from = mark();
    let cache = RedisCache::connect(&format!(
        "redis://{userinfo}@127.0.0.1:{}/2?password={password}#frag",
        wrongpass.port
    ))
    .await
    .expect("parses");
    let returned = three_calls(&cache).await;
    assert!(!cache.is_connected());
    // let the background loop log failures 2, 4 and 8 (pauses 250 ms, 500 ms, 1 s, 2 s)
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_clean(
        "handshake refused (and the background loop)",
        from,
        &returned,
        password,
    );
    let loop_lines = since(from);
    assert!(
        loop_lines
            .iter()
            .any(|l| l.contains("retrying in the background")),
        "the loop logged: {loop_lines:#?}"
    );
    drop(cache);

    let refused = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let from = mark();
    let cache = RedisCache::connect(&format!(
        "redis://{userinfo}@127.0.0.1:{refused}/2?password={password}#frag"
    ))
    .await
    .expect("parses");
    let returned = three_calls(&cache).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_clean("refused port", from, &returned, password);
    drop(cache);

    let mute = Server::start(Reply::Mute, Some(Vec::new())).await;
    let from = mark();
    // a mute handshake: the reply of AUTH never comes (the server answers nothing at all to the handshake)
    let cache = RedisCache::connect(&format!("redis://{userinfo}@127.0.0.1:{}", mute.port))
        .await
        .expect("parses");
    let returned = three_calls(&cache).await;
    assert_clean("mute handshake", from, &returned, password);
    drop(cache);

    // ---- an address the client cannot parse: the warning names no part of it
    let from = mark();
    let bad = format!("redis://{userinfo}@[::1");
    assert!(RedisCache::connect(&bad).await.is_none());
    assert_clean("unparsable address", from, &[], password);
    let from = mark();
    assert!(
        RedisCache::connect(&format!(
            "rediss://{userinfo}@127.0.0.1:1/0?password={password}"
        ))
        .await
        .is_none()
    );
    assert_clean("unsupported scheme", from, &[], password);

    // ---- the log did say something (a clean log of nothing proves nothing)
    let everything: HashMap<String, usize> =
        lines()
            .lock()
            .unwrap()
            .iter()
            .fold(HashMap::new(), |mut m, l| {
                *m.entry(l.split_whitespace().next().unwrap_or("").to_string())
                    .or_default() += 1;
                m
            });
    assert!(
        everything.get("WARN").copied().unwrap_or(0) >= 5,
        "{everything:?}"
    );
}
