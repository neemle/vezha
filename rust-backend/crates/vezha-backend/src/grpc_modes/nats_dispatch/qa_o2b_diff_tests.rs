//! VEZHA-36 O2b QA: a DIFFERENTIAL of the three Redis call sites (the telemetry write, the telemetry read and the live stream's
//! `build_sse_event`, the hello nonce claim) and of the connect, over a scripted RESP server of the QA's own.
//!
//! The same text is run on the OLD code (main `3665737b`: the call sites hold `Option<ConnectionManager>`; `qa_o2b_diff_seam_tests.rs` is the only
//! file that differs) and on the tip (the call sites hold the cache port). Every input prints ONE transcript line: what the call site
//! returned, the commands the server received (arguments as text when they are printable and short, else length and SHA-256), the
//! counters and the time taken in coarse buckets. `qa_o2b_diff_golden.txt` is the transcript of the OLD code; on the tip the test
//! compares line by line and the ONLY lines that may differ are those of [`KNOWN`]: each one is a difference the dev lists as an
//! `O2b DIFFERENCE` (the F1 / F2 connect and reconnect, the fixed vocabulary of the log, the pause of an unavailable layer)
//! or a QA finding, with the new line pinned.
//!
//! Set `QA_O2B_OUT=<file>` to write the transcript (that is how the golden is made, on the old tree), `QA_O2B_LOGS=1` to add the WARN lines
//! the input logged (the process-wide capture: run with `--test-threads 1` and a filter then).

use super::*;
use crate::nonce_cache::{NonceCache, ReplayGuard};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::qa_o2b_diff_seam_tests as seam;

// ------------------------------------------------------------------------------------------ the scripted server

/// What the server does with one data command (a handshake command is always `+OK`).
#[derive(Clone, Debug)]
enum Act {
    /// a model of `SET key value [NX] [EX n]` and `GET key` with a clock the test moves
    Model,
    Ok,
    Nil,
    Bulk(Vec<u8>),
    /// these bytes, verbatim
    Raw(Vec<u8>),
    /// no answer, the connection stays
    Mute,
    /// the connection is closed
    Close,
    /// these bytes, then the connection is closed
    Half(Vec<u8>),
    Delay(u64, Box<Act>),
}

type Script = std::sync::Arc<dyn Fn(&[Vec<u8>]) -> Act + Send + Sync>;
/// A command as received: its arguments, as bytes.
type Command = Vec<Vec<u8>>;
/// The model's keyspace: key -> (value, the second it expires at).
type Store = HashMap<Vec<u8>, (Vec<u8>, Option<u64>)>;

struct St {
    script: Script,
    cmds: std::sync::Mutex<Vec<Command>>,
    handshakes: std::sync::Mutex<Vec<String>>,
    store: std::sync::Mutex<Store>,
    clock: std::sync::atomic::AtomicU64,
    conns: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    accepted: std::sync::atomic::AtomicUsize,
    /// every command, handshake included, goes unanswered
    mute_all: std::sync::atomic::AtomicBool,
    /// the reply to every handshake command (`+OK` when unset)
    handshake_reply: std::sync::Mutex<Option<Vec<u8>>>,
}

struct Srv {
    port: u16,
    st: std::sync::Arc<St>,
    accept: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn script(f: impl Fn(&[Vec<u8>]) -> Act + Send + Sync + 'static) -> Script {
    std::sync::Arc::new(f)
}

impl Srv {
    async fn start(script: Script) -> Srv {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let st = std::sync::Arc::new(St {
            script,
            cmds: Default::default(),
            handshakes: Default::default(),
            store: Default::default(),
            clock: Default::default(),
            conns: Default::default(),
            accepted: Default::default(),
            mute_all: Default::default(),
            handshake_reply: Default::default(),
        });
        let srv = Srv {
            port,
            st,
            accept: Default::default(),
        };
        srv.listen(listener);
        srv
    }

    fn listen(&self, listener: TcpListener) {
        let st = self.st.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                st.accepted
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let conn = tokio::spawn(serve(st.clone(), stream));
                st.conns.lock().unwrap().push(conn);
            }
        });
        *self.accept.lock().unwrap() = Some(handle);
    }

    fn url(&self) -> String {
        format!("redis://127.0.0.1:{}", self.port)
    }

    /// Stops listening (the port refuses) without touching the open connections.
    fn stop_listening(&self) {
        if let Some(handle) = self.accept.lock().unwrap().take() {
            handle.abort();
        }
    }

    /// Closes every open connection (what a restart of the server does to its clients).
    fn kill_all(&self) {
        for conn in self.st.conns.lock().unwrap().drain(..) {
            conn.abort();
        }
    }

    /// Listens again on the same port.
    async fn relisten(&self) {
        for _ in 0..50 {
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", self.port)).await {
                self.listen(listener);
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("could not rebind the port");
    }

    fn put(&self, key: &str, value: Vec<u8>) {
        self.st
            .store
            .lock()
            .unwrap()
            .insert(key.as_bytes().to_vec(), (value, None));
    }

    fn advance(&self, seconds: u64) {
        self.st
            .clock
            .fetch_add(seconds, std::sync::atomic::Ordering::Relaxed);
    }

    fn commands(&self) -> Vec<Command> {
        self.st.cmds.lock().unwrap().clone()
    }
}

async fn serve(st: std::sync::Arc<St>, stream: TcpStream) {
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
        let mut args: Vec<Vec<u8>> = Vec::with_capacity(count);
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
            buf.truncate(len);
            args.push(buf);
        }
        let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        if st.mute_all.load(std::sync::atomic::Ordering::Relaxed) {
            continue;
        }
        if ["CLIENT", "SELECT", "AUTH", "HELLO", "PING"].contains(&name.as_str()) {
            st.handshakes.lock().unwrap().push(name.clone());
            let reply = st.handshake_reply.lock().unwrap().clone();
            let reply = match (reply, name.as_str()) {
                (Some(reply), _) => reply,
                (None, "PING") => b"+PONG\r\n".to_vec(),
                (None, "HELLO") => b"-ERR unknown command 'HELLO'\r\n".to_vec(),
                (None, _) => b"+OK\r\n".to_vec(),
            };
            if write.write_all(&reply).await.is_err() {
                return;
            }
            continue;
        }
        st.cmds.lock().unwrap().push(args.clone());
        let mut act = (st.script)(&args);
        loop {
            match act {
                Act::Delay(ms, inner) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    act = *inner;
                }
                Act::Mute => break,
                Act::Close => return,
                Act::Half(bytes) => {
                    let _ = write.write_all(&bytes).await;
                    let _ = write.flush().await;
                    return;
                }
                Act::Ok => {
                    if write.write_all(b"+OK\r\n").await.is_err() {
                        return;
                    }
                    break;
                }
                Act::Nil => {
                    if write.write_all(b"$-1\r\n").await.is_err() {
                        return;
                    }
                    break;
                }
                Act::Bulk(bytes) => {
                    let mut out = format!("${}\r\n", bytes.len()).into_bytes();
                    out.extend(&bytes);
                    out.extend(b"\r\n");
                    if write.write_all(&out).await.is_err() {
                        return;
                    }
                    break;
                }
                Act::Raw(bytes) => {
                    if write.write_all(&bytes).await.is_err() {
                        return;
                    }
                    break;
                }
                Act::Model => {
                    let reply = model(&st, &args);
                    if write.write_all(&reply).await.is_err() {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

fn model(st: &St, args: &[Vec<u8>]) -> Vec<u8> {
    let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
    let now = st.clock.load(std::sync::atomic::Ordering::Relaxed);
    let mut store = st.store.lock().unwrap();
    match name.as_str() {
        "GET" => match store.get(&args[1]) {
            Some((value, expiry)) if expiry.is_none_or(|at| at > now) => {
                let mut out = format!("${}\r\n", value.len()).into_bytes();
                out.extend(value);
                out.extend(b"\r\n");
                out
            }
            _ => b"$-1\r\n".to_vec(),
        },
        "SET" if args.len() >= 3 => {
            let upper: Vec<String> = args[3..]
                .iter()
                .map(|a| String::from_utf8_lossy(a).to_ascii_uppercase())
                .collect();
            let nx = upper.iter().any(|a| a == "NX");
            let ex = upper
                .iter()
                .position(|a| a == "EX")
                .and_then(|i| upper.get(i + 1))
                .and_then(|n| n.parse::<u64>().ok());
            let live = store
                .get(&args[1])
                .is_some_and(|(_, expiry)| expiry.is_none_or(|at| at > now));
            if nx && live {
                return b"$-1\r\n".to_vec();
            }
            store.insert(args[1].clone(), (args[2].clone(), ex.map(|s| now + s)));
            b"+OK\r\n".to_vec()
        }
        _ => b"-ERR unknown command\r\n".to_vec(),
    }
}

// ----------------------------------------------------------------------------------------------- the transcript

fn printable(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| (0x20..0x7f).contains(b))
}

fn show_arg(arg: &[u8]) -> String {
    if printable(arg) && arg.len() <= 120 {
        format!("{:?}", String::from_utf8_lossy(arg))
    } else {
        format!(
            "<{} bytes sha {}>",
            arg.len(),
            &hex::encode(Sha256::digest(arg))[..8]
        )
    }
}

fn show_cmds(cmds: &[Command]) -> String {
    let all: Vec<String> = cmds
        .iter()
        .map(|c| c.iter().map(|a| show_arg(a)).collect::<Vec<_>>().join(" "))
        .collect();
    format!("[{}]", all.join(" ; "))
}

/// Coarse buckets: a runner under load must not move a call from one to the next (the 500 ms bound of the claim and the 1.5 s / 2 s bounds of
/// the write and the read sit in the middle of `<900ms` and `<2.8s`).
fn bucket(d: Duration) -> &'static str {
    let ms = d.as_millis();
    if ms < 300 {
        "<300ms"
    } else if ms < 900 {
        "<900ms"
    } else if ms < 2800 {
        "<2.8s"
    } else {
        ">=2.8s"
    }
}

/// Only an input whose whole point is a TIME (a server that answers nothing, or after 3 s) puts one in the transcript: for the others a
/// loaded runner would make a 16 MB read or a 4 MB write cross a bucket, and the result of the call is what is compared.
fn timed(act: &Act) -> bool {
    matches!(act, Act::Mute) || matches!(act, Act::Delay(ms, _) if *ms >= 2000)
}

fn timed_bucket(act: &Act, d: Duration) -> &'static str {
    if timed(act) { bucket(d) } else { "-" }
}

fn logs_on() -> bool {
    std::env::var("QA_O2B_LOGS").is_ok()
}

fn log_mark() -> usize {
    if logs_on() {
        crate::enrolment_otp_tests::capture_warnings().text().len()
    } else {
        0
    }
}

/// The WARN lines since `mark`, with the server ids and addresses normalised.
fn logs_since(mark: usize) -> String {
    if !logs_on() {
        return String::new();
    }
    let text = crate::enrolment_otp_tests::capture_warnings().text();
    let new = text.get(mark..).unwrap_or("");
    let mut out = Vec::new();
    for line in new.lines() {
        let mut line = line.trim().to_string();
        // uuids
        while let Some(at) = find_uuid(&line) {
            line.replace_range(at..at + 36, "<S>");
        }
        while let Some(at) = line.find("127.0.0.1:") {
            let end = line[at + 10..]
                .find(|c: char| !c.is_ascii_digit())
                .map_or(line.len(), |n| at + 10 + n);
            line.replace_range(at..end, "<ADDR>");
        }
        out.push(line);
    }
    format!(" | log={}", out.join(" // "))
}

fn find_uuid(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    (0..b.len().saturating_sub(35)).find(|&i| {
        let s = &b[i..i + 36];
        s.iter().enumerate().all(|(n, c)| {
            if [8, 13, 18, 23].contains(&n) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    })
}

// ------------------------------------------------------------------------------------------------- the inputs

const T0: i64 = 1_800_000_000;

fn big_sample(server: Uuid, bytes: usize) -> grpc::TelemetrySample {
    if bytes == 0 {
        return grpc::TelemetrySample::default();
    }
    grpc::TelemetrySample {
        server_id: server.to_string(),
        seq: 7,
        metrics: vec![grpc::MetricPoint {
            metric_key: "m".repeat(bytes),
            labels: Default::default(),
            value: 1.5,
        }],
        ..Default::default()
    }
}

fn long_error(code: &str, text: &str, bytes: usize) -> Vec<u8> {
    let mut out = format!("-{code} {text}").into_bytes();
    out.extend(std::iter::repeat_n(b'x', bytes));
    out.extend(b"\r\n");
    out
}

/// The replies every family is run against (the same list for the write, the read and the claim): the id is part of the input id.
fn replies() -> Vec<(&'static str, Act)> {
    let raw = |s: &str| Act::Raw(s.as_bytes().to_vec());
    vec![
        ("ok", Act::Ok),
        ("nil", Act::Nil),
        ("bulk-ok", Act::Bulk(b"OK".to_vec())),
        ("bulk-empty", Act::Bulk(Vec::new())),
        ("status-queued", raw("+QUEUED\r\n")),
        ("int-1", raw(":1\r\n")),
        ("array-empty", raw("*0\r\n")),
        (
            "err-generic",
            raw("-ERR something QASECRET-aB3dE5gH7j was refused\r\n"),
        ),
        (
            "err-oom",
            raw("-OOM command not allowed when used memory > 'maxmemory'.\r\n"),
        ),
        (
            "err-readonly",
            raw("-READONLY You can't write against a read only replica.\r\n"),
        ),
        ("err-noauth", raw("-NOAUTH Authentication required.\r\n")),
        (
            "err-loading",
            raw("-LOADING Redis is loading the dataset in memory\r\n"),
        ),
        (
            "err-misconf",
            raw("-MISCONF Redis is configured to save RDB snapshots\r\n"),
        ),
        (
            "err-wrongtype",
            raw("-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"),
        ),
        ("err-busy", raw("-BUSY Redis is busy running a script.\r\n")),
        (
            "err-unknown-code",
            raw("-QAFOO secret-looking-text QASECRET-zZ9yY8xX7w\r\n"),
        ),
        (
            "err-lowercase-code",
            raw("-err lower case QASECRET-kK1jJ2hH3g\r\n"),
        ),
        ("err-empty", raw("-\r\n")),
        (
            "err-unicode-code",
            Act::Raw("-\u{c9}RR unicode \u{2603}\r\n".as_bytes().to_vec()),
        ),
        (
            "err-64k",
            Act::Raw(long_error("ERR", "QASECRET-LongLongLong ", 65_536)),
        ),
        (
            "garbage",
            Act::Raw(b"\x00\x01\x02junk without crlf".to_vec()),
        ),
        ("garbage-crlf", raw("@@@ not resp\r\n")),
        ("resp3-map", raw("%1\r\n+a\r\n:1\r\n")),
        ("partial-bulk-close", Act::Half(b"$10\r\nabc".to_vec())),
        ("close", Act::Close),
        ("mute", Act::Mute),
        ("delay-1s", Act::Delay(1000, Box::new(Act::Model))),
        ("delay-3s", Act::Delay(3000, Box::new(Act::Model))),
    ]
}

// ------------------------------------------------------------------------------------------------- the runners

async fn bound<F: std::future::Future>(f: F) -> Option<F::Output> {
    tokio::time::timeout(Duration::from_secs(12), f).await.ok()
}

async fn write_case(id: &str, bytes: usize, act: Act) -> String {
    let mark = log_mark();
    let act2 = act.clone();
    let srv = Srv::start(script(move |_| act2.clone())).await;
    let cache = seam::connect(&srv.url()).await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let sample = big_sample(Uuid::nil(), bytes);
    let started = std::time::Instant::now();
    let done = bound(publish_telemetry_to_redis(&hub, &cache, server, &sample)).await;
    let took = started.elapsed();
    let cmds = srv.commands();
    let line = format!(
        "{id} | done={} | cmds={} | dropped={} | t={}{}",
        done.is_some(),
        show_cmds(&cmds).replace(&server.to_string(), "<S>"),
        hub.tunnel_relay_stats().redis_publish_dropped,
        timed_bucket(&act, took),
        logs_since(mark),
    );
    line
}

/// `n` telemetry writes in a row to a server that answers every SET with `act` (the PublishGate's pause after a timed-out publish is
/// what the old code did next: the second and later writes are skipped, counted in `dropped`, without a wait).
async fn write_sequence_case(id: &str, n: usize, act: Act) -> String {
    let act2 = act.clone();
    let srv = Srv::start(script(move |_| act2.clone())).await;
    let cache = seam::connect(&srv.url()).await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let sample = big_sample(Uuid::nil(), 100);
    let mut times = Vec::new();
    let began = std::time::Instant::now();
    for _ in 0..n {
        let started = std::time::Instant::now();
        let _ = bound(publish_telemetry_to_redis(&hub, &cache, server, &sample)).await;
        times.push(timed_bucket(&act, started.elapsed()));
    }
    format!(
        "{id} | per_call={} | total={} | dropped={} | sets_received={}",
        times.join(","),
        timed_bucket(&act, began.elapsed()),
        hub.tunnel_relay_stats().redis_publish_dropped,
        srv.commands().len()
    )
}

fn read_text(got: Option<crate::proto::v1::TelemetrySample>) -> String {
    match got {
        None => "None".to_string(),
        Some(s) => format!(
            "Some(seq={} metrics={} len={})",
            s.seq,
            s.metrics.len(),
            s.metrics.iter().map(|m| m.metric_key.len()).sum::<usize>()
        ),
    }
}

async fn read_case(id: &str, stored: Option<Vec<u8>>, act: Act) -> String {
    let mark = log_mark();
    let server = Uuid::new_v4();
    let act2 = act.clone();
    let srv = Srv::start(script(move |_| act2.clone())).await;
    if let Some(value) = stored {
        srv.put(&format!("vezha:telemetry:{server}"), value);
    }
    let cache = seam::connect(&srv.url()).await;
    let started = std::time::Instant::now();
    let got = bound(crate::read_telemetry_from_redis(&cache, server)).await;
    let took = started.elapsed();
    format!(
        "{id} | got={} | cmds={} | t={}{}",
        got.map_or("HUNG".to_string(), read_text),
        show_cmds(&srv.commands()).replace(&server.to_string(), "<S>"),
        timed_bucket(&act, took),
        logs_since(mark)
    )
}

async fn frame_of(event: axum::response::sse::Event) -> String {
    use axum::response::IntoResponse;
    let response = axum::response::sse::Sse::new(futures_util::stream::iter([Ok::<
        _,
        std::convert::Infallible,
    >(event)]))
    .into_response();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the frame");
    let mut text = String::from_utf8(bytes.to_vec()).expect("a text frame");
    // the timestamp of now is not an input
    if let Some(at) = text.find("\"timestamp\":\"") {
        let from = at + 13;
        if let Some(len) = text[from..].find('"') {
            text.replace_range(from..from + len, "<now>");
        }
    }
    text
}

const SECTIONS: crate::http::telemetry_live::TelemetrySections =
    crate::http::telemetry_live::TelemetrySections {
        processes: true,
        services: true,
        containers: true,
        web_stats: true,
        stream_web: true,
    };

async fn sse_case(id: &str, stored: Option<Vec<u8>>, act: Act) -> String {
    let server = Uuid::new_v4();
    let act2 = act.clone();
    let srv = Srv::start(script(move |_| act2.clone())).await;
    if let Some(value) = stored {
        srv.put(&format!("vezha:telemetry:{server}"), value);
    }
    let cache = seam::connect(&srv.url()).await;
    let hub = AgentHub::new();
    let text = bound(async {
        let event = crate::build_sse_event(
            &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
            &cache,
            server,
            SECTIONS,
            true,
        )
        .await;
        frame_of(event).await
    })
    .await
    .unwrap_or_else(|| "HUNG".to_string());
    let text = text.replace(&server.to_string(), "<S>");
    format!("{id} | frame={:?}", text)
}

fn guard_over(cache: seam::Cache) -> ReplayGuard {
    let clock = std::sync::Arc::new(|| T0);
    ReplayGuard::with_cache(NonceCache::with_clock(10_000, 1_000, clock), cache)
}

fn verdict_open(r: Result<(), crate::nonce_cache::Replayed>) -> &'static str {
    match r {
        Ok(()) => "Ok",
        Err(_) => "Replayed",
    }
}

fn verdict_closed(r: Result<(), crate::nonce_cache::Refused>) -> &'static str {
    match r {
        Ok(()) => "Ok",
        Err(crate::nonce_cache::Refused::Replayed) => "Replayed",
        Err(crate::nonce_cache::Refused::SharedLayerUnavailable) => "Unavailable",
    }
}

/// One claim, as two replicas of the ingress make it: replica 1 (`admit`, a hello), replica 2 (`admit_closed`, a renewal) with the same
/// nonce, then replica 1 again (the local layer).
async fn claim_case(id: &str, server: Uuid, nonce: &str, delta: i64, act: Act) -> String {
    let mark = log_mark();
    let act2 = act.clone();
    let srv = Srv::start(script(move |_| act2.clone())).await;
    let one = guard_over(seam::connect(&srv.url()).await);
    let two = guard_over(seam::connect(&srv.url()).await);
    let started = std::time::Instant::now();
    let first = bound(one.admit(server, nonce, T0 + delta)).await;
    let t1 = started.elapsed();
    let started = std::time::Instant::now();
    let second = bound(two.admit_closed(server, nonce, T0 + delta)).await;
    let t2 = started.elapsed();
    let third = bound(one.admit(server, nonce, T0 + delta)).await;
    format!(
        "{id} | open={} | closed={} | again={} | cmds={} | ctr1={:?}/{} ctr2={:?}/{} | t={}/{}{}",
        first.map_or("HUNG", verdict_open),
        second.map_or("HUNG", verdict_closed),
        third.map_or("HUNG", verdict_open),
        show_cmds(&srv.commands()).replace(&server.to_string(), "<S>"),
        one.redis_counters(),
        one.redis_fail_closed(),
        two.redis_counters(),
        two.redis_fail_closed(),
        timed_bucket(&act, t1),
        timed_bucket(&act, t2),
        logs_since(mark)
    )
}

/// The pause of the shared layer after a failure: a hello, another hello inside the pause (the layer is not asked), a renewal (asked),
/// then a hello after the pause is over (on paused time it cannot be: the pause is `tokio::time::Instant`; so only inside it).
async fn pause_case(id: &str, act: Act) -> String {
    let mark = log_mark();
    let act2 = act.clone();
    let srv = Srv::start(script(move |_| act2.clone())).await;
    let guard = guard_over(seam::connect(&srv.url()).await);
    let server = Uuid::new_v4();
    let a = bound(guard.admit(server, "n1", T0)).await;
    let b = bound(guard.admit(server, "n2", T0)).await;
    let c = bound(guard.admit_closed(server, "n3", T0)).await;
    let d = bound(guard.admit(server, "n4", T0)).await;
    format!(
        "{id} | {} {} {} {} | cmds={} | ctr={:?}/{}{}",
        a.map_or("HUNG", verdict_open),
        b.map_or("HUNG", verdict_open),
        c.map_or("HUNG", verdict_closed),
        d.map_or("HUNG", verdict_open),
        show_cmds(&srv.commands()).replace(&server.to_string(), "<S>"),
        guard.redis_counters(),
        guard.redis_fail_closed(),
        logs_since(mark)
    )
}

/// The reconnect: the server's connections are cut (and, for `down_ms`, the port refuses); a read every 250 ms for 5 s; the transcript
/// is the answers (S: a sample, `-`: none) and the slowest read.
async fn reconnect_case(id: &str, cut: bool, down_ms: u64) -> String {
    use prost::Message;
    let server = Uuid::new_v4();
    let srv = std::sync::Arc::new(Srv::start(script(|_| Act::Model)).await);
    srv.put(
        &format!("vezha:telemetry:{server}"),
        big_sample(server, 10).encode_to_vec(),
    );
    let cache = seam::connect(&srv.url()).await;
    let before = bound(crate::read_telemetry_from_redis(&cache, server))
        .await
        .flatten()
        .is_some();
    if cut {
        if down_ms > 0 {
            srv.stop_listening();
        }
        srv.kill_all();
        if down_ms > 0 {
            let srv2 = srv.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(down_ms)).await;
                srv2.relisten().await;
            });
        }
    }
    let mut answers = String::new();
    let mut slowest = Duration::ZERO;
    let mut first_ok_after_return = None;
    // (VEZHA-35 PG2c-1b, PG2c-1 QA F-9: the clock of this case is the RUNTIME's, which the test pauses. A read that waits for the
    // manager's backoff or for a retry sleeps on a timer, and with the clock paused a sleeping runtime jumps to it, so the read
    // takes exactly that long here; a read that does not wait takes no time at all, on any host. The old measure was the wall clock,
    // with buckets of 300 and 900 ms, which a loaded host crossed with no backoff anywhere.)
    let began = tokio::time::Instant::now();
    for _ in 0..32 {
        let started = tokio::time::Instant::now();
        let got = bound(crate::read_telemetry_from_redis(&cache, server))
            .await
            .flatten();
        let took = started.elapsed();
        slowest = slowest.max(took);
        answers.push(if got.is_some() { 'S' } else { '-' });
        if got.is_some() && first_ok_after_return.is_none() {
            first_ok_after_return = Some(began.elapsed());
        }
        let wait = Duration::from_millis(250).saturating_sub(took);
        tokio::time::sleep(wait).await;
    }
    let first_ok = first_ok_after_return.map_or("never".to_string(), |d| {
        // the bucket of the first success measured from the cut, in whole seconds, rounded up to 1 s
        format!("{}s", d.as_secs() + 1)
    });
    format!(
        "{id} | before={before} | answers={answers} | slowest={} | first_ok<={first_ok}",
        bucket(slowest)
    )
}

// ------------------------------------------------------------------------------------------------ the transcript

async fn transcript() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // ---- the telemetry write: sizes, then every reply
    for (id, bytes) in [
        ("W.size-0", 0usize),
        ("W.size-1", 1),
        ("W.size-1k", 1_024),
        ("W.size-64k", 65_536),
        ("W.size-1m", 1_048_576),
        ("W.size-4m", 4_194_304),
    ] {
        out.push(write_case(id, bytes, Act::Model).await);
    }
    for (name, act) in replies() {
        out.push(write_case(&format!("W.reply-{name}"), 2_000, act).await);
    }
    // ---- the telemetry write to a Redis that answers nothing, or too late, several times in a row (the PublishGate's pause)
    out.push(write_sequence_case("W.sequence-mute-x4", 4, Act::Mute).await);
    out.push(
        write_sequence_case(
            "W.sequence-delay3s-x3",
            3,
            Act::Delay(3000, Box::new(Act::Model)),
        )
        .await,
    );
    out.push(write_sequence_case("W.sequence-err-x4", 4, Act::Raw(b"-ERR x\r\n".to_vec())).await);
    out.push(write_sequence_case("W.sequence-close-x4", 4, Act::Close).await);
    // ---- the telemetry read
    let server_for_hit = Uuid::nil();
    let _ = server_for_hit;
    {
        use prost::Message;
        let hit = |bytes: usize| big_sample(Uuid::nil(), bytes).encode_to_vec();
        out.push(read_case("R.miss", None, Act::Model).await);
        out.push(read_case("R.hit-small", Some(hit(10)), Act::Model).await);
        out.push(read_case("R.hit-64k", Some(hit(65_536)), Act::Model).await);
        out.push(read_case("R.hit-1m", Some(hit(1_048_576)), Act::Model).await);
        out.push(read_case("R.hit-16m", Some(hit(16_777_216)), Act::Model).await);
        out.push(read_case("R.empty-value", Some(Vec::new()), Act::Model).await);
        out.push(read_case("R.garbage-value", Some(vec![0xff; 16]), Act::Model).await);
        let truncated = {
            let mut b = hit(100);
            b.truncate(b.len() / 2);
            b
        };
        out.push(read_case("R.truncated-protobuf", Some(truncated), Act::Model).await);
        out.push(
            read_case(
                "R.valid-sample-with-unknown-field",
                Some({
                    let mut b = hit(5);
                    b.extend([0xa8, 0x06, 0x01]);
                    b
                }),
                Act::Model,
            )
            .await,
        );
        for (name, act) in replies() {
            out.push(read_case(&format!("R.reply-{name}"), Some(hit(10)), act).await);
        }
        // the live stream over the same shapes
        out.push(sse_case("S.miss", None, Act::Model).await);
        out.push(sse_case("S.hit", Some(hit(10)), Act::Model).await);
        out.push(sse_case("S.empty-value", Some(Vec::new()), Act::Model).await);
        out.push(sse_case("S.garbage-value", Some(vec![0xff; 16]), Act::Model).await);
        out.push(sse_case("S.error", None, Act::Raw(b"-ERR nope\r\n".to_vec())).await);
        out.push(sse_case("S.mute", None, Act::Mute).await);
    }
    // ---- the hello claims: vectors on the model
    let s = |n: u128| Uuid::from_u128(0xabcd_0000 + n);
    let long_nonce = "n".repeat(65_536);
    let vectors: Vec<(&str, Uuid, String, i64)> = vec![
        ("first", s(1), "fresh-nonce-0001".into(), 0),
        ("unicode", s(2), "n\u{f6}nce-\u{2603}-\u{1f600}".into(), 0),
        ("empty", s(3), String::new(), 0),
        ("len-65536", s(4), long_nonce, 0),
        ("nul-newline", s(5), "a\0b\nc\r\nd".into(), 0),
        ("ts-minus-1", s(6), "t-1".into(), -1),
        ("ts-plus-1", s(7), "t+1".into(), 1),
        ("ts-minus-119", s(8), "t-119".into(), -119),
        ("ts-minus-120", s(9), "t-120".into(), -120),
        ("ts-minus-121", s(10), "t-121".into(), -121),
        ("ts-plus-119", s(11), "t+119".into(), 119),
        ("ts-plus-121", s(12), "t+121".into(), 121),
        ("ts-min", s(13), "tmin".into(), i64::MIN / 2),
        ("ts-max", s(14), "tmax".into(), i64::MAX / 2),
        (
            "same-nonce-other-server",
            s(15),
            "fresh-nonce-0001".into(),
            0,
        ),
        ("key-like-nonce", s(16), "vezha:hello-nonce:x:y".into(), 0),
    ];
    for (name, server, nonce, delta) in vectors {
        out.push(
            claim_case(
                &format!("H.vector-{name}"),
                server,
                &nonce,
                delta,
                Act::Model,
            )
            .await,
        );
    }
    for (name, act) in replies() {
        out.push(claim_case(&format!("H.reply-{name}"), s(99), "reply-nonce", 0, act).await);
    }
    // ---- the pause of the shared layer after a failure
    for (name, act) in [
        ("err", Act::Raw(b"-ERR boom\r\n".to_vec())),
        ("close", Act::Close),
        ("mute", Act::Mute),
        ("garbage", Act::Raw(b"@@@\r\n".to_vec())),
    ] {
        out.push(pause_case(&format!("P.{name}"), act).await);
    }
    // ---- the expiry of a claim (the server's clock moves, a third replica claims again)
    {
        let srv = Srv::start(script(|_| Act::Model)).await;
        let server = s(77);
        let one = guard_over(seam::connect(&srv.url()).await);
        let a = one.admit(server, "expiry-nonce", T0 - 119).await;
        let two = guard_over(seam::connect(&srv.url()).await);
        let b = two.admit_closed(server, "expiry-nonce", T0 - 119).await;
        srv.advance(30);
        let three = guard_over(seam::connect(&srv.url()).await);
        let c = three.admit_closed(server, "expiry-nonce", T0 - 119).await;
        srv.advance(2);
        let four = guard_over(seam::connect(&srv.url()).await);
        let d = four.admit_closed(server, "expiry-nonce", T0 - 119).await;
        out.push(format!(
            "H.expiry | {} {} {} {} | cmds={}",
            verdict_open(a),
            verdict_closed(b),
            verdict_closed(c),
            verdict_closed(d),
            show_cmds(&srv.commands()).replace(&server.to_string(), "<S>")
        ));
    }
    // ---- no cache
    {
        let guard = guard_over(seam::none());
        let server = s(88);
        let a = guard.admit(server, "x", T0).await;
        let b = guard.admit_closed(server, "y", T0).await;
        let c = guard.admit_closed(server, "y", T0).await;
        out.push(format!(
            "H.no-cache | {} {} {} | ctr={:?}/{}",
            verdict_open(a),
            verdict_closed(b),
            verdict_closed(c),
            guard.redis_counters(),
            guard.redis_fail_closed()
        ));
        let hub = AgentHub::new();
        publish_telemetry_to_redis(&hub, &seam::none(), server, &big_sample(server, 10)).await;
        let got = crate::read_telemetry_from_redis(&seam::none(), server).await;
        out.push(format!(
            "W.no-cache-R.no-cache | dropped={} | read={}",
            hub.tunnel_relay_stats().redis_publish_dropped,
            read_text(got)
        ));
        let frame = frame_of(
            crate::build_sse_event(
                &crate::grpc_modes::LocalAgentDirectory::new(hub.clone()),
                &seam::none(),
                server,
                SECTIONS,
                true,
            )
            .await,
        )
        .await;
        out.push(format!("S.no-cache | frame={frame:?}"));
    }
    out
}

/// The lines whose ids start with one of `prefixes`, against the golden: equal, or the pinned KNOWN line.
fn compare(prefixes: &[&str], transcript: &[String]) -> Vec<String> {
    let golden = include_str!("qa_o2b_diff_golden.txt");
    let mut diffs = Vec::new();
    let known: HashMap<&str, &str> = KNOWN.iter().copied().collect();
    let wanted = |id: &str| prefixes.iter().any(|p| id.starts_with(p));
    let by_id: HashMap<&str, &str> = golden
        .lines()
        .filter(|l| wanted(l.split(" | ").next().unwrap_or(l)))
        .map(|l| (l.split(" | ").next().unwrap_or(l), l))
        .collect();
    for line in transcript {
        let id = line.split(" | ").next().unwrap_or(line);
        match (by_id.get(id), known.get(id)) {
            (Some(old), None) if old == line => {}
            (Some(_), Some(expected)) if *expected == line.as_str() => {}
            (Some(old), Some(expected)) => diffs.push(format!(
                "{id}: a KNOWN difference changed\n  old     : {old}\n  expected: {expected}\n  now     : {line}"
            )),
            (Some(old), None) => diffs.push(format!(
                "{id}: an UNLISTED difference\n  old: {old}\n  new: {line}"
            )),
            (None, _) => diffs.push(format!("{id}: not in the golden: {line}")),
        }
    }
    for id in by_id.keys() {
        if !transcript.iter().any(|l| l.split(" | ").next() == Some(id)) {
            diffs.push(format!("{id}: in the golden, not produced"));
        }
    }
    diffs
}

/// The differences from the OLD transcript, each pinned (id, the line the tip prints) and each a decision or a QA finding:
///
/// * (`R.miss`, `R.reply-nil` and `S.miss` were here for F5, a miss that read as no sample; F-J of the integration batch maps a miss back to the
///   empty sample at the call site, so those three lines equal the OLD transcript again and are no longer a difference);
/// * `C.*` that differ: F1 (a refused port, a mute server, a wrong password and an unresolvable host held the start-up for minutes, or for
///   ever, and ended as "no cache for the life of the process"; now the start-up returns within the bound of one attempt with a cache that
///   answers `unavailable` and keeps trying: `O2b DIFFERENCE`, section 4 of `## VEZHA-36 O2b`).
///
/// The log lines (vocabulary, the throttle) are not part of the transcript: the dev's golden pins them.
const KNOWN: &[(&str, &str)] = &[
    (
        "C.refused-port",
        "C.refused-port | state=not-connected | vtime=<3s",
    ),
    (
        "C.refused-port-url",
        "C.refused-port-url | state=not-connected | vtime=<3s",
    ),
    (
        "C.mute-server",
        "C.mute-server | state=not-connected | vtime=<3s",
    ),
    (
        "C.handshake-wrongpass",
        "C.handshake-wrongpass | state=not-connected | vtime=<3s",
    ),
    (
        "C.unresolvable-host",
        "C.unresolvable-host | state=not-connected | vtime=<3s",
    ),
];

fn write_out(suffix: &str, lines: &[String]) -> bool {
    if let Ok(path) = std::env::var("QA_O2B_OUT") {
        std::fs::write(format!("{path}{suffix}"), lines.join("\n") + "\n")
            .expect("write the transcript");
        return true;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qa_o2b_diff_the_call_sites_against_the_old_transcript() {
    let lines = transcript().await;
    if write_out("", &lines) {
        return;
    }
    let diffs = compare(&["W.", "R.", "S.", "H.", "P."], &lines);
    assert!(
        diffs.is_empty(),
        "{} differences from the transcript of the code before O2b:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

/// The reconnect, on the runtime's PAUSED clock (VEZHA-35 PG2c-1b: the sockets are real and the sleeps are virtual, so the cadence of the reads,
/// the length of the outage and the wait of a read for a backoff are exact, not a race with the host's load; the old transcript of these
/// four, for the record: `X.healthy` SSSS...; `X.cut-server-stays-up` `-SSS...`;
/// `X.cut-and-down-1200ms` `-SSS...` (the first read waited for the client's retry); `X.cut-and-down-4s` twenty `-`: not usable within 5 s,
/// 118 s in the dev's measurement). What the tip must do: ONE failed read after a cut, a refused port fails at once, and the first read after
/// the port answers again is a sample.
#[tokio::test(start_paused = true)]
async fn qa_o2b_diff_the_reconnect_after_a_cut_is_one_failed_call_and_the_first_call_after_the_return()
 {
    let healthy = reconnect_case("X.healthy", false, 0).await;
    let cut = reconnect_case("X.cut-server-stays-up", true, 0).await;
    let down = reconnect_case("X.cut-and-down-1200ms", true, 1200).await;
    let long = reconnect_case("X.cut-and-down-3s", true, 3000).await;
    write_out(
        ".reconnect",
        &[healthy.clone(), cut.clone(), down.clone(), long.clone()],
    );
    let answers = |line: &str| {
        line.split(" | ")
            .find_map(|part| part.strip_prefix("answers="))
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(answers(&healthy), "S".repeat(32), "{healthy}");
    // one read hit the cut connection; the next one is a sample
    assert_eq!(answers(&cut), format!("-{}", "S".repeat(31)), "{cut}");
    // 1.2 s down = at most six 250 ms reads fail (plus the one that hit the cut), then samples to the end
    for (line, most) in [(&down, 8usize), (&long, 20)] {
        let a = answers(line);
        let failed = a.chars().take_while(|c| *c == '-').count();
        assert!(a.ends_with('S'), "usable again before the end: {line}");
        assert!(failed <= most, "{line}");
        assert!(
            a[failed..].chars().all(|c| c == 'S'),
            "no failed read after the first sample: {line}"
        );
        // (on the paused clock a read that did not wait for a backoff took no time: the first bucket; it was "<300ms or <900ms" of wall
        // clock, which a loaded host crossed)
        assert!(
            line.contains("slowest=<300ms"),
            "no read waits for the manager's backoff: {line}"
        );
    }
}

/// The connect, on paused time (the old code stalls for minutes of the client's own backoff: virtual here, as in the dev's golden).
#[tokio::test(start_paused = true)]
async fn qa_o2b_diff_the_connect_on_paused_time() {
    let mut out: Vec<String> = Vec::new();
    // a refused port
    let refused = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        p
    };
    let srv = Srv::start(script(|_| Act::Model)).await;
    let mute = Srv::start(script(|_| Act::Model)).await;
    mute.st
        .mute_all
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let noauth = Srv::start(script(|_| Act::Model)).await;
    *noauth.st.handshake_reply.lock().unwrap() =
        Some(b"-NOAUTH Authentication required.\r\n".to_vec());
    let wrongpass = Srv::start(script(|_| Act::Model)).await;
    *wrongpass.st.handshake_reply.lock().unwrap() =
        Some(b"-WRONGPASS invalid username-password pair QASECRET-pw\r\n".to_vec());
    let inputs: Vec<(&str, String)> = vec![
        ("C.refused-port", format!("127.0.0.1:{refused}")),
        ("C.refused-port-url", format!("redis://127.0.0.1:{refused}")),
        ("C.working-bare", format!("127.0.0.1:{}", srv.port)),
        ("C.working-url", srv.url()),
        ("C.working-url-with-db", format!("{}/2", srv.url())),
        (
            "C.working-url-with-user-password",
            format!("redis://user:QASECRET-pw@127.0.0.1:{}/1", srv.port),
        ),
        ("C.mute-server", format!("127.0.0.1:{}", mute.port)),
        ("C.handshake-noauth", format!("127.0.0.1:{}", noauth.port)),
        (
            "C.handshake-wrongpass",
            format!("redis://u:QASECRET-pw@127.0.0.1:{}", wrongpass.port),
        ),
        ("C.unparsable-bracket", "redis://[::1".to_string()),
        ("C.unparsable-scheme", "rediss://127.0.0.1:1".to_string()),
        ("C.unparsable-port", "127.0.0.1:99999".to_string()),
        ("C.empty", String::new()),
        (
            "C.unresolvable-host",
            "qa-no-such-host.invalid:6379".to_string(),
        ),
        ("C.unix-scheme", "unix:///nonexistent.sock".to_string()),
    ];
    for (id, addr) in inputs {
        let started = tokio::time::Instant::now();
        let state = tokio::time::timeout(Duration::from_secs(10_000), seam::state_of(&addr)).await;
        let took = started.elapsed();
        let t = if took < Duration::from_secs(3) {
            "<3s"
        } else if took < Duration::from_secs(100) {
            "<100s"
        } else {
            ">=100s"
        };
        out.push(format!(
            "{id} | state={} | vtime={t}",
            state.unwrap_or_else(|_| "STALLED-OVER-10000s".to_string())
        ));
    }
    if write_out(".connect", &out) {
        return;
    }
    let diffs = compare(&["C."], &out);
    assert!(
        diffs.is_empty(),
        "{} differences from the transcript of the code before O2b:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------------------- F-A

/// QA of O2b, F-A. The PublishGate pauses the telemetry writes of every agent loop after a publish that did not finish within its bound
/// (`redis_publish_dropped`, one bound, then two, four...): on the code before O2b a Redis that accepted the SET and never answered cost
/// the loop ONE bound, and the next samples were skipped without a wait. At the tip the gate's bound was equal to the adapter's own (2 s):
/// the adapter's error won the tie, the gate saw a failed publish, never paused, and every sample waited 2 s. At the PRODUCTION bound.
#[tokio::test]
async fn qa_o2b_a_redis_that_never_answers_pauses_the_telemetry_write_at_the_production_bound() {
    let srv = Srv::start(script(|_| Act::Mute)).await;
    let cache = seam::connect(&srv.url()).await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let sample = big_sample(Uuid::nil(), 100);
    let mut took = Vec::new();
    for _ in 0..4 {
        let started = std::time::Instant::now();
        publish_telemetry_to_redis(&hub, &cache, server, &sample).await;
        took.push(started.elapsed());
    }
    assert!(
        took[0] >= Duration::from_millis(1400) && took[0] < Duration::from_millis(1900),
        "the first SET ends at the gate's bound: {:?}",
        took[0]
    );
    for t in &took[1..] {
        assert!(
            *t < Duration::from_millis(300),
            "a sample while the gate is paused costs no wait: {took:?}"
        );
    }
    assert_eq!(hub.tunnel_relay_stats().redis_publish_dropped, 4);
    assert_eq!(srv.commands().len(), 1, "one SET reached the server");
}

/// The same for a Redis that answers too late (the second SET of the sequence is skipped, not waited for).
#[tokio::test]
async fn qa_o2b_a_redis_that_answers_too_late_pauses_the_telemetry_write_at_the_production_bound() {
    let srv = Srv::start(script(|_| Act::Delay(3000, Box::new(Act::Model)))).await;
    let cache = seam::connect(&srv.url()).await;
    let hub = AgentHub::new();
    let sample = big_sample(Uuid::nil(), 100);
    let server = Uuid::new_v4();
    publish_telemetry_to_redis(&hub, &cache, server, &sample).await;
    let started = std::time::Instant::now();
    publish_telemetry_to_redis(&hub, &cache, server, &sample).await;
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(hub.tunnel_relay_stats().redis_publish_dropped, 2);
}

// ---------------------------------------------------------------------------------------------------------- B25

/// QA of O2b (mutant B25 survived the dev's suite AND the whole plain tier): `GrpcRuntimeState::new` builds the replay guard of the ingress
/// and of the enrollment service over THE CACHE IT IS GIVEN. With a `DisabledCache` in that one line (a single `ReplayGuard::new(..)` call in
/// the production code) every replica would admit a hello that another replica already admitted, and no test noticed: the tests that
/// exercise the shared layer build the guard by hand (`ReplayGuard::with_cache`). Two runtime states over one server are two replicas.
#[tokio::test]
async fn qa_o2b_the_runtime_state_builds_its_replay_guard_over_the_cache_it_is_given() {
    let srv = Srv::start(script(|_| Act::Model)).await;
    let replica = |cache: seam::Cache| {
        GrpcRuntimeState::new(
            crate::PgPool::unconnected(),
            AgentHub::new(),
            None,
            cache,
            None,
        )
    };
    let one = replica(seam::connect(&srv.url()).await);
    let two = replica(seam::connect(&srv.url()).await);
    let server = Uuid::new_v4();
    let now = crate::datetime::unix_now();
    assert_eq!(one.hello_replay().admit(server, "qa-n", now).await, Ok(()));
    assert!(
        two.hello_replay().admit(server, "qa-n", now).await.is_err(),
        "the hello another replica admitted is a replay on this one: the shared layer is the one the state was given"
    );
    assert_eq!(two.hello_replay().redis_counters().0, 1);
    assert_eq!(srv.commands().len(), 2, "both claims reached the server");
    // a deployment with no shared layer: the local layer alone, in both modes
    let alone = replica(seam::none());
    assert_eq!(
        alone.hello_replay().admit(server, "qa-n", now).await,
        Ok(())
    );
    assert_eq!(
        alone.hello_replay().admit_closed(server, "qa-m", now).await,
        Ok(())
    );
}
