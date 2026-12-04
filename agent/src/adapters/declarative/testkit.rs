//! Test support of the declarative collectors (VEZHA-208 S2): a stub HTTP server on the loopback that
//! answers from a function, records what it was asked, and can misbehave (hang, answer without end).
//! Test code only.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub enum Reply {
    /// These bytes, then the connection is closed.
    Bytes(Vec<u8>),
    /// Nothing for this long, then the connection is closed.
    Hang(Duration),
    /// This prefix, then data without end (until the client goes away).
    Endless(Vec<u8>),
}

pub fn http(status: u16, content_type: &str, body: &str) -> Reply {
    Reply::Bytes(
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

pub fn redirect(location: &str) -> Reply {
    Reply::Bytes(
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .into_bytes(),
    )
}

pub struct Stub {
    pub addr: SocketAddr,
    /// The request heads (request line and headers) in the order they arrived.
    pub requests: Arc<Mutex<Vec<String>>>,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Stub {
    pub fn start(handler: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);
        let (r, h, s) = (Arc::clone(&requests), Arc::clone(&hits), Arc::clone(&stop));
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match listener.accept() {
                    // (the drop of the stub connects once to wake this accept: no polling)
                    Ok(_) if s.load(Ordering::Acquire) => break,
                    Ok((conn, _)) => {
                        let (handler, r, h, s) = (
                            Arc::clone(&handler),
                            Arc::clone(&r),
                            Arc::clone(&h),
                            Arc::clone(&s),
                        );
                        std::thread::spawn(move || serve(conn, handler.as_ref(), &r, &h, &s));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Stub {
            addr,
            requests,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    /// A stub that answers every request with `body` as `text/plain`.
    pub fn text(body: &'static str) -> Stub {
        Stub::start(move |_| http(200, "text/plain", body))
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// The head of the last request.
    pub fn last_request(&self) -> String {
        self.requests
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

fn serve(
    mut conn: TcpStream,
    handler: &(dyn Fn(&str) -> Reply + Send + Sync),
    requests: &Mutex<Vec<String>>,
    hits: &AtomicUsize,
    stop: &AtomicBool,
) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
        match conn.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    hits.fetch_add(1, Ordering::SeqCst);
    requests.lock().unwrap().push(head.clone());
    match handler(&head) {
        Reply::Bytes(bytes) => {
            let _ = conn.write_all(&bytes);
        }
        Reply::Hang(d) => {
            let end = std::time::Instant::now() + d;
            while std::time::Instant::now() < end && !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Reply::Endless(prefix) => {
            if conn.write_all(&prefix).is_err() {
                return;
            }
            let chunk = vec![b'x'; 64 * 1024];
            // 256 MiB at most, so that a test that forgets to close cannot run for ever
            for _ in 0..4096 {
                if stop.load(Ordering::Acquire) || conn.write_all(&chunk).is_err() {
                    return;
                }
            }
        }
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ── building collectors from text ────────────────────────────────────────────────────────────────

use super::binding::{Binding, Plan};
use super::collector::DeclarativeCollector;
use super::definition::Definition;
use crate::ports::collector::{CollectCtx, Collector};
use crate::wire::MetricPoint;

/// A definition and a binding, as TOML text, made into a plan. Panics with the reason when they do
/// not fit (a test of a rejection uses [`try_plan`]).
pub fn plan(definition: &str, binding: &str) -> Plan {
    try_plan("inst", definition, binding).unwrap_or_else(|e| panic!("plan: {e}"))
}

pub fn try_plan(instance: &str, definition: &str, binding: &str) -> Result<Plan, String> {
    let def = Definition::from_toml(definition).map_err(|e| e.to_string())?;
    let binding: Binding =
        toml::from_str(binding).map_err(|e: toml::de::Error| e.message().to_string())?;
    Plan::new(instance, Arc::new(def), binding)
}

pub fn collector(definition: &str, binding: &str) -> DeclarativeCollector {
    DeclarativeCollector::new(&plan(definition, binding))
        .unwrap_or_else(|e| panic!("collector: {e}"))
}

/// One run of a collector: its points sorted by key and labels (so a test does not depend on the
/// map order), as `(key, labels as "a=1,b=2", value)`.
pub fn run_once(c: &DeclarativeCollector) -> Vec<(String, String, f64)> {
    let samples = c.collect(&CollectCtx::default());
    let mut rows: Vec<(String, String, f64)> = samples.metrics.iter().map(row).collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows
}

pub fn row(p: &MetricPoint) -> (String, String, f64) {
    let mut labels: Vec<String> = p.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    labels.sort();
    (p.metric_key.clone(), labels.join(","), p.value)
}

/// The value of the point `key` whose labels render as `labels` (without the `instance` label).
pub fn value_of(rows: &[(String, String, f64)], key: &str, labels: &str) -> Option<f64> {
    rows.iter()
        .find(|(k, l, _)| {
            let l = l
                .split(',')
                .filter(|p| !p.starts_with("instance="))
                .collect::<Vec<_>>()
                .join(",");
            k == key && l == labels
        })
        .map(|r| r.2)
}

// ── capturing the logs of a test ─────────────────────────────────────────────────────────────────
//
// The log lines of a test are read from a subscriber scoped to the test's thread. Tracing caches
// whether a callsite is wanted, and while the process holds a single dispatcher a test thread that
// sets or drops its own recomputes that cache from ITS thread alone: a callsite could be switched
// off under another test that was capturing (the loader test lost every line in 5 runs of 12, found
// by the S2 dev). The agent's tests have one answer, written by VEZHA-165: the ONE global subscriber
// of the test process (`grpc::renewal::tests::install_global_capture`) is installed first, so that
// some dispatcher always wants INFO; a test installs no global of its own.

#[derive(Clone)]
struct ScopedWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for ScopedWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The lines captured for a test.
#[derive(Clone)]
pub struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl LogBuf {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

/// Log lines of this thread at INFO and above (what a default agent writes).
pub fn capture_logs() -> (LogGuard, LogBuf) {
    capture_logs_at(tracing::Level::INFO)
}

/// Log lines of this thread at `level` and above, libraries included, until the guard is dropped.
pub fn capture_logs_at(level: tracing::Level) -> (LogGuard, LogBuf) {
    crate::config::install_global_log_capture();
    let buf = Arc::new(Mutex::new(Vec::new()));
    let writer = ScopedWriter(Arc::clone(&buf));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(level)
        .with_writer(move || writer.clone())
        .finish();
    (
        LogGuard(tracing::subscriber::set_default(subscriber)),
        LogBuf(buf),
    )
}

/// Keeps a scoped capture alive.
pub struct LogGuard(#[allow(dead_code)] tracing::subscriber::DefaultGuard);

/// A scrape definition: a gauge by room and a rate by status code.
pub const SCRAPE_DEF: &str = r#"
schema = 1
id = "app1"
name = "App one"
interval_secs = 10
series_budget = 50

[source]
kind = "openmetrics"
default_path = "/metrics"

[metrics.temp]
unit = "C"
expr = "room_temperature"
labels = ["room"]

[metrics.reqs_per_s]
unit = "requests/s"
kind = "rate"
expr = "http_requests_total"
labels = ["code"]
"#;

pub const JSON_DEF: &str = r#"
schema = 1
id = "jsonapp"
name = "JSON app"
series_budget = 50

[source]
kind = "http_json"
default_path = "/stats"

[metrics.conns]
unit = "connections"
expr = "$.server.connections"

[metrics.pool_active]
unit = "connections"
expr = "$.pools[*].active"
labels = { pool = "$.pools[*].name" }

[metrics.pool_idx_size]
expr = "$.pools[*].size"
labels = { slot = "@key" }
"#;

pub const STATSD_DEF: &str = r#"
schema = 1
id = "statsdapp"
name = "StatsD app"
interval_secs = 5
series_budget = 50

[source]
kind = "statsd"

[metrics.hits_total]
kind = "counter"
expr = "app.hits"
labels = ["route"]

[metrics.hits_per_s]
kind = "rate"
expr = "app.hits"
labels = ["route"]

[metrics.queue]
expr = "app.queue"

[metrics.latency_p90]
unit = "ms"
expr = "app.latency:p90"

[metrics.users]
expr = "app.users"

[metrics.any_gauge]
expr = "g.*"
"#;

pub const LOG_DEF: &str = r#"
schema = 1
id = "weblog"
name = "Web access log"
series_budget = 50

[source]
kind = "log_parse"

[metrics.requests]
kind = "counter"
expr = '^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) \S+ [^"]*" (?P<status>\d{3}) (?P<bytes>\d+)'
labels = ["status"]

[metrics.errors]
kind = "counter"
expr = 'ERROR'

[metrics.last_ms]
unit = "ms"
expr = 'took (?P<value>\d+(\.\d+)?) ms'
"#;

pub const FILE_DEF: &str = r#"
schema = 1
id = "procfiles"
name = "Proc files"
platforms = ["linux"]
series_budget = 50

[source]
kind = "file_parse"
path = "/proc/meminfo"

[metrics.mem_total_kib]
unit = "KiB"
expr = '(?m)^MemTotal:\s+(?P<value>\d+) kB'

[metrics.mem_all]
unit = "KiB"
expr = '(?m)^(?P<field>Mem\w+):\s+(?P<value>\d+) kB'
labels = ["field"]
"#;

pub const PROBE_TCP_DEF: &str = r#"
schema = 1
id = "tcpcheck"
name = "TCP check"
series_budget = 20

[source]
kind = "probe"
check = "tcp"

[metrics.up_check]
expr = "up"

[metrics.connect_ms]
unit = "ms"
expr = "latency_ms"
"#;

pub const PROBE_HTTP_DEF: &str = r#"
schema = 1
id = "httpcheck"
name = "HTTP check"
series_budget = 20

[source]
kind = "probe"
check = "http"

[metrics.ok]
expr = "up"

[metrics.ms]
unit = "ms"
expr = "latency_ms"

[metrics.code]
expr = "status_code"
"#;

// ── a TCP stub and a credential file (VEZHA-208 S4a) ─────────────────────────────────────────────

/// A credential file as the agent wants it (S2 QA F-9: mode 0600): written, then made private.
pub fn write_secret(path: &std::path::Path, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// Read from `conn` until the bytes end with `needle`, the peer closes, or the read times out (5 s).
pub fn read_until(conn: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while !got.ends_with(needle) {
        match conn.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

/// A TCP server on the loopback for the `tcp_text` tests: `serve` runs on a thread per connection, with the
/// stream, and returns the bytes it received (they are recorded, one entry per connection).
pub struct TcpStub {
    pub addr: SocketAddr,
    pub received: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TcpStub {
    pub fn start(serve: impl Fn(TcpStream) -> Vec<u8> + Send + Sync + 'static) -> TcpStub {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let serve = Arc::new(serve);
        let (r, s) = (Arc::clone(&received), Arc::clone(&stop));
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok(_) if s.load(Ordering::Acquire) => break,
                    Ok((conn, _)) => {
                        let (serve, r) = (Arc::clone(&serve), Arc::clone(&r));
                        std::thread::spawn(move || {
                            let got = serve(conn);
                            r.lock().unwrap().push(got);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        TcpStub {
            addr,
            received,
            stop,
            handle: Some(handle),
        }
    }

    /// `host:port`, as a `target` of a `tcp_text` table.
    pub fn target(&self) -> String {
        self.addr.to_string()
    }

    /// The bytes the connections sent, in the order they ended, once at least `n` have.
    pub fn wait_for_connections(&self, n: usize) -> Vec<Vec<u8>> {
        let end = std::time::Instant::now() + Duration::from_secs(120);
        while std::time::Instant::now() < end {
            let got = self.received.lock().unwrap().clone();
            if got.len() >= n {
                return got;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the stub saw fewer than {n} connections");
    }
}

impl Drop for TcpStub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
