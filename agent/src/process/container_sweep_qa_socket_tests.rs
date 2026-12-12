//! QA of the live engine of the container sweep against hostile engines on a unix socket (VEZHA-208 E-CONT,
//! run8-agent-econt-qa). Real time, short limits: what is asserted is that the agent is bounded (in time, in
//! connections) whatever the engine does, not how fast it is.
//!
//! * an engine that accepts the call and never answers (a hung container): the call is given up at its limit
//!   AND its connection is closed (an attack that FAILED: the suspicion was that the task `docker_get_status`
//!   spawns to drive the connection outlived the dropped call and held a file descriptor for good; it does
//!   not, hyper closes the connection when the caller of a request in flight goes away; kept as a pin);
//! * an engine that trickles its answer, one that cuts it short, one that answers an error, one that answers
//!   something that is not JSON;
//! * an engine that does not accept connections at all (a full backlog);
//! * an engine that sends an endless body (finding F3, fixed in VEZHA-208 E-CONT-2: an answer over the cap of
//!   32 MiB is an error for the list, the stats and the inspect; the cap is exact; the memory of a read that is cut
//!   at it is measured in a child process).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{sleep, timeout};

use super::container_sweep::{Engine, Listing, LiveEngine, Sweep};
use super::container_sweep_tests::{config, listed, one_shot};

#[derive(Clone)]
enum Mode {
    /// Write these bytes and close.
    Raw(Vec<u8>),
    /// Read the request and say nothing, until the client closes.
    Hold,
    /// The headers of a long answer, then one byte of body every 20 ms.
    Trickle,
    /// Write these bytes, then say nothing until the client closes (an answer that never ends).
    RawThenHold(Vec<u8>),
    /// A chunked answer of this many bytes of `[`, then silence.
    Endless(usize),
}

struct Server {
    dir: tempfile::TempDir,
    open: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
}

/// Counts a connection as open until the task that serves it is done (or dropped).
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    fn start(mode: Mode) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let open = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let (o, a, s) = (open.clone(), accepted.clone(), sent.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                o.fetch_add(1, Ordering::SeqCst);
                a.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve(stream, mode.clone(), Open(o.clone()), s.clone()));
            }
        });
        Self {
            dir,
            open,
            accepted,
            sent,
        }
    }

    fn engine(&self) -> LiveEngine {
        LiveEngine::at(&self.dir.path().join("docker.sock").display().to_string())
    }

    fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

async fn serve(mut stream: UnixStream, mode: Mode, _open: Open, sent: Arc<AtomicUsize>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    match mode {
        Mode::Raw(bytes) => {
            let _ = stream.write_all(&bytes).await;
        }
        Mode::Hold => {
            // until the client closes
            while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
        }
        Mode::RawThenHold(bytes) => {
            if stream.write_all(&bytes).await.is_ok() {
                while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
            }
        }
        Mode::Trickle => {
            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n";
            if stream.write_all(head).await.is_err() {
                return;
            }
            while stream.write_all(b"[").await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
        }
        Mode::Endless(limit) => {
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if stream.write_all(head).await.is_err() {
                return;
            }
            let chunk = vec![b'['; 1 << 20];
            let frame = [b"100000\r\n".as_slice(), &chunk, b"\r\n"].concat();
            while sent.load(Ordering::SeqCst) < limit {
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
                sent.fetch_add(chunk.len(), Ordering::SeqCst);
            }
            while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
        }
    }
}

fn http(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The suspicion this test was written for: a call the engine never answers is given up when its limit is
/// reached, but its connection stays open, held by the task `docker_get_status` spawns to drive it. The sweep
/// calls a hung container again every cycle, so a container that hangs for good would cost the agent one more
/// file descriptor (and the engine one more goroutine) every cycle, until the process limit refused the sockets
/// of everything else. Result: the connection IS closed (30 calls given up, 0 connections open on the engine's
/// side), so there is no leak; the test stays as the pin of that property.
#[tokio::test]
async fn a_call_given_up_on_leaves_no_connection_open() {
    let server = Server::start(Mode::Hold);
    let engine = server.engine();
    for _ in 0..30 {
        let result = timeout(Duration::from_millis(40), engine.stats("c00")).await;
        assert!(
            result.is_err(),
            "the engine never answers: the call must hit its limit"
        );
    }
    // the engine sees the connections close (it reads until the client does)
    for _ in 0..50 {
        if server.open() == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.accepted.load(Ordering::SeqCst), 30);
    assert_eq!(
        server.open(),
        0,
        "connections of given-up calls are still open on the engine's side"
    );
}

/// The same through the whole sweep: a hung container over several cycles.
#[tokio::test]
async fn a_hung_container_over_several_cycles_leaves_no_connection_open() {
    let server = Server::start(Mode::Hold);
    let engine = server.engine();
    let mut sweep = Sweep::new(config(400, 6, 40));
    for _ in 0..8 {
        let _ = timeout(Duration::from_millis(80), engine.stats("c00")).await;
        let _ = sweep.cycle(&engine).await;
    }
    for _ in 0..50 {
        if server.open() == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.open(), 0);
}

#[tokio::test]
async fn an_engine_that_trickles_its_answer_is_cut_at_the_limit_of_the_call() {
    let server = Server::start(Mode::Trickle);
    let engine = server.engine();
    let started = Instant::now();
    let result = timeout(Duration::from_millis(300), engine.stats("c00")).await;
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn answers_that_are_short_wrong_or_errors_are_errors_and_never_stats() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "cut short",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{\"cpu".to_vec(),
        ),
        ("not http", b"\x00\x01garbage".to_vec()),
        ("not json", http("200 OK", "<html>proxy error</html>")),
        (
            "error status",
            http("500 Internal Server Error", "{\"message\":\"boom\"}"),
        ),
        (
            "not found",
            http("404 Not Found", "{\"message\":\"No such container\"}"),
        ),
        ("empty", http("200 OK", "")),
        ("closes at once", Vec::new()),
    ];
    for (name, bytes) in cases {
        let server = Server::start(Mode::Raw(bytes));
        let engine = server.engine();
        let result = timeout(Duration::from_secs(2), engine.stats("c00")).await;
        match result {
            Ok(Err(_)) => {}
            other => panic!("{name}: expected an error, got {other:?}"),
        }
    }
}

/// A list that is not a JSON array of objects is a failed list (the sweep keeps the last list for 3 cycles).
#[tokio::test]
async fn a_list_that_is_not_an_array_is_a_failed_list() {
    for body in ["{}", "null", "\"x\"", "42", "{\"message\":\"x\"}"] {
        let server = Server::start(Mode::Raw(http("200 OK", body)));
        let result = timeout(Duration::from_secs(2), server.engine().list()).await;
        assert!(
            matches!(result, Ok(Err(_))),
            "the list body {body} must be an error"
        );
    }
    let server = Server::start(Mode::Raw(http(
        "200 OK",
        &format!("[{}]", listed("c00", "running")),
    )));
    let result = timeout(Duration::from_secs(2), server.engine().list()).await;
    assert!(matches!(result, Ok(Ok(Listing::Containers(list))) if list.len() == 1));
}

/// An engine that never accepts a connection (the backlog is full): the cycle is bounded by the list limit.
#[tokio::test]
async fn an_engine_that_does_not_accept_is_bounded_by_the_list_limit() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("docker.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    // fill the backlog: connections nobody accepts (tokio's connect gives up at once when it is full)
    let mut parked = Vec::new();
    for _ in 0..400 {
        if let Ok(Ok(stream)) = timeout(Duration::from_millis(20), UnixStream::connect(&path)).await
        {
            parked.push(stream);
        }
    }
    let engine = LiveEngine::at(&path.display().to_string());
    let mut sweep = Sweep::new(super::container_sweep::SweepConfig::bounded(
        Duration::from_millis(600),
        6,
        Duration::from_millis(300),
        Duration::from_millis(300),
    ));
    let started = Instant::now();
    let published = sweep.cycle(&engine).await.expect("a socket exists");
    assert!(published.report.list_failed);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    drop(parked);
}

// ---------------------------------------------------------------------------------------------------------
// FINDING F3 (VEZHA-208 E-CONT-2): the answers of the engine are capped at `MAX_ENGINE_ANSWER` (32 MiB)
//
// F3 (low; the engine socket is root-equivalent, so this is hardening against a broken engine or a proxy, not
// an attack): the body of an answer was not capped. `docker_get_status` collected all of it, made a `Bytes`, then
// a `String`, then `serde_json` a `Value` tree: an engine that sent 192 MiB in the 3 s the list is given made the
// agent hold 203 MiB more. Now an answer over the cap is an error and nothing past it is read.
// ---------------------------------------------------------------------------------------------------------

const CAP: usize = super::docker::MAX_ENGINE_ANSWER;
const MIB_BYTES: usize = 1 << 20;
/// What `Server::sent` may be after a read that was cut at the cap: the cap, the frame that crossed it and what
/// the socket buffers took before the client closed (a few hundred KiB; 8 MiB is a wide margin).
const SENT_AT_MOST: usize = CAP + 8 * MIB_BYTES;

/// The four reads of a JSON answer of the engine: the sweep's list and stats, the list of running containers
/// and an inspect (the last two are what the log-source discovery and the web collectors call).
const READS: [&str; 4] = ["list", "stats", "running list", "inspect"];

async fn read_by_name(engine: &LiveEngine, socket: &str, name: &str) -> Result<(), String> {
    let text = |e: Box<dyn std::error::Error + Send + Sync>| e.to_string();
    match name {
        "list" => engine.list().await.map(|_| ()),
        "stats" => engine.stats("c00").await.map(|_| ()),
        "running list" => super::docker::list_containers(socket)
            .await
            .map(|_| ())
            .map_err(text),
        _ => super::docker::inspect_container_at(socket, "c00")
            .await
            .map(|_| ())
            .map_err(text),
    }
}

/// An engine that sends 64 MiB (twice the cap) as a chunked answer and then goes silent: every read is an
/// ERROR (not a hang, which is what an uncapped read ends in once the 64 MiB are in: the answer never ends), the
/// error names the cap, and the agent read no more than the cap plus a margin (it closed the connection).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_over_the_cap_is_an_error_for_the_list_the_stats_and_the_inspect() {
    for name in READS {
        // E-CONT-3 (F14): the stats and the inspect of ONE container are capped at 1 MiB, the lists keep 32 MiB
        let cap = match name {
            "stats" | "inspect" => super::docker::MAX_OBJECT_ANSWER,
            _ => CAP,
        };
        let server = Server::start(Mode::Endless(64 * MIB_BYTES));
        let socket = server.dir.path().join("docker.sock").display().to_string();
        let engine = server.engine();
        let read = read_by_name(&engine, &socket, name);
        let result = timeout(Duration::from_secs(30), read).await;
        let result = result.unwrap_or_else(|_| panic!("{name}: no answer within 30 s: not capped"));
        let error = result.expect_err(&format!("{name}: an answer over the cap must be an error"));
        assert!(
            error.contains(&cap.to_string()),
            "{name}: the error names the cap: {error}"
        );
        let sent = server.sent.load(Ordering::SeqCst);
        assert!(
            (cap..=cap + 8 * MIB_BYTES).contains(&sent),
            "{name}: the engine was read for {} MiB (the cap is {} MiB)",
            sent / MIB_BYTES,
            cap / MIB_BYTES
        );
    }
}

/// The edge: an answer of exactly the cap is read, one byte more is an error. The body is a JSON array padded
/// with blanks, so the list read parses what it got.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_of_exactly_the_cap_is_read_and_one_byte_more_is_not() {
    for (extra, fits) in [(0usize, true), (1, false)] {
        let body = format!("[{}]", " ".repeat(CAP + extra - 2));
        assert_eq!(body.len(), CAP + extra);
        let server = Server::start(Mode::Raw(http("200 OK", &body)));
        let result = timeout(Duration::from_secs(30), server.engine().list())
            .await
            .expect("an answer");
        match (fits, result) {
            (true, Ok(Listing::Containers(list))) => assert!(list.is_empty()),
            (false, Err(e)) => assert!(e.contains(&CAP.to_string()), "{e}"),
            (_, other) => panic!("a body of cap + {extra} bytes: {:?}", other.map(|_| ())),
        }
    }
}

/// An answer whose Content-Length is over the cap is refused at once, without waiting for a body the engine
/// never sends (it holds the connection open after the head and one byte).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_content_length_over_the_cap_is_refused_before_the_body() {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n[",
        CAP + 1
    );
    let server = Server::start(Mode::RawThenHold(head.into_bytes()));
    let result = timeout(Duration::from_secs(30), server.engine().list()).await;
    match result {
        Ok(Err(e)) => assert!(e.contains(&CAP.to_string()), "{e}"),
        other => panic!("expected an error naming the cap: {:?}", other.map(|_| ())),
    }
}

/// The child of the memory test: the engine sends 64 MiB (twice the cap); this process reports how far its peak
/// resident memory (`VmHWM`) rose and what came of the read. A process of its own, because the peak of a test
/// binary that has run thousands of tests says nothing about one read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the child of the memory test: run only by it"]
async fn child_reads_an_endless_answer() {
    fn peak_kib() -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let line = status.lines().find(|l| l.starts_with("VmHWM:"));
        let kib = line.and_then(|l| l.split_whitespace().nth(1));
        kib.and_then(|n| n.parse().ok()).unwrap_or(0)
    }
    let server = Server::start(Mode::Endless(64 * MIB_BYTES));
    let before = peak_kib();
    let result = timeout(Duration::from_secs(20), server.engine().list()).await;
    let grown_mib = peak_kib().saturating_sub(before) / 1024;
    let outcome = match result {
        Ok(Err(_)) => "error",
        Ok(Ok(_)) => "answered",
        Err(_) => "timeout",
    };
    let sent_mib = server.sent.load(Ordering::SeqCst) / MIB_BYTES;
    println!("ENDLESS {outcome} {grown_mib} {sent_mib}");
}

/// How much memory one capped read takes, measured: the engine sends 64 MiB of a list that never ends, and the
/// peak resident memory of the process that reads it rises by about the cap (the frames held until the cap is
/// passed), not by the 64 MiB sent (and not by the 192 MiB QA sent before the cap: +203 MiB). The bound is the
/// cap plus 24 MiB for the runtime, the buffers of the socket and the allocator.
#[test]
fn the_memory_of_a_read_that_is_cut_at_the_cap_stays_bounded() {
    let output = std::process::Command::new(std::env::current_exe().expect("this binary"))
        .args([
            "--exact",
            "process::container_sweep_qa_socket_tests::child_reads_an_endless_answer",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once("ENDLESS ").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (outcome, grown, sent): (&str, usize, usize) = (
        fields[0],
        fields[1].parse().expect("a number"),
        fields[2].parse().expect("a number"),
    );
    eprintln!("the child: {outcome}, peak resident memory +{grown} MiB, {sent} MiB sent");
    assert_eq!(outcome, "error", "the read is cut at the cap");
    assert!(sent <= SENT_AT_MOST / MIB_BYTES);
    assert!(
        grown <= CAP / MIB_BYTES + 24,
        "one answer took {grown} MiB of peak memory (the cap is {} MiB)",
        CAP / MIB_BYTES
    );
}

/// The stats of a real-looking answer through the socket path, for the record (a sanity test of the file's
/// own server, so that a failure above cannot be the server's).
#[tokio::test]
async fn the_server_of_this_file_serves_a_good_answer() {
    let body = one_shot(1_000, 100_000, 64).to_string();
    let server = Server::start(Mode::Raw(http("200 OK", &body)));
    let value = timeout(Duration::from_secs(2), server.engine().stats("c00"))
        .await
        .expect("no timeout")
        .expect("stats");
    assert_eq!(value["cpu_stats"]["online_cpus"], 4);
}
