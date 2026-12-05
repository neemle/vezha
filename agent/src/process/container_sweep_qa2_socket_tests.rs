//! QA of the cap on the answers of the engine and of the requests the sweep makes (VEZHA-208 E-CONT-2,
//! run8-agent-econt2-qa), against a fake engine on a unix socket of this file.
//!
//! * the requests: the list is `GET /containers/json?all=true`, a stats call is `stream=false&one-shot=true`,
//!   the list of running containers has no `all`;
//! * the cap with a CHUNKED body (the dev's edge test uses a Content-Length): exactly the cap in every kind
//!   of chunking is read, one byte more is an error, an extra empty chunk and trailers do not change that;
//! * what the cap does NOT bound (measurements, ignored, run by hand with `--ignored --nocapture`): six stats
//!   answers of the cap at once, and a list of a million tiny containers inside the cap, each in a child
//!   process so that the peak resident memory is the read's own.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use super::container_sweep::{Engine, Listing, LiveEngine, Sweep, SweepConfig};
use super::docker::MAX_ENGINE_ANSWER;

const CAP: usize = MAX_ENGINE_ANSWER;
const MIB: usize = 1024 * 1024;

/// How the server of this file answers every request.
#[derive(Clone)]
enum Answer {
    /// Status 200, a Content-Length and this body.
    Plain(Arc<Vec<u8>>),
    /// Status 200 with a Content-Length that is NOT the length of the body (the first field is the claim).
    Declared(usize, Arc<Vec<u8>>),
    /// Status 200, chunked: this body cut into chunks of this many bytes; optionally a trailer after the
    /// terminating chunk.
    Chunked {
        body: Arc<Vec<u8>>,
        chunk: usize,
        trailer: bool,
    },
}

struct Server {
    dir: tempfile::TempDir,
    paths: Arc<Mutex<Vec<String>>>,
    served: Arc<AtomicUsize>,
}

impl Server {
    fn start(answer: Answer) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let paths = Arc::new(Mutex::new(Vec::new()));
        let served = Arc::new(AtomicUsize::new(0));
        let (p, s) = (paths.clone(), served.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, answer.clone(), p.clone(), s.clone()));
            }
        });
        Self { dir, paths, served }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    fn engine(&self) -> LiveEngine {
        LiveEngine::at(&self.socket())
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }
}

async fn serve(
    mut stream: UnixStream,
    answer: Answer,
    paths: Arc<Mutex<Vec<String>>>,
    served: Arc<AtomicUsize>,
) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let target = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1));
    paths
        .lock()
        .unwrap()
        .push(target.unwrap_or_default().to_string());
    match answer {
        Answer::Plain(body) => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
        Answer::Declared(claim, body) => {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {claim}\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
        Answer::Chunked {
            body,
            chunk,
            trailer,
        } => {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for piece in body.chunks(chunk) {
                let frame_head = format!("{:x}\r\n", piece.len());
                if stream.write_all(frame_head.as_bytes()).await.is_err()
                    || stream.write_all(piece).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let end = match trailer {
                true => "0\r\nX-Trailer: yes\r\n\r\n",
                false => "0\r\n\r\n",
            };
            let _ = stream.write_all(end.as_bytes()).await;
        }
    }
    served.fetch_add(1, Ordering::SeqCst);
    // let the client take the answer before the socket goes away
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

/// A JSON array of exactly `len` bytes: `[`, blanks, `]`.
fn blank_array(len: usize) -> Arc<Vec<u8>> {
    let mut body = vec![b' '; len];
    body[0] = b'[';
    body[len - 1] = b']';
    Arc::new(body)
}

// ---- the requests -----------------------------------------------------------------------------------

#[tokio::test]
async fn the_requests_of_the_sweep_and_of_the_running_list_are_what_the_notes_say() {
    let body = Arc::new(b"[]".to_vec());
    let server = Server::start(Answer::Plain(body));
    let _ = timeout(Duration::from_secs(5), server.engine().list()).await;
    let _ = timeout(Duration::from_secs(5), server.engine().stats("abc123")).await;
    let _ = timeout(
        Duration::from_secs(5),
        super::docker::list_containers(&server.socket()),
    )
    .await;
    let _ = timeout(
        Duration::from_secs(5),
        super::docker::inspect_container_at(&server.socket(), "abc123"),
    )
    .await;
    assert_eq!(
        server.paths(),
        [
            "/containers/json?all=true",
            "/containers/abc123/stats?stream=false&one-shot=true",
            "/containers/json",
            "/containers/abc123/json",
        ]
    );
}

// ---- the cap with a chunked body --------------------------------------------------------------------

/// The cap is exact in every chunking: a body of CAP bytes is read whether it comes in 64 KiB pieces, in pieces of
/// an odd size, in one piece of the cap, or one byte short plus one byte; CAP + 1 is an error in each of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chunked_body_of_exactly_the_cap_is_read_and_one_byte_more_is_not_in_every_chunking() {
    for chunk in [64 * 1024, 1_000_003, CAP, CAP - 1, 1 << 20] {
        for (extra, trailer, fits) in [
            (0usize, false, true),
            (0, true, true),
            (1, false, false),
            (1, true, false),
        ] {
            let body = blank_array(CAP + extra);
            let server = Server::start(Answer::Chunked {
                body,
                chunk,
                trailer,
            });
            let result = timeout(Duration::from_secs(60), server.engine().list())
                .await
                .expect("an answer");
            match (fits, result) {
                (true, Ok(Listing::Containers(list))) => assert!(list.is_empty()),
                (false, Err(e)) => assert!(e.contains(&CAP.to_string()), "{e}"),
                (_, other) => panic!(
                    "chunks of {chunk}, cap + {extra}, trailer {trailer}: {:?}",
                    other.map(|_| ())
                ),
            }
        }
    }
}

/// A body longer than its Content-Length is not read past the length: the head says 2 bytes, 10 MiB follow, the
/// list is the empty one and the rest is never parsed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_longer_than_its_content_length_is_not_read_past_the_length() {
    let mut text = b"[]".to_vec();
    text.extend(std::iter::repeat_n(b' ', 10 * MIB));
    let server = Server::start(Answer::Declared(2, Arc::new(text)));
    let result = timeout(Duration::from_secs(10), server.engine().list()).await;
    assert!(matches!(result, Ok(Ok(Listing::Containers(list))) if list.is_empty()));
    assert!(server.served.load(Ordering::SeqCst) <= 1);
}

// ---- what the cap does not bound (measurements) -----------------------------------------------------

fn peak_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:"));
    let kib = line.and_then(|l| l.split_whitespace().nth(1));
    kib.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// The child: six stats calls at once, each answered with a stats object of exactly the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_six_stats_answers_of_the_cap_at_once() {
    let mut body = vec![b' '; CAP];
    let head = br#"{"cpu_stats":{},"pad":""#;
    body[..head.len()].copy_from_slice(head);
    body[CAP - 2..].copy_from_slice(br#""}"#);
    // blanks inside a string are fine JSON: the pad is a string of spaces
    let server = Server::start(Answer::Plain(Arc::new(body)));
    let engine = server.engine();
    let before = peak_kib();
    let started = std::time::Instant::now();
    let ids = ["a1", "a2", "a3", "a4", "a5", "a6"];
    let calls = ids.iter().map(|id| engine.stats(id));
    let answers = futures::future::join_all(calls).await;
    let ok = answers.iter().filter(|a| a.is_ok()).count();
    let grown = peak_kib().saturating_sub(before) / 1024;
    println!("STATS6 {ok} {grown} {}", started.elapsed().as_millis());
}

/// The child: one cycle of the sweep against a list of `N` tiny containers (`{"Id":"x"}`, no State: none is
/// live, so no stats call) that fits in the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_one_cycle_over_a_list_of_a_million_tiny_containers() {
    let entries: usize = std::env::var("QA2_ENTRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000);
    let mut body = Vec::with_capacity(entries * 11 + 2);
    body.push(b'[');
    for n in 0..entries {
        if n > 0 {
            body.push(b',');
        }
        body.extend_from_slice(br#"{"Id":"x"}"#);
    }
    body.push(b']');
    assert!(body.len() <= CAP, "{} bytes", body.len());
    let size_mib = body.len() / MIB;
    let server = Server::start(Answer::Plain(Arc::new(body)));
    let engine = server.engine();
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_secs(30),
        6,
        Duration::from_secs(2),
        Duration::from_secs(30),
    ));
    let before = peak_kib();
    let started = std::time::Instant::now();
    let published = timeout(Duration::from_secs(120), sweep.cycle(&engine)).await;
    let grown = peak_kib().saturating_sub(before) / 1024;
    let infos = published.ok().flatten().map_or(0, |p| p.infos.len());
    println!(
        "LIST {entries} {size_mib} {infos} {grown} {}",
        started.elapsed().as_millis()
    );
}

fn run_child(name: &str, marker: &str, entries: Option<usize>) -> Vec<String> {
    let mut command = std::process::Command::new(std::env::current_exe().expect("this binary"));
    command.args([
        "--exact",
        &format!("process::container_sweep_qa2_socket_tests::{name}"),
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    if let Some(n) = entries {
        command.env("QA2_ENTRIES", n.to_string());
    }
    let output = command.output().expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once(marker).map(|(_, rest)| rest.to_string()))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    line.split_whitespace().map(str::to_string).collect()
}

/// Six stats answers of exactly the cap at once: the peak memory of the process (the cap is per call, the
/// sweep has six in flight). Before E-CONT-3 (F14): +240 MiB. A stats answer is capped at 1 MiB now, so the six
/// answers of 32 MiB are six errors (the same run: 0 answered, +12 MiB).
#[test]
#[ignore = "a measurement: run by hand with --ignored --nocapture"]
fn qa_six_stats_answers_of_the_cap_at_once() {
    let f = run_child(
        "child_six_stats_answers_of_the_cap_at_once",
        "STATS6 ",
        None,
    );
    println!(
        "six stats answers of {} MiB: {} answered, peak memory +{} MiB, {} ms",
        CAP / MIB,
        f[0],
        f[1],
        f[2]
    );
}

/// One cycle over a list of N tiny containers inside the cap: the memory and the time the agent spends on it.
#[test]
#[ignore = "a measurement: run by hand with --ignored --nocapture"]
fn qa_a_list_of_a_million_tiny_containers_inside_the_cap() {
    let f = run_child(
        "child_one_cycle_over_a_list_of_a_million_tiny_containers",
        "LIST ",
        None,
    );
    println!(
        "list of {} entries ({} MiB of JSON): {} containers published, peak memory +{} MiB, cycle {} ms",
        f[0], f[1], f[2], f[3], f[4]
    );
}

/// The child: a log read (`docker_logs_at`, which is cut to 3 MiB AFTER the whole body is held) of a log of
/// `QA2_LOG_MIB` MiB (default 192), which a chatty or hostile container can make (the engine only relays it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_a_log_read_of_a_huge_log() {
    let mib: usize = std::env::var("QA2_LOG_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(192);
    let mut body = vec![b'a'; mib * MIB];
    for at in (99..body.len()).step_by(100) {
        body[at] = b'\n';
    }
    let server = Server::start(Answer::Plain(Arc::new(body)));
    let before = peak_kib();
    let started = std::time::Instant::now();
    let text = super::docker::docker_logs_at(&server.socket(), "abc123", 100).await;
    let grown = peak_kib().saturating_sub(before) / 1024;
    let kept = text.as_ref().map_or(0, |t| t.len() / 1024);
    println!(
        "LOGS {mib} {} {kept} {grown} {}",
        text.is_ok(),
        started.elapsed().as_millis()
    );
}

/// A log read held the whole body and cut it to 3 MiB afterwards (192 MiB: +394 MiB of peak memory, F15). Since
/// E-CONT-3 the read keeps the most recent 8 MiB while it goes (the same log: +35 MiB).
#[test]
#[ignore = "a measurement: run by hand with --ignored --nocapture"]
fn qa_a_log_read_holds_the_whole_log_before_it_cuts_it() {
    let f = run_child("child_a_log_read_of_a_huge_log", "LOGS ", None);
    println!(
        "a log of {} MiB: ok={}, kept {} KiB, peak memory +{} MiB, {} ms",
        f[0], f[1], f[2], f[3], f[4]
    );
}

/// A probe of the two real collectors against the engine `DOCKER_HOST` names (a fake one on a unix socket, or
/// the real one with its socket mounted): prints one line a second for `QA2_SECS` seconds (default 60) with the
/// containers published, those with stats, the docker groups of the process page and the self-metrics, and
/// every second line the containers named `qecont2-*` with their state, memory and whether they are a group.
/// Not run by CI: `DOCKER_HOST=unix:///x.sock vezha-agent qa_probe --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a probe: run by hand against the engine DOCKER_HOST names, prints once a second"]
async fn qa_probe_real_collectors_each_second() {
    use crate::adapters::collectors::{ContainerCollector, ProcessCollector};
    use crate::ports::collector::{CollectCtx, Collector};
    use crate::wire::ProcessGroupKind;

    let secs: u64 = std::env::var("QA2_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    let containers = ContainerCollector::new();
    let processes = ProcessCollector::new();
    containers.on_enable();
    processes.on_enable();
    let ctx = CollectCtx {
        topn: 5000,
        ..CollectCtx::default()
    };
    for t in 1..=secs {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let out = containers.collect(&ctx);
        let groups: Vec<String> = processes
            .collect(&ctx)
            .process_groups
            .into_iter()
            .filter(|g| g.group_kind == ProcessGroupKind::Docker as i32)
            .map(|g| g.group_id)
            .collect();
        let with_stats = out.containers.iter().filter(|c| c.memory_mib > 0.0).count();
        let metric = |key: &str| {
            let full = format!("agent.docker.{key}");
            out.metrics
                .iter()
                .find(|m| m.metric_key == full)
                .map(|m| m.value)
        };
        println!(
            "PROBE t={t} listed={} with_stats={with_stats} groups={} fresh={:?} timed_out={:?} unavailable={:?} cycle_ms={:?}",
            out.containers.len(),
            groups.len(),
            metric("stats_fresh"),
            metric("stats_timed_out"),
            metric("stats_unavailable"),
            metric("cycle_ms").map(|v| v.round()),
        );
        if t % 2 == 0 {
            for c in out
                .containers
                .iter()
                .filter(|c| c.name.starts_with("qecont2-"))
            {
                println!(
                    "PROBE   {} state={} mem={:.1}/{:.0} cpu={:.1} group={}",
                    c.name,
                    c.state,
                    c.memory_mib,
                    c.memory_limit_mib,
                    c.cpu_pct,
                    groups.contains(&c.name)
                );
            }
        }
    }
    containers.on_disable();
    processes.on_disable();
}
