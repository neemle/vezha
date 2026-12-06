//! The Stream Web poll lays a container's log out by its `Config.Tty` (VEZHA-208 E-CONT-5; tracker item T01), against a
//! fake engine on a unix socket: the real `StreamWebState` (`reconcile`, `poll_and_snapshot`), the real inspect, the
//! real log read, the real demux.
//!
//! * the flag travels from the inspect of a reconcile to the log read and the demux of every poll, and the poll never
//!   inspects: one inspect per container per reconcile, none per read (the engine counts the calls);
//! * a TTY log that starts with a line break, a CR LF, an ANSI escape, a non-ASCII character or a BOM is counted line
//!   for line; a framed log is read as frames (frames of 128 to 255-byte lines, a first header that looks like text);
//! * no flag (the inspect dropped, over its 1 MiB cap, or without `Config.Tty`): the first-byte rule decides and the
//!   agent says so ONCE per container; a known flag says nothing;
//! * the flag belongs to a container id: a recreated container (a new id under the same key) does not keep the old
//!   one's flag, a failed inspect of the same container does;
//! * the 8 MiB cap and its marker on a 12 MiB log of either kind.
//!
//! There is no clock: every limit is a number of bytes or a number of calls.

use std::time::Duration;

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use crate::process::docker::{fetch_logs_since_for, log_reads_truncated, LOG_READ_MAX};

/// What the fake engine answers to the inspect of a container.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Inspect {
    /// A normal answer with `Config.Tty` of this value.
    Tty(bool),
    /// A normal answer that does not say (no `Config.Tty`).
    NoFlag,
    /// The connection is dropped: the inspect fails.
    Drop,
    /// An answer over the 1 MiB cap (its `Config.Tty` is true, but it is never read).
    Huge,
}

#[derive(Clone)]
struct Cont {
    id: String,
    name: String,
    inspect: Inspect,
    log: std::sync::Arc<Vec<u8>>,
}

#[derive(Default)]
struct Engine {
    containers: Vec<Cont>,
    /// The container ids of every inspect and every log read, in order.
    inspects: Vec<String>,
    logs: Vec<String>,
}

struct Fake {
    dir: tempfile::TempDir,
    engine: Arc<Mutex<Engine>>,
}

impl Fake {
    fn start(containers: Vec<Cont>) -> Self {
        let engine = Arc::new(Mutex::new(Engine {
            containers,
            ..Default::default()
        }));
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let served = engine.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, served.clone()));
            }
        });
        Self { dir, engine }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    fn set(&self, containers: Vec<Cont>) {
        self.engine.lock().unwrap().containers = containers;
    }

    fn inspects(&self) -> Vec<String> {
        self.engine.lock().unwrap().inspects.clone()
    }

    fn log_reads(&self) -> Vec<String> {
        self.engine.lock().unwrap().logs.clone()
    }
}

async fn serve(mut stream: UnixStream, engine: Arc<Mutex<Engine>>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    let reply: Option<(u16, Vec<u8>)> = {
        let mut engine = engine.lock().unwrap();
        if path == "/containers/json" {
            let list: Vec<_> = engine
                .containers
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "Id": c.id, "Image": "nginx:alpine",
                        "Names": [format!("/{}", c.name)], "Labels": {}
                    })
                })
                .collect();
            Some((200, serde_json::to_vec(&list).unwrap()))
        } else if let Some(rest) = path.strip_prefix("/containers/") {
            let (id, tail) = rest.split_once('/').unwrap_or((rest, ""));
            let found = engine.containers.iter().find(|c| c.id == id).cloned();
            match (found, tail.split('?').next().unwrap_or("")) {
                (Some(c), "json") => {
                    engine.inspects.push(id.to_string());
                    match c.inspect {
                        Inspect::Tty(tty) => Some((
                            200,
                            serde_json::to_vec(&serde_json::json!({
                                "Id": c.id, "Config": {"Tty": tty, "Cmd": [], "Env": []}, "Mounts": []
                            }))
                            .unwrap(),
                        )),
                        Inspect::NoFlag => Some((
                            200,
                            serde_json::to_vec(&serde_json::json!({
                                "Id": c.id, "Config": {"Cmd": [], "Env": []}, "Mounts": []
                            }))
                            .unwrap(),
                        )),
                        Inspect::Drop => None,
                        Inspect::Huge => Some((
                            200,
                            serde_json::to_vec(&serde_json::json!({
                                "Id": c.id, "Config": {"Tty": true},
                                "Pad": "x".repeat(1024 * 1024 + 1)
                            }))
                            .unwrap(),
                        )),
                    }
                }
                (Some(c), "logs") => {
                    engine.logs.push(id.to_string());
                    Some((200, c.log.as_ref().clone()))
                }
                _ => Some((404, br#"{"message":"no such container"}"#.to_vec())),
            }
        } else {
            Some((404, br#"{"message":"page not found"}"#.to_vec()))
        }
    };
    let Some((status, body)) = reply else {
        return; // the connection is dropped
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    for piece in body.chunks(256 * 1024) {
        if stream.write_all(piece).await.is_err() {
            return;
        }
    }
    // let the client take the answer before the socket goes away
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

// ---- logs ---------------------------------------------------------------------------------------------------------------

/// One access-log line (the CLF the collector counts), 2xx, `n` in the address and the path.
fn clf(n: usize) -> String {
    format!(
        "10.0.{}.{} - - [10/Oct/2000:13:55:36 +0000] \"GET /p{n} HTTP/1.1\" 200 2326\n",
        n / 250,
        n % 250 + 1
    )
}

/// `clf(n)` padded with spaces before the line break to exactly `size` bytes (`size` at least `clf(n).len()`).
fn clf_of(n: usize, size: usize) -> String {
    let line = clf(n);
    let pad = size - line.len();
    format!("{}{}\n", line.trim_end(), " ".repeat(pad))
}

fn frame(stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![stream, 0, 0, 0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// `count` lines as a TTY writes them (plain text), behind `head`.
fn tty_log(head: &str, count: usize) -> Vec<u8> {
    let mut log = head.to_string();
    (0..count).for_each(|n| log.push_str(&clf(n)));
    log.into_bytes()
}

/// `count` lines of exactly `size` bytes as frames, one frame each (the stream alternates).
fn framed_log(count: usize, size: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|n| frame(1 + (n % 2) as u8, clf_of(n, size).as_bytes()))
        .collect()
}

fn cont(id: &str, inspect: Inspect, log: Vec<u8>) -> Cont {
    Cont {
        id: id.to_string(),
        name: "web".to_string(),
        inspect,
        log: Arc::new(log),
    }
}

const LINES: usize = 20;

struct Rig {
    fake: Fake,
    state: StreamWebState,
    snapshots: SnapshotCache,
}

impl Rig {
    fn new(containers: Vec<Cont>) -> Self {
        let fake = Fake::start(containers);
        let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let state = StreamWebState::on_socket(snapshots.clone(), &fake.socket());
        Self {
            fake,
            state,
            snapshots,
        }
    }

    async fn reconcile(&mut self) {
        timeout(Duration::from_secs(60), self.state.reconcile())
            .await
            .expect("a reconcile");
    }

    /// One poll; the 2xx count the collector made of the (single) container's log.
    async fn poll(&mut self) -> i64 {
        timeout(Duration::from_secs(60), self.state.poll_and_snapshot())
            .await
            .expect("a poll");
        let snapshots = self.snapshots.lock().unwrap();
        assert_eq!(snapshots.len(), 1, "one container is polled");
        snapshots[0].status_2xx
    }

    fn entry(&self) -> &ContainerEntry {
        self.state
            .containers
            .get("container:web")
            .expect("an entry")
    }
}

// ---- the flag decides ----------------------------------------------------------------------------------------------------

/// The report: a TTY container's log that starts with a line break, a CR LF, an ANSI escape, a non-ASCII character or a
/// BOM is counted line for line (the first-byte rule read it as frames and counted nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tty_container_with_an_awkward_first_byte_is_counted_line_for_line() {
    for head in [
        "",
        "\n",
        "\r\n",
        "\u{1b}[0m",
        "\u{e9}",
        "\u{65e5}\u{672c}",
        "\u{feff}",
    ] {
        let mut rig = Rig::new(vec![cont(
            "tty0000000a",
            Inspect::Tty(true),
            tty_log(head, LINES),
        )]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, Some(true));
        assert_eq!(rig.poll().await, LINES as i64, "{head:?}");
    }
}

/// The same logs when the inspect did not say (the first-byte rule decides): the ones the rule takes for frames are
/// lost. The rule as it was, kept as the fallback; it shows what the flag is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_flag_the_first_byte_rule_still_decides() {
    for (head, read) in [
        ("", true),
        ("\n", false),
        ("\r\n", false),
        ("\u{e9}", false),
    ] {
        for inspect in [Inspect::NoFlag, Inspect::Drop, Inspect::Huge] {
            let mut rig = Rig::new(vec![cont("tty0000000b", inspect, tty_log(head, LINES))]);
            rig.reconcile().await;
            assert_eq!(rig.entry().tty, None, "{inspect:?}");
            let counted = rig.poll().await;
            assert_eq!(
                counted == LINES as i64,
                read,
                "{head:?} {inspect:?}: {counted}"
            );
        }
    }
}

/// A container without a TTY: the log is frames, whatever the sizes are. Lines of 100 to 300 bytes (frame sizes with
/// a byte over 0x7f among them), a first frame whose header looks like text (size 0x2041), and a stream that looks like
/// text (a header that starts with a letter) are counted line for line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_container_without_a_tty_is_read_as_frames() {
    let mut logs: Vec<(String, Vec<u8>)> = [100usize, 127, 128, 200, 255, 256, 300]
        .into_iter()
        .map(|size| (format!("lines of {size} bytes"), framed_log(LINES, size)))
        .collect();
    // one frame of exactly 0x2041 = 8 257 bytes: 0x01 0 0 0 0 0 0x20 0x41, the size bytes are printable
    let mut text_like = String::new();
    let mut n = 0;
    // lines while 200 bytes are left after the next one, then one line padded to the rest (at least 200 bytes)
    while text_like.len() + clf(n).len() + 200 <= 0x2041 {
        text_like.push_str(&clf(n));
        n += 1;
    }
    text_like.push_str(&clf_of(n, 0x2041 - text_like.len()));
    n += 1;
    assert_eq!(text_like.len(), 0x2041);
    let log = frame(1, text_like.as_bytes());
    assert_eq!(log[..8], [1, 0, 0, 0, 0, 0, 0x20, 0x41]);
    logs.push((format!("one frame of 0x2041 with {n} lines"), log));
    let lines_in_big_frame = n as i64;
    // a header that starts with a letter: the first byte is printable, the container has no TTY
    logs.push((
        "a header that starts with a letter".to_string(),
        frame(b'A', tty_log("", LINES).as_slice()),
    ));
    for (name, log) in logs {
        let expected = match name.as_str() {
            s if s.starts_with("one frame") => lines_in_big_frame,
            _ => LINES as i64,
        };
        let mut rig = Rig::new(vec![cont("framed00000a", Inspect::Tty(false), log)]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, Some(false));
        assert_eq!(rig.poll().await, expected, "{name}");
    }
}

/// The flag is the authority both ways: a TTY container whose bytes look like frames is plain text (the lines are
/// glued to the header bytes, and still counted: one per line), and a framed container whose answer looks like text is
/// frames (the frame headers are not part of the lines).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flag_wins_over_what_the_bytes_look_like() {
    // Tty = true and the answer is framed-looking: nothing is stripped, so the first line carries the header bytes
    let framed = framed_log(LINES, 100);
    let mut rig = Rig::new(vec![cont(
        "tty0000000c",
        Inspect::Tty(true),
        framed.clone(),
    )]);
    rig.reconcile().await;
    // 20 plain lines (each frame is one line) with a header glued to the front of each: `\S+` takes it for the address
    assert_eq!(rig.poll().await, LINES as i64);
    let lines = demux_docker_log_stream_for(&framed, Some(true));
    assert_eq!(lines.len(), LINES);
    assert!(lines[0].starts_with('\u{1}'), "the header is not stripped");

    // Tty = false and the answer is text-looking: frames (a header that starts with a letter)
    let text_like = frame(b'A', tty_log("", LINES).as_slice());
    let mut rig = Rig::new(vec![cont(
        "tty0000000e",
        Inspect::Tty(false),
        text_like.clone(),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.poll().await, LINES as i64);
    let lines = demux_docker_log_stream_for(&text_like, Some(false));
    assert!(lines.iter().all(|l| l.starts_with("10.0.")), "{lines:?}");
}

// ---- no extra inspect --------------------------------------------------------------------------------------------------

/// One inspect per container per reconcile and none per log read: the flag is kept with the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_makes_no_inspect() {
    let mut rig = Rig::new(vec![cont(
        "tty0000000d",
        Inspect::Tty(true),
        tty_log("\n", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.fake.inspects(), ["tty0000000d"]);
    for _ in 0..5 {
        assert_eq!(rig.poll().await, LINES as i64);
    }
    assert_eq!(rig.fake.inspects().len(), 1, "no inspect for a log read");
    assert_eq!(rig.fake.log_reads().len(), 5);
    rig.reconcile().await;
    assert_eq!(
        rig.fake.inspects().len(),
        2,
        "one more for the next reconcile"
    );
    assert_eq!(rig.poll().await, LINES as i64);
    assert_eq!(rig.fake.inspects().len(), 2);
}

// ---- the fallback and its note -----------------------------------------------------------------------------------------

#[derive(Clone)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Captures this thread's log lines until the guard drops (the tests that use it run on a current-thread runtime).
fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

const NOTE: &str = "container log layout decided by the first byte";

/// Inspect unavailable (dropped, over the cap, no `Config.Tty`): the container is still polled, by the first byte, and
/// the agent says which way it decided ONCE for the container however many polls follow; a container with a known flag
/// says nothing. The cap on the inspect is unchanged: the refusal is its own warning, once.
#[tokio::test(flavor = "current_thread")]
async fn the_fallback_is_noted_once_per_container_and_a_known_flag_is_quiet() {
    for (id, inspect) in [
        ("fallback000a", Inspect::Drop),
        ("fallback000b", Inspect::NoFlag),
        ("fallback000c", Inspect::Huge),
    ] {
        let (_guard, log) = capture_logs();
        let mut rig = Rig::new(vec![cont(id, inspect, tty_log("", LINES))]);
        rig.reconcile().await;
        for _ in 0..3 {
            assert_eq!(
                rig.poll().await,
                LINES as i64,
                "{inspect:?}: read by the first byte"
            );
        }
        let text = log.text();
        assert_eq!(text.matches(NOTE).count(), 1, "{inspect:?}: {text}");
        assert!(text.contains(&format!("container={id}")), "{text}");
        assert!(
            text.contains("framed=false"),
            "a plain start was read as plain: {text}"
        );
        assert_eq!(
            text.matches("container inspect refused").count(),
            usize::from(inspect == Inspect::Huge),
            "{inspect:?}: {text}"
        );
    }
    let (_guard, log) = capture_logs();
    let mut rig = Rig::new(vec![cont(
        "known000000",
        Inspect::Tty(true),
        tty_log("\n", LINES),
    )]);
    rig.reconcile().await;
    for _ in 0..3 {
        assert_eq!(rig.poll().await, LINES as i64);
    }
    assert!(!log.text().contains(NOTE), "{}", log.text());
    assert!(!log.text().contains("known000000"), "{}", log.text());
}

// ---- the flag belongs to a container id --------------------------------------------------------------------------------

/// A container recreated under the same key (a new id) takes the flag of its own inspect, even when it differs, and does
/// not keep the old one's when its inspect fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recreated_container_does_not_keep_the_flag_of_the_old_one() {
    let first = cont("recreate0001", Inspect::Tty(true), tty_log("\n", LINES));
    let mut rig = Rig::new(vec![first]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(true));
    assert_eq!(rig.poll().await, LINES as i64);

    // recreated with a TTY off: frames now
    rig.fake.set(vec![cont(
        "recreate0002",
        Inspect::Tty(false),
        framed_log(LINES, 200),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().id, "recreate0002");
    assert_eq!(rig.entry().tty, Some(false));
    assert_eq!(rig.poll().await, LINES as i64);

    // recreated again, its inspect fails: the old flag (false) is NOT carried over; the first byte decides
    rig.fake.set(vec![cont(
        "recreate0003",
        Inspect::Drop,
        tty_log("", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().id, "recreate0003");
    assert_eq!(rig.entry().tty, None);
    assert_eq!(rig.poll().await, LINES as i64, "read by the first byte");

    // recreated with the TTY on, and it answers
    rig.fake.set(vec![cont(
        "recreate0004",
        Inspect::Tty(true),
        tty_log("\r\n", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(true));
    assert_eq!(rig.poll().await, LINES as i64);
}

/// The same container whose inspect fails once (a busy engine) keeps its flag: it cannot have changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_inspect_of_the_same_container_keeps_its_flag() {
    let mut rig = Rig::new(vec![cont(
        "samecont0001",
        Inspect::Tty(true),
        tty_log("\n", LINES),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(true));
    for inspect in [Inspect::Drop, Inspect::NoFlag, Inspect::Huge] {
        rig.fake
            .set(vec![cont("samecont0001", inspect, tty_log("\n", LINES))]);
        rig.reconcile().await;
        assert_eq!(rig.entry().tty, Some(true), "{inspect:?}");
        assert_eq!(
            rig.poll().await,
            LINES as i64,
            "{inspect:?}: still read as plain"
        );
    }
    // and a fresh answer replaces it
    rig.fake.set(vec![cont(
        "samecont0001",
        Inspect::Tty(false),
        framed_log(LINES, 100),
    )]);
    rig.reconcile().await;
    assert_eq!(rig.entry().tty, Some(false));
    assert_eq!(rig.poll().await, LINES as i64);
}

/// The rule that keeps the flag, over its whole domain.
#[test]
fn the_kept_flag_over_its_whole_domain() {
    for same_id in [true, false] {
        for kept in [None, Some(true), Some(false)] {
            for fresh in [None, Some(true), Some(false)] {
                let want = match (fresh, same_id) {
                    (Some(f), _) => Some(f),
                    (None, true) => kept,
                    (None, false) => None,
                };
                assert_eq!(
                    kept_tty(same_id, kept, fresh),
                    want,
                    "{same_id} {kept:?} {fresh:?}"
                );
            }
        }
    }
}

// ---- the 8 MiB cap on both kinds ---------------------------------------------------------------------------------------

/// A 12 MiB log of either kind is cut at the cap: the first 8 MiB as whole lines (frames), the marker as the last line,
/// the cut counted. A TTY log that starts with a line break is no longer cut as if it were frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_of_12_mib_is_cut_at_the_cap_on_both_kinds() {
    let line = clf_of(1, 120);
    let count = 12 * 1024 * 1024 / line.len() + 1;
    let tty: Vec<u8> = std::iter::once("\n".to_string())
        .chain(std::iter::repeat_n(line.clone(), count))
        .collect::<String>()
        .into_bytes();
    let framed: Vec<u8> = std::iter::repeat_n(frame(1, line.as_bytes()), count)
        .flatten()
        .collect();
    assert!(tty.len() > 12 * 1024 * 1024 && framed.len() > 12 * 1024 * 1024);
    for (name, log, tty_flag) in [("tty", tty, true), ("framed", framed, false)] {
        let fake = Fake::start(vec![cont("bigcap000001", Inspect::Tty(tty_flag), log)]);
        let before = log_reads_truncated();
        let answer = timeout(
            Duration::from_secs(120),
            fetch_logs_since_for(&fake.socket(), "bigcap000001", 0, Some(tty_flag)),
        )
        .await
        .expect("an answer")
        .expect("the poll");
        assert!(log_reads_truncated() > before, "{name}: the cut is counted");
        let lines = demux_docker_log_stream_for(&answer, Some(tty_flag));
        let (marker, kept) = lines.split_last().expect("lines");
        assert!(
            marker.starts_with("[vezha-agent: log read cut at 8388608 bytes"),
            "{name}: {marker}"
        );
        assert!(
            kept.iter().all(|l| l.trim_end() == line.trim_end()),
            "{name}: whole lines only"
        );
        // the first 8 MiB, whole: a TTY log is the line break and whole lines, a framed one is 8-byte headers and lines
        let whole = if tty_flag {
            (LOG_READ_MAX - 1) / line.len()
        } else {
            LOG_READ_MAX / (line.len() + 8)
        };
        assert_eq!(kept.len(), whole, "{name}");
        assert!(
            answer.len() <= LOG_READ_MAX + 136,
            "{name}: {}",
            answer.len()
        );
    }
}
