//! QA of the log caps against a fake engine on a unix socket (VEZHA-208 E-CONT-3, run8-agent-econt3-qa; tracker item
//! T01): the attacks the dev's tests do not make.
//!
//! * the 8 MiB cut of the poll at EVERY offset of a frame (inside the 8-byte header and inside the payload), exactly at the
//!   cap, one byte under and one byte over, frames with multi-byte text across the cap;
//! * the connection of a capped poll is closed (an endless log does not stay open behind the agent);
//! * the log command's most recent 8 MiB with multi-byte text across both cuts (no panic, no split character);
//! * the length of the marker frame (a size over 0x7f was broken by the lossy text of the poll, finding F20, fixed in
//!   E-CONT-4: the poll is bytes now);
//! * F20 itself, independently: which frame sizes the poll reads right (assertions since E-CONT-4; they were an
//!   ignored table and an ignored repro of the defect);
//! * memory (ignored measurements; the fake engine GENERATES its answer, so the peak of the child is the agent's):
//!   a 192 MiB log through the poll and through the command, six 32 MiB stats answers at once, six answers of the cap.
//!
//! There is no clock: every limit is a number of bytes.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use super::container_sweep::{Engine, LiveEngine};
use super::docker::{docker_logs_at, fetch_logs_since_at, LOG_READ_MAX, MAX_OBJECT_ANSWER};
use crate::metrics::streamweb::demux_docker_log_stream;

const MIB: usize = 1024 * 1024;
const LOG_ID: &str = "c0ffee0123";

#[derive(Clone)]
enum Answer {
    /// 200 with a Content-Length.
    Plain(Arc<Vec<u8>>),
    /// 200 chunked, in pieces of 64 KiB, `total` bytes of a repeated `unit` (nothing is held), then the end of the body.
    Generated { total: usize, unit: Arc<Vec<u8>> },
    /// 200 chunked, an endless stream of `unit` (the connection stays open); the server notes when the client is gone.
    Endless { unit: Arc<Vec<u8>> },
}

struct Server {
    dir: tempfile::TempDir,
    sent: Arc<AtomicUsize>,
    gone: Arc<AtomicBool>,
}

impl Server {
    fn start(answer: Answer) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let sent = Arc::new(AtomicUsize::new(0));
        let gone = Arc::new(AtomicBool::new(false));
        let (counted, noted) = (sent.clone(), gone.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(
                    stream,
                    answer.clone(),
                    counted.clone(),
                    noted.clone(),
                ));
            }
        });
        Self { dir, sent, gone }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }
}

/// The body is written as chunks of 64 KiB made of whole copies of `unit` (the last one is cut at `total`).
async fn write_generated(
    stream: &mut UnixStream,
    total: Option<usize>,
    unit: &[u8],
    sent: &AtomicUsize,
) -> bool {
    let copies = (64 * 1024 / unit.len()).max(1);
    let piece: Vec<u8> = unit.repeat(copies);
    let mut left = total.unwrap_or(usize::MAX);
    while left > 0 {
        let take = piece.len().min(left);
        let frame = [format!("{take:x}\r\n").as_bytes(), &piece[..take], b"\r\n"].concat();
        if stream.write_all(&frame).await.is_err() {
            return false;
        }
        sent.fetch_add(take, Ordering::SeqCst);
        left -= take;
    }
    true
}

async fn serve(
    mut stream: UnixStream,
    answer: Answer,
    sent: Arc<AtomicUsize>,
    gone: Arc<AtomicBool>,
) {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    match answer {
        Answer::Plain(body) => {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = stream.write_all(head.as_bytes()).await;
            for piece in body.chunks(256 * 1024) {
                if stream.write_all(piece).await.is_err() {
                    gone.store(true, Ordering::SeqCst);
                    return;
                }
                sent.fetch_add(piece.len(), Ordering::SeqCst);
            }
        }
        Answer::Generated { total, unit } => {
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            if !write_generated(&mut stream, Some(total), &unit, &sent).await {
                gone.store(true, Ordering::SeqCst);
                return;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        Answer::Endless { unit } => {
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            if !write_generated(&mut stream, None, &unit, &sent).await {
                gone.store(true, Ordering::SeqCst);
            }
            return;
        }
    }
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

/// One stdout frame with `payload` as its payload.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A line of exactly `payload` bytes (a number, filler, the line break).
fn line_of(n: usize, payload: usize) -> String {
    let head = format!("{n:07} ");
    format!("{head}{}\n", "x".repeat(payload - head.len() - 1))
}

/// A framed log whose cut at `LOG_READ_MAX` falls exactly `inside` bytes into a frame: a first frame of a payload the
/// search finds, then frames of 100 bytes of payload (a frame is 108 bytes), then three more after the cap. Returns the
/// body, the lines that are whole before the cap and how many bytes they take.
fn log_cut_inside(inside: usize) -> (Vec<u8>, Vec<String>, usize) {
    assert!(inside < 108);
    // the payloads 20..=127 are 108 values: every residue modulo a frame (108 bytes) occurs once, and a size under
    // 0x80 keeps this log clear of F20
    for first in 20..=127usize {
        let first_len = 8 + first;
        let rest = LOG_READ_MAX - first_len;
        if rest % 108 != inside {
            continue;
        }
        let mut lines = vec![line_of(0, first)];
        let mut body = frame(lines[0].as_bytes());
        let whole = rest / 108;
        for n in 1..=whole {
            let line = line_of(n, 100);
            body.extend_from_slice(&frame(line.as_bytes()));
            lines.push(line);
        }
        let kept = body.len();
        assert_eq!(kept + inside, LOG_READ_MAX);
        for n in 0..3 {
            body.extend_from_slice(&frame(line_of(whole + 1 + n, 100).as_bytes()));
        }
        return (body, lines, kept);
    }
    panic!("no first frame puts the cap {inside} bytes into a frame");
}

fn trimmed(lines: &[String]) -> Vec<String> {
    lines.iter().map(|l| l.trim_end().to_string()).collect()
}

fn is_marker(line: &str) -> bool {
    line.starts_with("[vezha-agent: log read cut at 8388608 bytes")
}

async fn poll(body: Vec<u8>) -> Vec<u8> {
    let server = Server::start(Answer::Plain(Arc::new(body)));
    timeout(
        Duration::from_secs(60),
        fetch_logs_since_at(&server.socket(), LOG_ID, 0),
    )
    .await
    .expect("an answer")
    .expect("the poll")
}

// ---- F15: the cut of the poll at every offset of a frame ------------------------------------------------------

/// The cap falls 0, 1, ..., 7 bytes into a header, on the first byte of the payload, in the middle of a payload and one
/// byte before the end of a frame: in every case the poll keeps exactly the frames that are whole before the cap and
/// the marker (the half frame is not kept), in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_poll_cut_at_every_offset_of_a_frame_keeps_exactly_the_whole_frames_and_a_marker() {
    for inside in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 54, 106, 107] {
        let (body, lines, kept) = log_cut_inside(inside);
        let sent = body[..kept].to_vec();
        let text = poll(body).await;
        let read = demux_docker_log_stream(&text);
        assert_eq!(
            read.len(),
            lines.len() + 1,
            "cap {inside} bytes into a frame"
        );
        assert_eq!(read[..lines.len()], trimmed(&lines)[..], "cap {inside}");
        assert!(
            is_marker(&read[lines.len()]),
            "cap {inside}: {}",
            read[lines.len()]
        );
        assert_eq!(
            &text[..kept],
            sent.as_slice(),
            "cap {inside}: the kept bytes are the first ones, untouched"
        );
    }
}

/// A log of exactly the cap is read whole (no marker), one byte under it too; the cap and one stray byte is a cut (the
/// stray byte is dropped, the whole frames stay, the marker follows).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_of_exactly_the_cap_is_whole_and_one_byte_over_is_cut() {
    let (body, lines, kept) = log_cut_inside(0);
    assert_eq!(kept, LOG_READ_MAX);
    // exactly the cap: every frame whole, the last frame ends on the cap
    let exact = body[..kept].to_vec();
    let text = poll(exact.clone()).await;
    assert_eq!(text, exact, "exactly the cap is not touched");
    assert_eq!(demux_docker_log_stream(&text), trimmed(&lines));
    // one byte under the cap: this log has whole frames that end one byte before the cap, and is not cut either
    let (body_under, lines_under, kept_under) = log_cut_inside(1);
    assert_eq!(kept_under, LOG_READ_MAX - 1);
    let under = body_under[..kept_under].to_vec();
    let text = poll(under.clone()).await;
    assert_eq!(text, under, "one byte under the cap is not touched");
    assert_eq!(demux_docker_log_stream(&text), trimmed(&lines_under));
    // the cap and one stray byte
    let mut over = exact.clone();
    over.push(1);
    let text = poll(over).await;
    let read = demux_docker_log_stream(&text);
    assert_eq!(read.len(), lines.len() + 1);
    assert!(is_marker(read.last().unwrap()), "{}", read.last().unwrap());
    assert_eq!(read[..lines.len()], trimmed(&lines)[..]);
}

/// Frames of multi-byte text (2 and 3 bytes a character) with the cap inside a frame: the frame the cap cuts is dropped
/// whole, so no half character is kept and no U+FFFD is made; the lines read are the whole frames in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_byte_text_across_the_cap_is_never_split() {
    let texts = [
        "h\u{e9}llo w\u{f6}rld ",
        "\u{65e5}\u{672c}\u{8a9e}\u{30ed}\u{30b0} ",
    ];
    for (variant, unit, shift) in texts
        .iter()
        .enumerate()
        .flat_map(|(v, u)| (0..16usize).map(move |s| (v, u, s)))
    {
        // the first frame has `shift + 2` bytes, which moves every later frame against the cap
        let first = format!("{}\n", "p".repeat(shift + 1));
        let mut body = frame(first.as_bytes());
        let mut lines = vec![first.trim_end_matches('\n').to_string()];
        let mut n = 0usize;
        // lines of 90 to 110 bytes of a multi-byte text, each a frame, until the cap is nearly reached
        while body.len() < LOG_READ_MAX {
            let mut line = format!("{n:07} ");
            while line.len() < 90 + n % 20 {
                line.push_str(unit);
            }
            line.push('\n');
            // sizes with a low byte over 0x7f are F20's: keep to payloads of 1..=127 bytes
            assert!(line.len() <= 127, "{}", line.len());
            let framed = frame(line.as_bytes());
            if body.len() + framed.len() > LOG_READ_MAX {
                body.extend_from_slice(&framed);
                break;
            }
            body.extend_from_slice(&framed);
            lines.push(line.trim_end_matches('\n').to_string());
            n += 1;
        }
        for k in 0..3 {
            body.extend_from_slice(&frame(format!("{:07} tail\n", n + k).as_bytes()));
        }
        let text = poll(body).await;
        assert!(
            !String::from_utf8_lossy(&text).contains('\u{fffd}'),
            "variant {variant} shift {shift}: a split character"
        );
        let read = demux_docker_log_stream(&text);
        assert_eq!(
            read.len(),
            lines.len() + 1,
            "variant {variant} shift {shift}"
        );
        assert_eq!(
            read[..lines.len()],
            lines[..],
            "variant {variant} shift {shift}"
        );
        assert!(is_marker(read.last().unwrap()));
    }
}

/// The marker frame is read by the demux: its size must stay under 0x80, or the lossy text of the poll would break the
/// marker itself (the low byte of the size is what F20 replaces).
#[test]
fn the_marker_frame_is_shorter_than_128_bytes() {
    let marker = format!(
        "[vezha-agent: log read cut at {LOG_READ_MAX} bytes; the rest of this read was not kept]\n"
    );
    assert!(marker.len() < 128, "{} bytes", marker.len());
}

/// A TTY log (no frames) that is cut ends on its last whole line, then the marker as a line; a log with a long first
/// line and no break (nothing to cut at) gets the marker after a line break.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_tty_poll_ends_on_a_whole_line_and_a_line_without_a_break_gets_a_break() {
    let mut body = Vec::new();
    let mut n = 0usize;
    while body.len() < LOG_READ_MAX + 1000 {
        body.extend_from_slice(format!("tty line {n:09}\n").as_bytes());
        n += 1;
    }
    let text = poll(body.clone()).await;
    let read = demux_docker_log_stream(&text);
    assert!(is_marker(read.last().unwrap()));
    let last_kept = &read[read.len() - 2];
    assert!(
        last_kept.starts_with("tty line ") && last_kept.len() == "tty line 000000000".len(),
        "a whole line: {last_kept}"
    );
    // one line of 9 MiB with no break
    let text = poll(vec![b'z'; LOG_READ_MAX + 10]).await;
    let shown = String::from_utf8_lossy(&text);
    assert!(shown.ends_with("not kept]\n"));
    assert!(
        shown.contains("\n[vezha-agent: log read cut"),
        "a break before the marker"
    );
}

// ---- F15: the connection of a capped poll is closed ----------------------------------------------------------

/// An engine that streams an endless log: once the poll has its 8 MiB it drops the connection, and the engine finds the
/// socket closed (a write fails) instead of being left with an open connection per poll, every minute, for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capped_poll_closes_the_connection_to_an_endless_engine() {
    let unit = Arc::new(frame(line_of(0, 100).as_bytes()));
    let server = Server::start(Answer::Endless { unit });
    let text = timeout(
        Duration::from_secs(60),
        fetch_logs_since_at(&server.socket(), LOG_ID, 0),
    )
    .await
    .expect("an answer within the limit")
    .expect("the poll");
    assert!(is_marker(demux_docker_log_stream(&text).last().unwrap()));
    // the engine writes on: its next write fails once the client is gone (bounded by the test's own limit, not a
    // measured time)
    timeout(Duration::from_secs(60), async {
        while !server.gone.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the engine saw the connection close");
    assert!(server.sent.load(Ordering::SeqCst) < LOG_READ_MAX + 16 * MIB);
}

// ---- F15: the log command keeps the most recent 8 MiB --------------------------------------------------------------

/// A log of 20 MiB of multi-byte text: the 8 MiB read starts in the middle of a character and the 3 MiB cut after it
/// does too; the answer has no panic, no replacement character after the first line, begins on a whole line behind the
/// notice and ends with the newest line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_command_over_multi_byte_text_is_cut_on_characters_and_on_lines() {
    let unit = "\u{65e5}\u{672c}\u{8a9e}\u{30ed}\u{30b0}\u{2014}x\n";
    let text: String = unit.repeat(20 * MIB / unit.len());
    let last_line = unit.trim_end().to_string();
    for shift in [0usize, 1, 2, 3, 5, 7, 11, 13] {
        // a leading pad moves the character boundaries against the cut points (the log of a longer run)
        let body = format!("{}{text}", "p".repeat(shift)).into_bytes();
        let server = Server::start(Answer::Plain(Arc::new(body)));
        let logs = docker_logs_at(&server.socket(), LOG_ID, 10_000)
            .await
            .expect("the answer");
        assert!(logs.len() <= 3 * MIB);
        assert!(logs.starts_with("[vezha-agent: log output cut"));
        let after_notice: Vec<&str> = logs.lines().skip(1).collect();
        assert!(
            after_notice.iter().all(|l| *l == last_line),
            "shift {shift}: every kept line is whole, got {:?}",
            after_notice.iter().find(|l| **l != last_line)
        );
        assert!(logs.ends_with(&format!("{last_line}\n")));
    }
}

/// A log of exactly the cap and one byte more: the command's read drops that one byte (the cut is the most recent 8 MiB);
/// a log of exactly the cap drops nothing and still ends with its newest line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_command_at_exactly_the_cap_and_one_byte_over_ends_with_the_newest_line() {
    // 16-byte lines: the cap is exactly 524 288 of them
    let mut body = Vec::new();
    for n in 0..LOG_READ_MAX / 16 {
        body.extend_from_slice(format!("line {n:010}\n").as_bytes());
    }
    assert_eq!(body.len(), LOG_READ_MAX);
    for extra in [0usize, 1] {
        let mut sent = body.clone();
        let mut end = "line 0000524287\n".to_string();
        if extra == 1 {
            sent.push(b'Z');
            end = "Z".to_string();
        }
        let server = Server::start(Answer::Plain(Arc::new(sent)));
        let logs = docker_logs_at(&server.socket(), LOG_ID, 10_000)
            .await
            .expect("the answer");
        assert!(logs.len() <= 3 * MIB, "{}", logs.len());
        assert!(logs.starts_with("[vezha-agent: log output cut"));
        assert!(
            logs.ends_with(&end),
            "extra {extra}: ends with {:?}",
            &logs[logs.len() - 20..]
        );
        assert!(
            logs.contains("line 0000524287"),
            "extra {extra}: the newest whole line is kept"
        );
    }
}

// ---- F20, independently --------------------------------------------------------------------------------------------

/// A framed poll of 100 lines whose payload is `payload` bytes: how many of the 100 lines the collector's demux reads.
async fn lines_read_for(payload: usize) -> usize {
    let mut body = Vec::new();
    for n in 0..100 {
        body.extend_from_slice(&frame(line_of(n, payload).as_bytes()));
    }
    let text = poll(body).await;
    demux_docker_log_stream(&text).len()
}

/// The sizes that the poll reads right, whatever F20 does: a payload of 1 to 127 bytes (the size ends in 0x01..0x7f) and
/// 256 to 383 (the low byte is again under 0x80).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lines_whose_frame_size_ends_in_a_byte_under_0x80_are_read_line_by_line() {
    for payload in [20usize, 60, 100, 127, 256, 300, 383, 512, 639] {
        assert_eq!(lines_read_for(payload).await, 100, "payload {payload}");
    }
}

/// F20, the QA's table (E-CONT-4: it was an `#[ignore]`d measurement that printed `2` for 128 to 200, `1` for 255; the
/// fix turned it into this assertion, renamed from `qa3_f20_table`, a 701.1 change): for the payloads around the
/// 0x80 edges, all 100 lines are read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lines_of_every_size_around_the_0x80_edges_are_read_line_by_line() {
    for payload in [
        127usize, 128, 129, 130, 150, 200, 255, 256, 257, 383, 384, 400, 511, 512,
    ] {
        assert_eq!(
            lines_read_for(payload).await,
            100,
            "lines of {payload} bytes (size low byte 0x{:02x})",
            payload & 0xff
        );
    }
}

// ---- memory (ignored measurements) -------------------------------------------------------------------------------

fn peak_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:"));
    let kib = line.and_then(|l| l.split_whitespace().nth(1));
    kib.and_then(|n| n.parse().ok()).unwrap_or(0)
}

fn mib_from(env: &str, default: usize) -> usize {
    std::env::var(env)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The child: the poll over a framed log of `QA3_LOG_MIB` MiB (192) that the fake engine generates (nothing held), of
/// lines of `QA3_LINE_BYTES` bytes (100; E-CONT-4 added the variable to measure the wide lines of F20, 200 and 255).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_a_poll_of_a_huge_log() {
    let mib = mib_from("QA3_LOG_MIB", 192);
    let unit = Arc::new(frame(
        line_of(0, mib_from("QA3_LINE_BYTES", 100)).as_bytes(),
    ));
    let server = Server::start(Answer::Generated {
        total: mib * MIB / unit.len() * unit.len(),
        unit,
    });
    let before = peak_kib();
    let started = std::time::Instant::now();
    let text = fetch_logs_since_at(&server.socket(), LOG_ID, 0).await;
    let after = peak_kib();
    let kept = text.as_ref().map_or(0, |t| t.len() / 1024);
    let marker = text
        .as_ref()
        .ok()
        .and_then(|t| demux_docker_log_stream(t).last().cloned())
        .is_some_and(|l| is_marker(&l));
    println!(
        "POLL {mib} {} {kept} {marker} {} {} {}",
        text.is_ok(),
        before / 1024,
        after / 1024,
        started.elapsed().as_millis()
    );
}

/// The child: the log command over a text log of `QA3_LOG_MIB` MiB (192), generated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_a_log_command_of_a_huge_log() {
    let mib = mib_from("QA3_LOG_MIB", 192);
    let mut unit = vec![b'a'; 99];
    unit.push(b'\n');
    let server = Server::start(Answer::Generated {
        total: mib * MIB / 100 * 100,
        unit: Arc::new(unit),
    });
    let before = peak_kib();
    let started = std::time::Instant::now();
    let text = docker_logs_at(&server.socket(), LOG_ID, 100).await;
    let after = peak_kib();
    let kept = text.as_ref().map_or(0, |t| t.len() / 1024);
    println!(
        "CMD {mib} {} {kept} {} {} {}",
        text.is_ok(),
        before / 1024,
        after / 1024,
        started.elapsed().as_millis()
    );
}

/// The child: six stats calls at once, each answered by `QA3_STATS_MIB` MiB (32) of a generated chunked body.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child of a measurement: run only by it"]
async fn child_six_generated_stats_answers() {
    let mib = mib_from("QA3_STATS_MIB", 32);
    let mut unit = br#"{"cpu_stats":{},"pad":""#.to_vec();
    unit.extend(std::iter::repeat_n(b'x', 1000));
    unit.extend_from_slice(br#""}"#);
    // a stream of `unit`s is not one JSON object, which does not matter: the answer is over the cap first
    let server = Server::start(Answer::Generated {
        total: mib * MIB,
        unit: Arc::new(unit),
    });
    let engine = LiveEngine::at(&server.socket());
    let before = peak_kib();
    let started = std::time::Instant::now();
    let calls = ["a1", "a2", "a3", "a4", "a5", "a6"].map(|id| engine.stats(id));
    let answers = futures::future::join_all(calls).await;
    let too_large = answers
        .iter()
        .filter(|a| matches!(a, Err(e) if e.contains("is over")))
        .count();
    println!(
        "STATS6 {mib} {too_large} {} {} {}",
        before / 1024,
        peak_kib() / 1024,
        started.elapsed().as_millis()
    );
}

fn run_child(name: &str, marker: &str) -> Vec<String> {
    let mut command = std::process::Command::new(std::env::current_exe().expect("this binary"));
    command.args([
        "--exact",
        &format!("process::docker_econt3_qa_socket_tests::{name}"),
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    let output = command.output().expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|l| l.split_once(marker).map(|(_, rest)| rest.to_string()))
        .unwrap_or_else(|| panic!("the child printed no result: {text}"));
    line.split_whitespace().map(str::to_string).collect()
}

/// The three measurements with an engine that generates the answer: the peak of the child process (VmHWM) is the
/// agent's plus the fake engine's socket buffers, and the numbers are absolute (the answer is held by nobody).
#[test]
#[ignore = "a QA measurement: run by hand with --ignored --nocapture"]
fn qa3_memory_of_the_capped_reads() {
    let f = run_child("child_a_poll_of_a_huge_log", "POLL ");
    println!(
        "QA3 MEM poll of a {} MiB log: ok={}, kept {} KiB, marker={}, VmHWM before {} MiB, after {} MiB, {} ms",
        f[0], f[1], f[2], f[3], f[4], f[5], f[6]
    );
    let f = run_child("child_a_log_command_of_a_huge_log", "CMD ");
    println!(
        "QA3 MEM log command over a {} MiB log: ok={}, kept {} KiB, VmHWM before {} MiB, after {} MiB, {} ms",
        f[0], f[1], f[2], f[3], f[4], f[5]
    );
    let f = run_child("child_six_generated_stats_answers", "STATS6 ");
    println!(
        "QA3 MEM six stats answers of {} MiB at once: {} refused as too large, VmHWM before {} MiB, after {} MiB, {} ms",
        f[0], f[1], f[2], f[3], f[4]
    );
}

/// Six answers of exactly the cap that the sweep may have in flight: the most the cap lets through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn six_stats_answers_of_exactly_the_cap_are_all_read() {
    let mut body = br#"{"cpu_stats":{},"pad":""#.to_vec();
    let tail = br#""}"#;
    body.resize(MAX_OBJECT_ANSWER - tail.len(), b'x');
    body.extend_from_slice(tail);
    let server = Server::start(Answer::Plain(Arc::new(body)));
    let engine = LiveEngine::at(&server.socket());
    let calls = ["a1", "a2", "a3", "a4", "a5", "a6"].map(|id| engine.stats(id));
    let answers = timeout(Duration::from_secs(60), futures::future::join_all(calls))
        .await
        .expect("six answers");
    assert!(answers.iter().all(|a| a.is_ok()));
}

/// F20 meets the cap (E-CONT-4: it was the `#[ignore]`d measurement `qa3_f20_hides_the_marker_of_a_cut_poll_of_wide_
/// lines`, which printed 2 lines and no marker; renamed and turned into assertions by the fix, a 701.1 change): a log of
/// 12 MiB of 200-byte lines is cut at 8 MiB (the counter and the warning say so) and the collector's demux reads the
/// first whole frames that fit, in order, and the marker as the last line; the answer is not longer than the bytes
/// read (it was 8 469 179 bytes for 8 388 608 when every size byte over 0x7f became three).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_poll_of_wide_lines_reaches_the_collector_with_all_its_whole_lines_and_the_marker() {
    let mut body = Vec::new();
    let mut lines = Vec::new();
    while body.len() < 12 * MIB {
        let line = line_of(lines.len(), 200);
        body.extend_from_slice(&frame(line.as_bytes()));
        lines.push(line.trim_end().to_string());
    }
    let cut = poll(body.clone()).await;
    let kept = LOG_READ_MAX / 208;
    let read = demux_docker_log_stream(&cut);
    assert_eq!(
        read.len(),
        kept + 1,
        "the whole frames that fit, the marker"
    );
    assert_eq!(read[..kept], lines[..kept], "whole and in order");
    assert!(is_marker(&read[kept]), "{}", read[kept]);
    assert!(
        cut.len() < LOG_READ_MAX + 128,
        "the answer is the bytes read and the marker, not three times the cap: {}",
        cut.len()
    );
    assert_eq!(
        cut[..kept * 208],
        body[..kept * 208],
        "the bytes are the engine's"
    );
    // an uncut poll of 100 such lines
    let uncut = poll(body[..100 * 208].to_vec()).await;
    assert_eq!(demux_docker_log_stream(&uncut), lines[..100]);
}
