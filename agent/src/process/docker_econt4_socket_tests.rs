//! The poll of the Stream Web collector reads raw bytes, and a refused inspect is a warning (VEZHA-208 E-CONT-4, QA
//! findings F20 and F-4; tracker item T01), against a fake engine on a unix socket.
//!
//! * F20 end to end: a log of 200- and 255-byte lines (frame sizes 0xc8 and 0xff, which a lossy conversion of the body
//!   used to break) is read line by line through the real `fetch_logs_since_at`, in pieces of any size; the 8 MiB cap
//!   still keeps the first whole frames, falls at every offset of a WIDE frame, ends with the marker, and the answer is
//!   not longer than the bytes read (it was up to three times the cap);
//! * F-4: `inspect_container_at` against an answer over the 1 MiB cap (counted, one WARN naming the container however
//!   often it is asked), against one of exactly the cap (read, quiet) and against a broken one (an error of its own
//!   kind, quiet).
//!
//! There is no clock: every limit is a number of bytes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use super::docker::{
    fetch_logs_since_at, inspect_container_at, inspects_refused, log_reads_truncated, AnswerError,
    LOG_READ_MAX, MAX_OBJECT_ANSWER,
};
use crate::metrics::streamweb::demux_docker_log_stream;

const MIB: usize = 1024 * 1024;
const LOG_ID: &str = "c0ffee0123";

#[derive(Clone)]
enum Answer {
    /// 200 with a Content-Length.
    Plain(Arc<Vec<u8>>),
    /// 200 chunked, in pieces of `chunk` bytes.
    Chunked(Arc<Vec<u8>>, usize),
    /// A Content-Length of `claim` bytes, these bytes, then the connection closes: the body breaks off.
    Short(usize, Vec<u8>),
}

struct Server {
    dir: tempfile::TempDir,
}

impl Server {
    fn start(answer: Answer) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, answer.clone()));
            }
        });
        Self { dir }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }
}

async fn serve(mut stream: UnixStream, answer: Answer) {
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
                    return;
                }
            }
        }
        Answer::Chunked(body, chunk) => {
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            for piece in body.chunks(chunk) {
                let frame = [format!("{:x}\r\n", piece.len()).as_bytes(), piece, b"\r\n"].concat();
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        Answer::Short(claim, body) => {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {claim}\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            return;
        }
    }
    // let the client take the answer before the socket goes away
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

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

fn trimmed(lines: &[String]) -> Vec<String> {
    lines.iter().map(|l| l.trim_end().to_string()).collect()
}

fn is_marker(line: &str) -> bool {
    line.starts_with("[vezha-agent: log read cut at 8388608 bytes")
}

async fn poll(answer: Answer) -> Vec<u8> {
    let server = Server::start(answer);
    timeout(
        Duration::from_secs(60),
        fetch_logs_since_at(&server.socket(), LOG_ID, 0),
    )
    .await
    .expect("an answer")
    .expect("the poll")
}

// ---- F20 end to end -----------------------------------------------------------------------------------------------

/// The report itself: 100 lines of 200 bytes and of 255 bytes through the real poll, in pieces of every kind (a piece
/// cuts a header, a payload, a frame), are 100 lines each and the bytes are the engine's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hundred_lines_of_200_and_255_bytes_are_read_line_by_line_in_pieces_of_any_size() {
    for size in [200usize, 255] {
        let lines: Vec<String> = (0..100).map(|n| line_of(n, size)).collect();
        let body: Vec<u8> = lines.iter().flat_map(|l| frame(l.as_bytes())).collect();
        let sent = Arc::new(body.clone());
        for chunk in [1usize, 7, 8, 9, size, size + 8, 4096] {
            let answer = poll(Answer::Chunked(sent.clone(), chunk)).await;
            assert_eq!(
                answer, body,
                "size {size}, pieces of {chunk}: the engine's bytes"
            );
            assert_eq!(
                demux_docker_log_stream(&answer),
                trimmed(&lines),
                "size {size}, pieces of {chunk}"
            );
        }
        let answer = poll(Answer::Plain(sent)).await;
        assert_eq!(
            demux_docker_log_stream(&answer),
            trimmed(&lines),
            "size {size}"
        );
    }
}

/// A log of mixed widths, the frames of an ordinary web server: every size from 100 to 300 bytes in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_of_every_width_from_100_to_300_bytes_is_read_line_by_line() {
    let lines: Vec<String> = (0..201).map(|n| line_of(n, 100 + n)).collect();
    let body: Vec<u8> = lines.iter().flat_map(|l| frame(l.as_bytes())).collect();
    let answer = poll(Answer::Plain(Arc::new(body))).await;
    assert_eq!(demux_docker_log_stream(&answer), trimmed(&lines));
}

/// A framed log whose cut at `LOG_READ_MAX` falls exactly `inside` bytes into a WIDE frame (the frames are 208 bytes: a
/// payload of 200, a size of 0xc8): a first frame of a payload the search finds, then wide frames, then three more
/// after the cap. Returns the body, the lines that are whole before the cap and how many bytes they take.
fn wide_log_cut_inside(inside: usize) -> (Vec<u8>, Vec<String>, usize) {
    assert!(inside < 208);
    for first in 20..=300usize {
        let rest = LOG_READ_MAX - (8 + first);
        if rest % 208 != inside {
            continue;
        }
        let mut lines = vec![line_of(0, first)];
        let mut body = frame(lines[0].as_bytes());
        for n in 1..=rest / 208 {
            let line = line_of(n, 200);
            body.extend_from_slice(&frame(line.as_bytes()));
            lines.push(line);
        }
        let kept = body.len();
        assert_eq!(kept + inside, LOG_READ_MAX);
        for n in 0..3 {
            let line = line_of(lines.len() + n, 200);
            body.extend_from_slice(&frame(line.as_bytes()));
        }
        return (body, lines, kept);
    }
    panic!("no first frame puts the cap {inside} bytes into a frame");
}

/// The cap falls 0 to 7 bytes into a header, on the first payload byte, inside a wide payload and one byte before its
/// end: in every case the poll keeps exactly the frames that are whole before the cap, in order, then the marker as the
/// last line, the first `kept` bytes are the engine's, and the answer is the kept bytes and one marker frame, no longer
/// (the lossy text made it up to three times the cap).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cap_inside_a_wide_frame_keeps_the_whole_frames_and_the_marker() {
    for inside in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 100, 206, 207] {
        let (body, lines, kept) = wide_log_cut_inside(inside);
        let before = log_reads_truncated();
        let answer = poll(Answer::Plain(Arc::new(body.clone()))).await;
        assert!(
            log_reads_truncated() > before,
            "cap {inside}: the cut is counted"
        );
        let read = demux_docker_log_stream(&answer);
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
            answer[..kept],
            body[..kept],
            "cap {inside}: the kept bytes are untouched"
        );
        assert!(
            answer.len() <= kept + 8 + 128,
            "cap {inside}: {} bytes for {kept} kept",
            answer.len()
        );
    }
}

/// A log of exactly the cap, of wide frames, is not cut and comes back byte for byte; the cap and one byte is a cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_of_wide_frames_of_exactly_the_cap_is_whole_and_one_byte_over_is_cut() {
    let (body, lines, kept) = wide_log_cut_inside(0);
    assert_eq!(kept, LOG_READ_MAX);
    let exact = body[..kept].to_vec();
    let answer = poll(Answer::Plain(Arc::new(exact.clone()))).await;
    assert_eq!(answer, exact, "exactly the cap is not touched");
    assert_eq!(demux_docker_log_stream(&answer), trimmed(&lines));
    let mut over = exact;
    over.push(1);
    let read = demux_docker_log_stream(&poll(Answer::Plain(Arc::new(over))).await);
    assert_eq!(read.len(), lines.len() + 1);
    assert!(is_marker(read.last().unwrap()));
}

/// A log of 12 MiB of 255-byte lines (a size of 0xff, the worst of the old defect): the first 8 MiB as whole frames and
/// the marker reach the collector, in order, and the answer is no longer than the cap and a marker frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_of_12_mib_of_255_byte_lines_is_cut_to_whole_frames_and_a_marker() {
    let frame_len = 8 + 255;
    let mut body = Vec::new();
    let mut lines = Vec::new();
    while body.len() < 12 * MIB {
        let line = line_of(lines.len(), 255);
        body.extend_from_slice(&frame(line.as_bytes()));
        lines.push(line);
    }
    let answer = poll(Answer::Chunked(Arc::new(body.clone()), 64 * 1024)).await;
    let kept = LOG_READ_MAX / frame_len;
    let read = demux_docker_log_stream(&answer);
    assert_eq!(
        read.len(),
        kept + 1,
        "the whole frames that fit, and the marker"
    );
    assert_eq!(read[..kept], trimmed(&lines[..kept])[..]);
    assert!(is_marker(&read[kept]));
    assert!(
        answer.len() <= LOG_READ_MAX + 8 + 128,
        "{} bytes",
        answer.len()
    );
    assert_eq!(answer[..kept * frame_len], body[..kept * frame_len]);
}

// ---- F-4: the refused inspect ---------------------------------------------------------------------------------------

/// A JSON object of exactly `len` bytes.
fn object_of(len: usize) -> Arc<Vec<u8>> {
    let mut body = br#"{"Mounts":[],"pad":""#.to_vec();
    let tail = br#""}"#;
    body.resize(len - tail.len(), b'x');
    body.extend_from_slice(tail);
    assert_eq!(body.len(), len);
    Arc::new(body)
}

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
    /// The log lines that are about refused inspects.
    fn refusals(&self) -> Vec<String> {
        let text = String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned();
        text.lines()
            .filter(|l| l.contains("container inspect refused"))
            .map(str::to_string)
            .collect()
    }
}

/// Captures this thread's log lines until the guard drops (the tests below run on the current-thread runtime).
fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // the one global subscriber of the test process first (E-CONT-10: a call site first reached by a thread without a
    // subscriber, while this capture is the only one alive, is cached as "nobody listens"; see docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

/// An inspect over the cap (with a Content-Length, and chunked with none) is an error of the kind `TooLarge`, is
/// counted, and is one WARN naming the container however many times the container is asked about: the warning is not
/// repeated at every discovery cycle. Another container warns for itself.
#[tokio::test]
async fn an_inspect_over_the_cap_is_counted_and_warned_once_per_container() {
    let (_guard, log) = capture_logs();
    for (n, answer) in [
        Answer::Plain(object_of(MAX_OBJECT_ANSWER + 1)),
        Answer::Chunked(object_of(MAX_OBJECT_ANSWER + 1), 64 * 1024),
    ]
    .into_iter()
    .enumerate()
    {
        let server = Server::start(answer);
        let id = format!("wideports{n}aaaa");
        let before = inspects_refused();
        for _ in 0..3 {
            let error = inspect_container_at(&server.socket(), &id)
                .await
                .expect_err("over the cap");
            assert_eq!(
                error.downcast_ref::<AnswerError>(),
                Some(&AnswerError::TooLarge {
                    max: MAX_OBJECT_ANSWER
                })
            );
        }
        // other tests of the binary may count too: at least these three
        assert!(inspects_refused() >= before + 3, "variant {n}");
        let lines: Vec<String> = log
            .refusals()
            .into_iter()
            .filter(|l| l.contains(&id))
            .collect();
        assert_eq!(lines.len(), 1, "variant {n}: {lines:?}");
        for part in ["WARN", "cap_bytes=1048576", "refused_inspects_total="] {
            assert!(lines[0].contains(part), "variant {n}: {part}: {}", lines[0]);
        }
    }
}

/// An inspect of exactly the cap is read and quiet; a broken answer (the body ends short of its length) is an error of the
/// kind `BrokeOff` and quiet: only an answer over the cap is a refusal.
#[tokio::test]
async fn an_inspect_of_exactly_the_cap_and_a_broken_one_are_not_refusals() {
    let (_guard, log) = capture_logs();
    let server = Server::start(Answer::Plain(object_of(MAX_OBJECT_ANSWER)));
    let value = inspect_container_at(&server.socket(), "exactcapcontainer")
        .await
        .expect("exactly the cap is read");
    assert!(value["Mounts"].is_array());
    let server = Server::start(Answer::Short(5000, br#"{"Mounts":["#.to_vec()));
    let error = inspect_container_at(&server.socket(), "brokencontainer")
        .await
        .expect_err("broken");
    assert!(matches!(
        error.downcast_ref::<AnswerError>(),
        Some(AnswerError::BrokeOff(_))
    ));
    let lines = log.refusals();
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("exactcapcontainer") && !l.contains("brokencontainer")),
        "{lines:?}"
    );
}
