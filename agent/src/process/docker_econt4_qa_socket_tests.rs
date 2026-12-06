//! QA of VEZHA-208 E-CONT-4 against a fake engine on a unix socket: the poll of the Stream Web collector over random
//! logs in random HTTP chunks (the same model as `docker_econt4_qa_body_tests`: the lines of the CONTENT), the huge-line
//! cases through the real socket, and a probe of a REAL engine (ignored: it needs a socket and containers of its own).
//! No clock: every limit is a number of bytes. Tracker item T01.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use super::docker::{docker_logs_at, fetch_logs_since_at, LOG_READ_MAX};
use crate::metrics::streamweb::demux_docker_log_stream;

const LOG_ID: &str = "c0ffee0123";
const MIB: usize = 1024 * 1024;

#[derive(Clone)]
enum Answer {
    Plain(Arc<Vec<u8>>),
    /// Chunked, in HTTP chunks of the given sizes (cycled); the engine's own chunks are 32 KiB or whatever it flushes.
    Chunked(Arc<Vec<u8>>, Vec<usize>),
    /// Like the REAL engine: `tail=0` in the query is no lines at all (measured on Docker 29.9.3, API 1.56: `since=0&tail=0` is 0 bytes, the same without `tail` is the whole log).
    HonoursTail(Arc<Vec<u8>>),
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
    let request_line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let answer = match answer {
        Answer::HonoursTail(_) if request_line.contains("tail=0") => {
            Answer::Plain(Arc::new(Vec::new()))
        }
        Answer::HonoursTail(body) => Answer::Plain(body),
        other => other,
    };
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
        Answer::HonoursTail(_) => unreachable!("resolved above"),
        Answer::Chunked(body, sizes) => {
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            let (mut at, mut n) = (0, 0);
            while at < body.len() {
                let size = sizes[n % sizes.len()].max(1).min(body.len() - at);
                n += 1;
                let piece = &body[at..at + size];
                at += size;
                let frame = [format!("{:x}\r\n", piece.len()).as_bytes(), piece, b"\r\n"].concat();
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
    }
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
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

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn lines_of(content: &[u8]) -> Vec<String> {
    content
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect()
}

const WIDTHS: [usize; 14] = [
    1, 7, 8, 9, 0x7f, 0x80, 0xff, 0x100, 0x101, 199, 200, 255, 256, 1500,
];

/// An access-log-like content of `lines` lines of widths from the edge table, with a multi-byte character here and there,
/// framed as the engine frames it (a line per frame, or a long line in several frames).
fn engine_log(rng: &mut Rng, lines: usize) -> (Vec<u8>, Vec<u8>) {
    let (mut content, mut wire) = (Vec::new(), Vec::new());
    for n in 0..lines {
        let width = WIDTHS[rng.below(WIDTHS.len())].max(12);
        let mut line = format!("{n:06} ").into_bytes();
        while line.len() < width - 1 {
            match rng.below(40) {
                0 => line.extend_from_slice("é".as_bytes()),
                1 => line.extend_from_slice("日".as_bytes()),
                _ => line.push(b'a' + rng.below(26) as u8),
            }
        }
        line.truncate(width - 1);
        // a truncation can leave half a character: the model reads it as the engine's bytes, so keep it only as such
        line.push(b'\n');
        content.extend_from_slice(&line);
        // the stream is cut in frames of at most 'piece' bytes, stdout or stderr
        let piece = [usize::MAX, 64, 100, 127, 128, 255, 256][rng.below(7)];
        for part in line.chunks(piece.min(line.len())) {
            wire.extend_from_slice(&[1 + rng.below(2) as u8, 0, 0, 0]);
            wire.extend_from_slice(&(part.len() as u32).to_be_bytes());
            wire.extend_from_slice(part);
        }
    }
    (content, wire)
}

/// 120 random logs through the real poll, in HTTP chunks of random sizes (a chunk cuts a header, a size, a payload, a
/// character): the collector reads the lines of the content every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_random_logs_in_random_http_chunks_are_read_as_the_lines_of_the_content() {
    let mut rng = Rng(0x5eed_5eed_1234_5678);
    for case in 0..120 {
        let lines = 1 + rng.below(120);
        let (content, wire) = engine_log(&mut rng, lines);
        let answer = if case % 5 == 0 {
            Answer::Plain(Arc::new(wire.clone()))
        } else {
            let sizes: Vec<usize> = (0..5)
                .map(|_| 1 + rng.below(if case % 2 == 0 { 40 } else { 700 }))
                .collect();
            Answer::Chunked(Arc::new(wire.clone()), sizes)
        };
        let got = poll(answer).await;
        assert_eq!(
            got, wire,
            "case {case}: the poll returns the engine's bytes untouched"
        );
        assert_eq!(
            demux_docker_log_stream(&got),
            lines_of(&content),
            "case {case}"
        );
    }
}

/// An empty log (the engine answers 200 with no body) is no lines, no cut; a log of nothing but empty frames too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_an_empty_log_is_no_lines() {
    for body in [
        Vec::new(),
        vec![1, 0, 0, 0, 0, 0, 0, 0],
        vec![2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let got = poll(Answer::Plain(Arc::new(body.clone()))).await;
        assert_eq!(got, body);
        assert!(demux_docker_log_stream(&got).is_empty());
    }
}

/// A TTY log through the socket: text without frames, read as the lines of the text, cut or not (the part of the rule that
/// works: a first byte that is printable ASCII).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_a_tty_log_through_the_socket_is_the_lines_of_the_text() {
    let text: String = (0..300)
        .map(|n| format!("172.17.0.1 - - GET /{n} 200 {}\r\n", "z".repeat(n % 200)))
        .collect();
    let got = poll(Answer::Chunked(
        Arc::new(text.clone().into_bytes()),
        vec![97, 1, 300],
    ))
    .await;
    assert_eq!(got, text.as_bytes());
    assert_eq!(demux_docker_log_stream(&got), lines_of(text.as_bytes()));
}

/// A TTY log over the cap: the first 8 MiB up to the last whole line, then a marker line (no half character, no half
/// line).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_a_tty_log_over_the_cap_ends_on_a_whole_line_and_a_marker() {
    let line = format!("GET /é日 200 {}\n", "w".repeat(97));
    let text = line.repeat(12 * MIB / line.len());
    let got = poll(Answer::Chunked(Arc::new(text.into_bytes()), vec![65_521])).await;
    let lines = demux_docker_log_stream(&got);
    let (marker, data) = lines.split_last().unwrap();
    assert!(
        marker.starts_with("[vezha-agent: log read cut at 8388608 bytes"),
        "{marker}"
    );
    assert!(
        data.iter().all(|l| l == line.trim_end()),
        "a half line or a half character came through"
    );
    assert!(
        data.len() * line.len() <= LOG_READ_MAX
            && data.len() * line.len() + line.len() > LOG_READ_MAX
    );
}

/// One line of 9 MiB with no line break in a TTY log (a binary or a minified blob): the 8 MiB are kept as ONE half line,
/// a line break and the marker. A half line is kept here (the rule cuts at the last line break and there is none): the
/// collector reads one long line it cannot parse, and the marker. Documented, not a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_a_tty_log_of_one_nine_mib_line_is_a_half_line_and_a_marker() {
    let text = vec![b'B'; 9 * MIB];
    let got = poll(Answer::Plain(Arc::new(text))).await;
    let lines = demux_docker_log_stream(&got);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].len(), LOG_READ_MAX);
    assert!(lines[1].starts_with("[vezha-agent: log read cut"));
}

/// The framed log of 20 MiB of lines of every edge width: the poll keeps whole frames up to 8 MiB, and what it keeps are
/// the FIRST lines of the log in order (a sequence number in every line proves it), the marker last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_a_twenty_mib_framed_log_keeps_the_first_lines_in_order_and_a_marker() {
    let mut rng = Rng(42);
    let (mut content, mut wire) = (Vec::new(), Vec::new());
    while wire.len() < 20 * MIB {
        let (c, w) = engine_log(&mut rng, 4000);
        // renumber nothing: the numbers restart per block, so compare as a prefix of the model instead
        content.extend(c);
        wire.extend(w);
    }
    let model = lines_of(&content);
    let got = poll(Answer::Chunked(
        Arc::new(wire.clone()),
        vec![32 * 1024 + 8, 16 * 1024, 1000],
    ))
    .await;
    assert!(got.len() <= LOG_READ_MAX + 200, "{} bytes", got.len());
    let lines = demux_docker_log_stream(&got);
    let (marker, data) = lines.split_last().unwrap();
    assert!(
        marker.starts_with("[vezha-agent: log read cut at 8388608 bytes"),
        "{marker}"
    );
    // the cut falls after a frame, which may end in the middle of a line: the last kept line may be a fragment (E4-1)
    let (fragment, whole) = data.split_last().unwrap();
    assert_eq!(
        whole,
        &model[..whole.len()],
        "the kept lines are the first lines of the log, in order"
    );
    assert!(
        model[whole.len()].starts_with(fragment.as_str()),
        "the last kept line is the start of the next line"
    );
    assert!(data.len() > 1000, "{} lines kept", data.len());
}

/// The log COMMAND over a framed log of 20 MiB (the path of "the most recent 8 MiB"): the answer is at most 3 MiB, starts
/// with the notice, and ends with the LAST bytes of the log (the last line of the log is in it, whole).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa4_the_log_command_over_a_big_log_ends_with_the_last_line() {
    let mut wire = Vec::new();
    let mut n = 0usize;
    while wire.len() < 20 * MIB {
        let line = format!("{n:08} {}\n", "k".repeat(200));
        wire.extend_from_slice(&[1, 0, 0, 0]);
        wire.extend_from_slice(&(line.len() as u32).to_be_bytes());
        wire.extend_from_slice(line.as_bytes());
        n += 1;
    }
    let server = Server::start(Answer::Chunked(Arc::new(wire), vec![32 * 1024]));
    let text = timeout(
        Duration::from_secs(60),
        docker_logs_at(&server.socket(), LOG_ID, 100),
    )
    .await
    .expect("an answer")
    .expect("the log");
    assert!(text.len() <= 3 * MIB, "{} bytes", text.len());
    assert!(
        text.starts_with("[vezha-agent: log output cut to its most recent"),
        "{}",
        &text[..80.min(text.len())]
    );
    assert!(
        text.contains(&format!("{:08} ", n - 1)),
        "the last line of the log is in the answer"
    );
}

// ---- a REAL engine ---------------------------------------------------------------------------------------------------

/// PROBE (ignored): the poll and the log command against the REAL engine socket named by `QA4_SOCK`, for the containers
/// named in `QA4_IDS` (space separated ids), printing what the collector would read. Not a pass/fail test of the engine
/// (it has no fixed expectation): it fails only if the poll errors. Run by the QA with its own containers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "probe: needs a real engine socket (QA4_SOCK) and containers (QA4_IDS); QA of E-CONT-4 ran it"]
async fn qa4_real_engine_probe() {
    let socket = std::env::var("QA4_SOCK").expect("QA4_SOCK");
    for id in std::env::var("QA4_IDS")
        .expect("QA4_IDS")
        .split_whitespace()
    {
        // the same request WITHOUT `tail=0`, over a plain HTTP/1.0 connection (the poll function is private to its module)
        let all = real_get(
            &socket,
            &format!("/containers/{id}/logs?stdout=true&stderr=true&since=0&timestamps=false"),
        )
        .await;
        let all_lines = demux_docker_log_stream(&all);
        let all_widths: std::collections::BTreeMap<usize, usize> =
            all_lines.iter().fold(Default::default(), |mut m, l| {
                *m.entry(l.len()).or_default() += 1;
                m
            });
        println!(
            "PROBE {id}: WITHOUT tail=0: {} raw bytes, {} lines, widths {all_widths:?}",
            all.len(),
            all_lines.len()
        );
        let raw = fetch_logs_since_at(&socket, id, 0).await.expect("the poll");
        let lines = demux_docker_log_stream(&raw);
        let widths: std::collections::BTreeMap<usize, usize> =
            lines.iter().fold(Default::default(), |mut m, l| {
                *m.entry(l.len()).or_default() += 1;
                m
            });
        let first = raw
            .iter()
            .take(12)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        println!(
            "PROBE {id}: {} raw bytes, first bytes [{first}], {} lines, line widths {widths:?}",
            raw.len(),
            lines.len()
        );
        if let Some(l) = lines.first() {
            println!(
                "PROBE {id}: first line {:?}",
                l.chars().take(60).collect::<String>()
            );
        }
        let command = docker_logs_at(&socket, id, 5)
            .await
            .expect("the log command");
        let bad = command
            .bytes()
            .filter(|b| *b < 0x20 && *b != b'\n' && *b != b'\r' && *b != b'\t')
            .count();
        println!(
            "PROBE {id}: log command {} bytes, {bad} control bytes, starts {:?}",
            command.len(),
            command
                .chars()
                .take(40)
                .collect::<String>()
                .replace('\u{1}', "<01>")
                .replace('\u{0}', "<00>")
        );
    }
}

/// A GET over a plain HTTP/1.0 connection to the engine socket; the body (HTTP/1.0: no chunking, the engine closes).
async fn real_get(socket: &str, path: &str) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket)
        .await
        .expect("the engine socket");
    stream
        .write_all(format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let at = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a header")
        + 4;
    answer.split_off(at)
}

/// FINDING F-QA4-1 (HIGH, pre-existing, found against the REAL engine): `fetch_logs_since_at` asks for
/// `...&since=N&timestamps=false&tail=0`, and the real engine answers `tail=0` with NO lines at all (Docker 29.9.3, API
/// 1.56: `since=0&tail=0` is 0 bytes, the same request without `tail` is the whole log, 20 800 bytes for 100 lines of 200
/// bytes). The fakes of every test serve their body whatever the query says, so no test could see it. This engine honours
/// the query like the real one: the poll gets nothing and the collector sees an empty window for every container, whatever
/// F20 does with the bytes. Ignored until the request is fixed (drop `&tail=0`: the window is `since`, the cap bounds the
/// read); then it must pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "F-QA4-1: the poll asks the engine for tail=0, which the real engine answers with no lines (found on a real engine)"]
async fn qa4_the_poll_against_an_engine_that_honours_tail_gets_the_log() {
    let wire: Vec<u8> = (0..100)
        .flat_map(|n| {
            let line = format!("{n:05} {}\n", "x".repeat(193));
            let mut f = vec![1, 0, 0, 0];
            f.extend_from_slice(&(line.len() as u32).to_be_bytes());
            f.extend_from_slice(line.as_bytes());
            f
        })
        .collect();
    let got = poll(Answer::HonoursTail(Arc::new(wire.clone()))).await;
    assert_eq!(got.len(), wire.len(), "the poll must not ask for tail=0");
    assert_eq!(demux_docker_log_stream(&got).len(), 100);
}

/// FINDING F-QA4-2 (MEDIUM, pre-existing, found against the REAL engine): the log COMMAND (`docker_logs_at`, the Containers
/// page's "logs" button) returns the body of the engine as text WITHOUT cutting the 8-byte frame headers out of it, so for a
/// container without a terminal every line is preceded by a header: `01 00 00 00 00 00 00 <size>` (seven control bytes and
/// the low byte of the size, which is a visible character or U+FFFD). Measured on Docker 29.9.3: `tail=5` of a container of
/// 200-byte lines gave 1 050 bytes with 35 control bytes. Nothing in the frontend strips them. Ignored until the command
/// demultiplexes the answer (E-CONT-5 learns whether a container has a terminal from `Config.Tty`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "F-QA4-2: the log command returns the engine's frame headers inside the text (found on a real engine)"]
async fn qa4_the_log_command_returns_lines_without_frame_headers() {
    let wire: Vec<u8> = (0..5)
        .flat_map(|n| {
            let line = format!("{n:05} {}\n", "x".repeat(100));
            let mut f = vec![1, 0, 0, 0];
            f.extend_from_slice(&(line.len() as u32).to_be_bytes());
            f.extend_from_slice(line.as_bytes());
            f
        })
        .collect();
    let server = Server::start(Answer::Plain(Arc::new(wire)));
    let text = docker_logs_at(&server.socket(), LOG_ID, 5)
        .await
        .expect("the log");
    let controls = text
        .bytes()
        .filter(|b| *b < 0x20 && !matches!(*b, b'\n' | b'\r' | b'\t'))
        .count();
    assert_eq!(
        controls,
        0,
        "frame headers in the text: {:?}",
        text.chars().take(24).collect::<String>()
    );
    assert!(
        text.starts_with("00000 x"),
        "the first line starts the text"
    );
}
