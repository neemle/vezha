//! The caps of the reads of the Docker engine against a fake engine on a unix socket (VEZHA-208 E-CONT-3): the
//! 1 MiB cap and the error class of a stats answer and an inspect (QA finding F14), the 32 MiB cap of the lists that
//! stays, and the 8 MiB cap of the log reads with the marker in the collected data (QA finding F15).
//!
//! The fake serves ONE kind of answer for every request of a test and counts the bytes it managed to send, so a test
//! can say how far the agent read. There is no clock in these tests: every limit is a number of bytes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use super::container_sweep::{Engine, Listing, LiveEngine};
use super::docker::{
    docker_get_status_max, docker_logs_at, fetch_logs_since_at, inspect_container_at,
    list_containers, log_reads_truncated, AnswerError, LOG_READ_MAX, MAX_ENGINE_ANSWER,
    MAX_OBJECT_ANSWER,
};
use crate::metrics::streamweb::demux_docker_log_stream;

const MIB: usize = 1024 * 1024;

#[derive(Clone)]
enum Answer {
    /// 200 with a Content-Length.
    Plain(Arc<Vec<u8>>),
    /// 200 chunked, in pieces of `chunk` bytes.
    Chunked(Arc<Vec<u8>>, usize),
    /// A Content-Length of `claim` bytes, these bytes, then the connection closes: the body breaks off.
    Short(usize, Vec<u8>),
    /// A chunked answer of `[` of this many bytes, then silence until the client closes.
    Endless(usize),
}

struct Server {
    dir: tempfile::TempDir,
    sent: Arc<AtomicUsize>,
}

impl Server {
    fn start(answer: Answer) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listener = UnixListener::bind(dir.path().join("docker.sock")).expect("bind");
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = sent.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, answer.clone(), counted.clone()));
            }
        });
        Self { dir, sent }
    }

    fn socket(&self) -> String {
        self.dir.path().join("docker.sock").display().to_string()
    }

    fn engine(&self) -> LiveEngine {
        LiveEngine::at(&self.socket())
    }

    fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

async fn serve(mut stream: UnixStream, answer: Answer, sent: Arc<AtomicUsize>) {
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
                sent.fetch_add(piece.len(), Ordering::SeqCst);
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
                sent.fetch_add(piece.len(), Ordering::SeqCst);
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        Answer::Short(claim, body) => {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {claim}\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            return;
        }
        Answer::Endless(limit) => {
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            let piece = vec![b'['; MIB];
            let frame = [format!("{:x}\r\n", piece.len()).as_bytes(), &piece, b"\r\n"].concat();
            while sent.load(Ordering::SeqCst) < limit {
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
                sent.fetch_add(piece.len(), Ordering::SeqCst);
            }
        }
    }
    // let the client take the answer before the socket goes away
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

/// A JSON object of exactly `len` bytes (`{"pad":"xxx..."}`).
fn object_of(len: usize) -> Arc<Vec<u8>> {
    let mut body = br#"{"cpu_stats":{},"pad":""#.to_vec();
    let tail = br#""}"#;
    body.resize(len - tail.len(), b'x');
    body.extend_from_slice(tail);
    assert_eq!(body.len(), len);
    Arc::new(body)
}

/// A JSON array of exactly `len` bytes (`[`, blanks, `]`).
fn array_of(len: usize) -> Arc<Vec<u8>> {
    let mut body = vec![b' '; len];
    body[0] = b'[';
    body[len - 1] = b']';
    Arc::new(body)
}

fn serving(body: &Arc<Vec<u8>>, chunk: Option<usize>) -> Answer {
    match chunk {
        Some(chunk) => Answer::Chunked(body.clone(), chunk),
        None => Answer::Plain(body.clone()),
    }
}

const STATS_PATH: &str = "/containers/c00/stats?stream=false&one-shot=true";

// ---- F14: one container's answers are capped at 1 MiB ---------------------------------------------------------

/// A stats answer of exactly 1 MiB is read; one byte more is an error, with a Content-Length and chunked, in the
/// sweep's own call (`LiveEngine::stats`) and in the read under it, where the error is the class `TooLarge` that names
/// the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stats_answer_is_read_up_to_one_mib_and_one_byte_more_is_a_too_large_error() {
    for chunk in [None, Some(64 * 1024), Some(MIB), Some(100_003)] {
        for (extra, fits) in [(0usize, true), (1, false)] {
            let body = object_of(MAX_OBJECT_ANSWER + extra);
            let server = Server::start(serving(&body, chunk));
            let stats = timeout(Duration::from_secs(30), server.engine().stats("c00"))
                .await
                .expect("an answer");
            let read = timeout(
                Duration::from_secs(30),
                docker_get_status_max(&server.socket(), STATS_PATH, MAX_OBJECT_ANSWER),
            )
            .await
            .expect("an answer");
            match (fits, stats, read) {
                (true, Ok(value), Ok((status, text))) => {
                    assert!(value["cpu_stats"].is_object());
                    assert!(status.is_success());
                    assert_eq!(text.len(), MAX_OBJECT_ANSWER);
                }
                (false, Err(message), Err(error)) => {
                    assert_eq!(message, "the answer of the engine is over 1048576 bytes");
                    assert_eq!(
                        error.downcast_ref::<AnswerError>(),
                        Some(&AnswerError::TooLarge {
                            max: MAX_OBJECT_ANSWER
                        }),
                        "chunk {chunk:?}: {error}"
                    );
                }
                (_, stats, read) => panic!(
                    "cap + {extra}, chunk {chunk:?}: {:?} / {:?}",
                    stats.map(|_| ()),
                    read.map(|_| ())
                ),
            }
        }
    }
}

/// The same for an inspect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inspect_is_read_up_to_one_mib_and_one_byte_more_is_a_too_large_error() {
    for chunk in [None, Some(100_003)] {
        for (extra, fits) in [(0usize, true), (1, false)] {
            let body = object_of(MAX_OBJECT_ANSWER + extra);
            let server = Server::start(serving(&body, chunk));
            let result = timeout(
                Duration::from_secs(30),
                inspect_container_at(&server.socket(), "c00"),
            )
            .await
            .expect("an answer");
            match (fits, result) {
                (true, Ok(value)) => assert!(value["cpu_stats"].is_object()),
                (false, Err(error)) => assert_eq!(
                    error.downcast_ref::<AnswerError>(),
                    Some(&AnswerError::TooLarge {
                        max: MAX_OBJECT_ANSWER
                    }),
                    "{error}"
                ),
                (_, other) => panic!("cap + {extra}: {:?}", other.map(|_| ())),
            }
        }
    }
}

/// A Content-Length over 1 MiB for a stats answer is refused before the body is read: the engine sends the head and
/// one byte and holds the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stats_content_length_over_one_mib_is_refused_before_the_body() {
    let server = Server::start(Answer::Short(MAX_OBJECT_ANSWER + 1, b"{".to_vec()));
    let result = timeout(
        Duration::from_secs(30),
        docker_get_status_max(&server.socket(), STATS_PATH, MAX_OBJECT_ANSWER),
    )
    .await
    .expect("refused at once, not after the body");
    let error = result.expect_err("over the cap");
    assert_eq!(
        error.downcast_ref::<AnswerError>(),
        Some(&AnswerError::TooLarge {
            max: MAX_OBJECT_ANSWER
        })
    );
}

/// An engine that sends 64 MiB of a stats answer and then goes silent: an error (not a hang), and the agent read no
/// more than the cap plus what the socket buffers took before it closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_endless_stats_answer_is_cut_at_one_mib() {
    let server = Server::start(Answer::Endless(64 * MIB));
    let result = timeout(Duration::from_secs(30), server.engine().stats("c00"))
        .await
        .expect("an error within the limit: not capped");
    assert_eq!(
        result.unwrap_err(),
        "the answer of the engine is over 1048576 bytes"
    );
    let sent = server.sent();
    assert!(
        (MAX_OBJECT_ANSWER..=MAX_OBJECT_ANSWER + 8 * MIB).contains(&sent),
        "the engine was read for {} KiB (the cap is 1024 KiB)",
        sent / 1024
    );
}

/// A body that breaks off is the other class: not `TooLarge`, so a caller can tell a big answer from a broken one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_that_breaks_off_is_a_broke_off_error_and_not_a_too_large_one() {
    let server = Server::start(Answer::Short(100, b"{\"cpu_stats\"".to_vec()));
    let result = timeout(
        Duration::from_secs(30),
        docker_get_status_max(&server.socket(), STATS_PATH, MAX_OBJECT_ANSWER),
    )
    .await
    .expect("an error");
    let error = result.expect_err("a body that is shorter than it said");
    match error.downcast_ref::<AnswerError>() {
        Some(AnswerError::BrokeOff(why)) => assert!(!why.is_empty()),
        other => panic!("expected BrokeOff, got {other:?} ({error})"),
    }
}

/// The lists keep their 32 MiB: a list of 3 MiB (three times what a stats answer may be) is read by the sweep's
/// list and by the list of running containers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_three_mib_is_still_read_in_full() {
    let body = array_of(3 * MIB);
    let server = Server::start(Answer::Plain(body));
    match timeout(Duration::from_secs(30), server.engine().list())
        .await
        .expect("an answer")
    {
        Ok(Listing::Containers(list)) => assert!(list.is_empty()),
        other => panic!("the list: {:?}", other.map(|_| ())),
    }
    let running = timeout(Duration::from_secs(30), list_containers(&server.socket()))
        .await
        .expect("an answer")
        .expect("the running list");
    assert!(running.is_empty());
    assert_eq!(MAX_ENGINE_ANSWER, 32 * MIB);
}

// ---- F15: the log reads are capped at 8 MiB --------------------------------------------------------------------

const LOG_PATH_ID: &str = "c0ffee0123";

/// The log of a container as the engine frames it: `count` lines of the same length, each its own stdout frame.
fn framed_log(count: usize) -> (Arc<Vec<u8>>, Vec<String>) {
    let lines: Vec<String> = (0..count)
        .map(|n| {
            format!(
                "2026-12-05T10:00:00Z GET /item/{n:07} 200 {}\n",
                "x".repeat(40)
            )
        })
        .collect();
    let mut bytes = Vec::new();
    for line in &lines {
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.extend_from_slice(&(line.len() as u32).to_be_bytes());
        bytes.extend_from_slice(line.as_bytes());
    }
    (
        Arc::new(bytes),
        lines.iter().map(|l| l.trim_end().to_string()).collect(),
    )
}

/// The poll of the Stream Web collector against a log of 12 MiB (what a chatty container writes in a minute): the
/// collected data has the first whole frames that fit in 8 MiB and, last, the marker; the cut is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_of_a_twelve_mib_log_keeps_eight_mib_of_whole_frames_and_a_marker() {
    let frame_len = 8 + framed_log(1).1[0].len() + 1;
    let count = 12 * MIB / frame_len + 1;
    let (body, lines) = framed_log(count);
    assert!(body.len() > 12 * MIB);
    let server = Server::start(Answer::Plain(body));
    let before = log_reads_truncated();
    let text = timeout(
        Duration::from_secs(60),
        fetch_logs_since_at(&server.socket(), LOG_PATH_ID, 0),
    )
    .await
    .expect("an answer")
    .expect("the poll");
    assert!(log_reads_truncated() > before, "the cut is counted");
    let read = demux_docker_log_stream(&text);
    let kept = LOG_READ_MAX / frame_len;
    assert_eq!(
        read.len(),
        kept + 1,
        "the whole frames that fit, and the marker"
    );
    assert_eq!(
        read[..kept],
        lines[..kept],
        "the first lines, whole and in order"
    );
    assert!(
        read[kept].starts_with("[vezha-agent: log read cut at 8388608 bytes"),
        "{}",
        read[kept]
    );
}

/// A log under the cap comes back as the engine sent it, and the counter does not move for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_of_a_small_log_is_unchanged() {
    let (body, lines) = framed_log(1000);
    let server = Server::start(Answer::Plain(body.clone()));
    let text = fetch_logs_since_at(&server.socket(), LOG_PATH_ID, 0)
        .await
        .expect("the poll");
    assert_eq!(text.as_bytes(), body.as_slice());
    assert_eq!(demux_docker_log_stream(&text), lines);
}

/// An engine that sends an endless log (64 MiB, then silence): the poll ends at 8 MiB with the marker (an uncapped
/// read waits for the end of an answer that never ends), and the agent read about the cap and not much more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_of_an_endless_log_ends_at_eight_mib() {
    let server = Server::start(Answer::Endless(64 * MIB));
    let text = timeout(
        Duration::from_secs(60),
        fetch_logs_since_at(&server.socket(), LOG_PATH_ID, 0),
    )
    .await
    .expect("an answer within the limit: not capped")
    .expect("the poll");
    let read = demux_docker_log_stream(&text);
    assert!(
        read.last()
            .unwrap()
            .starts_with("[vezha-agent: log read cut at "),
        "{}",
        read.len()
    );
    let sent = server.sent();
    assert!(
        (LOG_READ_MAX..=LOG_READ_MAX + 8 * MIB).contains(&sent),
        "the engine was read for {} MiB (the cap is 8 MiB)",
        sent / MIB
    );
}

/// The log command with a log of 20 MiB (`tail` is a number of lines, not of bytes): the answer is the most recent
/// part, under 3 MiB, behind the notice, and ends with the newest line; the cut is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_command_of_a_twenty_mib_log_answers_with_its_most_recent_lines_under_a_notice() {
    let text: String = (0..20 * MIB / 20)
        .map(|n| format!("line {n:014}\n"))
        .collect();
    assert_eq!(text.len(), 20 * MIB);
    let last_line = text.lines().last().unwrap().to_string();
    let server = Server::start(Answer::Chunked(Arc::new(text.into_bytes()), 64 * 1024));
    let before = log_reads_truncated();
    let logs = docker_logs_at(&server.socket(), LOG_PATH_ID, 10_000)
        .await
        .expect("the answer");
    assert!(log_reads_truncated() > before, "the cut is counted");
    assert!(logs.len() <= 3 * MIB, "{} bytes", logs.len());
    assert!(
        logs.starts_with("[vezha-agent: log output cut"),
        "the visible notice"
    );
    assert!(
        logs.ends_with(&format!("{last_line}\n")),
        "the newest line is kept"
    );
}

/// PRE-EXISTING, found while reading `fetch_logs_since` for F15 and NOT fixed in E-CONT-3: the poll hands the body
/// back as a `String` made with `from_utf8_lossy`, and a frame header whose size has a byte over 0x7f (a line of 128
/// to 255 bytes: the size ends in 0x80..0xff) is not valid UTF-8, so it is replaced by U+FFFD and the frames after
/// it are read out of step. Access-log lines are usually 100 to 300 bytes. A repro for a follow-up (the answer
/// should be bytes, and the demux should read bytes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a repro of a pre-existing defect: the lossy conversion breaks the frames of lines of 128 to 255 bytes"]
async fn a_poll_of_lines_of_two_hundred_bytes_is_read_line_by_line() {
    let lines: Vec<String> = (0..100)
        .map(|n| format!("{n:04} {}\n", "y".repeat(194)))
        .collect();
    let mut body = Vec::new();
    for line in &lines {
        body.extend_from_slice(&[1, 0, 0, 0]);
        body.extend_from_slice(&(line.len() as u32).to_be_bytes());
        body.extend_from_slice(line.as_bytes());
    }
    let server = Server::start(Answer::Plain(Arc::new(body)));
    let text = fetch_logs_since_at(&server.socket(), LOG_PATH_ID, 0)
        .await
        .expect("the poll");
    let read = demux_docker_log_stream(&text);
    assert_eq!(read.len(), 100, "lines read: {}", read.len());
}
