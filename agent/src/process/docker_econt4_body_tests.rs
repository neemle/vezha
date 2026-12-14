//! The Stream Web poll reads RAW BYTES (VEZHA-208 E-CONT-4, QA finding F20; tracker item T01) and the refused inspect
//! says so (QA finding F-4), on bodies built in memory: no socket, no clock, every platform.
//!
//! F20: the poll used to turn the body of the engine into a `String` with `from_utf8_lossy` BEFORE the demux cut the
//! frames out of it. The size field of a frame header is a binary number, and a size with a byte over 0x7f (a line of
//! 128 to 255 bytes: 0x80..0xff in the low byte; 32 768 and more: in the second byte) is not valid UTF-8, so U+FFFD
//! replaced it and every frame after it was read out of step: 100 access-log lines of 200 bytes were read as 2.
//! These tests drive the real chain (`collect_prefix`, `finish_prefix`, the real `demux_docker_log_stream`) with the
//! sizes, the chunking and the cuts that broke it, and with the text cases the conversion after the framing must keep.
//!
//! F-4: `note_refused_inspect` (what `inspect_container_at` calls for an answer over the 1 MiB cap).

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::stream::{self, Iter};
use http_body_util::StreamBody;
use hyper::body::{Bytes, Frame};

use super::docker::{collect_prefix, finish_prefix, note_refused_inspect, WARNED_INSPECTS_MAX};
use crate::metrics::streamweb::demux_docker_log_stream;

type Body = StreamBody<Iter<std::vec::IntoIter<Result<Frame<Bytes>, Infallible>>>>;

/// A body that delivers `bytes` in pieces of `chunk` bytes.
fn body_of(bytes: &[u8], chunk: usize) -> Body {
    let frames: Vec<_> = bytes
        .chunks(chunk.max(1))
        .map(|piece| Ok(Frame::data(Bytes::copy_from_slice(piece))))
        .collect();
    StreamBody::new(stream::iter(frames))
}

/// One frame of the multiplexed stream: the stream (1 stdout, 2 stderr), three zeros, the size, the payload.
fn frame(stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![stream, 0, 0, 0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A line of exactly `size` bytes (a number, filler, the line break); `size` is at least 8.
fn line_of(n: usize, size: usize) -> String {
    let head = format!("{n:05} ");
    format!("{head}{}\n", "y".repeat(size - head.len() - 1))
}

fn trimmed(lines: &[String]) -> Vec<String> {
    lines.iter().map(|l| l.trim_end().to_string()).collect()
}

fn marker(line: &str, cap: usize) -> bool {
    line.starts_with(&format!("[vezha-agent: log read cut at {cap} bytes"))
}

/// What the collector gets of a body: the poll's chain over `bytes`, the real demux.
async fn polled(bytes: &[u8], chunk: usize, cap: usize) -> Vec<String> {
    let (read, cut) = collect_prefix(body_of(bytes, chunk), cap).await.unwrap();
    demux_docker_log_stream(&finish_prefix(read, cut, cap, &AtomicU64::new(0)))
}

// ---- F20: every size of a frame ---------------------------------------------------------------------------------

/// Three frames of every payload size from 8 to 1 100 bytes (every low byte of the size, 0x08 to 0xff, three times
/// over, with the second byte 0 to 4): all three lines are read, the bytes are the engine's, nothing is counted.
#[tokio::test]
async fn frames_of_every_size_up_to_1100_bytes_are_read_line_by_line() {
    for size in 8..=1100usize {
        let lines: Vec<String> = (0..3).map(|n| line_of(n, size)).collect();
        let bytes: Vec<u8> = lines.iter().flat_map(|l| frame(1, l.as_bytes())).collect();
        let counter = AtomicU64::new(0);
        let answer = finish_prefix(bytes.clone(), false, 1 << 20, &counter);
        assert_eq!(answer, bytes, "size {size}: bytes in, the same bytes out");
        assert_eq!(
            demux_docker_log_stream(&answer),
            trimmed(&lines),
            "size {size} (low byte 0x{:02x})",
            size & 0xff
        );
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}

/// The sizes where the SECOND byte of the size is over 0x7f (32 768 and more) or the third is not zero, and the
/// edges around the bytes 0x7f/0x80/0xff of each position.
#[tokio::test]
async fn frames_whose_size_has_a_high_byte_in_any_position_are_read_line_by_line() {
    for size in [
        0x7f, 0x80, 0x81, 0xff, 0x100, 0x17f, 0x180, 0x1ff, 0x7fff, 0x8000, 0x8001, 0x807f, 0x8080,
        0x80ff, 0xffff, 0x1_0000, 0x1_007f, 0x1_0080, 0x1_00ff, 0x1_8080,
    ] {
        let lines: Vec<String> = (0..2).map(|n| line_of(n, size)).collect();
        let bytes: Vec<u8> = lines.iter().flat_map(|l| frame(1, l.as_bytes())).collect();
        assert_eq!(
            polled(&bytes, 4096, 1 << 22).await,
            trimmed(&lines),
            "size 0x{size:x}"
        );
    }
}

/// The two cases of the report: 100 lines of 200 bytes (a size of 0xc8: read as 2 before) and of 255 bytes (0xff: read as
/// 1), and lines of 200 bytes of two streams (stdout and stderr frames alternate).
#[tokio::test]
async fn a_hundred_lines_of_200_and_of_255_bytes_are_a_hundred_lines() {
    for size in [200usize, 255] {
        let lines: Vec<String> = (0..100).map(|n| line_of(n, size)).collect();
        let bytes: Vec<u8> = lines
            .iter()
            .enumerate()
            .flat_map(|(n, l)| frame(1 + (n % 2) as u8, l.as_bytes()))
            .collect();
        assert_eq!(
            polled(&bytes, 4096, 1 << 22).await,
            trimmed(&lines),
            "size {size}"
        );
    }
}

/// Mixed sizes in one stream: narrow, wide and wider frames in a row, the line breaks in the middle of a payload and
/// a line that spans two frames (the concatenation of the payloads is what is split).
#[tokio::test]
async fn frames_of_mixed_sizes_and_a_line_across_two_frames_are_read_whole() {
    let mut bytes = Vec::new();
    let mut want = Vec::new();
    for (n, size) in [20usize, 200, 130, 60, 255, 300, 127, 128, 129, 400]
        .into_iter()
        .enumerate()
    {
        let line = line_of(n, size);
        bytes.extend_from_slice(&frame(1, line.as_bytes()));
        want.push(line.trim_end().to_string());
    }
    // one line of 240 bytes in two frames of 100 and 140 bytes (a size of 0x64 and 0x8c)
    let long = line_of(99, 240);
    bytes.extend_from_slice(&frame(1, &long.as_bytes()[..100]));
    bytes.extend_from_slice(&frame(2, &long.as_bytes()[100..]));
    want.push(long.trim_end().to_string());
    assert_eq!(polled(&bytes, 4096, 1 << 22).await, want);
}

// ---- F20: the stream cut into pieces --------------------------------------------------------------------------------

/// The body arrives in pieces that cut the stream anywhere (in a header, in a payload, on a frame's end): the bytes
/// and the lines are the same for every piece size, whole stream or not.
#[tokio::test]
async fn a_stream_split_into_pieces_anywhere_is_read_the_same() {
    let lines: Vec<String> = (0..20).map(|n| line_of(n, 200)).collect();
    let bytes: Vec<u8> = lines.iter().flat_map(|l| frame(1, l.as_bytes())).collect();
    for chunk in (1..=24).chain([199, 207, 208, 209, 415, 416, 417, 4096]) {
        let (read, cut) = collect_prefix(body_of(&bytes, chunk), 1 << 20)
            .await
            .unwrap();
        assert!(!cut);
        assert_eq!(read, bytes, "pieces of {chunk}");
        assert_eq!(
            demux_docker_log_stream(&read),
            trimmed(&lines),
            "pieces of {chunk}"
        );
    }
}

/// The cap falls at every byte of the first three frames (1 to 632: in a header, on the first payload byte, inside a
/// payload, on a frame's end): the poll keeps exactly the frames that are whole before the cap, then the marker, in
/// every piece size; the frame the cap cuts and the half header are not read. (A cap of 0 is no cap: the empty read
/// is a TTY by the first-byte rule and would begin with a line break, which that rule takes for a frame header.)
#[tokio::test]
async fn a_cap_inside_a_header_or_a_payload_keeps_the_whole_wide_frames_and_the_marker() {
    let lines: Vec<String> = (0..10).map(|n| line_of(n, 200)).collect();
    let bytes: Vec<u8> = lines.iter().flat_map(|l| frame(1, l.as_bytes())).collect();
    assert_eq!(bytes.len(), 10 * 208);
    for cap in 1..=3 * 208 + 8 {
        let whole = cap / 208;
        let want = trimmed(&lines[..whole]);
        for chunk in [1, 3, 7, 8, 9, 208, 300, 5000] {
            let read = polled(&bytes, chunk, cap).await;
            assert_eq!(read.len(), whole + 1, "cap {cap}, pieces of {chunk}");
            assert_eq!(read[..whole], want[..], "cap {cap}, pieces of {chunk}");
            assert!(marker(&read[whole], cap), "cap {cap}: {}", read[whole]);
        }
    }
}

/// A cut exactly at the end of the stream is no cut: nothing is added and the lines are all there; one byte more is a cut.
#[tokio::test]
async fn a_cap_exactly_at_the_end_of_the_stream_is_not_a_cut() {
    let lines: Vec<String> = (0..4).map(|n| line_of(n, 200)).collect();
    let bytes: Vec<u8> = lines.iter().flat_map(|l| frame(1, l.as_bytes())).collect();
    assert_eq!(polled(&bytes, 100, bytes.len()).await, trimmed(&lines));
    let read = polled(&bytes, 100, bytes.len() - 1).await;
    assert_eq!(read.len(), 4, "three whole lines and the marker");
    assert!(marker(&read[3], bytes.len() - 1));
}

/// The marker frame is read as the last line of the collected data whatever the frames before it were: a wide log, an
/// odd cap, stderr frames in front. (The marker used to vanish behind the first wide frame.)
#[tokio::test]
async fn the_marker_reaches_the_collector_after_wide_frames_of_both_streams() {
    let lines: Vec<String> = (0..50).map(|n| line_of(n, 130 + n)).collect();
    let bytes: Vec<u8> = lines
        .iter()
        .enumerate()
        .flat_map(|(n, l)| frame(1 + (n % 2) as u8, l.as_bytes()))
        .collect();
    let cap = bytes.len() - 1000;
    let read = polled(&bytes, 777, cap).await;
    assert!(read.len() > 10 && read.len() < 50, "{}", read.len());
    assert!(marker(read.last().unwrap(), cap), "{:?}", read.last());
    let kept = read.len() - 1;
    assert_eq!(read[..kept], trimmed(&lines[..kept])[..]);
}

// ---- F20: the text, after the framing -------------------------------------------------------------------------------

/// Bytes that are not UTF-8 inside a frame become U+FFFD in their own line and nothing else is touched: the lines
/// before and after are whole, and so are the frames after the frame that held them (it has a wide size).
#[tokio::test]
async fn invalid_utf8_inside_a_frame_is_one_replacement_character_per_bad_byte_in_its_own_line() {
    let mut payload = b"before\nbad ".to_vec();
    payload.extend_from_slice(&[0xff, 0xfe, 0xc3]); // 0xc3 alone is the first byte of a character
    payload.extend_from_slice(b" tail\nafter\n");
    payload.resize(200, b'.'); // a wide frame (0xc8)
    *payload.last_mut().unwrap() = b'\n';
    let mut bytes = frame(1, &payload);
    bytes.extend_from_slice(&frame(1, b"next frame\n"));
    let read = polled(&bytes, 4096, 1 << 20).await;
    assert_eq!(read[0], "before");
    assert_eq!(read[1], "bad \u{fffd}\u{fffd}\u{fffd} tail");
    assert_eq!(read[2], "after");
    assert!(read[3].chars().all(|c| c == '.'), "{}", read[3]);
    assert_eq!(read[4], "next frame");
    assert_eq!(read.len(), 5);
}

/// A character that a frame boundary splits is whole again (the payloads are joined before they become text).
#[tokio::test]
async fn a_character_split_across_frames_is_whole_again() {
    let text = "caf\u{e9} \u{65e5}\u{672c}\n"; // 2 and 3 bytes a character
    let bytes = text.as_bytes();
    for at in 1..bytes.len() {
        let mut framed = frame(1, &bytes[..at]);
        framed.extend_from_slice(&frame(2, &bytes[at..]));
        for chunk in [1, 5, 4096] {
            assert_eq!(
                polled(&framed, chunk, 1 << 20).await,
                [text.trim_end()],
                "split at {at}, pieces of {chunk}"
            );
        }
    }
}

/// The cap falls after a frame that ends in the middle of a line (the engine splits a long line into frames anywhere):
/// the marker is a line of its own, not glued to the end of the fragment (a line that begins with a fragment of a log
/// line would not be read as the marker). A character that the engine split between the kept frame and the dropped
/// one is a single U+FFFD at the end of that fragment, the only place the cut can make one.
#[tokio::test]
async fn a_cut_after_a_frame_that_ends_mid_line_keeps_the_marker_on_a_line_of_its_own() {
    let text = "caf\u{e9} \u{65e5}\u{672c}\n";
    let bytes = text.as_bytes();
    for at in 1..bytes.len() {
        let mut framed = frame(1, &bytes[..at]);
        framed.extend_from_slice(&frame(2, &bytes[at..]));
        // the cap is the first frame and the header of the second: the second is dropped whole
        let cap = 8 + at + 8;
        for chunk in [1, 5, 4096] {
            let read = polled(&framed, chunk, cap).await;
            assert_eq!(read.len(), 2, "split at {at}, pieces of {chunk}: {read:?}");
            assert_eq!(
                read[0],
                String::from_utf8_lossy(&bytes[..at]),
                "split at {at}"
            );
            assert!(marker(&read[1], cap), "split at {at}: {read:?}");
        }
    }
}

/// The edge of the demux itself, on bytes: nothing, a half header, a header whose payload is not all there, a header
/// that claims 4 GiB. None of them panics or invents a line; what is whole before the broken frame is read.
#[test]
fn the_demux_of_a_short_or_broken_answer_reads_what_is_whole_and_nothing_else() {
    assert!(demux_docker_log_stream(b"").is_empty());
    assert!(demux_docker_log_stream(&[1, 0, 0, 0, 0, 0, 0]).is_empty());
    assert!(
        demux_docker_log_stream(&frame(1, b"")).is_empty(),
        "an empty frame"
    );
    let mut half = frame(1, b"whole\n");
    half.extend_from_slice(&frame(1, b"half of a frame\n")[..8 + 5]);
    assert_eq!(demux_docker_log_stream(&half), ["whole"]);
    let mut huge = frame(1, b"before\n");
    huge.extend_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, b'x']);
    assert_eq!(demux_docker_log_stream(&huge), ["before"]);
}

/// A TTY container logs plain text with no headers: UTF-8 text keeps its characters, a byte that is not UTF-8 is a
/// U+FFFD in its own line, and a cut TTY log ends on a whole line (no half character) before the marker.
#[tokio::test]
async fn a_tty_log_keeps_its_characters_and_a_cut_one_ends_on_a_whole_line() {
    let mut raw = "plain ascii\ncaf\u{e9} \u{65e5}\u{672c}\nbad "
        .as_bytes()
        .to_vec();
    raw.push(0xff);
    raw.extend_from_slice(b" byte\n");
    assert_eq!(
        demux_docker_log_stream(&raw),
        [
            "plain ascii",
            "caf\u{e9} \u{65e5}\u{672c}",
            "bad \u{fffd} byte"
        ]
    );
    // the cap falls inside the 3-byte character of the second line
    let cap = "plain ascii\ncaf\u{e9} \u{65e5}".len() - 1;
    let read = polled(&raw, 4, cap).await;
    assert_eq!(read.len(), 2, "{read:?}");
    assert_eq!(read[0], "plain ascii");
    assert!(marker(&read[1], cap), "{read:?}");
    assert!(read.iter().all(|l| !l.contains('\u{fffd}')), "{read:?}");
}

// ---- F-4: the refused inspect --------------------------------------------------------------------------------------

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

/// Captures this thread's log lines until the guard drops (a plain `#[test]` runs on one thread).
fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // The one global subscriber of the test process first (VEZHA-208 E-CONT-10, the flake of `a_poisoned_set_still_warns`):
    // with a scoped subscriber as the only one alive, a call site that a thread WITHOUT a subscriber reaches first is cached as
    // "nobody listens", and this capture then loses the line (see `econt10_a_capture_survives_...` below).
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

type Warned = Mutex<HashSet<String>>;

/// The first refusal of a container is a WARN that names it and the cap; every refusal is counted; the same container
/// again is counted and quiet; another container warns.
#[test]
fn a_refused_inspect_is_counted_every_time_and_warned_once_per_container() {
    let (_guard, log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Warned::default());
    assert!(note_refused_inspect(
        "aaaa11112222",
        1 << 20,
        &counter,
        &warned
    ));
    assert!(!note_refused_inspect(
        "aaaa11112222",
        1 << 20,
        &counter,
        &warned
    ));
    assert!(!note_refused_inspect(
        "aaaa11112222",
        1 << 20,
        &counter,
        &warned
    ));
    assert!(note_refused_inspect(
        "bbbb33334444",
        1 << 20,
        &counter,
        &warned
    ));
    assert_eq!(counter.load(Ordering::SeqCst), 4, "every refusal counts");
    let text = log.text();
    assert_eq!(
        text.matches("container inspect refused").count(),
        2,
        "{text}"
    );
    for part in [
        "WARN",
        "container=aaaa11112222",
        "container=bbbb33334444",
        "cap_bytes=1048576",
        "refused_inspects_total=1",
        "refused_inspects_total=4",
        "skipped",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
}

/// The set of containers already warned about is bounded: a host with thousands of such containers does not grow it
/// without end; when it is full it starts again (so a container warns again, still once per start of the set).
#[test]
fn the_set_of_warned_containers_is_bounded() {
    let (_guard, log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Warned::default());
    for n in 0..3 * WARNED_INSPECTS_MAX {
        note_refused_inspect(&format!("c{n:06}"), 1 << 20, &counter, &warned);
        assert!(
            warned.lock().unwrap().len() <= WARNED_INSPECTS_MAX,
            "after {n}"
        );
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        3 * WARNED_INSPECTS_MAX as u64
    );
    // the first container was forgotten with the first start over, so it warns once more
    assert!(note_refused_inspect("c000000", 1 << 20, &counter, &warned));
    assert_eq!(
        log.text().matches("container inspect refused").count(),
        3 * WARNED_INSPECTS_MAX + 1,
        "every distinct container warned once, and the forgotten one again"
    );
}

/// A poisoned lock (a panic while the set was held) does not turn the warning off or panic the caller.
#[test]
fn a_poisoned_set_still_warns() {
    let (_guard, log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Arc::new(Warned::default()));
    let held = warned.clone();
    let _ = std::thread::spawn(move || {
        let _lock = held.lock().unwrap();
        panic!("poisoned on purpose");
    })
    .join();
    assert!(warned.is_poisoned());
    assert!(note_refused_inspect(
        "cccc55556666",
        1 << 20,
        &counter,
        &warned
    ));
    assert!(log.text().contains("container=cccc55556666"));
}

// ---- E-CONT-10: the flake of `a_poisoned_set_still_warns` ------------------------------------------------------------------

/// The child of [`econt10_a_capture_survives_another_thread_reaching_the_call_site_first`]: the state of a call site is
/// process-wide, so the order of events needs a process of its own. It captures with the helper of THIS module, lets a thread
/// that has no subscriber of its own reach the `warn!` call site of the refused inspect FIRST (what a Stream Web test that does
/// not capture does, in the middle of another test's capture), and then warns on the capturing thread.
#[test]
fn econt10_child_capture_order() {
    if std::env::var_os("ECONT10_CHILD").is_none() {
        return; // not a child: nothing to do
    }
    let (_guard, log) = capture_logs();
    std::thread::spawn(|| {
        let (counter, warned) = (AtomicU64::new(0), Warned::default());
        note_refused_inspect("other0000001", 1 << 20, &counter, &warned);
    })
    .join()
    .unwrap();
    let (counter, warned) = (AtomicU64::new(0), Warned::default());
    assert!(note_refused_inspect(
        "capture00001",
        1 << 20,
        &counter,
        &warned
    ));
    println!(
        "ECONT10 CAPTURE_SAW_THE_WARNING={}",
        log.text().contains("container=capture00001")
    );
}

/// REGRESSION of the flake of `a_poisoned_set_still_warns` (E-CONT-4 code and test, found by the QA of E-CONT-9, F-QA9-5). `tracing`
/// caches, per call site, whether anybody listens, decided at the first hit from the subscribers alive THEN; with a scoped
/// subscriber (a test's capture) as the only one, a call site first reached by a thread that has no subscriber of its own is cached
/// as "nobody listens" and the capture loses its line. The fix is in the test support: `capture_logs` installs the one global
/// subscriber of the test process first (`crate::config::install_global_log_capture`, the repo's rule since VEZHA-165), so that the
/// scoped capture is never the only subscriber. This runs the worst order in a child process (a thread without a subscriber hits
/// the call site first, the capture warns second) with this module's own helper: red without the install, whatever the threads of
/// the other tests do. (E-CONT-9's QA test, `econt9qa_a_call_site_first_reached_by_a_thread_without_a_subscriber_is_lost_to_a_capture`,
/// proves the mechanism; this one proves the helper.)
#[test]
fn econt10_a_capture_survives_another_thread_reaching_the_call_site_first() {
    let exe = std::env::current_exe().expect("this test binary");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "process::docker_econt4_body_tests::econt10_child_capture_order",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ECONT10_CHILD", "1")
        .output()
        .expect("the child runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("CAPTURE_SAW_THE_WARNING=true"),
        "the capture lost the line: {text}"
    );
}

// ---- E-CONT-11: every capture helper takes the one global subscriber (F-QA10-2, F-QA10-7) ----------------------------------------

/// Every `.rs` file under `src/` of the agent: its path relative to `src/` (forward slashes) and its text.
fn agent_sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("src is readable")
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, std::fs::read_to_string(&path).expect("a source file")));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out
}

/// The capture helpers (a thread-scoped `set_default`) that the owner's export scan binds by line number and hash, so that a line added
/// to them turns the scan red (`ci/public-export/scan-exceptions.txt`: the I05/I06 entries of these three files; measured in E-CONT-10:
/// 9 FAIL). They are out of the rule below, by name, until the owner moves those entries. The fourth entry is the child process of the
/// QA of E-CONT-9, which installs (or does not install) a global of its own on purpose, to prove the mechanism.
const CAPTURE_WITHOUT_THE_GLOBAL: [&str; 4] = [
    "enrol.rs",
    "enrol/run_tests.rs",
    "grpc/client.rs",
    "process/docker_econt9_qa_tests.rs",
];

/// The files that may install a process-wide subscriber of their own: the one of the repo (`grpc::renewal::tests`, which the renewal
/// test reads) and the child process of E-CONT-9's QA.
const GLOBAL_INSTALLERS: [&str; 2] = ["grpc/renewal/tests.rs", "process/docker_econt9_qa_tests.rs"];

/// The offsets of `needle` in `text`. (The needles below are built from two pieces so that this file does not contain them.)
fn offsets_of(text: &str, needle: &str) -> Vec<usize> {
    text.match_indices(needle).map(|(at, _)| at).collect()
}

/// STRUCTURAL PIN of the flake class (F-QA10-7: the regression test above covers ONE capture helper; F-QA10-2: two helpers installed a
/// global of their own and took the place of the repo's capture). `tracing` caches per call site whether anybody listens, decided at
/// the first hit from the subscribers alive then: a test that scopes a subscriber to its thread (`set_default`) with no global one
/// alive can lose a line to a thread that reached the call site first. So EVERY function of the agent's sources that scopes a
/// subscriber to its thread must take the repo's one global subscriber first (`crate::config::install_global_log_capture`, or
/// `install_global_capture` of `grpc::renewal::tests`, which it calls), except the helpers listed in [`CAPTURE_WITHOUT_THE_GLOBAL`], which
/// must really lack it (a list that does not shrink when the owner moves the entries is a list that rots). (Plants: the install removed from
/// any one helper; an install added to an exempt one.)
#[test]
fn econt11_every_capture_helper_takes_the_one_global_subscriber() {
    let scoped = concat!("tracing::subscriber::", "set_default(");
    let fn_line =
        regex::Regex::new(r"(?m)^[ \t]*(pub(\([a-z]+\))?[ \t]+)?(async[ \t]+)?fn[ \t]").unwrap();
    let (mut sites, mut exempt_seen) = (0usize, Vec::new());
    let mut bare = Vec::new();
    for (file, text) in agent_sources() {
        for at in offsets_of(&text, scoped) {
            sites += 1;
            // the function this call is in: from the last `fn` line before it
            let start = fn_line
                .find_iter(&text[..at])
                .last()
                .map_or(0, |m| m.start());
            let body = &text[start..at];
            let installed = body.contains("install_global_log_capture()")
                || body.contains("install_global_capture()");
            let line = text[..at].matches('\n').count() + 1;
            if CAPTURE_WITHOUT_THE_GLOBAL.contains(&file.as_str()) {
                assert!(
                    !installed,
                    "{file}:{line} takes the global subscriber now: take it off CAPTURE_WITHOUT_THE_GLOBAL"
                );
                exempt_seen.push(file.clone());
            } else if !installed {
                bare.push(format!("{file}:{line}"));
            }
        }
    }
    println!(
        "ECONT11 capture helpers: {sites} sites, {} listed without the global",
        exempt_seen.len()
    );
    assert!(
        sites >= 20,
        "the scan found only {sites} capture sites: the pin looks at nothing"
    );
    for file in CAPTURE_WITHOUT_THE_GLOBAL {
        assert!(
            exempt_seen.iter().any(|f| f == file),
            "{file} is listed but has no capture site any more: take it off CAPTURE_WITHOUT_THE_GLOBAL"
        );
    }
    assert!(
        bare.is_empty(),
        "capture helpers that do not call `crate::config::install_global_log_capture()` first (the flake class of VEZHA-165 / E-CONT-10): {bare:?}"
    );
}

/// NO TEST INSTALLS A PROCESS-WIDE SUBSCRIBER OF ITS OWN (F-QA10-2). The renewal test reads the one global capture
/// (`grpc::renewal::tests::captured_log`); another global installed first by a test of the same process takes its place and that
/// test then reads an empty log (the two RDP capture helpers did: 4 of 4 shuffle orders with the RDP test first failed it). Only the
/// repo's own installer and the child process of E-CONT-9's QA may. (Plant: the RDP helper's global put back.)
#[test]
fn econt11_no_test_installs_a_global_subscriber_of_its_own() {
    let global = concat!("tracing::subscriber::", "set_global_default(");
    let mut offenders = Vec::new();
    let mut installers_seen = Vec::new();
    for (file, text) in agent_sources() {
        if offsets_of(&text, global).is_empty() {
            continue;
        }
        if GLOBAL_INSTALLERS.contains(&file.as_str()) {
            installers_seen.push(file);
        } else {
            offenders.push(file);
        }
    }
    assert!(
        offenders.is_empty(),
        "a global subscriber of its own takes the place of the repo's capture: use `crate::config::install_global_log_capture()` instead: {offenders:?}"
    );
    for file in GLOBAL_INSTALLERS {
        assert!(
            installers_seen.iter().any(|f| f == file),
            "{file} does not install a global any more: take it off GLOBAL_INSTALLERS"
        );
    }
}
