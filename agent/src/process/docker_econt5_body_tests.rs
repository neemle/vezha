//! The container's `Config.Tty` decides framed or plain (VEZHA-208 E-CONT-5; tracker item T01), on bodies built in
//! memory: no socket, no clock, every platform.
//!
//! The engine multiplexes a container's log into 8-byte-framed chunks exactly when the container has NO TTY. Until
//! this slice the poll told the two apart by the first byte of the answer (printable ASCII: plain text; anything else:
//! frames), in `looks_framed` (the 8 MiB cap) and in the demux, so a TTY log that starts with a line break, an ANSI
//! escape, a UTF-8 BOM or a non-ASCII character (colourised TTY output is common) was read as frames, and the poll was
//! garbled or lost. These tests drive the real chain (`collect_prefix`, `finish_prefix_for`, the real
//! `demux_docker_log_stream_for`) with the flag from the inspect, and without it (the fallback, the first-byte rule).

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::stream::{self, Iter};
use http_body_util::StreamBody;
use hyper::body::{Bytes, Frame};

use super::docker::{
    collect_prefix, finish_prefix_for, framed_start_after_cut, log_is_framed, log_text,
    note_framing_guess, note_refused_inspect_for, tty_of_inspect, InspectUse, WARNED_INSPECTS_MAX,
};
use crate::metrics::streamweb::demux_docker_log_stream_for;

type Body = StreamBody<Iter<std::vec::IntoIter<Result<Frame<Bytes>, Infallible>>>>;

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

/// The lines of `texts` trimmed, empty ones dropped: a TTY ends its lines with CR LF, which the demux keeps.
fn texts(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn marker(line: &str, cap: usize) -> bool {
    line.starts_with(&format!("[vezha-agent: log read cut at {cap} bytes"))
}

/// What the collector gets of a body: the poll's chain over `bytes`, the real demux, with `tty` known or not.
async fn polled(bytes: &[u8], chunk: usize, cap: usize, tty: Option<bool>) -> Vec<String> {
    let (read, cut) = collect_prefix(body_of(bytes, chunk), cap).await.unwrap();
    let answer = finish_prefix_for(read, cut, cap, &AtomicU64::new(0), tty);
    demux_docker_log_stream_for(&answer, tty)
}

/// The beginnings of a TTY log that the first-byte rule takes for a frame header (the first byte is not printable
/// ASCII): a line break, a CR LF, an ANSI escape, a non-ASCII character, a UTF-8 BOM. Each is followed by the same
/// two lines.
fn awkward_tty_logs() -> Vec<(&'static str, Vec<u8>, Vec<String>)> {
    let two = "first line of the log\r\nsecond line of the log\r\n";
    let case = |name: &'static str, head: &str, lines: [&str; 2]| {
        (
            name,
            format!("{head}{two}").into_bytes(),
            lines.map(String::from).to_vec(),
        )
    };
    vec![
        case(
            "line break",
            "\n",
            ["first line of the log", "second line of the log"],
        ),
        case(
            "crlf",
            "\r\n",
            ["first line of the log", "second line of the log"],
        ),
        case(
            "ansi escape",
            "\u{1b}[32m",
            ["\u{1b}[32mfirst line of the log", "second line of the log"],
        ),
        case(
            "non-ascii (e acute)",
            "\u{e9}",
            ["\u{e9}first line of the log", "second line of the log"],
        ),
        case(
            "non-ascii (cjk)",
            "\u{65e5}\u{672c}",
            [
                "\u{65e5}\u{672c}first line of the log",
                "second line of the log",
            ],
        ),
        case(
            "utf-8 bom",
            "\u{feff}",
            ["\u{feff}first line of the log", "second line of the log"],
        ),
        case(
            "tab",
            "\t",
            ["first line of the log", "second line of the log"],
        ),
    ]
}

// ---- the flag from the inspect --------------------------------------------------------------------------------------

#[test]
fn the_flag_is_config_tty_of_the_inspect_and_nothing_else() {
    let yes = serde_json::json!({"Config": {"Tty": true}});
    let no = serde_json::json!({"Config": {"Tty": false, "OpenStdin": true}});
    assert_eq!(tty_of_inspect(&yes), Some(true));
    assert_eq!(tty_of_inspect(&no), Some(false));
    // an inspect that does not state it says nothing: no guess from a missing or odd value
    for odd in [
        serde_json::json!({}),
        serde_json::json!({"Config": {}}),
        serde_json::json!({"Config": null}),
        serde_json::json!({"Config": {"Tty": "true"}}),
        serde_json::json!({"Config": {"Tty": 1}}),
        serde_json::json!({"Config": {"Tty": null}}),
        serde_json::json!({"Tty": true}),
        serde_json::json!([]),
        serde_json::json!(null),
    ] {
        assert_eq!(tty_of_inspect(&odd), None, "{odd}");
    }
}

#[test]
fn the_flag_decides_and_the_first_byte_only_when_there_is_no_flag() {
    let framed = frame(1, b"hello\n");
    let plain = b"hello\n".to_vec();
    let newline = b"\nhello\n".to_vec();
    for bytes in [&framed, &plain, &newline, &Vec::new()] {
        assert!(!log_is_framed(Some(true), bytes), "a TTY container: plain");
        assert!(log_is_framed(Some(false), bytes), "no TTY: frames");
    }
    // the fallback: the first-byte rule as it was
    assert!(log_is_framed(None, &framed));
    assert!(log_is_framed(None, &newline), "the rule's known mistake");
    assert!(!log_is_framed(None, &plain));
    assert!(!log_is_framed(None, &[]));
    for first in 0u8..=255 {
        let printable = (0x20..=0x7e).contains(&first);
        assert_eq!(log_is_framed(None, &[first, 1, 2]), !printable, "{first}");
    }
}

// ---- a TTY log that the first-byte rule takes for frames --------------------------------------------------------------

/// The report: a TTY log that starts with a line break, an ANSI escape, a BOM or a non-ASCII character is plain text.
/// Every beginning, in pieces of every kind.
#[tokio::test]
async fn a_tty_log_with_an_awkward_first_byte_is_read_as_plain_lines() {
    for (name, bytes, expected) in awkward_tty_logs() {
        for chunk in [1, 2, 3, 7, 8, 9, 64, 4096] {
            let lines = polled(&bytes, chunk, 1 << 20, Some(true)).await;
            assert_eq!(texts(&lines), expected, "{name}, pieces of {chunk}");
        }
    }
}

/// The same logs without the flag (the inspect was unavailable): the first-byte rule reads them as frames and loses
/// them. This is the rule as it was, kept as the fallback; the test shows what the flag is for.
#[tokio::test]
async fn without_the_flag_the_first_byte_rule_still_misreads_them() {
    for (name, bytes, expected) in awkward_tty_logs() {
        let lines = polled(&bytes, 4096, 1 << 20, None).await;
        assert_ne!(texts(&lines), expected, "{name}");
    }
}

/// A TTY log of any first-line length (the 128 to 255 bytes that broke F20 among them) behind every awkward beginning.
#[tokio::test]
async fn a_tty_log_with_a_first_line_of_128_to_255_bytes_is_plain() {
    for size in [127usize, 128, 129, 200, 254, 255, 256, 300] {
        for head in ["", "\n", "\r\n", "\u{1b}[0m", "\u{e9}", "\u{feff}"] {
            let first = line_of(1, size - head.len());
            let log = format!("{head}{first}{}{}", line_of(2, size), line_of(3, 60));
            let lines = polled(log.as_bytes(), 17, 1 << 20, Some(true)).await;
            // a line break in the head only ends an empty line before the first one
            let expected = [
                format!("{}{}", head.trim(), first.trim_end()),
                line_of(2, size).trim_end().to_string(),
                line_of(3, 60).trim_end().to_string(),
            ];
            assert_eq!(texts(&lines), expected, "{size} {head:?}: {lines:?}");
        }
    }
}

/// A BOM is not removed and the character after it is not cut: the bytes are the log's.
#[tokio::test]
async fn a_bom_and_multi_byte_text_are_kept_whole() {
    let log = "\u{feff}\u{65e5}\u{672c}\u{8a9e} \u{1f600}\nnext\n";
    for chunk in [1, 2, 3, 5, 100] {
        let lines = polled(log.as_bytes(), chunk, 1 << 20, Some(true)).await;
        assert_eq!(
            lines,
            ["\u{feff}\u{65e5}\u{672c}\u{8a9e} \u{1f600}", "next"],
            "{chunk}"
        );
    }
}

/// With the flag a TTY log is plain whatever its bytes are: frame-looking bytes are text, and nothing is stripped.
#[test]
fn a_tty_container_with_framed_looking_bytes_is_plain() {
    let raw = frame(1, b"hello\n");
    let lines = demux_docker_log_stream_for(&raw, Some(true));
    assert_eq!(
        lines,
        vec![String::from_utf8_lossy(&raw[..raw.len() - 1]).into_owned()]
    );
    assert!(lines[0].starts_with('\u{1}') && lines[0].ends_with("hello"));
}

// ---- a framed log that the first-byte rule takes for text -------------------------------------------------------------

/// A framed log whose first frame header looks like text (`0x01 0 0 0` and a size whose bytes are printable ASCII)
/// is read as frames.
#[tokio::test]
async fn a_framed_log_whose_first_header_looks_like_text_is_read_as_frames() {
    // sizes 0x2041 (8 257), 0x2020, 0x4141, 0x7e7e (32 382): both size bytes are printable (a space, a letter, a tilde)
    for size in [0x2041usize, 0x2020, 0x4141, 0x7e7e] {
        let mut payload = String::new();
        let mut n = 0;
        while payload.len() + 40 < size {
            n += 1;
            payload.push_str(&line_of(n, 40));
        }
        let filler = size - payload.len();
        payload.push_str(&format!("{}\n", "z".repeat(filler - 1)));
        assert_eq!(payload.len(), size);
        // the filler is a line of its own unless it is the line break alone
        let filler_lines = usize::from(filler > 1);
        let mut log = frame(1, payload.as_bytes());
        log.extend(frame(2, b"after the first frame\n"));
        assert_eq!(log[4..8], (size as u32).to_be_bytes());
        for chunk in [1, 7, 8, 4096] {
            let lines = polled(&log, chunk, 1 << 20, Some(false)).await;
            assert_eq!(
                lines.len(),
                n + filler_lines + 1,
                "{size:#x} pieces of {chunk}"
            );
            assert_eq!(lines[0], line_of(1, 40).trim_end());
            assert_eq!(lines[lines.len() - 1], "after the first frame");
        }
    }
}

/// No TTY and a stream that looks like text (a printable first byte): the flag says frames, so frames it is.
#[tokio::test]
async fn a_tty_looking_stream_of_a_container_without_a_tty_is_read_as_frames() {
    // a header whose first byte is printable ('A'): the first-byte rule would take the whole thing for text
    let mut log = frame(b'A', b"alpha line\nbeta line\n");
    log.extend(frame(b'B', b"gamma line\n"));
    let lines = polled(&log, 5, 1 << 20, Some(false)).await;
    assert_eq!(lines, ["alpha line", "beta line", "gamma line"]);
    // and the first-byte rule alone does not read it so
    let guess = polled(&log, 5, 1 << 20, None).await;
    assert_ne!(guess, lines);
}

// ---- the 8 MiB cap (E-CONT-4) on both kinds ----------------------------------------------------------------------------

/// A framed log cut at the cap: whole frames, then the marker as the last line, the answer is the kept bytes plus one
/// marker frame. The flag, not the first byte, picks the cut.
#[tokio::test]
async fn a_cut_framed_log_keeps_whole_frames_and_the_marker() {
    let cap = 1000;
    let mut log = Vec::new();
    for n in 0..60 {
        log.extend(frame(1, line_of(n, 200).as_bytes()));
    }
    for chunk in [1, 9, 200, 4096] {
        let (read, cut) = collect_prefix(body_of(&log, chunk), cap).await.unwrap();
        assert!(cut);
        let answer = finish_prefix_for(read, cut, cap, &AtomicU64::new(0), Some(false));
        let lines = demux_docker_log_stream_for(&answer, Some(false));
        // 1000 bytes hold four whole 208-byte frames
        assert_eq!(lines.len(), 4 + 1, "{chunk}: {lines:?}");
        for (n, line) in lines[..4].iter().enumerate() {
            assert_eq!(line, line_of(n, 200).trim_end());
        }
        assert!(marker(&lines[4], cap), "{lines:?}");
        assert!(answer.len() <= cap + 136);
    }
}

/// A TTY log that starts with a line break, cut at the cap: it ends on its last whole line, then the marker. With the
/// first-byte rule it would be cut as frames (to nothing) and the lines lost.
#[tokio::test]
async fn a_cut_tty_log_with_an_awkward_first_byte_keeps_its_whole_lines_and_the_marker() {
    let cap = 1000;
    for head in ["\n", "\r\n", "\u{1b}[0m", "\u{e9}", "\u{feff}"] {
        let log: String = std::iter::once(head.to_string())
            .chain((0..60).map(|n| line_of(n, 100)))
            .collect();
        let all = texts(&log.split('\n').map(String::from).collect::<Vec<_>>());
        for chunk in [1, 9, 100, 4096] {
            let lines = polled(log.as_bytes(), chunk, cap, Some(true)).await;
            assert!(marker(lines.last().unwrap(), cap), "{head:?} {lines:?}");
            let kept = texts(&lines[..lines.len() - 1]);
            assert!(kept.len() >= 8, "{head:?}: {} lines", kept.len());
            // whole lines, in order, from the first: a prefix of the log's lines, and not all of them
            assert_eq!(kept[..], all[..kept.len()], "{head:?}");
            assert!(kept.len() < all.len());
        }
        // without the flag the first-byte rule reads it as frames, and the lines are lost
        let lost = polled(log.as_bytes(), 4096, cap, None).await;
        assert!(lost.len() < 8, "{head:?}: {lost:?}");
    }
}

/// A cut TTY log with no line break inside the cap gets one, so the marker is a line of its own.
#[tokio::test]
async fn a_cut_tty_log_without_a_line_break_gets_the_marker_on_its_own_line() {
    let cap = 100;
    let log = format!("\u{1b}[31m{}", "x".repeat(500));
    let lines = polled(log.as_bytes(), 33, cap, Some(true)).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("\u{1b}[31mxxx"));
    assert!(marker(&lines[1], cap));
}

/// A log that ends exactly at the cap is not cut, framed or plain.
#[tokio::test]
async fn a_log_of_exactly_the_cap_is_no_cut_on_either_kind() {
    let framed = frame(1, line_of(1, 100).as_bytes());
    let plain = format!("\n{}", line_of(1, 99)).into_bytes();
    for (bytes, tty) in [(framed, Some(false)), (plain, Some(true))] {
        let lines = polled(&bytes, 10, bytes.len(), tty).await;
        assert_eq!(lines.len(), 1, "{tty:?}: {lines:?}");
        assert!(!marker(&lines[0], bytes.len()));
    }
}

// ---- the fallback, and the one note of it -------------------------------------------------------------------------------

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

type Noted = Mutex<HashSet<String>>;

const NOTE: &str = "container log layout decided by the first byte";

/// The first read of a container decided by the first byte is a WARN that names the container, says which way it
/// decided and what the first byte was; every such read is counted; the same container again is counted and quiet;
/// another container notes.
#[test]
fn a_read_decided_by_the_first_byte_is_counted_and_noted_once_per_container() {
    let (_guard, log) = capture_logs();
    let (counter, noted) = (AtomicU64::new(0), Noted::default());
    assert!(note_framing_guess(
        "aaaa1111",
        b"\nplain?",
        &counter,
        &noted
    ));
    assert!(!note_framing_guess(
        "aaaa1111",
        b"\nplain?",
        &counter,
        &noted
    ));
    assert!(!note_framing_guess("aaaa1111", b"text", &counter, &noted));
    assert!(note_framing_guess("bbbb2222", b"text", &counter, &noted));
    assert_eq!(counter.load(Ordering::SeqCst), 4, "every read counts");
    let text = log.text();
    assert_eq!(text.matches(NOTE).count(), 2, "{text}");
    for part in [
        "WARN",
        "container=aaaa1111",
        "container=bbbb2222",
        "framed=true",
        "framed=false",
        "first_byte=10",
        "first_byte=116",
        "guessed_reads_total=1",
        "guessed_reads_total=4",
        "Config.Tty",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
}

/// An empty answer decides nothing: no note, no count, and the container is not marked, so its first real answer notes.
#[test]
fn an_empty_answer_decides_nothing_and_does_not_use_up_the_note() {
    let (_guard, log) = capture_logs();
    let (counter, noted) = (AtomicU64::new(0), Noted::default());
    assert!(!note_framing_guess("cccc3333", b"", &counter, &noted));
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    assert!(noted.lock().unwrap().is_empty());
    assert!(log.text().is_empty());
    assert!(note_framing_guess("cccc3333", b"x", &counter, &noted));
    assert_eq!(log.text().matches(NOTE).count(), 1);
}

/// The set of containers already noted is bounded: when it is full it starts again.
#[test]
fn the_set_of_noted_containers_is_bounded() {
    let (_guard, log) = capture_logs();
    let (counter, noted) = (AtomicU64::new(0), Noted::default());
    for n in 0..3 * WARNED_INSPECTS_MAX {
        note_framing_guess(&format!("c{n:06}"), b"x", &counter, &noted);
        assert!(
            noted.lock().unwrap().len() <= WARNED_INSPECTS_MAX,
            "after {n}"
        );
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        3 * WARNED_INSPECTS_MAX as u64
    );
    // the first container was forgotten with the first start over, so it is noted once more
    assert!(note_framing_guess("c000000", b"x", &counter, &noted));
    assert_eq!(
        log.text().matches(NOTE).count(),
        3 * WARNED_INSPECTS_MAX + 1
    );
}

/// A poisoned lock does not turn the note off or panic the caller.
#[test]
fn a_poisoned_set_still_notes() {
    let (_guard, log) = capture_logs();
    let (counter, noted) = (AtomicU64::new(0), Arc::new(Noted::default()));
    let held = noted.clone();
    let _ = std::thread::spawn(move || {
        let _lock = held.lock().unwrap();
        panic!("poisoned on purpose");
    })
    .join();
    assert!(noted.is_poisoned());
    assert!(note_framing_guess("dddd4444", b"x", &counter, &noted));
    assert!(log.text().contains("container=dddd4444"));
}

// ---- the warned set (F-QA4-3) -------------------------------------------------------------------------------------------

/// "Once per container" holds up to the bound ITSELF, not one container less: with exactly 1 024 containers asked in
/// cycle after cycle the set stays full and nobody is new again (a full set used to be cleared before the question, so
/// at 1 024 every container warned in every cycle). 10 000 distinct ids keep the set at the bound.
#[test]
fn once_per_container_holds_at_the_bound_and_the_set_never_grows_past_it() {
    let (_guard, _log) = capture_logs();
    let (counter, noted) = (AtomicU64::new(0), Noted::default());
    for cycle in 0..5 {
        for n in 0..WARNED_INSPECTS_MAX {
            let first = note_framing_guess(&format!("b{n:05}"), b"x", &counter, &noted);
            assert_eq!(first, cycle == 0, "container {n} in cycle {cycle}");
        }
    }
    assert_eq!(noted.lock().unwrap().len(), WARNED_INSPECTS_MAX);

    // ten thousand distinct ids: never over the bound
    for n in 0..10_000 {
        note_framing_guess(&format!("d{n:05}"), b"x", &counter, &noted);
        assert!(
            noted.lock().unwrap().len() <= WARNED_INSPECTS_MAX,
            "after {n}"
        );
    }
    let held = noted.lock().unwrap().len();
    assert!(
        (WARNED_INSPECTS_MAX - WARNED_INSPECTS_MAX / 8..=WARNED_INSPECTS_MAX).contains(&held),
        "{held}"
    );
}

/// A full set is touched only by a NEW id, and it makes room for a batch (128) at a time: an id that is in the set is
/// never a reason to forget anything.
#[test]
fn a_full_set_is_only_touched_by_a_new_id_and_drops_a_bounded_batch() {
    let (_guard, _log) = capture_logs();
    let (counter, noted) = (AtomicU64::new(0), Noted::default());
    for n in 0..WARNED_INSPECTS_MAX {
        assert!(note_framing_guess(
            &format!("f{n:05}"),
            b"x",
            &counter,
            &noted
        ));
    }
    // every id in the set again: not new, nothing dropped
    for n in 0..WARNED_INSPECTS_MAX {
        assert!(!note_framing_guess(
            &format!("f{n:05}"),
            b"x",
            &counter,
            &noted
        ));
    }
    assert_eq!(noted.lock().unwrap().len(), WARNED_INSPECTS_MAX);
    // one new id: a batch goes (the smallest ids, deterministically), the new one comes
    assert!(note_framing_guess("g00000", b"x", &counter, &noted));
    assert_eq!(
        noted.lock().unwrap().len(),
        WARNED_INSPECTS_MAX - WARNED_INSPECTS_MAX / 8 + 1
    );
    assert!(
        note_framing_guess("f00000", b"x", &counter, &noted),
        "the smallest was dropped"
    );
    assert!(
        !note_framing_guess("f01023", b"x", &counter, &noted),
        "the largest stayed"
    );
}

// ---- the warning names the caller (F-QA4-4) ---------------------------------------------------------------------------

/// Each call site gets the consequence that is true for it; the same container refused for two call sites is warned
/// about once for each, and once for each however often it is asked.
#[test]
fn the_refusal_warning_says_what_each_caller_does_and_is_once_per_caller_and_container() {
    let (_guard, log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Noted::default());
    let cases = [
        (
            InspectUse::WebLogDiscovery,
            "is skipped by the web-log discovery",
        ),
        (InspectUse::StreamWeb, "goes on as a stdout-only container"),
        (
            InspectUse::LogCommand,
            "layout of the log answer is decided by the first byte",
        ),
    ];
    for _ in 0..2 {
        for (use_, _) in cases {
            note_refused_inspect_for("refused00001", 1 << 20, &counter, &warned, use_);
        }
    }
    assert_eq!(counter.load(Ordering::SeqCst), 6, "every refusal counts");
    let text = log.text();
    assert_eq!(
        text.matches("container inspect refused").count(),
        3,
        "{text}"
    );
    for (use_, effect) in cases {
        let line = text
            .lines()
            .find(|l| l.contains(effect))
            .unwrap_or_else(|| panic!("{use_:?}: {text}"));
        assert!(line.contains(effect), "{use_:?}: {line}");
        assert!(line.contains("container=refused00001"), "{line}");
        // and only its own consequence
        for (other, other_effect) in cases {
            if other != use_ {
                assert!(
                    !line.contains(other_effect),
                    "{use_:?} says {other_effect}: {line}"
                );
            }
        }
    }
    assert!(!text
        .lines()
        .filter(|l| l.contains("stdout-only"))
        .any(|l| l.contains("skipped")));
}

// ---- the text of a log answer and the start of a front-cut one (F-QA4-2) ----------------------------------------------

/// `log_text` is the payloads of a framed answer (blank lines, non-ASCII and a split character intact) and the bytes of
/// a TTY one; an answer that was not cut at the front needs no search for its start.
#[test]
fn the_text_of_an_answer_is_its_payloads_when_framed_and_its_bytes_when_a_tty() {
    let text = "first\n\ncaf\u{e9} \u{65e5}\u{672c}\nlast\n";
    let bytes = text.as_bytes();
    // frames that cut the multi-byte characters in the middle
    let mut framed = Vec::new();
    for piece in bytes.chunks(3) {
        framed.extend(frame(1 + (piece.len() % 2) as u8, piece));
    }
    assert_eq!(log_text(&framed, Some(false), false), text);
    assert_eq!(
        log_text(&framed, None, false),
        text,
        "the first byte agrees for a framed log"
    );
    assert_eq!(log_text(bytes, Some(true), false), text);
    assert_eq!(log_text(b"", Some(false), false), "");
    assert_eq!(log_text(b"", Some(true), true), "");
    // a TTY log that looks like frames is text
    assert_eq!(
        log_text(&framed, Some(true), false),
        String::from_utf8_lossy(&framed)
    );
}

/// A framed answer that was cut at the FRONT, at every offset of a stream of mixed frames: the text is the payloads of
/// the frames from the first boundary on, whole (a partial first frame is dropped, never half-read, never a header in
/// the text).
#[test]
fn a_front_cut_framed_answer_is_read_from_its_first_whole_frame() {
    let mut stream = Vec::new();
    let mut boundaries = vec![0];
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    for n in 0..40usize {
        let payload = format!("{n:03} {}\n", "w".repeat(n % 13 * 7)).into_bytes();
        stream.extend(frame(1 + (n % 2) as u8, &payload));
        boundaries.push(stream.len());
        payloads.push(payload);
    }
    // every cut up to the start of the LAST frame (a cut inside the last frame leaves no boundary to find: the
    // bytes as they are; the real answer is never that short, it is the last 8 MiB)
    for cut in 0..=boundaries[boundaries.len() - 2] {
        let rest = &stream[cut..];
        // the first boundary at or after the cut, as the frames it starts
        let first = boundaries.iter().position(|b| *b >= cut).unwrap();
        let expected: Vec<u8> = payloads[first..].concat();
        assert_eq!(
            log_text(rest, Some(false), true),
            String::from_utf8_lossy(&expected),
            "cut at {cut}"
        );
    }
}

/// The search for the start is bounded: a log the container fills with header-looking bytes (a million zero-size frames
/// and a stray tail, so that every start walks the whole chain and fails at the end) is given up after a bounded number
/// of headers, and the answer is then the bytes as they are (headers included, as the command always did), not a hang.
#[test]
fn the_search_for_the_start_of_a_front_cut_answer_is_bounded() {
    let mut bytes: Vec<u8> = std::iter::repeat_n([1u8, 0, 0, 0, 0, 0, 0, 0], 125_000)
        .flatten()
        .collect();
    bytes.extend_from_slice(&[9, 9, 9]);
    assert_eq!(framed_start_after_cut(&bytes), None);
    let text = log_text(&bytes, Some(false), true);
    assert_eq!(text.len(), bytes.len(), "given up: the bytes as they are");
    // the same chain that DOES end on a boundary is found at once
    bytes.truncate(bytes.len() - 3);
    assert_eq!(framed_start_after_cut(&bytes), Some(0));
    // and no boundary at all inside the scan window is `None` too
    assert_eq!(framed_start_after_cut(&vec![b'x'; 200_000]), None);
}
