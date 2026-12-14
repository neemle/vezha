//! QA of VEZHA-208 E-CONT-4 (F20 raw-bytes demux, E4-1, the first-byte TTY rule, F-4): property tests against an
//! INDEPENDENT reference, the TTY measurement and its failing repros, the huge-line cases (tracker item T01).
//!
//! The reference here is not the demux of the dev: it is a model of what the engine sends. A test builds a CONTENT
//! (text with multi-byte characters, bytes that are not UTF-8, line breaks), cuts it into frames of sizes taken from
//! the edges of the size field (0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, ...) and any position (inside a
//! character too), puts a header in front of each, and asserts that the collector's demux gives back the lines of the
//! CONTENT. The cap is checked against the same model: the whole frames that fit, the marker on a line of its own,
//! the counter once. Everything is deterministic (a fixed-seed generator), in memory, on every platform, no clock.
//!
//! `#[ignore]`d tests: `qa4_tty_*` are the failing repros of the first-byte rule (E-CONT-5 replaces the rule with the
//! container's `Config.Tty`; these must turn green then) and one measurement that prints the table.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use futures::stream::{self, Iter};
use http_body_util::StreamBody;
use hyper::body::{Bytes, Frame};

use super::docker::{
    collect_prefix, finish_prefix, finish_prefix_for, note_refused_inspect, WARNED_INSPECTS_MAX,
};
use crate::metrics::streamweb::{demux_docker_log_stream, demux_docker_log_stream_for};

type Body = StreamBody<Iter<std::vec::IntoIter<Result<Frame<Bytes>, Infallible>>>>;

fn body_of(bytes: &[u8], chunk: usize) -> Body {
    let frames: Vec<_> = bytes
        .chunks(chunk.max(1))
        .map(|piece| Ok(Frame::data(Bytes::copy_from_slice(piece))))
        .collect();
    StreamBody::new(stream::iter(frames))
}

// ---- the model ----------------------------------------------------------------------------------------------------

/// xorshift64*: a fixed-seed generator, so that a failure is the same on every run.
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

/// Sizes at the edges of the size field and of a character, and plain small ones.
const EDGE_SIZES: [usize; 24] = [
    0, 1, 2, 3, 7, 8, 9, 0x7e, 0x7f, 0x80, 0x81, 0xfe, 0xff, 0x100, 0x101, 0x17f, 0x180, 0x1ff,
    0x200, 0x201, 0x3ff, 0x400, 0x7fff, 0x8000,
];

/// A content: ASCII text with line breaks, two- three- and four-byte characters, and bytes that are not UTF-8.
fn content(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 4);
    while out.len() < len {
        match rng.below(12) {
            0 => out.push(b'\n'),
            1 => out.extend_from_slice("é".as_bytes()),
            2 => out.extend_from_slice("日".as_bytes()),
            3 => out.extend_from_slice("😀".as_bytes()),
            4 => out.push(0x80 + rng.below(128) as u8),
            5 => out.push(0xc0 + rng.below(64) as u8),
            _ => out.push(b'a' + rng.below(26) as u8),
        }
    }
    out
}

/// The content in frames: sizes from the edge table or random, streams 1 and 2 (and 0, the stdin of the header
/// definition), cut anywhere. Returns the frames and the wire.
fn framed(rng: &mut Rng, content: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut frames = Vec::new();
    let mut at = 0;
    while at < content.len() {
        let size = if rng.below(3) == 0 {
            1 + rng.below(700)
        } else {
            EDGE_SIZES[rng.below(EDGE_SIZES.len())]
        };
        let end = (at + size).min(content.len());
        let stream = [1u8, 2, 1, 2, 0][rng.below(5)];
        let mut frame = vec![stream, 0, 0, 0];
        frame.extend_from_slice(&((end - at) as u32).to_be_bytes());
        frame.extend_from_slice(&content[at..end]);
        frames.push(frame);
        at = end;
    }
    let wire = frames.concat();
    (frames, wire)
}

/// The lines the collector should see in `content`: split on the line break, each decoded on its own (an
/// independent order of operations: the demux decodes the whole and then splits), the empty ones dropped.
fn lines_of(content: &[u8]) -> Vec<String> {
    content
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect()
}

fn marker_line(cap: usize) -> String {
    format!("[vezha-agent: log read cut at {cap} bytes; the rest of this read was not kept]")
}

// ---- F20: the demux against the model -----------------------------------------------------------------------------

/// 4 000 random logs: the demux gives back the lines of the content, whatever the frame sizes, streams and the places
/// where the frames cut the characters; and the poll's chain with no cut (any cap over the log, any chunking of the
/// body) returns the same bytes untouched.
#[tokio::test]
async fn qa4_the_demux_gives_back_the_lines_of_the_content_for_random_frames() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..4000 {
        let len = 1 + rng.below(1500);
        let content = content(&mut rng, len);
        let (_, wire) = framed(&mut rng, &content);
        assert_eq!(
            demux_docker_log_stream(&wire),
            lines_of(&content),
            "case {case}, wire {} bytes",
            wire.len()
        );
        let chunk = [1, 3, 7, 8, 9, 64, 4096][rng.below(7)];
        let (read, cut) = collect_prefix(body_of(&wire, chunk), wire.len() + rng.below(3))
            .await
            .unwrap();
        assert!(!cut, "case {case}");
        let counter = AtomicU64::new(0);
        assert_eq!(
            finish_prefix(read, cut, 1 << 30, &counter),
            wire,
            "case {case}"
        );
        assert_eq!(counter.load(Ordering::SeqCst), 0, "case {case}");
    }
}

/// The size field with every value of every byte: the low byte 0x00..0xff for each of the 512 payload sizes it takes
/// (a size is `high * 256 + low`, so every low byte is covered twice over), and a byte over 0x7f in each of the four
/// positions of the field. The sizes of the upper two positions are far longer than any log: the header claims them,
/// the answer ends before them, and the frames before the claim are kept (and nothing panics or overflows).
#[test]
fn qa4_every_value_of_every_byte_of_the_size_field() {
    for size in 0..=0x2ffusize {
        let payload: Vec<u8> = (0..size).map(|n| b'a' + (n % 26) as u8).collect();
        let mut wire = vec![1, 0, 0, 0];
        wire.extend_from_slice(&(size as u32).to_be_bytes());
        wire.extend_from_slice(&payload);
        // a second frame after it, to see that the reader is still in step
        wire.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3, b'\n', b'o', b'k']);
        let mut expect = vec![String::from_utf8(payload).unwrap()];
        expect.retain(|l| !l.is_empty());
        expect.push("ok".to_string());
        assert_eq!(
            demux_docker_log_stream(&wire),
            expect,
            "size {size:#x}, low byte {:#04x}",
            size & 0xff
        );
    }
    for position in 0..4 {
        for value in 0..=0xffu32 {
            let size = value << (8 * (3 - position));
            let mut wire = vec![1, 0, 0, 0, 0, 0, 0, 5];
            wire.extend_from_slice(b"first");
            wire.extend_from_slice(&[1, 0, 0, 0]);
            wire.extend_from_slice(&size.to_be_bytes());
            // fewer bytes than the header claims, unless the size is small; what follows is a WELL-FORMED frame, so a
            // reader that took the size for a smaller number (it ignores a byte of it) would go on and read it
            wire.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 5]);
            wire.extend_from_slice(b"\nrest");
            let lines = demux_docker_log_stream(&wire);
            if size <= 13 {
                continue;
            }
            assert_eq!(
                lines,
                vec!["first".to_string()],
                "byte {value:#04x} at position {position}: a frame that claims more than the answer holds is not read"
            );
        }
    }
}

/// Frames of no length, of every stream type, between and around real frames: no line is made of them, none is lost.
#[test]
fn qa4_zero_length_frames_are_skipped_in_every_place() {
    let empty = |stream: u8| vec![stream, 0, 0, 0, 0, 0, 0, 0];
    let frame = |stream: u8, text: &str| {
        let mut f = vec![stream, 0, 0, 0];
        f.extend_from_slice(&(text.len() as u32).to_be_bytes());
        f.extend_from_slice(text.as_bytes());
        f
    };
    for lead in 0..4 {
        for trail in 0..4 {
            let mut wire = Vec::new();
            for n in 0..lead {
                wire.extend(empty([0u8, 1, 2][n % 3]));
            }
            wire.extend(frame(1, "one\ntw"));
            wire.extend(empty(2));
            wire.extend(frame(2, "o\n"));
            for n in 0..trail {
                wire.extend(empty([2u8, 1, 0][n % 3]));
            }
            assert_eq!(
                demux_docker_log_stream(&wire),
                vec!["one".to_string(), "two".to_string()],
                "{lead} empty frames in front, {trail} behind"
            );
        }
    }
    // an answer of nothing but empty frames, and of a bare header
    assert!(demux_docker_log_stream(&[2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_empty());
    assert!(demux_docker_log_stream(&[1, 0, 0, 0, 0, 0, 0]).is_empty());
}

/// A framed log is never mistaken for a TTY: the first byte of a frame header is the stream (0, 1 or 2), never
/// printable ASCII, whatever the first size is. Checked through both consumers of the rule (the demux, and the cut of
/// `finish_prefix`) for every first size up to 700.
#[test]
fn qa4_a_framed_log_is_never_taken_for_a_tty() {
    for stream in [0u8, 1, 2] {
        for size in 0..=700usize {
            let payload = vec![b'q'; size];
            let mut wire = vec![stream, 0, 0, 0];
            wire.extend_from_slice(&(size as u32).to_be_bytes());
            wire.extend_from_slice(&payload);
            wire.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 3, b'\n', b'z', b'\n']);
            let expect: Vec<String> = [String::from_utf8(payload).unwrap(), "z".to_string()]
                .into_iter()
                .filter(|l| !l.is_empty())
                .collect();
            assert_eq!(
                demux_docker_log_stream(&wire),
                expect,
                "stream {stream}, size {size}"
            );
            // cut inside the second frame: the first is kept whole and the marker follows on a line of its own
            let counter = AtomicU64::new(0);
            let cut = 8 + size + 5;
            let answer = finish_prefix(wire[..cut].to_vec(), true, cut, &counter);
            let lines = demux_docker_log_stream(&answer);
            let mut expect = expect.clone();
            expect.truncate(usize::from(size > 0));
            expect.push(marker_line(cut));
            assert_eq!(lines, expect, "stream {stream}, size {size}, cut at {cut}");
        }
    }
}

// ---- the cap against the model ------------------------------------------------------------------------------------

/// 3 000 random logs with a cap anywhere (a byte before the end, exactly the end, inside a header, inside a payload),
/// the body in pieces of any size: nothing cut is the log untouched and uncounted; a cut keeps the longest run of WHOLE
/// frames that fits, never more than the cap, the marker comes last on a line of its own, the counter moves by one, and
/// the answer is never longer than the kept frames plus a marker frame.
#[tokio::test]
async fn qa4_the_cap_keeps_whole_frames_and_a_marker_of_its_own_at_every_offset() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for case in 0..3000 {
        let len = 20 + rng.below(1800);
        let content = content(&mut rng, len);
        let (frames, wire) = framed(&mut rng, &content);
        let cap = match rng.below(4) {
            0 => wire.len() - 1,
            1 => wire.len(),
            2 => 1 + rng.below(wire.len()),
            _ => {
                // exactly at, one before and one after a frame boundary
                let mut ends = 0;
                let boundaries: Vec<usize> = frames
                    .iter()
                    .map(|f| {
                        ends += f.len();
                        ends
                    })
                    .collect();
                let b = boundaries[rng.below(boundaries.len())];
                (b + rng.below(3)).saturating_sub(1).max(1)
            }
        };
        let chunk = [1, 2, 5, 8, 9, 17, 64, 1 << 20][rng.below(8)];
        let (read, cut) = collect_prefix(body_of(&wire, chunk), cap).await.unwrap();
        assert_eq!(
            cut,
            wire.len() > cap,
            "case {case}: cap {cap} of {}",
            wire.len()
        );
        assert_eq!(read.len(), wire.len().min(cap), "case {case}");
        let counter = AtomicU64::new(0);
        let answer = finish_prefix(read, cut, cap, &counter);
        if !cut {
            assert_eq!(answer, wire, "case {case}");
            assert_eq!(counter.load(Ordering::SeqCst), 0);
            continue;
        }
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "case {case}: one cut, one count"
        );
        // the model: the whole frames that fit in the cap
        let (mut kept, mut kept_bytes) = (0usize, 0usize);
        for f in &frames {
            if kept_bytes + f.len() > cap {
                break;
            }
            kept_bytes += f.len();
            kept += 1;
        }
        let kept_content: Vec<u8> = frames[..kept]
            .iter()
            .flat_map(|f| f[8..].iter().copied())
            .collect();
        assert_eq!(
            &answer[..kept_bytes],
            &wire[..kept_bytes],
            "case {case}: the kept frames are the engine's bytes"
        );
        assert!(
            answer.len() <= kept_bytes + 8 + marker_line(cap).len() + 2,
            "case {case}: answer {}",
            answer.len()
        );
        assert!(
            answer.len() <= cap + 8 + marker_line(cap).len() + 2,
            "case {case}"
        );
        let mut expect = lines_of(&kept_content);
        expect.push(marker_line(cap));
        assert_eq!(
            demux_docker_log_stream(&answer),
            expect,
            "case {case}: cap {cap} of {}, {kept} frames kept",
            wire.len()
        );
    }
}

/// A single line longer than the whole cap, as ONE frame (the engine does not send one, a test can): no whole frame fits,
/// so the answer is the marker alone: the log's first 8 MiB are lost for that line and the collector is told.
#[tokio::test]
async fn qa4_one_frame_of_nine_mib_is_cut_to_the_marker_alone() {
    const MIB: usize = 1 << 20;
    let cap = 8 * MIB;
    let mut wire = vec![1, 0, 0, 0];
    wire.extend_from_slice(&((9 * MIB) as u32).to_be_bytes());
    wire.extend(std::iter::repeat_n(b'L', 9 * MIB));
    let (read, cut) = collect_prefix(body_of(&wire, 1 << 16), cap).await.unwrap();
    assert!(cut);
    let counter = AtomicU64::new(0);
    let answer = finish_prefix(read, cut, cap, &counter);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(demux_docker_log_stream(&answer), vec![marker_line(cap)]);
    assert!(answer.len() < 200, "{} bytes", answer.len());
}

/// The more usual shape of a huge line: 32 KiB frames of one line of 9 MiB. The cut falls after a frame that ends mid
/// line, the kept part is whole frames, the marker is on a line of its own (E4-1), the line fragment before it is one line.
#[tokio::test]
async fn qa4_a_nine_mib_line_in_32_kib_frames_keeps_the_fragment_and_a_marker_of_its_own() {
    const KIB: usize = 1024;
    let cap = 8 * 1024 * KIB;
    let mut wire = Vec::new();
    wire.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 3, b'o', b'k', b'\n']);
    let mut sent = 0;
    while sent < 9 * 1024 * KIB {
        wire.extend_from_slice(&[1, 0, 0, 0]);
        wire.extend_from_slice(&((32 * KIB) as u32).to_be_bytes());
        wire.extend(std::iter::repeat_n(b'L', 32 * KIB));
        sent += 32 * KIB;
    }
    wire.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 1, b'\n']);
    let (read, cut) = collect_prefix(body_of(&wire, 100_000), cap).await.unwrap();
    assert!(cut);
    let counter = AtomicU64::new(0);
    let answer = finish_prefix(read, cut, cap, &counter);
    let lines = demux_docker_log_stream(&answer);
    assert_eq!(
        lines.len(),
        3,
        "ok, the fragment of the long line, the marker"
    );
    assert_eq!(lines[0], "ok");
    assert!(lines[1].bytes().all(|b| b == b'L'));
    let kept_frames = (cap - 11) / (8 + 32 * KIB);
    assert_eq!(
        lines[1].len(),
        kept_frames * 32 * KIB,
        "only whole frames of the long line"
    );
    assert_eq!(lines[2], marker_line(cap));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

// ---- the first-byte TTY rule: measurement and failing repros ----------------------------------------------------------

/// Realistic logs of a container started WITH a terminal (`docker run -t`): plain text, no frames. The second item is
/// what the collector should read of it (the lines of the text).
fn tty_logs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("plain ASCII", "listening on :8080\nGET / 200\nGET /x 404\n"),
        (
            "nginx access log (IP first)",
            "172.17.0.1 - - [06/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 612 \"-\" \"curl/8\" \"-\"\n172.17.0.1 - - [06/Dec/2026:10:00:01 +0000] \"GET /x HTTP/1.1\" 404 153 \"-\" \"curl/8\" \"-\"\n",
        ),
        ("JSON lines (Traefik access log)", "{\"ClientHost\":\"10.0.0.2\",\"DownstreamStatus\":200}\n{\"ClientHost\":\"10.0.0.3\",\"DownstreamStatus\":502}\n"),
        ("CRLF line endings", "started\r\nGET / 200\r\nGET /x 404\r\n"),
        ("leading space", " indented banner\nGET / 200\n"),
        ("colour in the middle", "ok \u{1b}[31mERR\u{1b}[0m failed\nGET / 200\n"),
        ("starts with a blank line", "\nstarting up\nGET / 200\nGET /x 404\n"),
        ("starts with an ANSI colour", "\u{1b}[32mINFO\u{1b}[0m listening on :8080\n\u{1b}[32mINFO\u{1b}[0m GET / 200\n"),
        ("starts with a UTF-8 BOM", "\u{feff}listening on :8080\nGET / 200\n"),
        ("starts with a progress bar (CR)", "\rProgress 10%\rProgress 50%\rProgress 100%\nready\nGET / 200\n"),
        ("starts with a tab", "\tat Server.listen (net.js:1)\nGET / 200\n"),
        ("starts with a non-ASCII character", "\u{2713} ready on :8080\nGET / 200\n"),
        ("starts with Cyrillic text", "Сервер запущено\nGET / 200\n"),
        ("starts with a bell/NUL-free control (SOH)", "\u{1}marker\nGET / 200\n"),
    ]
}

fn tty_expect(text: &str) -> Vec<String> {
    lines_of(text.as_bytes())
}

/// The TTY logs that start with printable ASCII are read as text, as the rule says (a regression guard for the rule that
/// is there today: it is replaced in E-CONT-5, not widened here).
#[test]
fn qa4_tty_logs_that_start_with_printable_ascii_are_read_as_text() {
    for (name, text) in tty_logs() {
        if text
            .bytes()
            .next()
            .is_some_and(|b| (0x20..=0x7e).contains(&b))
        {
            assert_eq!(
                demux_docker_log_stream(text.as_bytes()),
                tty_expect(text),
                "{name}"
            );
        }
    }
}

/// MEASUREMENT (ignored: it prints): for each realistic TTY log, how many lines the collector reads, with the rule as
/// it is, in an answer that is not cut and in one that is.
#[test]
#[ignore = "measurement: prints the table of the first-byte TTY rule (E-CONT-5 replaces the rule)"]
fn qa4_tty_misread_measurement() {
    let mut misread = 0;
    println!("| TTY log | first byte | lines expected | lines read | read as | cut at a line, lines read |");
    println!("|---|---|---|---|---|---|");
    for (name, text) in tty_logs() {
        let expect = tty_expect(text);
        let got = demux_docker_log_stream(text.as_bytes());
        let first = text.bytes().next().unwrap();
        let ok = got == expect;
        if !ok {
            misread += 1;
        }
        // the same log cut by the 8 MiB rule (cap = the text length less the last line)
        let cap = text.len() - text.lines().last().map_or(0, |l| l.len() + 1);
        let cut = finish_prefix(
            text.as_bytes()[..cap.max(1)].to_vec(),
            true,
            cap.max(1),
            &AtomicU64::new(0),
        );
        let cut_lines = demux_docker_log_stream(&cut);
        println!(
            "| {name} | {first:#04x} | {} | {} | {} | {} |",
            expect.len(),
            got.len(),
            if ok { "text" } else { "frames (MISREAD)" },
            cut_lines.len()
        );
    }
    println!("misread: {misread} of {}", tty_logs().len());
}

// E-CONT-5 (701.1): the repros below were `#[ignore]`d, failing, and read the log with the first-byte rule alone
// (`demux_docker_log_stream`, `finish_prefix`). The container's `Config.Tty` replaces the rule, so they now pass the
// flag a TTY container has (`Some(true)`) to the same functions and assert the same lines; the ignore is removed.
macro_rules! tty_repro {
    ($name:ident, $text:expr) => {
        #[test]
        fn $name() {
            let text: &str = $text;
            assert_eq!(
                demux_docker_log_stream_for(text.as_bytes(), Some(true)),
                tty_expect(text),
                "the poll"
            );
            // and the cut path: a cap inside the log must keep the whole lines before it and add the marker last
            let cap = text.len() - text.lines().last().map_or(0, |l| l.len() + 1) + 1;
            let cut = finish_prefix_for(
                text.as_bytes()[..cap].to_vec(),
                true,
                cap,
                &AtomicU64::new(0),
                Some(true),
            );
            let lines = demux_docker_log_stream_for(&cut, Some(true));
            assert!(
                lines.len() >= 2,
                "the lines before the cut and the marker: {lines:?}"
            );
            assert!(
                lines
                    .last()
                    .unwrap()
                    .starts_with("[vezha-agent: log read cut"),
                "{lines:?}"
            );
            assert_eq!(
                &lines[..lines.len() - 1],
                &tty_expect(text)[..lines.len() - 1],
                "the kept lines"
            );
        }
    };
}

tty_repro!(
    qa4_tty_log_starting_with_a_blank_line_is_read_as_lines,
    "\nstarting up\nGET / 200\nGET /x 404\n"
);
tty_repro!(
    qa4_tty_log_starting_with_an_ansi_colour_is_read_as_lines,
    "\u{1b}[32mINFO\u{1b}[0m listening on :8080\n\u{1b}[32mINFO\u{1b}[0m GET / 200\n"
);
tty_repro!(
    qa4_tty_log_starting_with_a_utf8_bom_is_read_as_lines,
    "\u{feff}listening on :8080\nGET / 200\n"
);
tty_repro!(
    qa4_tty_log_starting_with_a_progress_bar_is_read_as_lines,
    "\rProgress 10%\rProgress 50%\rProgress 100%\nready\nGET / 200\n"
);
tty_repro!(
    qa4_tty_log_starting_with_a_tab_is_read_as_lines,
    "\tat Server.listen (net.js:1)\nGET / 200\n"
);
tty_repro!(
    qa4_tty_log_starting_with_a_non_ascii_character_is_read_as_lines,
    "\u{2713} ready on :8080\nGET / 200\n"
);
tty_repro!(
    qa4_tty_log_starting_with_cyrillic_text_is_read_as_lines,
    "Сервер запущено\nGET / 200\n"
);

/// E-CONT-5: with the flag of a TTY container EVERY realistic TTY log of the table is read as its lines (the eight the
/// first-byte rule lost, and the six it read), whole and cut.
#[test]
fn qa4_every_realistic_tty_log_is_read_as_lines_when_the_container_has_a_tty() {
    for (name, text) in tty_logs() {
        assert_eq!(
            demux_docker_log_stream_for(text.as_bytes(), Some(true)),
            tty_expect(text),
            "{name}"
        );
    }
}

/// The dev's change made NEITHER direction worse: the old demux (`&str` in, the same first-byte rule, the frames cut
/// out of the bytes of the lossy text) and the new one agree on every input that is TEXT (a TTY log, valid UTF-8, any
/// first byte), so the misreads above are the old ones, unchanged; and on framed logs the new one is the data-loss fix.
#[test]
fn qa4_the_bytes_demux_reads_a_text_log_exactly_as_the_old_str_demux_did() {
    fn old(raw: &str) -> Vec<String> {
        let bytes = raw.as_bytes();
        let mut out: Vec<u8> = Vec::new();
        let tty = bytes
            .first()
            .map(|b| (0x20..=0x7e).contains(b))
            .unwrap_or(false);
        if tty {
            out.extend_from_slice(bytes);
        } else {
            let mut i = 0;
            while i + 8 <= bytes.len() {
                let size =
                    u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]])
                        as usize;
                i += 8;
                if i + size > bytes.len() {
                    break;
                }
                out.extend_from_slice(&bytes[i..i + size]);
                i += size;
            }
        }
        String::from_utf8_lossy(&out)
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(|s| s.to_string())
            .collect()
    }
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut texts: Vec<String> = tty_logs().into_iter().map(|(_, t)| t.to_string()).collect();
    for _ in 0..3000 {
        let len = 1 + rng.below(300);
        let c = content(&mut rng, len);
        texts.push(String::from_utf8_lossy(&c).into_owned());
    }
    for text in texts {
        assert_eq!(
            old(&text),
            demux_docker_log_stream(text.as_bytes()),
            "{text:?}"
        );
    }
    // a framed log whose sizes are all under 0x80 (valid UTF-8 whole): old and new agree too
    let mut rng = Rng(77);
    for _ in 0..1000 {
        let len = 5 + rng.below(40);
        let c: Vec<u8> = (0..len)
            .map(|n| {
                if n % 7 == 6 {
                    b'\n'
                } else {
                    b'a' + (n % 26) as u8
                }
            })
            .collect();
        let mut wire = vec![1, 0, 0, 0, 0, 0, 0, c.len() as u8];
        wire.extend_from_slice(&c);
        assert_eq!(
            old(&String::from_utf8(wire.clone()).unwrap()),
            demux_docker_log_stream(&wire)
        );
    }
}

// ---- F-4: the log volume of the bounded set -----------------------------------------------------------------------

#[derive(Clone)]
struct LogBuf(std::sync::Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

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

type Warned = Mutex<HashSet<String>>;

/// 10 000 distinct oversized containers: the set never holds more than its bound, and the counter counts them all.
#[test]
fn qa4_ten_thousand_distinct_containers_keep_the_set_bounded() {
    let (_guard, _log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Warned::default());
    let mut high = 0;
    for n in 0..10_000 {
        note_refused_inspect(&format!("{n:064x}"), 1 << 20, &counter, &warned);
        high = high.max(warned.lock().unwrap().len());
    }
    assert_eq!(counter.load(Ordering::SeqCst), 10_000);
    assert!(high <= WARNED_INSPECTS_MAX, "the set reached {high}");
}

/// What the warning says and what it does not: the container id, the cap and the total, and NOTHING of the inspect
/// (the function never sees the body: no environment variable, no label can reach the log).
#[test]
fn qa4_the_warning_carries_the_id_the_cap_and_the_total_and_nothing_else() {
    let (_guard, log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Warned::default());
    note_refused_inspect("abc123def456", 1 << 20, &counter, &warned);
    let text = log.0.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&text).into_owned();
    let line = text.lines().next().unwrap();
    for allowed in [
        "WARN",
        "container=abc123def456",
        "cap_bytes=1048576",
        "refused_inspects_total=1",
    ] {
        assert!(line.contains(allowed), "{allowed}: {line}");
    }
    // the whole line: a timestamp, the level, the target, the fields, the message; no other field
    let fields = line.matches('=').count();
    assert_eq!(fields, 3, "exactly the three fields: {line}");
}

/// Runs `cycles` rounds over `hosts` distinct oversized containers and returns the number of warnings logged.
fn warnings_after(hosts: usize, cycles: usize) -> usize {
    let (_guard, log) = capture_logs();
    let (counter, warned) = (AtomicU64::new(0), Warned::default());
    for _cycle in 0..cycles {
        for n in 0..hosts {
            note_refused_inspect(&format!("{n:064x}"), 1 << 20, &counter, &warned);
        }
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        (hosts * cycles) as u64,
        "every refusal counts"
    );
    let text = String::from_utf8_lossy(&log.0.lock().unwrap().clone()).into_owned();
    text.matches("container inspect refused").count()
}

/// Once per container really is once per container for 1 023 containers over repeated cycles.
#[test]
fn qa4_once_per_container_holds_up_to_the_bound_less_one() {
    assert_eq!(
        warnings_after(WARNED_INSPECTS_MAX - 1, 5),
        WARNED_INSPECTS_MAX - 1
    );
}

/// FINDING (low, measured, documented): the bound limits the MEMORY of the set, not the VOLUME of the log, and "once per
/// container" ends one container EARLIER than the bound: `note_refused_inspect` clears a full set BEFORE it asks whether
/// the id is in it, so with exactly 1 024 oversized containers the set is full at the end of every cycle, is cleared by
/// the first container of the next one, and EVERY container warns in EVERY cycle (1 024 containers over 3 cycles are
/// 3 072 warnings, not 1 024; the same for 1 100). Not reachable on a real host (1 024 inspects over 1 MiB, each a host
/// with about 8 000 published ports), so it is a note for the owner, not a defect to fix now: a membership test first, and
/// no clear for an id that is already in the set, would make the bound exact.
///
/// E-CONT-5 (701.1, F-QA4-3 fixed): this test used to assert the measurement above (3 072 and 3 300 warnings). The
/// membership is asked first now, so with exactly 1 024 containers the answer is the bound's own, one warning each over
/// any number of cycles; above the bound the volume is still bounded by the cycles (at most one warning per container
/// per cycle) and at least one per container.
#[test]
fn qa4_at_the_bound_once_per_container_holds_and_above_it_the_volume_stays_bounded() {
    assert_eq!(
        warnings_after(WARNED_INSPECTS_MAX, 3),
        WARNED_INSPECTS_MAX,
        "exactly the bound: once per container however many cycles"
    );
    let above = WARNED_INSPECTS_MAX + 76;
    let warned = warnings_after(above, 3);
    assert!(
        (above..=3 * above).contains(&warned),
        "above the bound: {warned} warnings for {above} containers over 3 cycles"
    );
}
