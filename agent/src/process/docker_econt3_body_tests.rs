//! The capped reads of a container LOG, on bodies built in memory (VEZHA-208 E-CONT-3, QA finding F15): the most
//! recent bytes for the log command (`collect_tail`), the first bytes for the poll of the Stream Web collector
//! (`collect_prefix` and `finish_prefix`), the counter of the cuts, and the marker that the collected data carries.
//! No socket and no clock: every body is a list of frames handed to the reader, so the tests run on every platform
//! and say what happens to the bytes exactly, in every chunking.

use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};

use futures::stream::{self, Iter};
use http_body_util::StreamBody;
use hyper::body::{Bytes, Frame};

use super::docker::{
    collect_prefix, collect_tail, finish_prefix, note_dropped_log_bytes, AnswerError, LOG_READ_MAX,
    MAX_ENGINE_ANSWER, MAX_OBJECT_ANSWER,
};
use crate::metrics::streamweb::demux_docker_log_stream;

type Body = StreamBody<Iter<std::vec::IntoIter<Result<Frame<Bytes>, Infallible>>>>;

/// A body that delivers `bytes` in frames of `chunk` bytes.
fn body_of(bytes: &[u8], chunk: usize) -> Body {
    let frames: Vec<_> = bytes
        .chunks(chunk.max(1))
        .map(|piece| Ok(Frame::data(Bytes::copy_from_slice(piece))))
        .collect();
    StreamBody::new(stream::iter(frames))
}

/// `len` bytes that tell where they are: the byte at `n` is `n % 251` (a prime, so a shift is seen).
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n % 251) as u8).collect()
}

// ---- the tail: the most recent bytes, for the log command ------------------------------------------------------

#[tokio::test]
async fn a_tail_of_a_body_within_the_cap_is_the_whole_body_and_drops_nothing() {
    for total in [0usize, 1, 99, 100] {
        for chunk in [1, 7, 100, 1000] {
            let bytes = pattern(total);
            let (kept, dropped) = collect_tail(body_of(&bytes, chunk), 100).await.unwrap();
            assert_eq!(kept, bytes, "total {total}, chunks of {chunk}");
            assert_eq!(dropped, 0, "total {total}, chunks of {chunk}");
        }
    }
}

/// The edge, in every chunking: a body of cap + 1 bytes loses exactly its first byte, one of cap + k loses k,
/// and what is kept is the END of the body, byte for byte.
#[tokio::test]
async fn a_tail_over_the_cap_is_exactly_the_last_cap_bytes_in_every_chunking() {
    for total in [101usize, 102, 199, 200, 201, 1000] {
        for chunk in [1, 3, 7, 99, 100, 101, 150, 999, 1000, 5000] {
            let bytes = pattern(total);
            let (kept, dropped) = collect_tail(body_of(&bytes, chunk), 100).await.unwrap();
            assert_eq!(
                kept,
                bytes[total - 100..],
                "total {total}, chunks of {chunk}: the last 100 bytes"
            );
            assert_eq!(
                dropped,
                (total - 100) as u64,
                "total {total}, chunks of {chunk}"
            );
        }
    }
}

/// A log of 40 MiB in 64 KiB frames, read with the real cap: the last 8 MiB are kept, byte for byte, and the rest
/// is counted.
#[tokio::test]
async fn forty_mib_of_log_keep_the_last_eight_mib_of_it() {
    let total = 40 * 1024 * 1024;
    let bytes = pattern(total);
    let (kept, dropped) = collect_tail(body_of(&bytes, 64 * 1024), LOG_READ_MAX)
        .await
        .unwrap();
    assert_eq!(kept.len(), LOG_READ_MAX);
    assert!(kept == bytes[total - LOG_READ_MAX..], "the end of the log");
    assert_eq!(dropped, (total - LOG_READ_MAX) as u64);
}

#[test]
fn a_cut_log_command_read_is_counted_and_a_whole_one_is_not() {
    let counter = AtomicU64::new(0);
    note_dropped_log_bytes(0, LOG_READ_MAX, &counter);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "nothing dropped, nothing counted"
    );
    note_dropped_log_bytes(1, LOG_READ_MAX, &counter);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "one byte dropped is a cut read"
    );
    note_dropped_log_bytes(40_000_000, LOG_READ_MAX, &counter);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "a cut read counts once however much it dropped"
    );
}

// ---- the prefix: the first bytes, for the poll ----------------------------------------------------------------

/// The edge, in every chunking: a body of exactly the cap is whole and not cut, one byte more is cut to the cap.
#[tokio::test]
async fn a_prefix_read_cuts_at_the_cap_and_only_over_it() {
    for chunk in [1, 3, 7, 99, 100, 101, 150, 5000] {
        for (total, cut) in [
            (0usize, false),
            (99, false),
            (100, false),
            (101, true),
            (250, true),
        ] {
            let bytes = pattern(total);
            let (kept, was_cut) = collect_prefix(body_of(&bytes, chunk), 100).await.unwrap();
            let want = &bytes[..total.min(100)];
            assert_eq!(kept, want, "total {total}, chunks of {chunk}");
            assert_eq!(was_cut, cut, "total {total}, chunks of {chunk}");
        }
    }
}

/// A body that never ends: the reader stops at the cap (it would otherwise read for ever). 100 000 frames of 1 KiB
/// are offered and the reader takes the first 100.
#[tokio::test]
async fn a_prefix_read_stops_reading_at_the_cap() {
    let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = taken.clone();
    let frames = (0..100_000).map(move |n| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok::<_, Infallible>(Frame::data(Bytes::from(vec![n as u8; 1024])))
    });
    let (kept, cut) = collect_prefix(StreamBody::new(stream::iter(frames)), 100 * 1024)
        .await
        .unwrap();
    // exactly 100 KiB fit in 100 frames; the 101st frame is the first byte over, and the read ends there
    assert!(cut);
    assert_eq!(kept.len(), 100 * 1024);
    assert_eq!(
        taken.load(Ordering::SeqCst),
        101,
        "nothing past the frame that crossed the cap"
    );
}

/// A frame header of the multiplexed log stream: stream (1 stdout, 2 stderr), three zeros, the size.
fn frame(stream: u8, text: &str) -> Vec<u8> {
    let mut out = vec![stream, 0, 0, 0];
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out
}

/// A log of 5 000 framed lines (about 100 bytes each): the first `kept` of them fit the cap.
fn framed_lines(count: usize) -> (Vec<u8>, Vec<String>) {
    let lines: Vec<String> = (0..count)
        .map(|n| {
            format!(
                "2026-12-05T10:00:00Z GET /item/{n:05} 200 {}\n",
                "x".repeat(40)
            )
        })
        .collect();
    let bytes = lines.iter().flat_map(|line| frame(1, line)).collect();
    (
        bytes,
        lines.iter().map(|l| l.trim_end().to_string()).collect(),
    )
}

#[test]
fn a_framed_poll_that_fits_is_unchanged_and_not_counted() {
    let (bytes, lines) = framed_lines(50);
    let counter = AtomicU64::new(0);
    let text = finish_prefix(bytes.clone(), false, 1 << 20, &counter);
    assert_eq!(text.as_bytes(), bytes.as_slice());
    assert_eq!(demux_docker_log_stream(&text), lines);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

/// A cut framed poll: whole frames up to the cap, a half frame dropped, then ONE more frame, the marker (stderr), so
/// that the demux of the collector, the real one, reads the kept lines and the marker as the last line.
#[test]
fn a_cut_framed_poll_ends_with_a_marker_line_the_demux_reads_and_is_counted() {
    let (all, lines) = framed_lines(200);
    let frame_len = all.len() / 200;
    // the cap falls in the middle of the 31st frame
    let cap = 30 * frame_len + frame_len / 2;
    let counter = AtomicU64::new(0);
    let text = finish_prefix(all[..cap].to_vec(), true, cap, &counter);
    let read = demux_docker_log_stream(&text);
    assert_eq!(read.len(), 31, "30 whole lines and the marker: {read:?}");
    assert_eq!(
        read[..30],
        lines[..30],
        "the kept lines are whole and in order"
    );
    let marker = read.last().unwrap();
    assert!(
        marker.starts_with("[vezha-agent: log read cut at ") && marker.contains(&cap.to_string()),
        "{marker}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    // the marker is a frame of its own: stderr
    let marker_frame = &text.as_bytes()[30 * frame_len..];
    assert_eq!(&marker_frame[..4], &[2, 0, 0, 0]);
    let size = u32::from_be_bytes(marker_frame[4..8].try_into().unwrap()) as usize;
    assert_eq!(
        marker_frame.len(),
        8 + size,
        "the marker frame is exact and the last"
    );
}

/// A cut that falls exactly between two frames loses nothing but what is past it.
#[test]
fn a_cut_between_two_frames_keeps_every_whole_frame() {
    let (all, lines) = framed_lines(200);
    let frame_len = all.len() / 200;
    let text = finish_prefix(
        all[..40 * frame_len].to_vec(),
        true,
        40 * frame_len,
        &AtomicU64::new(0),
    );
    let read = demux_docker_log_stream(&text);
    assert_eq!(read.len(), 41);
    assert_eq!(read[..40], lines[..40]);
}

/// A TTY container logs raw text with no frame headers: the marker is one more line.
#[test]
fn a_cut_tty_poll_gets_the_marker_as_a_line_after_what_was_kept() {
    let lines: Vec<String> = (0..100).map(|n| format!("line {n:03}")).collect();
    let raw: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let counter = AtomicU64::new(0);
    // 55 bytes: 6 whole lines of 9 bytes and the first byte of the 7th, which is not kept
    let text = finish_prefix(raw.as_bytes()[..55].to_vec(), true, 55, &counter);
    let read = demux_docker_log_stream(&text);
    assert_eq!(read.len(), 7, "{read:?}");
    assert_eq!(read[..6], lines[..6], "the whole lines, no half line");
    assert!(
        read[6].starts_with("[vezha-agent: log read cut at 55 bytes"),
        "{read:?}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

// ---- the error class of an answer over the cap -----------------------------------------------------------------

#[test]
fn the_caps_are_one_mib_for_one_container_and_thirty_two_for_a_list() {
    assert_eq!(MAX_OBJECT_ANSWER, 1024 * 1024);
    assert_eq!(MAX_ENGINE_ANSWER, 32 * 1024 * 1024);
    assert_eq!(LOG_READ_MAX, 8 * 1024 * 1024);
}

#[test]
fn an_answer_error_says_which_class_it_is_and_names_the_cap() {
    let big = AnswerError::TooLarge {
        max: MAX_OBJECT_ANSWER,
    };
    assert_eq!(
        big.to_string(),
        "the answer of the engine is over 1048576 bytes"
    );
    let broke = AnswerError::BrokeOff("connection reset".into());
    assert!(broke.to_string().contains("broke off"), "{broke}");
    assert_ne!(big, broke);
}
