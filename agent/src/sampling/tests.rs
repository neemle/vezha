//! The sampling loop, on virtual time (`start_paused`): what it sends in each ingest mode, when,
//! how it reads the knobs, and when it ends. These tests pin the loop that `run_stream` used to
//! spawn inline (their expectations are the behaviour of that code: the first tick is immediate,
//! `seq` counts ticks from 1, a heartbeat on every tenth tick outside `Active`, an unknown mode is
//! `Ignore`, a closed channel ends the loop, a full channel holds it).

use super::{run, LoopKnobs, SampleRequest};
use crate::adapters::sink::ChannelSink;
use crate::ports::doubles::RecordingSink;
use crate::ports::metric::MetricFrame;
use crate::wire::{
    agent_to_server, AgentToServer, HeartbeatEvent, IngestMode, ProcessWatch, TelemetrySample,
};
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// What the sampler saw, one entry per sample taken.
type Seen = Arc<Mutex<Vec<(u64, usize, usize, Vec<String>, Vec<i32>, usize)>>>;

struct Harness {
    knobs: LoopKnobs,
    seen: Seen,
    rx: mpsc::Receiver<AgentToServer>,
    task: tokio::task::JoinHandle<()>,
}

fn knobs(mode: IngestMode) -> LoopKnobs {
    LoopKnobs {
        topn: Arc::new(AtomicU32::new(10)),
        ingest: Arc::new(AtomicI32::new(mode as i32)),
        watches: Arc::new(Mutex::new(Vec::new())),
        entry_limit: Arc::new(AtomicU32::new(200)),
        favorites: Arc::new(Mutex::new(Vec::new())),
        features: Arc::new(Mutex::new(Vec::new())),
    }
}

fn start(mode: IngestMode, capacity: usize) -> Harness {
    let knobs = knobs(mode);
    let (tx, rx) = mpsc::channel(capacity);
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = seen.clone();
    let task = tokio::spawn(run(
        Arc::new(ChannelSink::new(tx)),
        "srv-1".to_string(),
        "sess-1".to_string(),
        knobs.clone(),
        move |request: &SampleRequest<'_>| {
            assert_eq!(request.server_id, "srv-1");
            assert_eq!(request.session_id, "sess-1");
            recorder.lock().unwrap().push((
                request.seq,
                request.topn,
                request.entry_limit,
                request.favorites.to_vec(),
                request.features.to_vec(),
                request.watches.len(),
            ));
            TelemetrySample {
                seq: request.seq,
                ..Default::default()
            }
        },
    ));
    Harness {
        knobs,
        seen,
        rx,
        task,
    }
}

enum Got {
    Sample(u64),
    Beat(HeartbeatEvent),
}

fn drain(rx: &mut mpsc::Receiver<AgentToServer>) -> Vec<Got> {
    let mut out = Vec::new();
    while let Ok(frame) = rx.try_recv() {
        match frame.payload {
            Some(agent_to_server::Payload::Telemetry(s)) => out.push(Got::Sample(s.seq)),
            Some(agent_to_server::Payload::Heartbeat(h)) => out.push(Got::Beat(h)),
            other => panic!("the loop sends telemetry and heartbeats only: {other:?}"),
        }
    }
    out
}

fn seqs(frames: &[Got]) -> Vec<u64> {
    frames
        .iter()
        .map(|g| match g {
            Got::Sample(s) => *s,
            Got::Beat(h) => h.seq,
        })
        .collect()
}

/// `Active`: a sample at once (the first tick of an interval is immediate) and one per second
/// after it, `seq` 1, 2, 3, 4 at t = 0, 1, 2, 3 s, and no heartbeat at all.
#[tokio::test(start_paused = true)]
async fn active_mode_sends_one_sample_per_second_counting_from_one() {
    let mut h = start(IngestMode::Active, 64);
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let frames = drain(&mut h.rx);
    assert_eq!(seqs(&frames), vec![1, 2, 3, 4]);
    assert!(frames.iter().all(|g| matches!(g, Got::Sample(_))));
    h.task.abort();
}

/// Outside `Active`: no sample is taken, a heartbeat goes out on every tenth tick (seq 10, 20) and
/// carries the identity of the stream and a timestamp.
#[tokio::test(start_paused = true)]
async fn ignore_mode_sends_a_heartbeat_every_tenth_tick_and_takes_no_sample() {
    let mut h = start(IngestMode::Ignore, 64);
    tokio::time::sleep(Duration::from_millis(25_500)).await;
    let frames = drain(&mut h.rx);
    assert_eq!(seqs(&frames), vec![10, 20]);
    for g in &frames {
        match g {
            Got::Beat(b) => {
                assert_eq!(b.server_id, "srv-1");
                assert_eq!(b.session_id, "sess-1");
                assert!(b.timestamp.is_some());
            }
            Got::Sample(_) => panic!("a sample in ignore mode"),
        }
    }
    assert!(
        h.seen.lock().unwrap().is_empty(),
        "the sampler was not called"
    );
    h.task.abort();
}

/// A mode the loop does not know (and the unspecified one) behaves as `Ignore`.
#[tokio::test(start_paused = true)]
async fn an_unknown_ingest_mode_is_ignore() {
    for raw in [0, 99, -1] {
        let mut h = start(IngestMode::Active, 64);
        h.knobs.ingest.store(raw, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(10_500)).await;
        let frames = drain(&mut h.rx);
        assert_eq!(seqs(&frames), vec![10], "mode {raw}");
        assert!(matches!(frames[0], Got::Beat(_)), "mode {raw}");
        h.task.abort();
    }
}

/// The mode is read on every tick: Active for two ticks, then Ignore until the tenth, then Active
/// again; `seq` keeps counting ticks (the heartbeat is seq 10, the next sample seq 11).
#[tokio::test(start_paused = true)]
async fn the_mode_is_read_again_on_every_tick() {
    let mut h = start(IngestMode::Active, 64);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(seqs(&drain(&mut h.rx)), vec![1, 2]);
    h.knobs
        .ingest
        .store(IngestMode::Ignore as i32, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(8000)).await; // t = 9.5 s: ticks 3..=10 done
    let frames = drain(&mut h.rx);
    assert_eq!(seqs(&frames), vec![10]);
    assert!(matches!(frames[0], Got::Beat(_)));
    h.knobs
        .ingest
        .store(IngestMode::Active as i32, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2000)).await; // t = 11.5 s: ticks 11 and 12
    assert_eq!(seqs(&drain(&mut h.rx)), vec![11, 12]);
    h.task.abort();
}

/// The knobs reach the sampler as they are at the tick: the top-N size, the process entry limit, the
/// favourite patterns, the active features and the watches (each read afresh on every sample).
#[tokio::test(start_paused = true)]
async fn the_sampler_gets_the_knobs_as_they_are_at_the_tick() {
    let h = start(IngestMode::Active, 64);
    tokio::time::sleep(Duration::from_millis(500)).await; // tick 1 at t = 0
    h.knobs.topn.store(7, Ordering::Relaxed);
    h.knobs.entry_limit.store(33, Ordering::Relaxed);
    *h.knobs.favorites.lock().unwrap() = vec!["nginx".to_string(), "postgres".to_string()];
    *h.knobs.features.lock().unwrap() = vec![1, 3];
    *h.knobs.watches.lock().unwrap() = vec![ProcessWatch {
        watch_id: "w".into(),
        ..Default::default()
    }];
    tokio::time::sleep(Duration::from_millis(1000)).await; // tick 2 at t = 1 s
    let seen = h.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], (1, 10, 200, vec![], vec![], 0));
    assert_eq!(
        seen[1],
        (
            2,
            7,
            33,
            vec!["nginx".to_string(), "postgres".to_string()],
            vec![1, 3],
            1
        )
    );
    h.task.abort();
}

/// A closed channel ends the loop: at the next sample in `Active` mode, at the next heartbeat
/// otherwise.
#[tokio::test(start_paused = true)]
async fn a_closed_channel_ends_the_loop() {
    let mut active = start(IngestMode::Active, 64);
    drop(std::mem::replace(&mut active.rx, mpsc::channel(1).1));
    tokio::time::timeout(Duration::from_secs(5), &mut active.task)
        .await
        .expect("the loop ended")
        .expect("without a panic");

    let mut idle = start(IngestMode::Ignore, 64);
    drop(std::mem::replace(&mut idle.rx, mpsc::channel(1).1));
    // ticks 1..=9 send nothing, so the loop notices at the tenth
    tokio::time::timeout(Duration::from_secs(30), &mut idle.task)
        .await
        .expect("the loop ended")
        .expect("without a panic");
}

/// A full channel holds the loop (the pace of the stream is the pace of the loop): with room for
/// one frame and nobody reading, the second send waits, nothing is dropped and nothing is reordered
/// once the reader comes.
#[tokio::test(start_paused = true)]
async fn a_full_channel_holds_the_loop_without_dropping_a_frame() {
    let mut h = start(IngestMode::Active, 1);
    tokio::time::sleep(Duration::from_secs(5)).await;
    // the first sample sits in the channel, the second one is held in `send`, the sampler ran twice
    assert_eq!(h.seen.lock().unwrap().len(), 2);
    let mut got = Vec::new();
    for _ in 0..3 {
        match h.rx.recv().await.and_then(|m| m.payload) {
            Some(agent_to_server::Payload::Telemetry(s)) => got.push(s.seq),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(got, vec![1, 2, 3]);
    h.task.abort();
}

// ── the loop against the MetricSink double ──────────────────────────────────────────────────────

/// The loop knows only the port: against a recording sink, `Active` publishes telemetry frames and
/// `Ignore` heartbeats, nothing else, and what the sampler returned is what the sink gets.
#[tokio::test(start_paused = true)]
async fn the_loop_publishes_telemetry_and_heartbeat_frames_to_the_sink() {
    let sink = Arc::new(RecordingSink::new());
    let active = knobs(IngestMode::Active);
    let task = tokio::spawn(run(
        sink.clone(),
        "srv-1".to_string(),
        "sess-1".to_string(),
        active.clone(),
        |request: &SampleRequest<'_>| TelemetrySample {
            seq: request.seq,
            server_id: request.server_id.to_string(),
            ..Default::default()
        },
    ));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    active
        .ingest
        .store(IngestMode::Ignore as i32, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(8)).await; // ticks 4 to 10 (t = 3..=9 s): the beat at 10
    task.abort();
    let frames = sink.taken();
    let kinds: Vec<(&str, u64)> = frames
        .iter()
        .map(|f| match f {
            MetricFrame::Telemetry(s) => ("telemetry", s.seq),
            MetricFrame::Heartbeat(h) => ("heartbeat", h.seq),
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("telemetry", 1),
            ("telemetry", 2),
            ("telemetry", 3),
            ("heartbeat", 10)
        ]
    );
    match &frames[0] {
        MetricFrame::Telemetry(s) => assert_eq!(s.server_id, "srv-1"),
        other => panic!("{other:?}"),
    }
}

/// A sink that closes ends the loop at the first frame it refuses (not one tick later), and the
/// loop does not publish again after that.
#[tokio::test(start_paused = true)]
async fn a_sink_that_closes_ends_the_loop_at_the_first_refused_frame() {
    let sink = Arc::new(RecordingSink::closing_after(2));
    let task = tokio::spawn(run(
        sink.clone(),
        "srv-1".to_string(),
        "sess-1".to_string(),
        knobs(IngestMode::Active),
        |request: &SampleRequest<'_>| TelemetrySample {
            seq: request.seq,
            ..Default::default()
        },
    ));
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the loop ended")
        .expect("without a panic");
    assert_eq!(sink.taken().len(), 2);
}
