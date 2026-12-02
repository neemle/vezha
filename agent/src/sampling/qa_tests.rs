//! QA of VEZHA-208 S1: the cadence of the collectors on the real loop (virtual time), and the probes
//! that measure the loop with the native collectors on this machine (`--ignored`, see below).
//!
//! The probes print numbers, they assert nothing about the machine:
//!
//!   cargo test qa_probe -- --ignored --nocapture --test-threads 1
//!
//! * `qa_probe_footprint`: CPU time and resident memory of the process while the loop samples with
//!   the native collectors switched on, as `run_stream` has them (`QA_FOOTPRINT_SECS`, default 60);
//! * `qa_probe_threads_under_timeouts`: the threads of the process while collectors hang;
//! * `qa_probe_dump_sample`: the keys, labels and units of three samples of the native collectors
//!   (the same probe exists on the tree of S0 for the comparison).

use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{run, LoopKnobs};
use crate::adapters::collectors::native_registry;
use crate::adapters::platform::HostProbe;
use crate::adapters::scheduling::MonotonicClock;
use crate::ports::collector::{CollectCtx, CollectorSpec, Platform, Samples};
use crate::ports::command::BoxFuture;
use crate::ports::doubles::{RecordingSink, ScriptedCollector};
use crate::ports::metric::{MetricFrame, MetricSink, SinkClosed};
use crate::ports::registry::CollectorRegistry;
use crate::ports::scheduler::Scheduler;
use crate::wire::IngestMode;

fn knobs() -> LoopKnobs {
    LoopKnobs {
        topn: Arc::new(AtomicU32::new(10)),
        ingest: Arc::new(AtomicI32::new(IngestMode::Active as i32)),
        watches: Arc::new(Mutex::new(Vec::new())),
        entry_limit: Arc::new(AtomicU32::new(200)),
        favorites: Arc::new(Mutex::new(Vec::new())),
    }
}

/// Runs of collectors of 1 s, 2 s and 60 s on the real loop, over 126 ticks on virtual time (the
/// instants 0 s to 125 s): 126, 63 (0, 2, .. 124) and 3 (0, 60, 120) runs. The loop publishes one
/// sample per tick whether or not a collector was due.
#[tokio::test(start_paused = true)]
async fn qa_the_real_loop_runs_each_collector_at_its_own_period() {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let mut runs = Vec::new();
    for (id, secs) in [("one", 1u64), ("two", 2), ("sixty", 60)] {
        let mut spec = CollectorSpec::native(id, None);
        spec.interval = Duration::from_secs(secs);
        let c = Arc::new(ScriptedCollector::with_points(spec, 1));
        registry.register(c.clone());
        runs.push(c);
    }
    registry.apply_features(&[]);
    let sink = Arc::new(RecordingSink::closing_after(125));
    run(
        sink.clone(),
        "srv".to_string(),
        "sess".to_string(),
        knobs(),
        Scheduler::new(registry, Arc::new(MonotonicClock::new())),
    )
    .await;
    assert_eq!(
        runs.iter().map(|c| c.runs()).collect::<Vec<_>>(),
        vec![126, 63, 3]
    );
    // 125 samples were taken in; the metric points of a tick are those of the collectors that ran
    let per_tick: Vec<usize> = sink
        .taken()
        .iter()
        .map(|f| match f {
            MetricFrame::Telemetry(s) => s.metrics.len(),
            MetricFrame::Heartbeat(_) => 0,
        })
        .collect();
    assert_eq!(per_tick.len(), 125);
    assert_eq!(per_tick[0], 3, "the first tick: all three are due");
    assert_eq!(per_tick[1], 1, "t = 1 s: only the 1 s collector");
    assert_eq!(per_tick[2], 2, "t = 2 s: the 1 s and the 2 s collector");
    assert_eq!(per_tick[60], 3, "t = 60 s: all three again");
}

// ── probes ──────────────────────────────────────────────────────────────────────────────────────

/// A sink that counts what it is given and keeps nothing.
#[derive(Default)]
struct CountingSink {
    frames: AtomicUsize,
    points: AtomicUsize,
}

impl MetricSink for CountingSink {
    fn publish(&self, frame: MetricFrame) -> BoxFuture<'_, Result<(), SinkClosed>> {
        if let MetricFrame::Telemetry(s) = &frame {
            self.points.fetch_add(s.metrics.len(), Ordering::Relaxed);
        }
        self.frames.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(()) })
    }
}

/// `(utime + stime in clock ticks, VmRSS kB, VmHWM kB, Threads)` of this process.
fn proc_numbers() -> (u64, u64, u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // the fields after the closing parenthesis of the command name: state is the first, utime the 12th
    let after = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let tick = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let cpu = tick(11) + tick(12);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = |key: &str| {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (cpu, kb("VmRSS:"), kb("VmHWM:"), kb("Threads:"))
}

/// `(RssAnon, RssFile)` in kB of this process: the heap and the stacks, and the pages of the binary and
/// the libraries that were touched (S1b: told apart when the footprint of the breadth was measured).
fn rss_split() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = |key: &str| {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (kb("RssAnon:"), kb("RssFile:"))
}

fn secs_from_env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn qa_probe_footprint() {
    let registry = native_registry(Arc::new(HostProbe::native()));
    registry.apply_features(&[]);
    let sink = Arc::new(CountingSink::default());
    let task = tokio::spawn(run(
        sink.clone(),
        "srv".to_string(),
        "sess".to_string(),
        knobs(),
        Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new())),
    ));
    let warm = secs_from_env("QA_WARMUP_SECS", 8);
    let window = secs_from_env("QA_FOOTPRINT_SECS", 60);
    tokio::time::sleep(Duration::from_secs(warm)).await;
    let (cpu0, _, _, _) = proc_numbers();
    let frames0 = sink.frames.load(Ordering::Relaxed);
    let t0 = std::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(window)).await;
    let (cpu1, rss, hwm, threads) = proc_numbers();
    let (anon, file) = rss_split();
    let wall = t0.elapsed().as_secs_f64();
    let frames = sink.frames.load(Ordering::Relaxed) - frames0;
    let points = sink.points.load(Ordering::Relaxed);
    println!(
        "QA-FOOTPRINT new: window {wall:.1} s, samples {frames}, cpu {:.3} s ({:.2} % of one core), \
         rss {rss} kB (anon {anon}, file {file}), hwm {hwm} kB, threads {threads}, points {points}",
        (cpu1 - cpu0) as f64 / 100.0,
        (cpu1 - cpu0) as f64 / wall
    );
    task.abort();
    registry.disable_all();
}

/// Collectors that hang: the threads of the process before and after `ticks` ticks.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: measures this machine, run by hand"]
async fn qa_probe_threads_under_timeouts() {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let clock = Arc::new(crate::ports::doubles::FakeClock::new());
    let mut hung = Vec::new();
    for i in 0..3 {
        let mut spec = CollectorSpec::native(&format!("hung{i}"), None);
        spec.timeout = Duration::from_millis(20);
        let mut c = ScriptedCollector::with_points(spec, 1);
        c.delay = Duration::from_secs(25);
        let c = Arc::new(c);
        registry.register(c.clone());
        hung.push(c);
    }
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry, clock.clone());
    let before = proc_numbers().3;
    let ticks = 200u32;
    let started = std::time::Instant::now();
    for _ in 0..ticks {
        let (_, report) = scheduler.collect(CollectCtx::default()).await;
        let _ = report;
        clock.advance(Duration::from_secs(1));
    }
    let after = proc_numbers().3;
    let runs: Vec<usize> = hung.iter().map(|c| c.runs()).collect();
    println!(
        "QA-THREADS: {ticks} ticks of 3 hung collectors in {:.2} s: threads {before} -> {after}, runs started {runs:?}",
        started.elapsed().as_secs_f64()
    );
}

/// Three samples, one second apart, of the native collectors with every feature on: one line per
/// metric point, `<sample> <key> {<labels sorted>} <value>`, then the counts of the other lists.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a probe: prints what this machine reports, run by hand"]
async fn qa_probe_dump_sample() {
    let registry = native_registry(Arc::new(HostProbe::native()));
    registry.apply_features(&[]);
    let mut scheduler = Scheduler::new(registry.clone(), Arc::new(MonotonicClock::new()));
    tokio::time::sleep(Duration::from_secs(3)).await;
    for n in 1..=3u64 {
        let ctx = CollectCtx {
            seq: n,
            topn: 10,
            entry_limit: 200,
            watches: Vec::new(),
            favorites: Vec::new(),
        };
        let (samples, report) = scheduler.collect(ctx).await;
        dump(n, &samples);
        println!("QA-DUMP {n} report ran={:?}", report.ran);
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    registry.disable_all();
}

fn dump(n: u64, s: &Samples) {
    for m in &s.metrics {
        let mut labels: Vec<String> = m.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
        labels.sort();
        println!(
            "QA-DUMP {n} {} {{{}}} {}",
            m.metric_key,
            labels.join(","),
            m.value
        );
    }
    println!(
        "QA-DUMP {n} counts groups={} entries={} services={} containers={} web={} stream_web={} discovery={}",
        s.process_groups.len(),
        s.process_entries.len(),
        s.services.len(),
        s.containers.len(),
        s.web_stats.len(),
        s.stream_web.len(),
        s.web_discovery.is_some()
    );
}
