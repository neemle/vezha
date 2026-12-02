//! The scheduler (VEZHA-208 S1). The decision part (`due`) runs on a clock that the test moves by
//! hand; the run part (`collect`: timeout, series budget, panics, merge order) uses real worker
//! threads and short real delays, with margins of several times the delay.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::clock::Clock;
use super::collector::{CollectCtx, CollectorSpec, Platform, Samples};
use super::doubles::{FakeClock, Gate, ScriptedCollector};
use super::registry::CollectorRegistry;
use super::scheduler::Scheduler;

const SEC: Duration = Duration::from_secs(1);
/// The bound on waiting for an EVENT of a test that has gone wrong (a thread that never started): minutes,
/// never a measure of how long something should take.
const EVENT_LIMIT: Duration = Duration::from_secs(180);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

struct Rig {
    registry: Arc<CollectorRegistry>,
    clock: Arc<FakeClock>,
    scheduler: Scheduler,
}

impl Rig {
    fn new() -> Self {
        let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
        let clock = Arc::new(FakeClock::new());
        let scheduler = Scheduler::new(registry.clone(), clock.clone() as Arc<dyn Clock>);
        Self {
            registry,
            clock,
            scheduler,
        }
    }

    fn add(&self, spec: CollectorSpec, points: usize) -> Arc<ScriptedCollector> {
        let c = Arc::new(ScriptedCollector::with_points(spec, points));
        self.registry.register(c.clone());
        self.registry.apply_features(&[]);
        c
    }

    /// The ids due with the clock at `t` (the clock is set, not advanced).
    fn due_at(&mut self, t: Duration) -> Vec<String> {
        self.clock.set(t);
        self.scheduler
            .due()
            .into_iter()
            .map(|d| d.spec.id)
            .collect()
    }
}

fn every(id: &str, interval: Duration) -> CollectorSpec {
    let mut s = CollectorSpec::native(id, None);
    s.interval = interval;
    s
}

#[test]
fn the_first_run_is_immediate_and_the_runs_keep_a_fixed_rate() {
    let mut rig = Rig::new();
    rig.add(every("a", SEC), 1);
    assert_eq!(rig.due_at(Duration::ZERO), vec!["a"]);
    assert!(
        rig.due_at(ms(500)).is_empty(),
        "half a period later: not due"
    );
    assert_eq!(rig.due_at(SEC), vec!["a"]);
    assert_eq!(rig.due_at(SEC * 2), vec!["a"]);
    // asked twice at the same instant: once
    assert!(rig.due_at(SEC * 2).is_empty());
}

#[test]
fn a_collector_is_due_a_little_before_its_grid_point_and_the_grid_does_not_move() {
    let mut rig = Rig::new();
    rig.add(every("a", SEC), 1);
    assert_eq!(rig.due_at(Duration::ZERO), vec!["a"]);
    // the loop's tick came a hair early: still the run of t = 1 s
    assert_eq!(rig.due_at(ms(800)), vec!["a"]);
    // and the next run is not due at 1.5 s: it is the grid point of 2 s, or at the very latest a
    // period after this early run (1.8 s; the QA of S1 bounds the grid by the run, see `due`)
    assert!(rig.due_at(ms(1500)).is_empty());
    assert_eq!(rig.due_at(ms(1900)), vec!["a"]);
    assert!(rig.due_at(ms(2500)).is_empty());
    assert_eq!(rig.due_at(ms(2900)), vec!["a"]);
}

#[test]
fn a_slow_collector_runs_at_its_own_interval_and_the_fast_one_is_not_held() {
    let mut rig = Rig::new();
    rig.add(every("fast", SEC), 1);
    rig.add(every("slow", SEC * 10), 1);
    let mut fast = 0;
    let mut slow = Vec::new();
    for t in 0..=30u64 {
        let due = rig.due_at(SEC * t as u32);
        fast += due.iter().filter(|i| *i == "fast").count();
        if due.iter().any(|i| i == "slow") {
            slow.push(t);
        }
    }
    assert_eq!(fast, 31);
    assert_eq!(slow, vec![0, 10, 20, 30]);
}

#[test]
fn missed_periods_are_skipped_never_replayed() {
    let mut rig = Rig::new();
    rig.add(every("a", SEC), 1);
    assert_eq!(rig.due_at(Duration::ZERO), vec!["a"]);
    // the loop did not sample for ten seconds (the ingest mode was not Active)
    assert_eq!(rig.due_at(ms(10_500)), vec!["a"], "one run, not ten");
    assert!(rig.due_at(ms(10_600)).is_empty());
    assert_eq!(rig.due_at(ms(10_800)), vec!["a"], "back on the grid: 11 s");
}

#[test]
fn a_huge_gap_and_a_zero_interval_are_handled() {
    let mut rig = Rig::new();
    rig.add(every("a", Duration::ZERO), 1);
    assert_eq!(rig.due_at(Duration::ZERO), vec!["a"]);
    // the interval is clamped to a millisecond: a million seconds later is one run, at once
    assert_eq!(rig.due_at(Duration::from_secs(1_000_000)), vec!["a"]);
    assert_eq!(
        rig.due_at(Duration::from_secs(1_000_000) + ms(2)),
        vec!["a"]
    );
}

#[test]
fn the_first_run_of_a_jittered_collector_is_spread_deterministically_over_the_jitter() {
    let first_run = |id: &str| {
        let mut rig = Rig::new();
        let mut spec = every(id, SEC * 60);
        spec.jitter = SEC * 10;
        rig.add(spec, 1);
        (0..=10_000u64)
            .step_by(50)
            .find(|t| !rig.due_at(ms(*t)).is_empty())
            .expect("the first run comes within the jitter")
    };
    // the same id always starts at the same offset
    assert_eq!(first_run("snmp-core-1"), first_run("snmp-core-1"));
    // many ids do not all start together, and none starts after the jitter
    let offsets: Vec<u64> = (0..20)
        .map(|i| first_run(&format!("collector-{i}")))
        .collect();
    assert!(offsets.iter().all(|o| *o <= 10_000));
    let mut distinct = offsets.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert!(distinct.len() >= 10, "the offsets are spread: {offsets:?}");
}

#[test]
fn a_collector_without_jitter_starts_at_once() {
    let mut rig = Rig::new();
    rig.add(every("a", SEC * 60), 1);
    assert_eq!(rig.due_at(Duration::from_secs(7)), vec!["a"]);
}

#[test]
fn a_collector_that_was_switched_off_starts_afresh_when_it_comes_back() {
    let mut rig = Rig::new();
    let mut spec = every("a", SEC * 10);
    spec.feature = Some(1);
    rig.add(spec, 1);
    assert_eq!(rig.due_at(Duration::ZERO), vec!["a"]);
    rig.registry.apply_features(&[2]);
    assert!(rig.due_at(SEC).is_empty(), "off: not due");
    rig.registry.apply_features(&[1]);
    // back on at t = 2 s: not at the old grid point (10 s) but at once
    assert_eq!(rig.due_at(SEC * 2), vec!["a"]);
    assert!(rig.due_at(SEC * 3).is_empty());
}

// ── the run ─────────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_outputs_are_merged_in_registration_order_whoever_finishes_first() {
    let mut rig = Rig::new();
    let mut slow = ScriptedCollector::with_points(every("first", SEC), 2);
    slow.delay = ms(150);
    let slow = Arc::new(slow);
    rig.registry.register(slow.clone());
    rig.add(every("second", SEC), 1);
    let (samples, report) = rig.scheduler.collect(CollectCtx::default()).await;
    let keys: Vec<&str> = samples
        .metrics
        .iter()
        .map(|m| m.metric_key.as_str())
        .collect();
    assert_eq!(keys, vec!["m.first", "m.first", "m.second"]);
    assert_eq!(report.ran, vec!["first", "second"]);
    assert!(report.timed_out.is_empty() && report.failed.is_empty() && report.capped.is_empty());
}

#[tokio::test]
async fn a_collector_gets_the_context_of_the_tick() {
    let mut rig = Rig::new();
    let c = rig.add(every("a", SEC), 1);
    let ctx = CollectCtx {
        seq: 42,
        topn: 7,
        entry_limit: 33,
        watches: Vec::new(),
        favorites: vec!["nginx".into()],
    };
    rig.scheduler.collect(ctx).await;
    let seen = c.contexts.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (seen[0].seq, seen[0].topn, seen[0].entry_limit),
        (42, 7, 33)
    );
    assert_eq!(seen[0].favorites, vec!["nginx"]);
}

#[tokio::test]
async fn a_run_over_the_series_budget_is_cut_to_it_and_reported() {
    let mut rig = Rig::new();
    let mut capped = every("capped", SEC);
    capped.series_budget = Some(3);
    rig.add(capped, 5);
    let mut exact = every("exact", SEC);
    exact.series_budget = Some(4);
    rig.add(exact, 4);
    rig.add(every("free", SEC), 50);

    let (samples, report) = rig.scheduler.collect(CollectCtx::default()).await;
    let count = |key: &str| {
        samples
            .metrics
            .iter()
            .filter(|m| m.metric_key == key)
            .count()
    };
    assert_eq!(count("m.capped"), 3);
    assert_eq!(count("m.exact"), 4, "exactly the budget is not over it");
    assert_eq!(count("m.free"), 50, "no budget, no cut");
    assert_eq!(report.capped, vec![("capped".to_string(), 2)]);
    // the first points are the ones kept
    let kept: Vec<&str> = samples
        .metrics
        .iter()
        .filter(|m| m.metric_key == "m.capped")
        .map(|m| m.labels["i"].as_str())
        .collect();
    assert_eq!(kept, vec!["0", "1", "2"]);
}

/// LOAD-PROOF (VEZHA-208 S4a; it failed at a load average of 100): the hung collector used to be a run of
/// 600 ms against a timeout of 60 ms, with "the call returned in under 450 ms", "the run has ended after a
/// sleep of 700 ms" and a count of its runs read at a moment of the test's choosing: three wall-clock
/// margins a loaded host loses. Now the hung run is held at a [`Gate`] that nothing opens until the
/// collector's end of the story, so the claim "the scheduler does not wait for it" is PROVED by the call
/// returning at all (a scheduler that waited would never return, and a bound of minutes turns that into a
/// failure), the count of runs is read after the event "the run has come to the gate", and "the old run has
/// ended" is the event of the open gate followed by polling the scheduler until it no longer reports the
/// collector busy. Same claims, no margin.
#[tokio::test]
async fn a_collector_that_overruns_its_timeout_is_given_up_on_and_does_not_hold_the_others() {
    let mut rig = Rig::new();
    let mut hung = every("hung", SEC);
    hung.timeout = ms(60);
    let gate = Gate::shut();
    let mut hung_c = ScriptedCollector::with_points(hung, 1);
    hung_c.gate = Some(gate.clone());
    let hung_c = Arc::new(hung_c);
    rig.registry.register(hung_c.clone());
    rig.add(every("fine", SEC), 1);

    let (samples, report) =
        tokio::time::timeout(EVENT_LIMIT, rig.scheduler.collect(CollectCtx::default()))
            .await
            .expect("the scheduler waited for the hung collector: it never came back");
    assert_eq!(report.timed_out, vec!["hung"]);
    assert_eq!(report.ran, vec!["fine"]);
    assert!(
        samples.metrics.iter().all(|m| m.metric_key == "m.fine"),
        "its result is dropped"
    );
    assert!(
        gate.wait_for_runs(1, EVENT_LIMIT),
        "the run never started on its worker thread"
    );

    // due again while the old run is still on its thread: skipped, not started a second time
    rig.clock.advance(SEC);
    let (_, report) = rig.scheduler.collect(CollectCtx::default()).await;
    assert_eq!(report.skipped_busy, vec!["hung"]);
    assert_eq!(hung_c.runs.load(Ordering::SeqCst), 1);

    // once the run has ended the collector runs again: the gate opens, and the scheduler is asked until it
    // no longer finds the old run on its thread
    gate.open();
    let end = std::time::Instant::now() + EVENT_LIMIT;
    loop {
        rig.clock.advance(SEC);
        let (_, report) = rig.scheduler.collect(CollectCtx::default()).await;
        if report.skipped_busy.is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "the old run never ended after the gate was opened"
        );
        tokio::task::yield_now().await;
    }
    assert!(
        gate.wait_for_runs(2, EVENT_LIMIT),
        "the collector did not run again"
    );
    assert_eq!(hung_c.runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_collector_that_panics_is_reported_and_runs_again_on_the_next_tick() {
    let mut rig = Rig::new();
    let mut bad = ScriptedCollector::with_points(every("bad", SEC), 1);
    bad.panics = true;
    let bad = Arc::new(bad);
    rig.registry.register(bad.clone());
    rig.add(every("good", SEC), 1);

    let (samples, report) = rig.scheduler.collect(CollectCtx::default()).await;
    assert_eq!(report.failed, vec!["bad"]);
    assert_eq!(report.ran, vec!["good"]);
    assert_eq!(samples.metrics.len(), 1);

    rig.clock.advance(SEC);
    let (_, report) = rig.scheduler.collect(CollectCtx::default()).await;
    assert_eq!(report.failed, vec!["bad"], "not busy: the panic freed it");
    assert_eq!(bad.runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn nothing_is_run_for_a_collector_that_is_off_or_not_due() {
    let mut rig = Rig::new();
    let on = rig.add(every("on", SEC * 10), 1);
    let mut off_spec = every("off", SEC);
    off_spec.feature = Some(5);
    let off = rig.add(off_spec, 1);
    rig.registry.apply_features(&[6]);
    rig.registry.set_enabled("on", true);
    let (_, report) = rig.scheduler.collect(CollectCtx::default()).await;
    assert_eq!(report.ran, vec!["on"]);
    rig.clock.advance(SEC);
    let (samples, report) = rig.scheduler.collect(CollectCtx::default()).await;
    assert!(
        report.ran.is_empty() && samples == Samples::default(),
        "10 s collector, 1 s later"
    );
    assert_eq!((on.runs(), off.runs()), (1, 0));
}
