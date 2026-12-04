//! QA of VEZHA-208 S1: what the scheduler tests of the slice did not pin. The cadence on the tick
//! sequence the real loop has (tokio's `interval` in `Delay` mode: a tick that is more than 5 ms
//! late restarts the period from where it fired), and a hung collector that the backend switches off
//! and on again while its old run is still on a worker thread.

use std::sync::Arc;
use std::time::Duration;

use super::clock::Clock;
use super::collector::{CollectCtx, CollectorSpec, Platform};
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

fn every(id: &str, interval: Duration) -> CollectorSpec {
    let mut s = CollectorSpec::native(id, None);
    s.interval = interval;
    s
}

/// A small deterministic generator (no `rand` in a test that has to give the same answer twice).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

/// How late the loop's ticks come.
#[derive(Clone, Copy, Debug)]
enum Lateness {
    /// A quiet machine: 98 % of the ticks within 3 ms, the rest 5 to 50 ms late.
    Calm,
    /// A machine under load: every tick 3 to 40 ms late.
    Busy,
    /// Mostly microseconds, now and then tens of milliseconds, rarely seconds (a stalled loop).
    Stalls,
}

/// The instants at which `tokio::time::interval(1 s)` with `MissedTickBehavior::Delay` hands out its
/// ticks when each tick is late by a random amount (see `Lateness`). tokio keeps the grid when a
/// tick is within 5 ms of its deadline and restarts the period from the instant it fired when it is
/// later than that.
fn loop_ticks(n: usize, seed: u64) -> Vec<Duration> {
    loop_ticks_of(n, seed, Lateness::Stalls)
}

fn loop_ticks_of(n: usize, seed: u64, model: Lateness) -> Vec<Duration> {
    let mut rng = Lcg(seed);
    let mut deadline = Duration::ZERO;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let late = match model {
            Lateness::Calm => match rng.next() % 100 {
                0..=97 => Duration::from_micros(rng.next() % 3_000),
                _ => Duration::from_micros(5_000 + rng.next() % 45_000),
            },
            Lateness::Busy => Duration::from_micros(3_000 + rng.next() % 37_000),
            Lateness::Stalls => match rng.next() % 100 {
                0..=69 => Duration::from_micros(rng.next() % 3_000),
                70..=94 => Duration::from_micros(3_000 + rng.next() % 57_000),
                95..=98 => ms(60 + rng.next() % 340),
                _ => ms(400 + rng.next() % 2_600),
            },
        };
        let at = deadline + late;
        out.push(at);
        deadline = if late > ms(5) {
            at + SEC
        } else {
            deadline + SEC
        };
    }
    out
}

/// The instants at which a collector of `interval` is due, on these ticks.
fn runs_on(interval: Duration, ticks: &[Duration]) -> Vec<Duration> {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let clock = Arc::new(FakeClock::new());
    let mut scheduler = Scheduler::new(registry.clone(), clock.clone() as Arc<dyn Clock>);
    registry.register(Arc::new(ScriptedCollector::with_points(
        every("c", interval),
        1,
    )));
    registry.apply_features(&[]);
    let mut runs = Vec::new();
    for tick in ticks {
        clock.set(*tick);
        if !scheduler.due().is_empty() {
            runs.push(*tick);
        }
    }
    runs
}

/// The old loop took a sample on every tick, so a collector of the natives' one second runs on every
/// tick: never skipped by the 250 ms slack, never twice in a tick, whatever the lateness.
#[test]
fn qa_a_one_second_collector_runs_on_every_tick_of_the_real_loop_whatever_the_lateness() {
    for model in [Lateness::Calm, Lateness::Busy, Lateness::Stalls] {
        for seed in 1..=100u64 {
            let ticks = loop_ticks_of(3_600, seed, model);
            let runs = runs_on(SEC, &ticks);
            assert_eq!(
                runs.len(),
                ticks.len(),
                "{model:?} seed {seed}: a 1 s collector missed {} of {} ticks",
                ticks.len() - runs.len(),
                ticks.len()
            );
        }
    }
}

/// How often a 1 s collector is skipped, per million ticks, for each model of lateness: a probe
/// (`cargo test qa_probe -- --ignored --nocapture`), the number the QA test above is written from.
#[test]
#[ignore = "a probe: prints a rate"]
fn qa_probe_skipped_ticks_of_a_one_second_collector() {
    for model in [Lateness::Calm, Lateness::Busy, Lateness::Stalls] {
        let (mut missed, mut total) = (0usize, 0usize);
        for seed in 1..=300u64 {
            let ticks = loop_ticks_of(3_600, seed, model);
            missed += ticks.len() - runs_on(SEC, &ticks).len();
            total += ticks.len();
        }
        println!(
            "QA-SKIPPED-TICKS {model:?}: {missed} of {total} ticks skipped ({:.0} per million)",
            missed as f64 * 1e6 / total as f64
        );
    }
}

/// A slower collector keeps its period on the grid of the first run: a late run does not move the
/// next one (so after a late tick two runs can be closer than the period, back on the grid), nothing
/// is replayed (the mean rate is the period's, within the rounding the loop's 1 s grid forces), and
/// no gap is longer than the period plus the longest stall of the loop.
#[test]
fn qa_slower_collectors_keep_their_period_on_the_ticks_of_the_real_loop() {
    for interval in [SEC * 2, SEC * 5, SEC * 10, SEC * 60] {
        for seed in 1..=20u64 {
            let ticks = loop_ticks(7_200, seed);
            let runs = runs_on(interval, &ticks);
            let mut longest = Duration::ZERO;
            for pair in runs.windows(2) {
                longest = longest.max(pair[1] - pair[0]);
            }
            // the loop itself may have stalled for up to 3.4 s; beyond that the collector is late
            assert!(
                longest <= interval + SEC * 5,
                "{interval:?} seed {seed}: a gap of {longest:?}"
            );
            let span = *ticks.last().unwrap() - ticks[0];
            let expected = span.as_secs_f64() / interval.as_secs_f64();
            let got = runs.len() as f64;
            assert!(
                (got - expected).abs() <= expected * 0.12 + 2.0,
                "{interval:?} seed {seed}: {got} runs, {expected:.0} expected"
            );
        }
    }
}

fn due_after(interval: Duration, at: &[Duration]) -> Vec<bool> {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let clock = Arc::new(FakeClock::new());
    let mut scheduler = Scheduler::new(registry.clone(), clock.clone() as Arc<dyn Clock>);
    registry.register(Arc::new(ScriptedCollector::with_points(
        every("c", interval),
        1,
    )));
    registry.apply_features(&[]);
    at.iter()
        .map(|t| {
            clock.set(*t);
            !scheduler.due().is_empty()
        })
        .collect()
}

/// The slack is 250 ms, inclusive: a collector that ran at 0 is due at 750 ms (250 ms before its grid
/// point of 1 s) and not at 749 ms.
#[test]
fn qa_the_slack_is_exactly_250_ms_and_inclusive() {
    assert_eq!(due_after(SEC, &[ms(0), ms(749)]), vec![true, false]);
    assert_eq!(due_after(SEC, &[ms(0), ms(750)]), vec![true, true]);
}

/// ... and at most half the period: a collector of 100 ms is due 50 ms early, not 250 ms.
#[test]
fn qa_the_slack_is_at_most_half_the_period() {
    assert_eq!(due_after(ms(100), &[ms(0), ms(49)]), vec![true, false]);
    assert_eq!(due_after(ms(100), &[ms(0), ms(50)]), vec![true, true]);
}

/// A run one point over the budget is cut like one that is many over, and reported with the count.
#[tokio::test]
async fn qa_a_run_one_point_over_the_budget_is_cut_and_reported() {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let clock = Arc::new(FakeClock::new());
    let mut scheduler = Scheduler::new(registry.clone(), clock as Arc<dyn Clock>);
    let mut spec = every("one_over", SEC);
    spec.series_budget = Some(3);
    registry.register(Arc::new(ScriptedCollector::with_points(spec, 4)));
    registry.apply_features(&[]);
    let (samples, report) = scheduler.collect(CollectCtx::default()).await;
    assert_eq!(samples.metrics.len(), 3);
    assert_eq!(report.capped, vec![("one_over".to_string(), 1)]);
}

/// The contract of `Collector::collect`: "may be called again only after it returned". A collector
/// whose run hung is switched off by a `ConfigUpdate` and on again by the next one while the old run
/// is still on its worker thread: it must not be started a second time beside it (the scheduler
/// forgets a switched-off collector's schedule, and with it the flag that says the run is on).
///
/// LOAD-PROOF (VEZHA-208 S4a; it failed at a load average of 100 with "left 0 right 1"): the hung run
/// used to be `delay = 900 ms` against a timeout of 40 ms, so a loaded host that took over 40 ms to start
/// the worker thread timed the collector out BEFORE its first run had begun, and `runs()` read 0. The run
/// is now held at a [`Gate`] that stays shut for the whole test, and the test waits for the EVENT "the run
/// has come to the gate" before it counts runs. Nothing is assumed about how long anything takes: the run
/// is hung for exactly as long as the test needs, and the assertions are the same four as before.
#[tokio::test]
async fn qa_a_hung_collector_that_is_switched_off_and_on_again_is_not_run_beside_itself() {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let clock = Arc::new(FakeClock::new());
    let mut scheduler = Scheduler::new(registry.clone(), clock.clone() as Arc<dyn Clock>);
    let mut spec = every("hung", SEC);
    spec.feature = Some(1);
    spec.timeout = ms(40);
    let gate = Gate::shut();
    let mut hung = ScriptedCollector::with_points(spec, 1);
    hung.gate = Some(gate.clone());
    let hung = Arc::new(hung);
    registry.register(hung.clone());
    registry.apply_features(&[1]);

    let (_, report) = scheduler.collect(CollectCtx::default()).await;
    assert_eq!(report.timed_out, vec!["hung"]);
    // the run is on its worker thread, held at the gate: wait for that, not for a time
    assert!(
        gate.wait_for_runs(1, EVENT_LIMIT),
        "the run never started on its worker thread"
    );

    // a ConfigUpdate takes the feature away: the next tick forgets the collector's schedule
    registry.apply_features(&[2]);
    clock.advance(SEC);
    let (_, report) = scheduler.collect(CollectCtx::default()).await;
    assert!(report.ran.is_empty() && report.skipped_busy.is_empty());

    // the next one gives it back, 2 s after the first run, and the old run is still going
    registry.apply_features(&[1]);
    clock.advance(SEC);
    let (_, report) = scheduler.collect(CollectCtx::default()).await;
    assert_eq!(
        report.skipped_busy,
        vec!["hung"],
        "the run that is still on its thread was started again"
    );
    assert_eq!(hung.runs(), 1, "two runs of one collector at the same time");
    // let the thread end (the test does not leave a worker blocked behind it)
    gate.open();
}

// ── probe: the order of the hooks under two callers ─────────────────────────────────────────────

/// A collector that notes its hook calls in order and takes its time to start.
struct HookLog {
    calls: std::sync::Mutex<Vec<&'static str>>,
}

impl super::collector::Collector for HookLog {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("hooked", Some(1))
    }

    fn collect(&self, _ctx: &CollectCtx) -> super::collector::Samples {
        super::collector::Samples::default()
    }

    fn on_enable(&self) {
        std::thread::sleep(ms(300));
        self.calls.lock().unwrap().push("on");
    }

    fn on_disable(&self) {
        self.calls.lock().unwrap().push("off");
    }
}

/// The registry changes the state under its lock and tells the collector after it let go (a hook may
/// start a thread). Two callers at once (today there is one: the message loop; S2's reloader of
/// definitions would be a second) can have their hooks run in the opposite order of their state
/// changes: the registry says off, the collector's last word was on.
///
///   cargo test qa_probe -- --ignored --nocapture --test-threads 1
#[test]
#[ignore = "a probe: shows an order, asserts nothing"]
fn qa_probe_two_callers_can_run_the_hooks_in_the_opposite_order() {
    let registry = Arc::new(CollectorRegistry::new(Platform::Linux));
    let hooked = Arc::new(HookLog {
        calls: std::sync::Mutex::new(Vec::new()),
    });
    registry.register(hooked.clone());
    let first = {
        let registry = registry.clone();
        std::thread::spawn(move || registry.apply_features(&[1]))
    };
    std::thread::sleep(ms(50));
    registry.apply_features(&[2]);
    first.join().unwrap();
    println!(
        "QA-HOOK-ORDER: the registry says enabled = {}, the hooks ran in the order {:?}",
        registry.is_enabled("hooked"),
        hooked.calls.lock().unwrap()
    );
}
