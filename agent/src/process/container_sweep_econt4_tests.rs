//! The warning about a slow list of the container sweep (VEZHA-208 E-CONT-4, QA finding F-2; tracker item T01).
//!
//! A list that takes more than `budget - cut_strike_after` (3.0 s of the 4 s budget) leaves no stats call the time to
//! earn a strike: 12 hung containers then starve every healthy one for ever (E-CONT-3 QA, section 2: a cliff, 3.000 s
//! heals and 3.001 s does not). It is not fixed (a design for the owner); the sweep now SAYS it: a counter of the cycles
//! whose list was over the edge and a WARN, at most one in `LIST_CLIFF_WARN_EVERY` (30) cycles.
//!
//! Everything runs on tokio's paused clock against an in-process engine of this file: a list that takes `list_ms` of
//! virtual time, stats calls that answer after 150 ms or hang. Every number asserted is the timeline of the scenario;
//! nothing waits for real and nothing depends on the load of the machine. The log lines are read through a subscriber
//! of this thread (the tests are single-threaded: `start_paused` needs the current-thread runtime).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::time::sleep;

use super::container_sweep::{
    list_cliff_cycles, list_cliff_warning_due, Engine, Listing, Published, Sweep, SweepConfig,
};
use super::container_sweep_tests::{listed, one_shot};

struct Slow {
    list: Vec<Value>,
    list_ms: AtomicU64,
    /// The `x` containers hang in their stats calls.
    hung: AtomicBool,
    /// The list never answers.
    list_hangs: AtomicBool,
}

impl Slow {
    fn new(list: Vec<Value>, list_ms: u64) -> Self {
        Self {
            list,
            list_ms: AtomicU64::new(list_ms),
            hung: AtomicBool::new(false),
            list_hangs: AtomicBool::new(false),
        }
    }
}

impl Engine for Slow {
    async fn list(&self) -> Result<Listing, String> {
        if self.list_hangs.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        sleep(Duration::from_millis(self.list_ms.load(Ordering::SeqCst))).await;
        Ok(Listing::Containers(self.list.clone()))
    }

    async fn stats(&self, id: &str) -> Result<Value, String> {
        if id.starts_with('x') && self.hung.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        sleep(Duration::from_millis(150)).await;
        Ok(one_shot(0, 0, 64))
    }
}

fn ids(prefix: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| listed(&format!("{prefix}{n:04}"), "running"))
        .collect()
}

/// The bounds the collectors run with: a 4 s budget, 6 calls at a time, 2 s for a call, 4 s for the list.
fn standard() -> Sweep {
    Sweep::new(SweepConfig::bounded(
        Duration::from_millis(4000),
        6,
        Duration::from_millis(2000),
        Duration::from_millis(4000),
    ))
}

async fn run(sweep: &mut Sweep, engine: &Slow) -> Published {
    sweep.cycle(engine).await.expect("the engine is there")
}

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

    /// The warnings about a slow list, one string each.
    fn list_warnings(&self) -> Vec<String> {
        let text = self.text();
        text.lines()
            .filter(|l| l.contains("container list took more than"))
            .map(str::to_string)
            .collect()
    }
}

/// Captures this thread's log lines until the guard drops.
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

// ---- the edge --------------------------------------------------------------------------------------------------

/// The edge is the budget less half the BASE limit, the same figure that the strike for a cut call uses.
#[test]
fn the_cliff_is_the_budget_less_half_the_base_limit() {
    let cliff = |budget: u64, stats: u64| {
        Sweep::new(SweepConfig::bounded(
            Duration::from_millis(budget),
            6,
            Duration::from_millis(stats),
            Duration::from_millis(4000),
        ))
        .list_cliff()
    };
    assert_eq!(cliff(4000, 2000), Duration::from_millis(3000));
    assert_eq!(cliff(4000, 1000), Duration::from_millis(3500));
    assert_eq!(cliff(6000, 2000), Duration::from_millis(5000));
    // a limit longer than twice the budget leaves no edge at all, and nothing underflows
    assert_eq!(cliff(1000, 4000), Duration::ZERO);
    let sweep = standard();
    assert_eq!(sweep.cut_strike_after(), Duration::from_millis(1000));
    assert_eq!(
        sweep.list_cliff(),
        Duration::from_millis(4000) - sweep.cut_strike_after()
    );
}

/// A list of exactly 3.000 s is quiet, one millisecond more is counted and warned about, with the figures of the cycle.
#[tokio::test(start_paused = true)]
async fn a_list_at_the_cliff_is_quiet_and_a_millisecond_over_it_is_counted_and_warned_about() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(ids("c", 3), 3000);
    run(&mut sweep, &engine).await;
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (0, 0)
    );
    assert!(log.list_warnings().is_empty(), "{}", log.text());

    engine.list_ms.store(3001, Ordering::SeqCst);
    run(&mut sweep, &engine).await;
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (1, 1)
    );
    let warnings = log.list_warnings();
    assert_eq!(warnings.len(), 1, "{}", log.text());
    for part in [
        "WARN",
        "list_ms=3001",
        "budget_ms=4000",
        "cliff_ms=3000",
        "slow_list_cycles_total=",
        "more than 3000 ms of the 4000 ms budget",
    ] {
        assert!(warnings[0].contains(part), "{part}: {}", warnings[0]);
    }
}

/// A list that is fast never counts and never warns, however many cycles.
#[tokio::test(start_paused = true)]
async fn a_fast_list_neither_counts_nor_warns() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(ids("c", 3), 100);
    for _ in 0..60 {
        run(&mut sweep, &engine).await;
    }
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (0, 0)
    );
    assert!(log.list_warnings().is_empty());
}

/// A list that fails or times out is no slow list: the cycle publishes nothing new and makes no call, so there is no
/// starvation to warn of (the debug line of the failed list is its trace).
#[tokio::test(start_paused = true)]
async fn a_list_that_times_out_is_not_counted_as_slow() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(ids("c", 3), 100);
    engine.list_hangs.store(true, Ordering::SeqCst);
    for _ in 0..5 {
        let published = run(&mut sweep, &engine).await;
        assert!(published.report.list_failed);
    }
    assert_eq!(
        (sweep.list_cliff_cycles(), sweep.list_cliff_warnings()),
        (0, 0)
    );
    assert!(log.list_warnings().is_empty());
}

// ---- the rate limit --------------------------------------------------------------------------------------------

/// 100 cycles with a list of 3.5 s: every one is counted, and the warnings are the 1st, 31st, 61st and 91st cycle
/// (one in 30), in the counter of the sweep and in the log alike.
#[tokio::test(start_paused = true)]
async fn a_slow_list_warns_once_in_thirty_cycles_however_many_cycles_are_slow() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(ids("c", 3), 3500);
    let mut warned_in = Vec::new();
    let mut warnings = 0;
    for cycle in 1..=100u64 {
        run(&mut sweep, &engine).await;
        if sweep.list_cliff_warnings() > warnings {
            warnings = sweep.list_cliff_warnings();
            warned_in.push(cycle);
        }
    }
    assert_eq!(sweep.list_cliff_cycles(), 100, "every slow cycle counts");
    assert_eq!(warned_in, [1, 31, 61, 91]);
    assert_eq!(log.list_warnings().len(), 4, "{}", log.text());
}

/// A list that recovers and is slow again inside the window does not warn again: the limit is per cycles, not per
/// change of state (an engine that flaps around 3 s must not fill the log), but the cycles are all counted, and the
/// warning comes back when the window is over.
#[tokio::test(start_paused = true)]
async fn a_list_that_flaps_around_the_cliff_warns_once_per_window() {
    let (_guard, log) = capture_logs();
    let mut sweep = standard();
    let engine = Slow::new(ids("c", 3), 3500);
    let mut slow_cycles = 0;
    for cycle in 1..=65u64 {
        let slow = cycle % 2 == 1; // slow in the odd cycles
        engine
            .list_ms
            .store(if slow { 3500 } else { 200 }, Ordering::SeqCst);
        slow_cycles += u64::from(slow);
        run(&mut sweep, &engine).await;
    }
    assert_eq!(sweep.list_cliff_cycles(), slow_cycles);
    // the odd cycles 1, 31 and 61 warn (the first slow cycle, then the first after each 30)
    assert_eq!(sweep.list_cliff_warnings(), 3);
    assert_eq!(log.list_warnings().len(), 3, "{}", log.text());
}

/// The rule of the limit, over its whole small domain: due when never warned, or when the last warning was 30 cycles ago
/// or more; never due before; an earlier "last" than "now" cannot underflow.
#[test]
fn the_warning_is_due_the_first_time_and_then_every_thirty_cycles() {
    for cycle in 1..=100u64 {
        assert!(list_cliff_warning_due(cycle, None), "cycle {cycle}");
    }
    for last in 1..=40u64 {
        for cycle in 1..=140u64 {
            let model = cycle >= last + 30;
            assert_eq!(
                list_cliff_warning_due(cycle, Some(last)),
                model,
                "cycle {cycle}, warned in {last}"
            );
        }
    }
    assert!(!list_cliff_warning_due(0, Some(u64::MAX)), "no underflow");
}

// ---- the warning goes with the starvation it warns of -------------------------------------------------------------

/// 12 hung containers and 30 healthy ones, the list takes `list_ms`: how many healthy containers have values in the 12th
/// cycle after the fault, and how many warnings the sweep gave.
async fn healthy_after_the_fault(list_ms: u64) -> (usize, u64) {
    let mut list = ids("x", 12);
    list.extend(ids("c", 30));
    let engine = Slow::new(list, list_ms);
    let mut sweep = standard();
    for _ in 0..4 {
        run(&mut sweep, &engine).await;
    }
    engine.hung.store(true, Ordering::SeqCst);
    let mut with_values = 0;
    for _ in 0..12 {
        let published = run(&mut sweep, &engine).await;
        with_values = published
            .measured
            .iter()
            .filter(|id| id.starts_with('c'))
            .count();
    }
    (with_values, sweep.list_cliff_warnings())
}

/// The cliff of the QA table, with the warning: at 3.000 s the healthy containers keep their values and the sweep is
/// quiet; at 3.001 s the 12 hung ones starve the 30 healthy ones and the sweep says so.
#[tokio::test(start_paused = true)]
async fn the_sweep_warns_exactly_where_hung_containers_starve_healthy_ones() {
    let (_guard, _log) = capture_logs();
    assert_eq!(healthy_after_the_fault(3000).await, (30, 0));
    assert_eq!(healthy_after_the_fault(3001).await, (0, 1));
}

/// The process-wide counter (for a future self-metric) moves with every slow cycle (other tests of the binary move it
/// too, so it is read as "at least").
#[tokio::test(start_paused = true)]
async fn the_process_wide_counter_counts_every_slow_cycle() {
    let (_guard, _log) = capture_logs();
    let before = list_cliff_cycles();
    let mut sweep = standard();
    let engine = Slow::new(ids("c", 2), 3100);
    for _ in 0..5 {
        run(&mut sweep, &engine).await;
    }
    assert_eq!(sweep.list_cliff_cycles(), 5);
    assert!(list_cliff_cycles() >= before + 5);
}
