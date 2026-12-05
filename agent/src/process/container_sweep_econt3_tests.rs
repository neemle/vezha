//! The strikes of calls the budget cuts, and the schedule of the probes (VEZHA-208 E-CONT-3, run8-agent-econt3):
//! QA findings F10 and F11 (a call cut by the end of the budget after half the base limit is a strike) and F12
//! (a burst of struck containers is probed 1, 2, 4, 4, ... a cycle while the probes are answered).
//!
//! Everything runs on tokio's paused clock against an in-process engine of this file: a script of what an id
//! answers (after how long, or never) as a function of the number of calls it has had and of a phase the test
//! sets, and a list that takes `list_ms` of virtual time. Nothing waits for real and nothing depends on the load of
//! the machine: every number asserted is the timeline of the scenario.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::sleep;

use super::container_sweep::{next_probe_quota, Engine, Listing, Published, Sweep, SweepConfig};
use super::container_sweep_tests::{listed, one_shot};

#[derive(Clone)]
enum Reply {
    After(u64, Value),
    Hang,
}

/// What an id answers: its id, how many calls it has had (this one included), the phase of the test.
type Script = Box<dyn Fn(&str, usize, usize) -> Reply + Send + Sync>;

struct Scripted {
    list: Vec<Value>,
    list_ms: u64,
    script: Script,
    phase: AtomicUsize,
    calls: Mutex<HashMap<String, usize>>,
    log: Mutex<Vec<String>>,
    answered: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(
        list: Vec<Value>,
        list_ms: u64,
        script: impl Fn(&str, usize, usize) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self {
            list,
            list_ms,
            script: Box::new(script),
            phase: AtomicUsize::new(0),
            calls: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
            answered: Mutex::new(Vec::new()),
        }
    }

    fn set_phase(&self, phase: usize) {
        self.phase.store(phase, Ordering::SeqCst);
    }

    /// The ids called since the last time, in the order of their calls.
    fn taken(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    /// The ids whose call was answered since the last time.
    fn answers(&self) -> Vec<String> {
        std::mem::take(&mut *self.answered.lock().unwrap())
    }
}

impl Engine for Scripted {
    async fn list(&self) -> Result<Listing, String> {
        sleep(Duration::from_millis(self.list_ms)).await;
        Ok(Listing::Containers(self.list.clone()))
    }

    async fn stats(&self, id: &str) -> Result<Value, String> {
        let nth = {
            let mut calls = self.calls.lock().unwrap();
            let n = calls.entry(id.to_string()).or_insert(0);
            *n += 1;
            *n
        };
        self.log.lock().unwrap().push(id.to_string());
        match (self.script)(id, nth, self.phase.load(Ordering::SeqCst)) {
            Reply::After(ms, value) => {
                sleep(Duration::from_millis(ms)).await;
                self.answered.lock().unwrap().push(id.to_string());
                Ok(value)
            }
            Reply::Hang => std::future::pending().await,
        }
    }
}

fn ids(prefix: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| listed(&format!("{prefix}{n:04}"), "running"))
        .collect()
}

fn good(ms: u64) -> Reply {
    Reply::After(ms, one_shot(0, 0, 64))
}

/// An answer of an engine that took two samples (it has its own `precpu_stats`).
fn two_sample_good(ms: u64) -> Reply {
    let mut value = one_shot(0, 0, 64);
    value["precpu_stats"] = json!({"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 1});
    Reply::After(ms, value)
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

async fn run(sweep: &mut Sweep, engine: &Scripted) -> Published {
    sweep.cycle(engine).await.expect("the engine is there")
}

// ---- F10, F11: the threshold -----------------------------------------------------------------------------------

/// One slot, a 4 s budget, a 2 s limit (so the threshold is 1 s of running time). c0 and c1 answer after
/// `before` ms in all (the calls start at 0 and `before / 2`), c2 hangs and starts at `before`, so it has run
/// `4000 - before` ms when the budget cuts it. In the next cycle c2 is last (it has a strike) or first (it was
/// never answered and has none).
async fn is_the_cut_call_struck(before: u64) -> bool {
    let first = before / 2;
    let engine = Scripted::new(ids("c", 3), 0, move |id, _, _| match id {
        "c0000" => good(first),
        "c0001" => good(before - first),
        _ => Reply::Hang,
    });
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_millis(4000),
        1,
        Duration::from_millis(2000),
        Duration::from_millis(4000),
    ));
    let one = run(&mut sweep, &engine).await;
    assert_eq!(engine.taken(), ["c0000", "c0001", "c0002"], "cycle 1");
    assert_eq!(
        (one.report.fresh, one.report.timed_out),
        (2, 1),
        "c2 is cut by the budget"
    );
    run(&mut sweep, &engine).await;
    let second = engine.taken();
    match second.as_slice() {
        [last @ .., c2] if c2 == "c0002" => {
            assert_eq!(last, ["c0000", "c0001"], "cycle 2: {second:?}");
            true
        }
        [c2, rest @ ..] if c2 == "c0002" => {
            assert_eq!(rest, ["c0000", "c0001"], "cycle 2: {second:?}");
            false
        }
        other => panic!("cycle 2 called {other:?}"),
    }
}

/// F10/F11, the edge: a call the budget cuts after it ran exactly half of the base limit (1 000 of 2 000 ms) is a
/// strike, one that ran a millisecond less is not, and so on either side of it.
#[tokio::test(start_paused = true)]
async fn a_call_the_budget_cuts_is_a_strike_from_half_the_base_limit_and_not_before() {
    // (the time the call started at, its running time when cut, is it a strike)
    for (started, ran, struck) in [
        (2000, 2000, true), // the call's own limit and the budget end on the same instant: the budget's path
        (2500, 1500, true),
        (2998, 1002, true),
        (2999, 1001, true),
        (3000, 1000, true),
        (3001, 999, false),
        (3002, 998, false),
        (3500, 500, false),
    ] {
        assert_eq!(started + ran, 4000);
        assert_eq!(
            is_the_cut_call_struck(started).await,
            struck,
            "a call that started at {started} ms and ran {ran} ms when the budget cut it"
        );
    }
}

/// The threshold is half of the BASE limit, also when the engine answers with two samples (its calls get
/// twice the limit): half of the doubled limit would be 2 s, and a call that ran 1.9 s of a 4 s budget would never be
/// a strike (F10); the doubled limit is as long as the budget, so no call could end at its own (F11).
#[tokio::test(start_paused = true)]
async fn the_threshold_is_half_the_base_limit_also_for_an_engine_with_two_samples() {
    let engine = Scripted::new(ids("c", 2), 0, |_, _, _| two_sample_good(100));
    let mut sweep = standard();
    assert_eq!(sweep.cut_strike_after(), Duration::from_millis(1000));
    run(&mut sweep, &engine).await;
    // the engine's answers have `precpu_stats`: the sweep now gives calls twice the limit (4 s)
    assert_eq!(sweep.cut_strike_after(), Duration::from_millis(1000));
    // and a hung container that starts at 3 s, with a limit of 4 s, is struck by the end of the budget
    let engine = Scripted::new(ids("c", 2), 0, |id, nth, _| match (id, nth) {
        ("c0000", 1) => two_sample_good(3000),
        ("c0001", _) => two_sample_good(100),
        _ => Reply::Hang,
    });
    let mut sweep = standard();
    // cycle 1: c0000 answers at 3 s with two samples (limit 4 s), c0001 answers at 0.1 s
    run(&mut sweep, &engine).await;
    // cycle 2: c0000 hangs; it started at 0 and the budget cuts it at 4 s, after 4 s of running
    let second = run(&mut sweep, &engine).await;
    assert_eq!(second.report.timed_out, 1);
    engine.taken();
    run(&mut sweep, &engine).await;
    assert_eq!(
        engine.taken(),
        ["c0001", "c0000"],
        "the container the budget cut after 4 s has a strike: it goes last"
    );
}

/// The healthy containers keep their values when 12 containers that answered start to hang, for a list of every
/// length up to the budget minus the threshold (3 s of 4 s), with one sample and with two: the table of QA's
/// F10 and F11 measurements, with the numbers after the fix. The healthy ones of the 12th cycle all have
/// values.
#[tokio::test(start_paused = true)]
async fn twelve_hung_containers_starve_nobody_for_every_list_time_up_to_the_threshold() {
    for two_samples in [false, true] {
        for list_ms in [20, 1500, 1900, 2100, 2500, 3000] {
            let mut list = ids("x", 12);
            list.extend(ids("c", 30));
            let engine = Scripted::new(list, list_ms, move |id, _, phase| {
                match (phase, id.starts_with('x'), two_samples) {
                    (1, true, _) => Reply::Hang,
                    (_, _, true) => two_sample_good(150),
                    _ => good(150),
                }
            });
            let mut sweep = standard();
            for _ in 0..4 {
                run(&mut sweep, &engine).await;
            }
            engine.set_phase(1);
            let mut last = 0;
            for _ in 0..12 {
                let published = run(&mut sweep, &engine).await;
                last = published
                    .infos
                    .iter()
                    .filter(|c| c.container_id.starts_with('c') && c.memory_mib > 0.0)
                    .count();
            }
            assert_eq!(
                last, 30,
                "list {list_ms} ms, two samples {two_samples}: healthy containers with values in the 12th cycle"
            );
        }
    }
}

// ---- F12: the schedule of the probes ------------------------------------------------------------------------

/// The schedule, as a table: (quota, cap, probes made, probes answered) -> the quota of the next cycle.
#[test]
fn the_quota_doubles_while_the_probes_are_answered_and_is_one_after_any_that_is_not() {
    for (quota, cap, probed, answered, next) in [
        (1, 4, 0, 0, 1), // no probe due: back to one
        (4, 4, 0, 0, 1),
        (1, 4, 1, 1, 2), // 1, 2, 4, 4
        (2, 4, 2, 2, 4),
        (4, 4, 4, 4, 4),
        (3, 4, 3, 3, 4), // the cap, not a power of two
        (1, 1, 1, 1, 1), // a sweep with one or two slots has a cap of one
        (2, 4, 2, 1, 1), // one hung or cut probe of two
        (4, 4, 4, 0, 1),
        (1, 4, 1, 0, 1),
        (4, 4, 1, 1, 4), // the quota was not used up: it still doubles (the cap holds)
    ] {
        assert_eq!(
            next_probe_quota(quota, cap, probed, answered),
            next,
            "quota {quota}, cap {cap}, probed {probed}, answered {answered}"
        );
    }
    // the whole schedule from the start: 1, 2, 4, 4, 4
    let mut quota = 1;
    let mut seen = Vec::new();
    for _ in 0..5 {
        seen.push(quota);
        quota = next_probe_quota(quota, 4, quota, quota);
    }
    assert_eq!(seen, [1, 2, 4, 4, 4]);
}

/// The cap of a sweep: `MAX_PROBES` (4), and at least one slot left for the others, and never less than one.
#[test]
fn the_probe_cap_leaves_a_slot_to_the_others() {
    for (width, cap) in [
        (0, 1),
        (1, 1),
        (2, 1),
        (3, 2),
        (4, 3),
        (5, 4),
        (6, 4),
        (64, 4),
    ] {
        let sweep = Sweep::new(SweepConfig::bounded(
            Duration::from_secs(4),
            width,
            Duration::from_secs(2),
            Duration::from_secs(4),
        ));
        assert_eq!(sweep.probe_cap(), cap, "width {width}");
    }
}

/// 200 containers (a cycle serves about 160 calls of 150 ms: the struck ones are reached by their probes only);
/// `hit` of them hang for `spike` cycles, then every call is answered. Returns, per cycle after the spike, the
/// number of calls the `b` containers had (the probes) and the live containers with no values at all.
async fn recovery_after_a_spike(hit: usize, spike: usize) -> (Vec<usize>, Vec<usize>, Vec<usize>) {
    let mut list = ids("b", hit);
    list.extend(ids("c", 200 - hit));
    let engine = Scripted::new(list, 20, |id, _, phase| {
        match (phase, id.starts_with('b')) {
            (1, true) => Reply::Hang,
            _ => good(150),
        }
    });
    let mut sweep = standard();
    for _ in 0..9 {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(1);
    for _ in 0..spike {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(2);
    engine.taken();
    let (mut probes, mut missing, mut quotas) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..40 {
        let published = run(&mut sweep, &engine).await;
        let calls = engine.taken();
        probes.push(calls.iter().filter(|id| id.starts_with('b')).count());
        missing.push(published.report.missing);
        quotas.push(sweep.probe_quota());
    }
    (probes, missing, quotas)
}

/// F12: after a spike of timeouts that hit 30 of 200 containers for three cycles, the struck ones come back
/// 1, 2, 4, 4, ... a cycle (before: one a cycle, the last of them after 18 cycles). The numbers are the timeline
/// of the scenario on the paused clock:
///
/// * the quota the next cycle may use: 1, 2, 4, 4, 4, 4, 4, 4, 4 while probes are answered, then 1 (nothing is due);
/// * the containers called per cycle that are `b`: 6 in the first cycle (the one probe and the 5 that the queue
///   reaches by itself), then each cycle adds the probes it made: 7, 9, 13, 17, 21, 25, 29, 30 (all of them);
/// * the live containers without values (their 5 carried cycles are over): none in the first two cycles, 21, 17,
///   13, 9, 5, 1 and none from the 9th: the last one is back after 8 cycles.
#[tokio::test(start_paused = true)]
async fn struck_containers_come_back_one_two_four_and_four_a_cycle_after_a_spike() {
    let (calls, missing, quotas) = recovery_after_a_spike(30, 3).await;
    assert_eq!(quotas[..10], [1, 2, 4, 4, 4, 4, 4, 4, 4, 1], "{quotas:?}");
    assert!(quotas[9..].iter().all(|q| *q == 1), "{quotas:?}");
    assert_eq!(calls[..9], [6, 7, 9, 13, 17, 21, 25, 29, 30], "{calls:?}");
    assert!(calls[8..].iter().all(|n| *n == 30), "{calls:?}");
    assert_eq!(missing[..9], [0, 0, 21, 17, 13, 9, 5, 1, 0], "{missing:?}");
    assert!(missing[8..].iter().all(|n| *n == 0), "{missing:?}");
}

/// The same spike of six cycles (a longer stall: before, 29 containers without values at worst and the last one
/// back after 29 cycles): nobody is without values for more than a dozen cycles.
#[tokio::test(start_paused = true)]
async fn a_spike_of_six_cycles_is_over_within_a_dozen_cycles_after_it() {
    let (_, missing, quotas) = recovery_after_a_spike(30, 6).await;
    let last = missing.iter().rposition(|n| *n > 0).map_or(0, |at| at + 1);
    assert!(
        last <= 12,
        "containers without values until cycle {last}: {missing:?} (quotas {quotas:?})"
    );
    assert!(quotas.iter().all(|q| (1..=4).contains(q)), "{quotas:?}");
}

/// Containers that hang for good never raise the quota: with 5 of them among 200 healthy ones in a sweep of
/// 160 calls a cycle, the hung ones are called at most once a cycle (a probe) in every cycle, as before the
/// schedule existed.
#[tokio::test(start_paused = true)]
async fn containers_that_hang_for_good_cost_one_probe_a_cycle_and_the_quota_never_grows() {
    let mut list = ids("h", 5);
    list.extend(ids("c", 200));
    let engine = Scripted::new(list, 20, |id, _, _| match id.starts_with('h') {
        true => Reply::Hang,
        false => good(150),
    });
    let mut sweep = standard();
    let mut per_cycle = Vec::new();
    let mut fresh_min = usize::MAX;
    for cycle in 1..=60 {
        let published = run(&mut sweep, &engine).await;
        let calls = engine.taken();
        per_cycle.push(calls.iter().filter(|id| id.starts_with('h')).count());
        assert_eq!(
            sweep.probe_quota(),
            1,
            "cycle {cycle}: the quota never leaves 1"
        );
        if cycle >= 3 {
            fresh_min = fresh_min.min(published.report.fresh);
        }
    }
    assert_eq!(per_cycle[0], 5, "the first cycle calls them all in order");
    assert!(
        per_cycle[1..].iter().all(|n| *n <= 1),
        "a hung container is a probe, one a cycle: {per_cycle:?}"
    );
    assert!(
        fresh_min >= 140,
        "the healthy ones keep being served: {fresh_min} fresh in the worst cycle"
    );
}

/// A probe that is answered raises the quota, and one that hangs sends it back to one, within a mixed group:
/// 8 struck containers of which 4 recover and 4 hang for good. The quota after each cycle: 1, 1, 1 (no probe
/// is due, or the one made hangs), 2 and 4 (the probes made are answered), then 1 for good from the cycle in which
/// the four probes included hung ones.
#[tokio::test(start_paused = true)]
async fn one_probe_that_hangs_sends_the_quota_back_to_one() {
    let mut list = ids("b", 8);
    list.extend(ids("c", 200));
    let engine = Scripted::new(list, 20, |id, _, phase| {
        match (id.starts_with('b'), phase, id) {
            (false, _, _) => good(150),
            (true, 0, _) => Reply::Hang,
            (true, _, "b0004" | "b0005" | "b0006" | "b0007") => Reply::Hang,
            (true, _, _) => good(150),
        }
    });
    // phase 0: all eight b hang in cycles 1-9; phase 1: b0000-b0003 answer, b0004-b0007 hang for good
    let mut sweep = standard();
    for _ in 0..9 {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(1);
    engine.taken();
    let mut quotas = Vec::new();
    for _ in 0..16 {
        run(&mut sweep, &engine).await;
        engine.taken();
        quotas.push(sweep.probe_quota());
    }
    // cycles 1 to 3: the probes of the hung ones are not due or hang (1); in cycle 4 a probe is answered (2),
    // in cycle 5 two are (4), in cycle 6 four probes are made and the hung ones among them hang (1); after that
    // the four that hang for good are probes that hang, one a cycle, and the quota stays at 1
    assert_eq!(quotas[..6], [1, 1, 1, 2, 4, 1], "{quotas:?}");
    assert!(quotas[5..].iter().all(|q| *q == 1), "{quotas:?}");
}
