//! QA of the strike for a cut call and of the probe schedule of the container sweep (VEZHA-208 E-CONT-3, run8-agent-econt3-qa):
//! attacks the dev's tests do not make (VEZHA-208 tracker item T01).
//!
//! Everything runs on tokio's paused clock against an in-process engine of this file (the timeline of each scenario is
//! the number asserted; nothing waits for real). The latency of a call is a function of the id and of the number of the
//! call (a hash), so a "slow but healthy" engine is the same in every run and every variant of the sweep.
//!
//! * F10/F11: a SLOW BUT HEALTHY engine (calls of 0.8 to 1.9 s, all under the 2 s limit): the strike for a call the
//!   budget cuts after half the base limit can hit a container that was only slow (the dev's tests cut hung ones only);
//!   an engine that is wedged for everything for some cycles and then comes back; the list-time cliff at
//!   `budget - threshold`; a cycle never takes longer than its budget, whatever the engine does;
//! * F12: `next_probe_quota` over its whole small domain against a model, the cap by the width of the sweep (1, 2, 3,
//!   4, 5, 8), a container that alternates hang and answer, a half-dead engine (a probe storm).
//!
//! The tables are printed by the ignored measurements (`--ignored --nocapture`); the asserted tests hold for this branch.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::{sleep, Instant};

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
    list_ms: AtomicUsize,
    script: Script,
    phase: AtomicUsize,
    calls: Mutex<HashMap<String, usize>>,
    log: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(
        list: Vec<Value>,
        list_ms: u64,
        script: impl Fn(&str, usize, usize) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self {
            list,
            list_ms: AtomicUsize::new(list_ms as usize),
            script: Box::new(script),
            phase: AtomicUsize::new(0),
            calls: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
        }
    }

    fn set_phase(&self, phase: usize) {
        self.phase.store(phase, Ordering::SeqCst);
    }

    fn set_list_ms(&self, ms: u64) {
        self.list_ms.store(ms as usize, Ordering::SeqCst);
    }

    /// The ids called since the last time, in the order of their calls.
    fn taken(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl Engine for Scripted {
    async fn list(&self) -> Result<Listing, String> {
        sleep(Duration::from_millis(
            self.list_ms.load(Ordering::SeqCst) as u64
        ))
        .await;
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
                Ok(value)
            }
            Reply::Hang => std::future::pending().await,
        }
    }
}

/// A hash of an id and a call number, the same on every run (FNV-1a with a final mix).
fn mix(id: &str, nth: usize) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.bytes().chain(nth.to_le_bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 32;
    h = h.wrapping_mul(0xd6e8_feb8_6659_fd93);
    h ^ (h >> 29)
}

fn good(ms: u64) -> Reply {
    Reply::After(ms, one_shot(0, 0, 64))
}

fn two_sample_good(ms: u64) -> Reply {
    let mut value = one_shot(0, 0, 64);
    value["precpu_stats"] = json!({"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 1});
    Reply::After(ms, value)
}

fn ids(prefix: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| listed(&format!("{prefix}{n:04}"), "running"))
        .collect()
}

/// The bounds the collectors run with: a 4 s budget, 6 calls at a time, 2 s for a call, 4 s for the list.
fn standard() -> Sweep {
    width(6)
}

fn width(calls: usize) -> Sweep {
    Sweep::new(SweepConfig::bounded(
        Duration::from_millis(4000),
        calls,
        Duration::from_millis(2000),
        Duration::from_millis(4000),
    ))
}

/// One cycle, and how long it took on the paused clock.
async fn run(sweep: &mut Sweep, engine: &Scripted) -> (Published, Duration) {
    let began = Instant::now();
    let published = sweep.cycle(engine).await.expect("the engine is there");
    (published, began.elapsed())
}

/// The containers whose id starts with `prefix` that go out WITH values (fresh or carried).
fn with_values(published: &Published, prefix: &str) -> usize {
    published
        .infos
        .iter()
        .filter(|c| c.container_id.starts_with(prefix) && c.memory_mib > 0.0)
        .count()
}

// ---- F10/F11: a slow but healthy engine -------------------------------------------------------------------------

/// `n` healthy containers whose every call takes `lo..hi` ms (a hash of id and call number), `cycles` cycles. Returns the
/// containers with values and the fresh ones per cycle, and the longest cycle.
async fn slow_healthy(
    n: usize,
    lo: u64,
    hi: u64,
    two: bool,
    cycles: usize,
) -> (Vec<usize>, Vec<usize>, Duration) {
    let engine = Scripted::new(ids("c", n), 20, move |id, nth, _| {
        let ms = lo + mix(id, nth) % (hi - lo);
        if two {
            two_sample_good(ms)
        } else {
            good(ms)
        }
    });
    let mut sweep = standard();
    let (mut have, mut fresh, mut longest) = (Vec::new(), Vec::new(), Duration::ZERO);
    for _ in 0..cycles {
        let (published, took) = run(&mut sweep, &engine).await;
        have.push(with_values(&published, "c"));
        fresh.push(published.report.fresh);
        longest = longest.max(took);
    }
    (have, fresh, longest)
}

#[tokio::test(start_paused = true)]
#[ignore = "a QA measurement of the three variants of the sweep: run by hand with --ignored --nocapture"]
async fn qa3_slow_healthy_table() {
    for (n, lo, hi, two) in [
        (40, 800, 1800, false),
        (60, 800, 1800, false),
        (80, 800, 1800, false),
        (100, 800, 1800, false),
        (40, 1000, 1600, true),
        (30, 1000, 1990, true),
        (100, 300, 1200, false),
        (120, 150, 450, false),
    ] {
        let (have, fresh, longest) = slow_healthy(n, lo, hi, two, 40).await;
        let late = &have[10..];
        let fresh_avg = fresh[10..].iter().sum::<usize>() as f64 / fresh[10..].len() as f64;
        println!(
            "QA3 slow healthy n={n} lat={lo}..{hi} two={two}: with values min {} avg {:.1} (of {n}), fresh avg {:.1} min {}, longest cycle {} ms",
            late.iter().min().unwrap(),
            late.iter().sum::<usize>() as f64 / late.len() as f64,
            fresh_avg,
            fresh[10..].iter().min().unwrap(),
            longest.as_millis()
        );
    }
}

/// A slow but healthy engine (calls of 0.8 to 1.8 s, nothing hangs) with 40 containers: a call that the end of the budget cuts
/// after half the base limit is a strike even when its container is healthy (F10), so a few healthy containers wait for their
/// probes and lose their carried values for a cycle. Measured: E-CONT-2 (no strike for a cut call) 0 of 40 without values in
/// every cycle; F10 alone 19 of 40 at the worst; this branch (F10 + the probe quota of F12) 3 of 40 at the worst. The test pins
/// the cost of the pair at 4 of 40 (10 %), so that a change of `MAX_PROBES`, `PROBE_GAP` or the threshold that breaks the
/// balance of the two is seen.
#[tokio::test(start_paused = true)]
async fn a_slow_but_healthy_engine_leaves_at_most_a_tenth_of_the_containers_without_values() {
    let (have, _, longest) = slow_healthy(40, 800, 1800, false, 60).await;
    let lost: Vec<(usize, usize)> = have
        .iter()
        .enumerate()
        .skip(5)
        .filter(|(_, n)| **n + 4 < 40)
        .map(|(at, n)| (at + 1, *n))
        .collect();
    assert!(
        lost.is_empty(),
        "cycle and containers with values (of 40): {lost:?}"
    );
    assert!(longest <= Duration::from_millis(4000), "{longest:?}");
}

// ---- F10: an engine that is wedged for everything, and comes back ------------------------------------------------

/// Every call hangs for `wedge` cycles (phase 1), then every call answers in 150 ms. Returns the containers with values
/// per cycle for the 30 cycles after the wedge began, and the longest cycle.
async fn wedged(n: usize, wedge: usize) -> (Vec<usize>, Duration) {
    let engine = Scripted::new(ids("c", n), 20, |_, _, phase| match phase {
        1 => Reply::Hang,
        _ => good(150),
    });
    let mut sweep = standard();
    for _ in 0..4 {
        run(&mut sweep, &engine).await;
    }
    let (mut have, mut longest) = (Vec::new(), Duration::ZERO);
    for cycle in 0..30 {
        engine.set_phase(usize::from(cycle < wedge));
        let (published, took) = run(&mut sweep, &engine).await;
        have.push(with_values(&published, "c"));
        longest = longest.max(took);
    }
    (have, longest)
}

#[tokio::test(start_paused = true)]
#[ignore = "a QA measurement of the three variants of the sweep: run by hand with --ignored --nocapture"]
async fn qa3_wedge_table() {
    for (n, wedge) in [
        (30, 1),
        (30, 3),
        (30, 6),
        (30, 12),
        (100, 3),
        (100, 12),
        (200, 6),
    ] {
        let (have, longest) = wedged(n, wedge).await;
        let back = have
            .iter()
            .enumerate()
            .skip(wedge)
            .find(|(_, v)| **v == n)
            .map_or(usize::MAX, |(at, _)| at + 1 - wedge);
        println!(
            "QA3 wedge n={n} cycles={wedge}: with values per cycle {have:?}; all {n} have values again {back} cycle(s) after the wedge; longest cycle {} ms",
            longest.as_millis()
        );
    }
}

/// Whatever the length of the wedge, once the engine answers again every container has values within 14
/// cycles (200 containers: the 5 carried cycles end during the wedge, so the first cycles after it have none, and the 44 that a cycle
/// of 160 calls cannot reach come back by the 4 probes of a cycle, 13 cycles: measured).
#[tokio::test(start_paused = true)]
async fn a_wedged_engine_that_comes_back_gives_every_container_its_values_within_fourteen_cycles() {
    for (n, wedge) in [(30, 1), (30, 3), (30, 12), (100, 12), (200, 6)] {
        let (have, longest) = wedged(n, wedge).await;
        let back = have
            .iter()
            .enumerate()
            .skip(wedge)
            .find(|(_, v)| **v == n)
            .map(|(at, _)| at + 1 - wedge);
        assert!(
            back.is_some_and(|b| b <= 14),
            "n={n} wedge={wedge}: {have:?}"
        );
        assert!(longest <= Duration::from_millis(4000), "{longest:?}");
    }
}

// ---- F10: the list-time cliff ---------------------------------------------------------------------------------

/// 12 hung (from phase 1) and 30 healthy containers; the list takes `list_ms`. Returns the healthy ones with values in the
/// last of `cycles` cycles after the fault.
async fn healthy_after_the_fault(list_ms: u64, cycles: usize) -> usize {
    let mut list = ids("x", 12);
    list.extend(ids("c", 30));
    let engine = Scripted::new(list, list_ms, |id, _, phase| {
        if phase == 1 && id.starts_with('x') {
            Reply::Hang
        } else {
            good(150)
        }
    });
    let mut sweep = standard();
    for _ in 0..4 {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(1);
    let mut last = 0;
    for _ in 0..cycles {
        let (published, took) = run(&mut sweep, &engine).await;
        assert!(took <= Duration::from_millis(4000), "a cycle took {took:?}");
        last = with_values(&published, "c");
    }
    last
}

#[tokio::test(start_paused = true)]
#[ignore = "a QA measurement of the three variants of the sweep: run by hand with --ignored --nocapture"]
async fn qa3_list_time_cliff_table() {
    for list_ms in [
        2500, 2900, 2990, 3000, 3001, 3010, 3100, 3300, 3500, 3700, 3900,
    ] {
        let at12 = healthy_after_the_fault(list_ms, 12).await;
        let at40 = healthy_after_the_fault(list_ms, 40).await;
        println!("QA3 cliff: list {list_ms} ms, 12 hung, 30 healthy: with values in the 12th cycle {at12}, in the 40th {at40}");
    }
}

/// The edge of the threshold is a real cliff: a list of 3.0 s (the call has 1.0 s of budget, half its limit) heals, a
/// list that takes 0.01 s longer does not. This pins WHERE the dev's documented limit lies; the test says nothing
/// about whether it should (see the QA finding on the list time).
#[tokio::test(start_paused = true)]
async fn the_list_time_cliff_lies_at_budget_minus_half_the_base_limit() {
    assert_eq!(healthy_after_the_fault(3000, 12).await, 30);
    assert_eq!(healthy_after_the_fault(3001, 12).await, 0);
}

// ---- F12: next_probe_quota against a model ------------------------------------------------------------------------

/// The whole small domain of the pure function against an independent statement of the rule of its doc comment.
#[test]
fn the_quota_over_its_whole_small_domain_is_the_rule_of_its_doc_comment() {
    for quota in 0..=9usize {
        for cap in 0..=9usize {
            for probed in 0..=9usize {
                for answered in 0..=probed {
                    let got = next_probe_quota(quota, cap, probed, answered);
                    let model = if probed == 0 || answered < probed {
                        1
                    } else {
                        (quota * 2).min(cap).max(1)
                    };
                    assert_eq!(
                        got, model,
                        "quota {quota} cap {cap} probed {probed} answered {answered}"
                    );
                    assert!(
                        got >= 1 && got <= cap.max(1),
                        "the bound: {got} for cap {cap}"
                    );
                }
            }
        }
    }
    // no overflow at the end of the range, and a quota the cap has since lowered comes down to the cap
    assert_eq!(next_probe_quota(usize::MAX, 4, 4, 4), 4);
    assert_eq!(next_probe_quota(8, 2, 8, 8), 2);
    assert_eq!(next_probe_quota(0, 4, 1, 1), 1);
}

/// The doubling is the schedule 1, 2, 4, 4 and only that, for every cap.
#[test]
fn the_quota_walk_is_one_two_four_and_then_the_cap_for_every_cap() {
    for (cap, walk) in [
        (1usize, vec![1usize, 1, 1, 1]),
        (2, vec![1, 2, 2, 2]),
        (3, vec![1, 2, 3, 3]),
        (4, vec![1, 2, 4, 4]),
        (5, vec![1, 2, 4, 5]),
    ] {
        let mut quota = 1;
        let mut seen = vec![quota];
        for _ in 0..3 {
            quota = next_probe_quota(quota, cap, quota, quota);
            seen.push(quota);
        }
        assert_eq!(seen, walk, "cap {cap}");
    }
}

/// The cap by the width of the sweep: always a slot for the others, at least one probe.
#[test]
fn the_probe_cap_by_width_one_two_three_four_five_and_eight() {
    for (calls, cap) in [
        (1usize, 1usize),
        (2, 1),
        (3, 2),
        (4, 3),
        (5, 4),
        (8, 4),
        (64, 4),
    ] {
        assert_eq!(width(calls).probe_cap(), cap, "width {calls}");
    }
}

/// The quota of a live sweep never leaves `1..=probe_cap`, and a cycle never takes longer than its budget, whatever the
/// width and whatever mix of hanging, slow and fast containers the engine has: a container with a hash for a life.
async fn walk_a_mixed_engine(calls: usize) -> (usize, Duration, usize) {
    let mut list = ids("m", 40);
    list.extend(ids("h", 10));
    let engine = Scripted::new(list, 20, |id, nth, phase| {
        let roll = mix(id, nth / 3);
        match (id.starts_with('h'), phase) {
            (true, 1) => Reply::Hang,
            (true, _) if roll % 4 == 0 => Reply::Hang,
            (false, _) if roll % 11 == 0 => Reply::Hang,
            _ => good(100 + roll % 1400),
        }
    });
    let mut sweep = width(calls);
    let (mut top, mut longest, mut hung_calls) = (0, Duration::ZERO, 0);
    for cycle in 0..80 {
        engine.set_phase(usize::from((10..20).contains(&cycle)));
        let (_, took) = run(&mut sweep, &engine).await;
        longest = longest.max(took);
        top = top.max(sweep.probe_quota());
        assert!(
            sweep.probe_quota() >= 1 && sweep.probe_quota() <= sweep.probe_cap(),
            "width {calls}, cycle {cycle}: quota {}",
            sweep.probe_quota()
        );
        hung_calls += engine
            .taken()
            .iter()
            .filter(|id| id.starts_with('h'))
            .count();
    }
    (top, longest, hung_calls)
}

#[tokio::test(start_paused = true)]
async fn the_quota_stays_in_its_bounds_and_the_cycle_in_its_budget_for_every_width() {
    for calls in [1usize, 2, 3, 4, 5, 6, 8] {
        let (top, longest, _) = walk_a_mixed_engine(calls).await;
        assert!(top <= width(calls).probe_cap(), "width {calls}: top {top}");
        assert!(
            longest <= Duration::from_millis(4000),
            "width {calls}: {longest:?}"
        );
    }
}

/// One container answers every other call and hangs on the rest, among healthy ones that fill the budget: the quota
/// never goes above the cap and the container is called a bounded number of times (about one call in PROBE_GAP
/// cycles once it is struck, one more for each answer of it that cleared the strike).
#[tokio::test(start_paused = true)]
async fn a_container_that_alternates_hang_and_answer_costs_a_bounded_number_of_calls() {
    let mut list = ids("a", 1);
    list.extend(ids("c", 200));
    let engine = Scripted::new(list, 20, |id, nth, _| {
        if id.starts_with('a') && nth % 2 == 1 {
            Reply::Hang
        } else {
            good(150)
        }
    });
    let mut sweep = standard();
    let mut calls_of_a = 0;
    for _ in 0..80 {
        run(&mut sweep, &engine).await;
        assert!(sweep.probe_quota() <= sweep.probe_cap());
        calls_of_a += engine
            .taken()
            .iter()
            .filter(|id| id.starts_with('a'))
            .count();
    }
    // every call of `a` is either a probe of its strike (at least PROBE_GAP = 4 cycles after its last call) or the one
    // call that follows an answer (the answer cleared the strike and the round robin comes back to it): two calls in
    // every five cycles at the most, which is what is measured (32 of 80)
    assert!(
        calls_of_a <= 80 * 2 / 5 + 2,
        "calls of the alternating container: {calls_of_a}"
    );
    assert!(calls_of_a >= 80 / 8, "it is probed: {calls_of_a}");
}

// ---- F12: a half-dead engine (a probe storm) ---------------------------------------------------------------------

/// 100 containers, 50 of them answer or hang by a coin of the hash for each call (a half-dead engine), 50 are healthy.
/// Returns the most calls one cycle made for the half-dead ones, the highest quota and the longest cycle.
async fn half_dead() -> (usize, usize, Duration) {
    let mut list = ids("d", 50);
    list.extend(ids("c", 50));
    let engine = Scripted::new(list, 20, |id, nth, _| {
        if id.starts_with('d') && mix(id, nth) % 2 == 0 {
            Reply::Hang
        } else {
            good(150 + mix(id, nth) % 500)
        }
    });
    let mut sweep = standard();
    let (mut most, mut top, mut longest) = (0, 0, Duration::ZERO);
    for _ in 0..80 {
        let (_, took) = run(&mut sweep, &engine).await;
        longest = longest.max(took);
        top = top.max(sweep.probe_quota());
        most = most.max(
            engine
                .taken()
                .iter()
                .filter(|id| id.starts_with('d'))
                .count(),
        );
    }
    (most, top, longest)
}

#[tokio::test(start_paused = true)]
#[ignore = "a QA measurement of the three variants of the sweep: run by hand with --ignored --nocapture"]
async fn qa3_half_dead_table() {
    let (most, top, longest) = half_dead().await;
    println!(
        "QA3 half-dead engine, 50 of 100 flip a coin per call: most calls for them in one cycle {most}, highest quota {top}, longest cycle {} ms",
        longest.as_millis()
    );
}

#[tokio::test(start_paused = true)]
async fn a_half_dead_engine_makes_no_probe_storm() {
    let (most, top, longest) = half_dead().await;
    assert!(top <= 4, "highest quota {top}");
    assert!(longest <= Duration::from_millis(4000), "{longest:?}");
    // a cycle has 6 slots for 4 s of budget and 2 s a hung call: even if every slot held a hung call for the whole
    // cycle the count of calls for the half-dead ones stays under what the width can start (about 6 * 4 s / 0.15 s)
    assert!(
        most <= 160,
        "calls for the half-dead ones in one cycle: {most}"
    );
}
