//! QA of the strikes, the probe and the live set of the container sweep (VEZHA-208 E-CONT-2,
//! run8-agent-econt2-qa): attacks the dev's tests do not make.
//!
//! Everything here runs on tokio's paused clock against an in-process engine of this file (a script: what an
//! id answers, as a function of how many calls it has had and of a phase the test sets), and its list takes
//! 20 ms like a real one (a list that takes no time puts a call's own limit and the end of the budget on the
//! same instant, which a real cycle never does).
//!
//! * the probe: a container that answers on its probe and then hangs again; flapping containers;
//! * a transient burst of timeouts on a host with more containers than one cycle can serve;
//! * the calls that the end of the budget cuts BEFORE their own limit (a slow list, an engine with two
//!   samples): they are no strike by rule, so the hung ones they are made of are never sent to the back
//!   (findings F10 and F11: ignored repros, the controls run);
//! * a big host with a fifth of its containers hung (1 000 of 5 000 measured, 200 of 1 000 asserted);
//! * which State strings are live.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::sleep;

use super::container_sweep::{Engine, Listing, Published, Sweep, SweepConfig};
use super::container_sweep_tests::{listed, one_shot};

#[derive(Clone)]
enum Reply {
    After(u64, Value),
    Hang,
}

/// What an id answers: its id, how many calls it has had (this one included), the phase of the test.
type Script = Box<dyn Fn(&str, usize, usize) -> Reply + Send + Sync>;

struct Scripted {
    list: Mutex<Vec<Value>>,
    list_ms: u64,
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
            list: Mutex::new(list),
            list_ms,
            script: Box::new(script),
            phase: AtomicUsize::new(0),
            calls: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
        }
    }

    fn set_phase(&self, phase: usize) {
        self.phase.store(phase, Ordering::SeqCst);
    }

    fn set_list(&self, list: Vec<Value>) {
        *self.list.lock().unwrap() = list;
    }

    /// The ids called since the last time, in the order of their calls.
    fn taken(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl Engine for Scripted {
    async fn list(&self) -> Result<Listing, String> {
        sleep(Duration::from_millis(self.list_ms)).await;
        Ok(Listing::Containers(self.list.lock().unwrap().clone()))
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

fn answer() -> Reply {
    Reply::After(150, one_shot(0, 0, 64))
}

/// An answer of an engine that took two samples (it has its own `precpu_stats`).
fn two_sample_answer() -> Reply {
    let mut value = one_shot(0, 0, 64);
    value["precpu_stats"] = json!({"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 1});
    Reply::After(150, value)
}

fn running_ids(prefix: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| listed(&format!("{prefix}{n:04}"), "running"))
        .collect()
}

/// The bounds the collectors run with (`STATS_BUDGET`, `STATS_CONCURRENCY`, `STATS_TIMEOUT`, `LIST_TIMEOUT`): a 4 s
/// budget, 6 calls at a time, 2 s for a call, 4 s for the list (the dev's `config` helper gives the list 2 s).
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

fn count_of(calls: &[String], id: &str) -> usize {
    calls.iter().filter(|c| *c == id).count()
}

// ---- the probe and flapping -------------------------------------------------------------------------

/// 200 healthy containers (more than the 160 calls a 4 s cycle holds, so the struck one is reached by its
/// probe only) and one, `h0000`, that hangs on its first call, answers on its second (the probe, in cycle 5) and hangs on
/// every call after that. It must go back behind the others each time it hangs and cost a call about
/// once in four cycles; the healthy ones must keep getting their stats all the time.
#[tokio::test(start_paused = true)]
async fn a_container_that_answers_on_its_probe_and_hangs_again_goes_back_and_costs_one_call_in_four_cycles(
) {
    let mut list = running_ids("h", 1);
    list.extend(running_ids("c", 200));
    let engine = Scripted::new(list, 20, |id, nth, _| match (id, nth) {
        ("h0000", 2) => answer(),
        ("h0000", _) => Reply::Hang,
        _ => answer(),
    });
    let mut sweep = standard();
    let mut h_calls = Vec::new();
    let mut fresh_min = usize::MAX;
    for cycle in 1..=40 {
        let published = run(&mut sweep, &engine).await;
        let calls = engine.taken();
        h_calls.push(count_of(&calls, "h0000"));
        if cycle >= 3 {
            fresh_min = fresh_min.min(published.report.fresh);
        }
        assert!(
            published.report.duration <= Duration::from_millis(4100),
            "cycle {cycle} took {:?}",
            published.report.duration
        );
    }
    println!(
        "h0000 calls per cycle: {h_calls:?}; fewest fresh in a cycle from the 3rd: {fresh_min}"
    );
    assert_eq!(h_calls[0], 1, "called in the first cycle, in list order");
    assert!(
        h_calls[1..4].iter().all(|n| *n == 0),
        "{h_calls:?}: struck, behind 200 healthy ones"
    );
    assert_eq!(
        h_calls[4], 1,
        "the probe in cycle 5, after four cycles of waiting"
    );
    assert!(
        h_calls.iter().all(|n| *n <= 1),
        "never twice in a cycle: {h_calls:?}"
    );
    let total: usize = h_calls.iter().sum();
    assert!(total <= 14, "{total} calls in 40 cycles: {h_calls:?}");
    assert!(
        fresh_min >= 120,
        "the healthy ones lost their stats: {fresh_min} fresh in a cycle"
    );
}

/// Ten containers that answer one call and hang the next, among 100 healthy ones (all of them fit in a cycle):
/// every healthy container is fresh in every cycle, no cycle is longer than the budget, and nothing is empty.
#[tokio::test(start_paused = true)]
async fn flapping_containers_do_not_take_the_stats_of_the_stable_ones() {
    let mut list = running_ids("f", 10);
    list.extend(running_ids("c", 100));
    let engine = Scripted::new(list, 20, |id, nth, _| {
        match id.starts_with('f') && nth % 2 == 1 {
            true => Reply::Hang,
            false => answer(),
        }
    });
    let mut sweep = standard();
    for cycle in 1..=30 {
        let published = run(&mut sweep, &engine).await;
        let calls = engine.taken();
        let flappers_called = calls.iter().filter(|c| c.starts_with('f')).count();
        assert_eq!(published.infos.len(), 110);
        assert!(
            published.report.duration <= Duration::from_millis(4100),
            "cycle {cycle}"
        );
        if cycle >= 3 {
            let healthy_fresh = published
                .infos
                .iter()
                .filter(|c| c.container_id.starts_with('c') && c.memory_mib > 0.0)
                .count();
            assert_eq!(healthy_fresh, 100, "cycle {cycle}: {:?}", published.report);
            assert_eq!(
                flappers_called, 10,
                "a struck container is still called every cycle"
            );
            assert_eq!(published.report.missing, 0, "cycle {cycle}");
        }
    }
}

/// The probe takes a container out of its place and puts it first: it must not stay in its place too. Cycle 1
/// strikes `h0000`; cycles 2 to 4 are slow (600 ms a call: 40 calls a cycle, the 100 healthy ones fill the budget,
/// the struck one is not reached); cycle 5 is fast (everything fits) and `h0000` is due its probe, which must be
/// its ONE call of the cycle.
#[tokio::test(start_paused = true)]
async fn the_probe_is_the_one_call_of_its_cycle_even_when_the_budget_has_room_for_more() {
    let mut list = running_ids("h", 1);
    list.extend(running_ids("c", 100));
    let engine = Scripted::new(list, 20, |id, _, phase| match (id, phase) {
        ("h0000", _) => Reply::Hang,
        (_, 0) => Reply::After(600, one_shot(0, 0, 64)),
        _ => Reply::After(50, one_shot(0, 0, 64)),
    });
    let mut sweep = standard();
    run(&mut sweep, &engine).await;
    engine.taken();
    for _ in 2..=4 {
        run(&mut sweep, &engine).await;
        assert_eq!(
            count_of(&engine.taken(), "h0000"),
            0,
            "behind the healthy ones"
        );
    }
    engine.set_phase(1);
    run(&mut sweep, &engine).await;
    let calls = engine.taken();
    assert_eq!(calls[0], "h0000", "the probe goes first");
    assert_eq!(
        count_of(&calls, "h0000"),
        1,
        "and is the only call of its cycle"
    );
    let mut sorted = calls.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        calls.len(),
        "no container is called twice in a cycle"
    );
}

/// On a host with more containers than the strict round robin can reach in four cycles (800 healthy ones, about
/// 150 calls a cycle: five and a half cycles) a struck container is still probed every four or five cycles:
/// the probe is for STRUCK containers, and the healthy ones that were tried four cycles ago do not take its turn.
#[tokio::test(start_paused = true)]
async fn on_a_host_with_a_long_round_robin_a_struck_container_is_still_probed_every_few_cycles() {
    let mut list = running_ids("h", 1);
    list.extend(running_ids("c", 800));
    let engine = Scripted::new(list, 20, |id, _, _| match id {
        "h0000" => Reply::Hang,
        _ => answer(),
    });
    let mut sweep = standard();
    let mut called_at = Vec::new();
    for cycle in 1..=40usize {
        run(&mut sweep, &engine).await;
        if count_of(&engine.taken(), "h0000") > 0 {
            called_at.push(cycle);
        }
    }
    println!("h0000 called in cycles {called_at:?}");
    let gaps: Vec<usize> = called_at.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(called_at.len() >= 8, "called in cycles {called_at:?}");
    assert!(gaps.iter().all(|g| (4..=5).contains(g)), "gaps {gaps:?}");
}

/// An engine that answered with two samples and then answers one-shot (it was replaced, or it is another engine
/// behind the same socket) gets the single limit of a call back: a call of 3 s is answered while the last answer
/// had two samples (the limit is 4 s) and is given up at 2 s once the last answer was a one-shot one.
#[tokio::test(start_paused = true)]
async fn the_doubled_limit_of_a_two_sample_engine_ends_when_its_answers_are_one_shot_again() {
    let list = vec![listed("a0000", "running"), listed("slow0", "running")];
    let engine = Scripted::new(list, 20, |id, _, phase| match (id, phase) {
        ("slow0", 1) => Reply::After(3000, one_shot(0, 0, 64)),
        (_, 0) => two_sample_answer(),
        _ => answer(),
    });
    let mut sweep = standard();
    run(&mut sweep, &engine).await; // phase 0: two samples seen
    engine.set_phase(1);
    let second = run(&mut sweep, &engine).await; // limit 4 s: the 3 s call is answered
    assert_eq!(second.report.timed_out, 0);
    assert_eq!(second.report.fresh, 2);
    let third = run(&mut sweep, &engine).await; // the last answers were one-shot: limit 2 s
    assert_eq!(
        third.report.timed_out, 1,
        "the 3 s call is given up again: {:?}",
        third.report
    );
    assert_eq!(third.report.fresh, 1);
}

// ---- a transient burst of timeouts on a host that a cycle cannot serve whole ---------------------------

/// 200 containers (a cycle holds about 150 calls: the sweep is a round robin of about two cycles); for
/// `spike` cycles the calls of `hit` of them (the first ones in the list) hit their limit (a load spike), then
/// every call is answered. Before strikes the containers that missed rejoined the round robin and were fresh
/// again within two cycles; now each struck one is behind all the others and comes back by its probe, one
/// a cycle. Returns, per cycle after the spike, the live containers with no values at all and the fresh ones.
async fn spike_on_a_big_host(hit: usize, spike: usize) -> (Vec<usize>, Vec<usize>) {
    let mut list = running_ids("b", hit);
    list.extend(running_ids("c", 200 - hit));
    let engine = Scripted::new(list, 20, |id, _, phase| {
        match (phase, id.starts_with('b')) {
            (1, true) => Reply::Hang,
            _ => answer(),
        }
    });
    let mut sweep = standard();
    for _ in 1..=9 {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(1);
    for _ in 0..spike {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(2);
    let (mut missing, mut fresh) = (Vec::new(), Vec::new());
    for _ in 0..60 {
        let published = run(&mut sweep, &engine).await;
        missing.push(published.report.missing);
        fresh.push(published.report.fresh);
    }
    (missing, fresh)
}

#[tokio::test(start_paused = true)]
async fn qa_spike_table() {
    for (hit, spike) in [(30, 1), (30, 3), (30, 6), (60, 6)] {
        let (missing, fresh) = spike_on_a_big_host(hit, spike).await;
        let last_missing = missing.iter().rposition(|n| *n > 0).map_or(0, |at| at + 1);
        println!(
            "{hit} containers miss their call for {spike} cycle(s): containers with no values per cycle after it, worst {}, last cycle with any: {last_missing}",
            missing.iter().max().unwrap_or(&0)
        );
        println!("  no values: {missing:?}");
        println!("  fresh min {}", fresh.iter().min().unwrap_or(&0));
    }
}

/// F12 (repro): a spike of timeouts that is over must be over within a few cycles. Struck containers wait
/// for the one probe a cycle behind the whole round robin, and go out with zeros once their 5 carried cycles end.
#[tokio::test(start_paused = true)]
#[ignore = "QA finding F12: a repro that no schedule can pass (a 6-cycle spike outlasts the 5 carried cycles); E-CONT-3 brings the last container back after 8 cycles, pinned in container_sweep_econt3_tests"]
async fn a_spike_of_timeouts_that_is_over_does_not_leave_containers_without_values() {
    let (missing, _) = spike_on_a_big_host(30, 6).await;
    let worst = missing.iter().max().copied().unwrap_or(0);
    assert_eq!(
        worst, 0,
        "containers without values after the spike: {missing:?}"
    );
}

// ---- calls cut by the end of the budget before their own limit: no strike, so no way to the back --------

/// `hung` containers that answer until phase 1 and hang after it, `healthy` that always answer; the cycle
/// has `list_ms` of list and the answers of an engine with one or with two samples. Returns the number of
/// healthy containers with fresh stats in the last of 12 cycles after the fault.
async fn after_the_fault(hung: usize, healthy: usize, list_ms: u64, two_samples: bool) -> usize {
    let by_cycle = values_after_the_fault(hung, healthy, list_ms, two_samples, 12).await;
    by_cycle[11]
}

/// The same, per cycle: how many healthy containers go out WITH values (fresh or carried) in each of the
/// `cycles` cycles after the fault.
async fn values_after_the_fault(
    hung: usize,
    healthy: usize,
    list_ms: u64,
    two_samples: bool,
    cycles: usize,
) -> Vec<usize> {
    let mut list = running_ids("x", hung);
    list.extend(running_ids("c", healthy));
    let engine = Scripted::new(list, list_ms, move |id, _, phase| {
        match (phase, id.starts_with('x')) {
            (1, true) => Reply::Hang,
            _ if two_samples => two_sample_answer(),
            _ => answer(),
        }
    });
    let mut sweep = standard();
    for _ in 0..4 {
        run(&mut sweep, &engine).await;
    }
    engine.set_phase(1);
    let mut by_cycle = Vec::new();
    for _ in 0..cycles {
        let published = run(&mut sweep, &engine).await;
        by_cycle.push(
            published
                .infos
                .iter()
                .filter(|c| c.container_id.starts_with('c') && c.memory_mib > 0.0)
                .count(),
        );
    }
    by_cycle
}

/// How long the healthy containers go without values when N containers that were answering start to hang all
/// at once (a fast list, one sample): a table of the cycles after the fault.
#[tokio::test(start_paused = true)]
async fn qa_sudden_fault_table() {
    for hung in [6, 12, 30, 60, 120] {
        let by_cycle = values_after_the_fault(hung, 30, 20, false, 40).await;
        let worst = by_cycle.iter().min().copied().unwrap_or(0);
        let back = by_cycle
            .iter()
            .rposition(|n| *n < 30)
            .map_or(0, |at| at + 1);
        println!("{hung:3} hang at once, 30 healthy: fewest with values {worst}, with all 30 again from cycle {}", back + 1);
        println!("     with values per cycle: {by_cycle:?}");
    }
}

/// F13 (repro, an extreme): containers that were answering and all start to hang are found a dozen a cycle (only
/// the calls that start in the first 2 s of a 4 s budget end at their own limit; the second wave is cut by the
/// budget and is no strike), and until the last of them is struck the healthy ones are not called at all (the
/// hung ones, last answered earlier, are in front of them). 60 of 90 are absorbed by the 5 carried cycles; with
/// 120 of 150 the healthy ones lose their values twice, for five or six cycles each.
#[tokio::test(start_paused = true)]
#[ignore = "QA finding F13: documented, not fixed (E-CONT-3): the healthy ones lose their values once, for 5 cycles, from cycle 6"]
async fn a_hundred_and_twenty_containers_that_start_to_hang_do_not_take_the_values_of_the_healthy_ones(
) {
    let by_cycle = values_after_the_fault(120, 30, 20, false, 40).await;
    assert!(
        by_cycle.iter().all(|n| *n == 30),
        "healthy containers with values per cycle: {by_cycle:?}"
    );
}

/// The control: a fast list and one sample (the case the dev's F1 tests cover) heals.
#[tokio::test(start_paused = true)]
async fn twelve_containers_that_start_to_hang_do_not_starve_the_healthy_ones_with_a_fast_list() {
    assert_eq!(after_the_fault(12, 30, 20, false).await, 30);
    assert_eq!(after_the_fault(40, 30, 20, false).await, 30);
}

#[tokio::test(start_paused = true)]
async fn qa_cut_before_the_limit_table() {
    for (list_ms, two) in [
        (20, false),
        (1500, false),
        (1900, false),
        (2100, false),
        (3000, false),
        (20, true),
    ] {
        let fresh = after_the_fault(12, 30, list_ms, two).await;
        println!("12 hang, list {list_ms} ms, two samples {two}: {fresh} of 30 healthy fresh in the 12th cycle");
    }
}

/// F10 (was an ignored repro; fixed in E-CONT-3: a call cut by the budget after half the base limit is a strike):
/// a list that takes 2.1 s (the real engine took 0.7 to 2.1 s for 63 containers on this loaded
/// host) leaves each call 1.9 s of budget, less than its own 2 s limit: every call of a hung container is
/// cut by the end of the budget, which is no strike, so the hung ones stay in front of the healthy ones for ever.
#[tokio::test(start_paused = true)]
async fn twelve_hung_containers_starve_nobody_when_the_list_takes_2_1_seconds() {
    assert_eq!(after_the_fault(12, 30, 2100, false).await, 30);
}

/// F11 (was an ignored repro; fixed in E-CONT-3 with F10): the same through an engine that answers with two samples: the call limit doubles to 4 s, as
/// long as the budget, so no call can end at its own limit before the budget ends it.
#[tokio::test(start_paused = true)]
async fn twelve_hung_containers_starve_nobody_with_a_two_sample_engine() {
    assert_eq!(after_the_fault(12, 30, 20, true).await, 30);
}

// ---- a big host with a fifth of its containers hung -----------------------------------------------------

/// What `a_fifth_of_a_big_host_hangs` saw.
struct BigHost {
    /// (cycle, calls, calls for hung containers, fresh, deferred) at cycle 1 and every 25th.
    table: Vec<(usize, usize, usize, usize, usize)>,
    /// In the last 20 cycles: the fewest and the most calls for hung containers, the fewest fresh.
    late: (usize, usize, usize),
    cpu_mean: Duration,
    cpu_worst: Duration,
}

/// `total` listed containers, every fifth never answers a stats call (from the first cycle on), `cycles` virtual
/// cycles. Every cycle must publish the whole list inside the budget (asserted here); the rest is returned.
async fn a_fifth_of_a_big_host_hangs(total: usize, cycles: usize) -> BigHost {
    let list: Vec<Value> = (0..total)
        .map(|n| {
            let id = match n % 5 == 0 {
                true => format!("h{n:05}"),
                false => format!("c{n:05}"),
            };
            listed(&id, "running")
        })
        .collect();
    let engine = Scripted::new(list, 20, |id, _, _| match id.starts_with('h') {
        true => Reply::Hang,
        false => answer(),
    });
    let mut sweep = standard();
    let mut host = BigHost {
        table: Vec::new(),
        late: (usize::MAX, 0, usize::MAX),
        cpu_mean: Duration::ZERO,
        cpu_worst: Duration::ZERO,
    };
    let mut cpu_total = Duration::ZERO;
    for cycle in 1..=cycles {
        let started = std::time::Instant::now();
        let published = run(&mut sweep, &engine).await;
        let cpu = started.elapsed();
        host.cpu_worst = host.cpu_worst.max(cpu);
        cpu_total += cpu;
        let calls = engine.taken();
        let hung_calls = calls.iter().filter(|c| c.starts_with('h')).count();
        assert_eq!(
            published.infos.len(),
            total,
            "the whole list goes out in cycle {cycle}"
        );
        assert!(
            published.report.duration <= Duration::from_millis(4100),
            "cycle {cycle}"
        );
        if cycle % 25 == 0 || cycle == 1 {
            let (fresh, deferred) = (published.report.fresh, published.report.deferred);
            host.table
                .push((cycle, calls.len(), hung_calls, fresh, deferred));
        }
        if cycle + 20 > cycles {
            let late = host.late;
            host.late = (
                late.0.min(hung_calls),
                late.1.max(hung_calls),
                late.2.min(published.report.fresh),
            );
        }
    }
    host.cpu_mean = cpu_total / cycles as u32;
    host
}

/// 1 000 listed, 200 hung: the hung ones are told apart in the first dozens of cycles, and then cost one call
/// a cycle (the probe) while the healthy ones go on getting their stats (a cycle holds about 150 calls).
#[tokio::test(start_paused = true)]
async fn a_thousand_containers_with_two_hundred_hung_cost_one_probe_a_cycle_once_known() {
    let host = a_fifth_of_a_big_host_hangs(1000, 90).await;
    println!("{:?}", host.table);
    assert!(
        host.late.1 <= 3,
        "hung containers still called {} times a cycle: {:?}",
        host.late.1,
        host.table
    );
    assert!(
        host.late.2 >= 100,
        "fewest fresh in the last cycles: {}",
        host.late.2
    );
}

/// 5 000 listed, 1 000 hung, `QA2_CYCLES` (default 250) cycles, the table and the real CPU of a cycle printed
/// (a debug build; the list of the fake is cloned each cycle, which is part of the figure). Run by hand: it
/// takes minutes of real time. The table is the dynamics: until the hung ones are known (a call that starts in
/// the first 2 s of a 4 s budget ends at its own limit and is a strike: a dozen a cycle) they use the whole budget.
#[tokio::test(start_paused = true)]
#[ignore = "a measurement: run by hand with --ignored --nocapture (minutes of real time)"]
async fn qa_five_thousand_containers_with_one_thousand_hung() {
    let cycles = std::env::var("QA2_CYCLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(250);
    let host = a_fifth_of_a_big_host_hangs(5000, cycles).await;
    for (cycle, calls, hung, fresh, deferred) in &host.table {
        println!("cycle {cycle:3}: {calls} calls, {hung} for hung containers, {fresh} fresh, {deferred} deferred");
    }
    println!(
        "real CPU of a cycle (debug build): mean {:?}, worst {:?}; last 20 of {cycles} cycles: hung calls {}..{}, fewest fresh {}",
        host.cpu_mean, host.cpu_worst, host.late.0, host.late.1, host.late.2
    );
}

// ---- which containers are live --------------------------------------------------------------------------
// ---- which containers are live --------------------------------------------------------------------------

/// The live set is decided by the engine's `State` word, compared in lower case: running, paused and restarting
/// get a call (and a group when they answer); every other word, and a missing or odd `State`, costs none and
/// the container is still listed.
#[tokio::test(start_paused = true)]
async fn the_live_set_is_the_state_word_in_lower_case_and_nothing_else_costs_a_call() {
    let live = ["running", "Running", "PAUSED", "restarting"];
    let not_live = [
        "exited",
        "created",
        "removing",
        "dead",
        "stopped",
        "configured",
        "",
        " running",
        "running ",
        "up",
    ];
    let mut list: Vec<Value> = Vec::new();
    for (n, state) in live.iter().chain(not_live.iter()).enumerate() {
        list.push(listed(&format!("s{n:04}"), state));
    }
    let mut odd = listed("odd-number", "running");
    odd["State"] = json!(1);
    let mut missing = listed("odd-missing", "running");
    missing.as_object_mut().unwrap().remove("State");
    let mut null = listed("odd-null", "running");
    null["State"] = Value::Null;
    list.extend([odd, missing, null]);
    let total = list.len();
    let engine = Scripted::new(list, 20, |_, _, _| answer());
    let mut sweep = standard();
    let published = run(&mut sweep, &engine).await;
    let calls = engine.taken();
    assert_eq!(published.infos.len(), total, "every container is listed");
    let mut called: Vec<&str> = calls.iter().map(String::as_str).collect();
    called.sort_unstable();
    assert_eq!(
        called,
        ["s0000", "s0001", "s0002", "s0003"],
        "only the four live words cost a call"
    );
    assert_eq!(published.report.fresh, 4);
    assert_eq!(published.docker_groups().len(), 4);
}

/// An answer with only ONE of the two objects of a stats answer is stats (the test is "or"): a stopped
/// container answers `memory_stats: {}` and a Windows container has no `system_cpu_usage`; an answer with
/// neither (a bare message, objects of the wrong type) is not, and is a failed call.
#[tokio::test(start_paused = true)]
async fn an_answer_with_only_one_of_the_two_stats_objects_is_stats_and_one_with_none_is_not() {
    let mib = 1024 * 1024;
    let cases = [
        (
            json!({"memory_stats": {"usage": 5 * mib, "limit": 64 * mib}}),
            1,
            5.0,
        ),
        (json!({"cpu_stats": {}}), 1, 0.0),
        (json!({"cpu_stats": "x", "memory_stats": []}), 0, 0.0),
        (json!({"read": "2026-12-05T00:00:00Z"}), 0, 0.0),
    ];
    for (body, fresh, memory) in cases {
        let reply = body.clone();
        let list = vec![listed("a0000", "running")];
        let engine = Scripted::new(list, 20, move |_, _, _| Reply::After(10, reply.clone()));
        let published = run(&mut standard(), &engine).await;
        assert_eq!(published.report.fresh, fresh, "{body}");
        assert_eq!(published.report.failed, 1 - fresh, "{body}");
        assert_eq!(published.infos[0].memory_mib, memory, "{body}");
    }
}

/// A container that leaves the live set (it exited) is forgotten, strikes included: when it is live again
/// it is "new". Pinned so that the semantics are on record: a container that hangs only while it is live and
/// is live only in some cycles never gets to the back of the queue.
#[tokio::test(start_paused = true)]
async fn a_container_that_leaves_the_live_set_forgets_its_strike() {
    let engine = Scripted::new(
        vec![listed("h0000", "running")],
        20,
        |_, nth, _| match nth {
            1 => Reply::Hang,
            _ => answer(),
        },
    );
    let mut sweep = standard();
    run(&mut sweep, &engine).await; // hangs: a strike
    engine.set_list(vec![listed("h0000", "exited")]);
    run(&mut sweep, &engine).await; // not live: forgotten
    engine.set_list(vec![listed("h0000", "running")]);
    let published = run(&mut sweep, &engine).await;
    assert_eq!(published.report.fresh, 1, "answered on its 2nd call");
    assert_eq!(
        engine.taken().len(),
        2,
        "one call in the first cycle, none in the second, one in the third"
    );
}
