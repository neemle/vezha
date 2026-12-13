//! QA of the container sweep (VEZHA-208 E-CONT, run8-agent-econt-qa): attacks that the dev's tests do not make.
//!
//! Everything here runs on tokio's paused clock against an in-process engine of this file (the dev's `Fake`
//! keeps its helpers private, and changing a test of the dev is not allowed). Real time is read only where the
//! point is the CPU the agent itself spends (the 10 000 container list).
//!
//! * hostile and malformed answers: a 200 that is not stats, numbers that overflow or go negative, a list of
//!   garbage entries, a list nested a hundred thousand deep;
//! * the order of the calls when many containers hang: how many hung containers it takes to starve the
//!   healthy ones (finding F1: a table is printed with `--nocapture`);
//! * the docker groups of the process list: the mapping of labels, the name, the metrics, which containers
//!   are a group (the dev planted none of it);
//! * a 10 000 container list: one cycle's CPU, the size of the message, how many containers have stats.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::sleep;

use super::container_sweep::{Engine, Listing, Published, Sweep, SweepConfig};
use super::container_sweep_tests::{config, listed, one_shot, running, MIB};
use crate::wire::{ContainerInfo, ProcessGroupKind};

/// What the engine of this file does when the stats of a container are asked for.
#[derive(Clone)]
enum Reply {
    After(u64, Value),
    Hang,
}

struct Engine6 {
    list: Mutex<Vec<Value>>,
    replies: Mutex<HashMap<String, Reply>>,
    default: Mutex<Reply>,
    calls: Mutex<Vec<String>>,
}

impl Engine6 {
    fn with(list: Vec<Value>) -> Self {
        Self {
            list: Mutex::new(list),
            replies: Mutex::new(HashMap::new()),
            default: Mutex::new(Reply::After(100, one_shot(0, 0, 64))),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn reply(&self, id: &str, reply: Reply) {
        self.replies.lock().unwrap().insert(id.to_string(), reply);
    }

    fn reply_all(&self, reply: Reply) {
        *self.default.lock().unwrap() = reply;
    }

    fn set_list(&self, list: Vec<Value>) {
        *self.list.lock().unwrap() = list;
    }

    fn tries(&self, id: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == id)
            .count()
    }
}

impl Engine for Engine6 {
    async fn list(&self) -> Result<Listing, String> {
        Ok(Listing::Containers(self.list.lock().unwrap().clone()))
    }

    async fn stats(&self, id: &str) -> Result<Value, String> {
        self.calls.lock().unwrap().push(id.to_string());
        let reply = self.replies.lock().unwrap().get(id).cloned();
        match reply.unwrap_or_else(|| self.default.lock().unwrap().clone()) {
            Reply::After(ms, value) => {
                sleep(Duration::from_millis(ms)).await;
                Ok(value)
            }
            Reply::Hang => std::future::pending().await,
        }
    }
}

fn standard() -> Sweep {
    Sweep::new(config(4000, 6, 2000))
}

async fn cycle(sweep: &mut Sweep, engine: &Engine6) -> Published {
    sweep.cycle(engine).await.expect("the engine is there")
}

fn info<'a>(published: &'a Published, id: &str) -> &'a ContainerInfo {
    let found = published.infos.iter().find(|c| c.container_id == id);
    found.unwrap_or_else(|| panic!("{id} is not in the list"))
}

// ---------------------------------------------------------------------------------------------------------
// hostile and malformed answers
// ---------------------------------------------------------------------------------------------------------

/// An answer the engine gives with status 200 that is not a stats answer at all must not count as stats: it
/// would replace the last good values with zeros and say "fresh".
#[tokio::test(start_paused = true)]
async fn a_200_answer_that_is_not_stats_does_not_replace_the_last_good_values() {
    for junk in [
        json!({}),
        json!(null),
        json!([]),
        json!("stats"),
        json!(42),
        json!({"message": "No such container: c00"}),
    ] {
        // a fresh sweep for each: the carry of a good answer ends after five cycles
        let engine = Engine6::with(running(1));
        let mut sweep = standard();
        engine.reply_all(Reply::After(10, one_shot(0, 0, 200)));
        let good = cycle(&mut sweep, &engine).await;
        assert_eq!(info(&good, "c00").memory_mib, 200.0);
        engine.reply_all(Reply::After(10, junk.clone()));
        let next = cycle(&mut sweep, &engine).await;
        assert_eq!(
            info(&next, "c00").memory_mib,
            200.0,
            "the answer {junk} must leave the last good values in place"
        );
        assert_eq!(next.report.fresh, 0, "{junk} is not a fresh stats answer");
        assert_eq!(next.report.failed, 1, "{junk} is a failed call");
    }
}

/// The numbers of an answer that overflow or go negative stay out of the wire message: the backend drops a
/// container with a non-finite number WHOLE (`telemetry_ingest::filter_lists`), so one inf would remove the
/// container from the page, identity and all.
#[tokio::test(start_paused = true)]
async fn numbers_that_overflow_or_go_negative_do_not_reach_the_wire() {
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    // first answer: the counters the next one is a delta against
    engine.reply_all(Reply::After(10, one_shot(0, 0, 64)));
    cycle(&mut sweep, &engine).await;

    let mut hostile = one_shot(0, 0, 64);
    hostile["cpu_stats"]["cpu_usage"]["total_usage"] = json!(1e308);
    hostile["cpu_stats"]["system_cpu_usage"] = json!(1.0);
    hostile["cpu_stats"]["online_cpus"] = json!(1_000_000);
    // the page cache read a moment after the usage can be larger than it
    hostile["memory_stats"]["usage"] = json!(10 * MIB);
    hostile["memory_stats"]["stats"]["cache"] = json!(30 * MIB);
    engine.reply_all(Reply::After(10, hostile));
    let published = cycle(&mut sweep, &engine).await;
    let c = info(&published, "c00");
    for (name, value) in [
        ("cpu_pct", c.cpu_pct),
        ("memory_mib", c.memory_mib),
        ("memory_limit_mib", c.memory_limit_mib),
        ("read_kib_s", c.read_kib_s),
        ("write_kib_s", c.write_kib_s),
    ] {
        assert!(value.is_finite(), "{name} = {value} is not finite");
        assert!(value >= 0.0, "{name} = {value} is negative");
    }
}

/// A list of entries of the wrong types: nothing panics, the entries that can be read are kept.
#[tokio::test(start_paused = true)]
async fn a_list_of_garbage_entries_does_not_panic_and_keeps_the_readable_ones() {
    let mut list = running(2);
    list.extend([
        json!(null),
        json!(7),
        json!("c"),
        json!([]),
        json!({}),
        json!({"Id": 5}),
        json!({"Id": ""}),
        json!({"Id": ["c"], "State": "running"}),
        json!({"Id": "g1", "State": 3, "Names": "no", "Image": 9, "Ports": {"a": 1}, "Labels": [1], "Created": "x"}),
        json!({"Id": "g2", "State": "running", "Names": [7], "Ports": [1, "p", {"PrivatePort": "x"}], "Labels": "l"}),
        // an id that is not a container id (the stats call is refused, the entry is still listed)
        json!({"Id": "../../etc", "State": "running"}),
        json!({"Id": "x".repeat(100_000), "State": "running"}),
    ]);
    let engine = Engine6::with(list);
    let published = cycle(&mut standard(), &engine).await;
    // c00 c01 + g1 g2 + the two ids that are strings but not container ids
    assert_eq!(published.infos.len(), 6);
    assert_eq!(info(&published, "c00").memory_mib, 64.0);
    assert_eq!(
        info(&published, "g1").state,
        0,
        "a state that is not a string is unspecified"
    );
    assert_eq!(published.report.listed, 6);
}

/// The bound of the JSON parser: a body nested 100 000 deep is an error, not a stack overflow, and the
/// sweep treats it as a failed list.
#[test]
fn a_body_nested_a_hundred_thousand_deep_is_an_error_and_not_a_crash() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let parsed: Result<Vec<Value>, _> = serde_json::from_str(&deep);
    assert!(
        parsed.is_err(),
        "serde_json's recursion limit must refuse it"
    );
    // a wide body is fine: 200 000 empty arrays in one array is not "deep"
    let wide = format!("[{}]", vec!["[]"; 200_000].join(","));
    assert_eq!(
        serde_json::from_str::<Vec<Value>>(&wide).unwrap().len(),
        200_000
    );
}

// ---------------------------------------------------------------------------------------------------------
// the order of the calls when many containers hang (finding F1)
// ---------------------------------------------------------------------------------------------------------

/// Cycles until the end, and how many of the `healthy` containers have stats of the LAST cycle.
async fn healthy_with_stats(hung: usize, healthy: usize, cycles: usize, hung_first: bool) -> usize {
    let total = hung + healthy;
    let ids: Vec<String> = (0..total).map(|n| format!("c{n:03}")).collect();
    let (hung_ids, good_ids): (Vec<_>, Vec<_>) = match hung_first {
        true => (ids[..hung].to_vec(), ids[hung..].to_vec()),
        false => (ids[healthy..].to_vec(), ids[..healthy].to_vec()),
    };
    let engine = Engine6::with(ids.iter().map(|id| listed(id, "running")).collect());
    for id in &hung_ids {
        engine.reply(id, Reply::Hang);
    }
    let mut sweep = standard();
    let mut last = None;
    for _ in 0..cycles {
        last = Some(cycle(&mut sweep, &engine).await);
        sleep(Duration::from_secs(2)).await;
    }
    let last = last.unwrap();
    good_ids
        .iter()
        .filter(|id| last.measured.contains(id.as_str()))
        .count()
}

/// Up to a handful of hung containers the others are served: this is what the dev's test shows too.
#[tokio::test(start_paused = true)]
async fn a_few_hung_containers_do_not_take_the_stats_of_the_others() {
    for hung in [1, 4, 8, 10] {
        let served = healthy_with_stats(hung, 30, 12, true).await;
        assert_eq!(served, 30, "{hung} hung containers first in the list");
        let served = healthy_with_stats(hung, 30, 12, false).await;
        assert_eq!(served, 30, "{hung} hung containers last in the list");
    }
}

/// FINDING F1 (low to medium; fixed in VEZHA-208 E-CONT-2): a container that had never answered sorted before
/// every container that had (`fetch_order`: `(sampled, attempted)` with `sampled = 0`), so containers that hung
/// for good were tried first in every cycle. Each held a slot for the 2 s limit; with 6 slots and a 4 s budget a
/// cycle fits 12 of them and nothing else: with 12 or more hung containers the healthy ones were not called at
/// all, and after the 5 carried cycles went out with zeros. The table of how many of 30 healthy containers have
/// stats after 12 cycles was 30 of 30 for 0 to 11 hung containers and 0 of 30 for 12, 13, 14, 20 and 40, with
/// the hung ones first or last in the list; now every row is 30 | 30 (the strike in the sort key). It is
/// printed with `cargo test --bin vezha-agent qa_starvation_table -- --ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "prints the starvation table (hung containers vs healthy ones with stats)"]
async fn qa_starvation_table() {
    println!("hung  healthy_with_stats_of_30 (hung first in the list | hung last)");
    for hung in [0, 4, 8, 10, 11, 12, 13, 14, 20, 40] {
        let first = healthy_with_stats(hung, 30, 12, true).await;
        let last = healthy_with_stats(hung, 30, 12, false).await;
        println!("{hung:>4}  {first:>2} | {last:>2}");
    }
}

/// The assertion the finding says should hold: 14 hung containers must not take the stats of 30 healthy ones
/// for good (the ignore of E-CONT is gone: the strike in the sort key makes it pass), and neither may 12, 13,
/// 20 or 40, with the hung ones first or last in the list.
#[tokio::test(start_paused = true)]
async fn many_hung_containers_do_not_starve_the_healthy_ones() {
    assert_eq!(healthy_with_stats(14, 30, 12, true).await, 30);
    for hung in [12, 13, 14, 20, 40] {
        for hung_first in [true, false] {
            let served = healthy_with_stats(hung, 30, 12, hung_first).await;
            assert_eq!(
                served, 30,
                "{hung} hung containers, first in the list: {hung_first}"
            );
        }
    }
}

/// A hung container is retried every cycle (pinned: a backoff would change this and the dev's test of the
/// same name needs it).
#[tokio::test(start_paused = true)]
async fn a_hung_container_is_called_in_every_cycle() {
    let engine = Engine6::with(running(3));
    engine.reply("c01", Reply::Hang);
    let mut sweep = standard();
    for _ in 0..6 {
        cycle(&mut sweep, &engine).await;
        sleep(Duration::from_secs(2)).await;
    }
    assert_eq!(engine.tries("c01"), 6);
}

// ---------------------------------------------------------------------------------------------------------
// the self-metrics
// ---------------------------------------------------------------------------------------------------------

fn metric(published: &Published, key: &str) -> f64 {
    let wanted = format!("agent.docker.{key}");
    let found = published.report.metrics();
    found
        .iter()
        .find(|m| m.metric_key == wanted)
        .unwrap_or_else(|| panic!("no metric {wanted}"))
        .value
}

/// `stats_unavailable` is the running containers WITHOUT fresh stats: the ones that carry an old answer count
/// too (plant S12: only the ones with nothing counted). `stats_timed_out` counts the calls, so the same
/// container is a timeout AND unavailable.
#[tokio::test(start_paused = true)]
async fn a_carried_container_counts_as_unavailable_in_the_self_metrics() {
    let engine = Engine6::with(running(3));
    let mut sweep = standard();
    cycle(&mut sweep, &engine).await;
    engine.reply("c01", Reply::Hang);
    let second = cycle(&mut sweep, &engine).await;
    assert_eq!(metric(&second, "containers_listed"), 3.0);
    assert_eq!(metric(&second, "stats_fresh"), 2.0);
    assert_eq!(metric(&second, "stats_timed_out"), 1.0);
    assert_eq!(metric(&second, "stats_unavailable"), 1.0, "c01 is carried");
    assert_eq!(second.report.carried, 1);
}

/// The self-metrics go on while the list fails (the engine was seen before): `engine_seen` is kept in the held
/// report, so that "the list is failing" shows as numbers and not as the series stopping (plant S15).
#[tokio::test(start_paused = true)]
async fn the_self_metrics_go_on_while_the_list_fails_after_an_engine_was_seen() {
    let engine = Engine6::with(running(2));
    let mut sweep = standard();
    cycle(&mut sweep, &engine).await;
    // an engine whose list call fails
    struct Dead;
    impl Engine for Dead {
        async fn list(&self) -> Result<Listing, String> {
            Err("the engine went away".to_string())
        }
        async fn stats(&self, _id: &str) -> Result<Value, String> {
            Err("no".to_string())
        }
    }
    let held = sweep
        .cycle(&Dead)
        .await
        .expect("a failed list is a held list");
    assert!(held.report.list_failed);
    assert_eq!(held.infos.len(), 2, "the last list is kept");
    assert_eq!(
        held.report.metrics().len(),
        5,
        "the self-metrics are still sent"
    );
    assert_eq!(metric(&held, "containers_listed"), 2.0);
}

// ---------------------------------------------------------------------------------------------------------
// restarts, the first answer
// ---------------------------------------------------------------------------------------------------------

/// The first answer of a container has nothing to be a delta of: the CPU is 0 for one cycle, even for a
/// container that is burning a core. The second answer is right. (Characterisation, not a defect: the
/// alternative is a second sample a second later, which is what `one-shot=true` was introduced to avoid.)
#[tokio::test(start_paused = true)]
async fn the_first_answer_is_zero_cpu_and_the_second_is_the_real_value() {
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    engine.reply_all(Reply::After(
        10,
        one_shot(10_000_000_000, 100_000_000_000, 64),
    ));
    let first = cycle(&mut sweep, &engine).await;
    assert_eq!(info(&first, "c00").cpu_pct, 0.0);
    sleep(Duration::from_secs(2)).await;
    // one core of the four busy for the 2 s between the answers: 2e9 ns of 8e9 system ns per 4 cpus
    engine.reply_all(Reply::After(
        10,
        one_shot(12_000_000_000, 108_000_000_000, 64),
    ));
    let second = cycle(&mut sweep, &engine).await;
    assert!((info(&second, "c00").cpu_pct - 100.0).abs() < 1e-6);
}

/// The figures of one answer in the units of the wire: memory is the usage minus the page cache of cgroup v1
/// (`stats.cache`) in MiB, the limit in MiB, the block I/O in KiB, whatever the case of `op` (plants S21, S22).
#[tokio::test(start_paused = true)]
async fn memory_limit_and_block_io_are_in_the_units_of_the_wire() {
    let engine = Engine6::with(running(1));
    let mut stats = one_shot(0, 0, 100);
    stats["memory_stats"]["stats"]["cache"] = json!(40 * MIB);
    stats["memory_stats"]["limit"] = json!(256 * MIB);
    stats["blkio_stats"]["io_service_bytes_recursive"] = json!([
        {"op": "Read", "value": 10240}, {"op": "write", "value": 20480}, {"op": "Total", "value": 30720}
    ]);
    engine.reply_all(Reply::After(10, stats));
    let published = cycle(&mut standard(), &engine).await;
    let c = info(&published, "c00");
    assert_eq!(c.memory_mib, 60.0);
    assert_eq!(c.memory_limit_mib, 256.0);
    assert_eq!((c.read_kib_s, c.write_kib_s), (10.0, 20.0));
}

/// A container that was busy and goes idle reads 0 %, not the old busy value: a delta of zero used time is a
/// real answer (plant S05: `used > 0.0` read it as "no delta" and carried the busy value for good).
#[tokio::test(start_paused = true)]
async fn a_container_that_goes_idle_reads_zero_and_not_its_last_busy_value() {
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    let answers = [
        (1_000_000_000, 10_000_000_000),
        (3_000_000_000, 18_000_000_000),
        (3_000_000_000, 26_000_000_000),
    ];
    let mut cpu = Vec::new();
    for (total, system) in answers {
        engine.reply_all(Reply::After(10, one_shot(total, system, 64)));
        cpu.push(info(&cycle(&mut sweep, &engine).await, "c00").cpu_pct);
        sleep(Duration::from_secs(2)).await;
    }
    assert_eq!(cpu[0], 0.0);
    assert!((cpu[1] - 100.0).abs() < 1e-6, "{cpu:?}");
    assert_eq!(cpu[2], 0.0, "idle for a whole cycle: {cpu:?}");
}

/// Two answers with the same system counter (the engine read it within one tick of `/proc/stat`) have no delta
/// to divide by: the value of the earlier answer stands, and nothing is NaN or infinite (plant S06).
#[tokio::test(start_paused = true)]
async fn two_answers_in_one_system_tick_keep_the_earlier_cpu_and_are_never_nan() {
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    let mut cpu = Vec::new();
    for (total, system) in [
        (1_000_000_000, 10_000_000_000),
        (3_000_000_000, 18_000_000_000),
        (3_000_000_000, 18_000_000_000),
        (4_000_000_000, 18_000_000_000),
    ] {
        engine.reply_all(Reply::After(10, one_shot(total, system, 64)));
        cpu.push(info(&cycle(&mut sweep, &engine).await, "c00").cpu_pct);
        sleep(Duration::from_secs(2)).await;
    }
    assert!(cpu.iter().all(|c| c.is_finite() && *c >= 0.0), "{cpu:?}");
    assert_eq!(cpu[2], cpu[1], "{cpu:?}");
    assert_eq!(cpu[3], cpu[1], "{cpu:?}");
}

/// An engine that does not know `one-shot` answers with two samples and a `precpu_stats` of its own (it is
/// read as it always was, and its calls get twice the limit). Pins the factor: a call of 3.5 s is answered, one
/// of 4.5 s is given up (plant S10: a factor of 3).
#[tokio::test(start_paused = true)]
async fn a_two_sample_engine_gets_exactly_twice_the_limit_of_a_call() {
    let two = |system: u64| {
        let mut stats = one_shot(2_000_000_000, system, 64);
        stats["precpu_stats"] = json!({
            "cpu_usage": {"total_usage": 1_000_000_000},
            "system_cpu_usage": system - 8_000_000_000
        });
        stats
    };
    let engine = Engine6::with(running(1));
    let mut sweep = Sweep::new(config(30_000, 6, 2000));
    engine.reply_all(Reply::After(10, two(100_000_000_000)));
    cycle(&mut sweep, &engine).await;
    engine.reply_all(Reply::After(3_500, two(110_000_000_000)));
    let slow = cycle(&mut sweep, &engine).await;
    assert_eq!(slow.report.fresh, 1, "3.5 s is within twice 2 s");
    engine.reply_all(Reply::After(4_500, two(120_000_000_000)));
    let slower = cycle(&mut sweep, &engine).await;
    assert_eq!(slower.report.timed_out, 1, "4.5 s is past twice 2 s");
}

/// An engine whose one-shot answer carries a `precpu_stats` with `system_cpu_usage: 0` (an empty sample that
/// is not absent: what some engines send) is still a one-shot answer: the CPU is the delta against the
/// previous answer, not `total_usage` over nothing (plant S07: `>= 0.0` took the empty sample for a delta).
#[tokio::test(start_paused = true)]
async fn a_precpu_with_a_zero_system_counter_is_not_an_engine_delta() {
    let with_zero_precpu = |total: u64, system: u64| {
        let mut stats = one_shot(total, system, 64);
        stats["precpu_stats"] = json!({"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 0});
        stats
    };
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    engine.reply_all(Reply::After(
        10,
        with_zero_precpu(5_000_000_000, 100_000_000_000),
    ));
    cycle(&mut sweep, &engine).await;
    sleep(Duration::from_secs(2)).await;
    engine.reply_all(Reply::After(
        10,
        with_zero_precpu(7_000_000_000, 108_000_000_000),
    ));
    let second = cycle(&mut sweep, &engine).await;
    // 2e9 of 8e9 over 4 cpus = 100 %, not 7e9 of 108e9
    assert!((info(&second, "c00").cpu_pct - 100.0).abs() < 1e-6);
}

/// A container that restarts between two cycles (its counters start from zero) and burns more than it had in
/// its past life: the delta is positive and wrong (it is read as busy time over the cycle) but bounded; one
/// that burns less is the negative delta the dev clamps. Both must stay finite and not negative.
#[tokio::test(start_paused = true)]
async fn a_restart_between_two_cycles_never_gives_a_negative_or_absurd_cpu() {
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    engine.reply_all(Reply::After(10, one_shot(1_000_000, 100_000_000_000, 64)));
    cycle(&mut sweep, &engine).await;
    // restart: the counters of the container went back to about nothing, then a burst of start-up work
    engine.reply_all(Reply::After(
        10,
        one_shot(3_000_000_000, 102_000_000_000, 64),
    ));
    let burst = cycle(&mut sweep, &engine).await;
    let cpu = info(&burst, "c00").cpu_pct;
    assert!(cpu.is_finite() && cpu >= 0.0, "cpu {cpu}");
    // 2.999e9 ns of 2e9 system ns over 4 cpus: above 100 % per cpu is capped by nothing, it is what the
    // formula says: pinned so that a later change is a conscious one
    assert!(cpu < 700.0, "cpu {cpu}");
}

/// A container that is in the list but stops being `running` loses its memory; when it runs again its first
/// answer is again 0 % (its counters are not carried over a stop).
#[tokio::test(start_paused = true)]
async fn a_container_that_stopped_and_started_again_has_a_first_answer_again() {
    let engine = Engine6::with(running(1));
    let mut sweep = standard();
    engine.reply_all(Reply::After(
        10,
        one_shot(1_000_000_000, 10_000_000_000, 64),
    ));
    cycle(&mut sweep, &engine).await;
    engine.reply_all(Reply::After(
        10,
        one_shot(2_000_000_000, 12_000_000_000, 64),
    ));
    let busy = cycle(&mut sweep, &engine).await;
    assert!(info(&busy, "c00").cpu_pct > 0.0);

    engine.set_list(vec![listed("c00", "exited")]);
    cycle(&mut sweep, &engine).await;
    engine.set_list(running(1));
    engine.reply_all(Reply::After(
        10,
        one_shot(5_000_000_000, 14_000_000_000, 64),
    ));
    let again = cycle(&mut sweep, &engine).await;
    assert_eq!(info(&again, "c00").cpu_pct, 0.0);
}

// ---------------------------------------------------------------------------------------------------------
// the docker groups of the process list
// ---------------------------------------------------------------------------------------------------------

fn named(id: &str, state: &str, names: Value, labels: Value) -> Value {
    json!({"Id": id, "Names": names, "Image": "img:1", "State": state, "Status": "Up", "Created": 1,
           "Labels": labels, "Ports": []})
}

async fn groups_of(list: Vec<Value>) -> Vec<crate::wire::ProcessGroupSample> {
    let engine = Engine6::with(list);
    cycle(&mut standard(), &engine).await.docker_groups()
}

#[tokio::test(start_paused = true)]
async fn a_compose_container_is_a_group_with_the_stack_and_the_service_labels() {
    let labels = json!({
        "com.docker.compose.project": "shop",
        "com.docker.compose.service": "web",
        "com.docker.stack.namespace": "ignored",
        "com.docker.swarm.service.name": "ignored_ignored"
    });
    let groups = groups_of(vec![named("a1", "running", json!(["/shop-web-1"]), labels)]).await;
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].group_id, "shop-web-1");
    assert_eq!(groups[0].labels["stack"], "shop");
    assert_eq!(groups[0].labels["service"], "web");
    assert_eq!(groups[0].labels["image"], "img:1");
}

#[tokio::test(start_paused = true)]
async fn a_swarm_container_has_the_stack_prefix_stripped_from_its_service() {
    let labels = json!({
        "com.docker.stack.namespace": "prod",
        "com.docker.swarm.service.name": "prod_api"
    });
    let groups = groups_of(vec![named(
        "a1",
        "running",
        json!(["/prod_api.1.xyz"]),
        labels,
    )])
    .await;
    assert_eq!(groups[0].labels["stack"], "prod");
    assert_eq!(groups[0].labels["service"], "api");
}

#[tokio::test(start_paused = true)]
async fn a_container_without_labels_is_a_group_with_the_image_only_and_a_nameless_one_uses_its_id()
{
    let list = vec![named(
        "0123456789abcdef0123",
        "running",
        json!([]),
        json!({}),
    )];
    let groups = groups_of(list).await;
    assert_eq!(
        groups[0].group_id, "0123456789ab",
        "the first 12 characters of the id"
    );
    let keys: Vec<&String> = groups[0].labels.keys().collect();
    assert_eq!(keys, ["image"]);
}

/// The metrics of a group are the numbers of the container, under the four `proc.*` keys the process page reads.
#[tokio::test(start_paused = true)]
async fn the_metrics_of_a_group_are_the_numbers_of_its_container() {
    let engine = Engine6::with(running(1));
    let mut stats = one_shot(0, 0, 96);
    stats["blkio_stats"]["io_service_bytes_recursive"] = json!([
        {"op": "Read", "value": 10240}, {"op": "Write", "value": 20480}
    ]);
    engine.reply_all(Reply::After(10, stats));
    let published = cycle(&mut standard(), &engine).await;
    let c = info(&published, "c00");
    let g = &published.docker_groups()[0];
    assert_eq!(g.group_kind, ProcessGroupKind::Docker as i32);
    let value = |key: &str| {
        g.metrics
            .iter()
            .find(|m| m.metric_key == key)
            .unwrap()
            .value
    };
    assert_eq!(value("proc.cpu_pct"), c.cpu_pct);
    assert_eq!(value("proc.rss_mib"), 96.0);
    assert_eq!(value("proc.read_kib_s"), 10.0);
    assert_eq!(value("proc.write_kib_s"), 20.0);
    assert!(g.metrics.iter().all(|m| m.labels.is_empty()));
}

/// Which containers are a group. The old collector listed what `/containers/json` lists WITHOUT `all`
/// (running, paused and restarting ones, as `docker ps` does) and made a group of each whose stats answered.
/// The sweep of E-CONT made a group of the containers whose state is `running` only (QA finding F4: a paused or
/// a restarting container was no longer a group). VEZHA-208 E-CONT-2 gives them back: the containers with a
/// call are the LIVE ones (running, paused, restarting), a group is a live container with stats, and exited,
/// created, removing and dead containers cost no call and are no group. The container list shows all of them.
/// (Test changed under rule 701.1 on the orchestrator's decision: it pinned the behaviour F4 reports as the
/// defect; the assertion follows the intended behaviour, the old one was `["r1"]`.)
#[tokio::test(start_paused = true)]
async fn the_live_containers_with_stats_are_groups_and_stopped_ones_are_not() {
    let mut list = vec![];
    for (id, state) in [
        ("r1", "running"),
        ("p1", "paused"),
        ("s1", "restarting"),
        ("e1", "exited"),
        ("c1", "created"),
        ("d1", "dead"),
        ("g1", "removing"),
    ] {
        list.push(named(id, state, json!([format!("/{id}")]), json!({})));
    }
    let engine = Engine6::with(list);
    let published = cycle(&mut standard(), &engine).await;
    let mut ids: Vec<String> = published
        .docker_groups()
        .iter()
        .map(|g| g.group_id.clone())
        .collect();
    ids.sort();
    assert_eq!(ids, ["p1", "r1", "s1"]);
    assert_eq!(
        published.infos.len(),
        7,
        "all seven are in the container list"
    );
    for stopped in ["e1", "c1", "d1", "g1"] {
        assert_eq!(engine.tries(stopped), 0, "{stopped} costs no stats call");
    }
    for live in ["r1", "p1", "s1"] {
        assert_eq!(engine.tries(live), 1, "{live} is called once");
    }
    assert_eq!(
        info(&published, "p1").memory_mib,
        64.0,
        "a paused container has its stats"
    );
    assert_eq!(
        (published.report.fresh, published.report.missing),
        (3, 0),
        "the report counts live containers"
    );
}

/// A container whose stats are CARRIED (the last answer is a few cycles old) is still a group, with the
/// carried numbers; one that has been without stats for more than 5 cycles is not.
#[tokio::test(start_paused = true)]
async fn a_carried_container_is_a_group_until_the_carry_ends() {
    let engine = Engine6::with(running(1));
    engine.reply_all(Reply::After(10, one_shot(0, 0, 77)));
    let mut sweep = standard();
    cycle(&mut sweep, &engine).await;
    engine.reply_all(Reply::Hang);
    for n in 1..=5 {
        let published = cycle(&mut sweep, &engine).await;
        let groups = published.docker_groups();
        assert_eq!(groups.len(), 1, "carried cycle {n}");
        assert_eq!(groups[0].metrics[1].value, 77.0);
    }
    let sixth = cycle(&mut sweep, &engine).await;
    assert!(sixth.docker_groups().is_empty());
}

// ---------------------------------------------------------------------------------------------------------
// a list of 10 000 containers
// ---------------------------------------------------------------------------------------------------------

/// What one cycle costs the agent when the engine lists 10 000 running containers (the list is not cut
/// anywhere on the agent side; the backend cuts at 5 000 after it has received the message), how big the
/// containers message is, and how many containers have stats once the sweep has run for 50 cycles. Printed
/// with `--nocapture`; the assertions are loose bounds (a debug build, a loaded host).
#[tokio::test(start_paused = true)]
#[ignore = "F3b: measures the 10 000 container case; prints the numbers"]
async fn qa_ten_thousand_containers() {
    use prost::Message;
    let engine = Engine6::with(
        (0..10_000)
            .map(|n| {
                let id = format!("{n:064x}");
                let mut l = listed(&id, "running");
                l["Names"] = json!([format!("/compose-project-service-name-{n}")]);
                l["Image"] = json!("registry.example.com/team/service-image:2026.12.1");
                l
            })
            .collect(),
    );
    let mut sweep = standard();
    let real = std::time::Instant::now();
    let first = cycle(&mut sweep, &engine).await;
    let one_cycle_cpu = real.elapsed();
    let bytes: usize = first.infos.iter().map(|c| c.encoded_len() + 3).sum();
    println!(
        "10 000 listed: published {} | encoded containers {} KiB | first cycle: fresh {} deferred {} timed_out {} | CPU of one cycle {:?}",
        first.infos.len(),
        bytes / 1024,
        first.report.fresh,
        first.report.deferred,
        first.report.timed_out,
        one_cycle_cpu
    );
    let mut last = first;
    for _ in 0..49 {
        sleep(Duration::from_secs(2)).await;
        last = cycle(&mut sweep, &engine).await;
    }
    let with = last.infos.iter().filter(|c| c.memory_mib > 0.0).count();
    println!(
        "after 50 cycles: with stats {with} of {} (fresh {}, carried {}, missing {})",
        last.infos.len(),
        last.report.fresh,
        last.report.carried,
        last.report.missing
    );
    assert_eq!(last.infos.len(), 10_000);
    assert!(one_cycle_cpu < Duration::from_secs(20));
}

/// One config object can be built in any order of arguments: the argument order of `bounded` is
/// (budget, concurrency, stats, list); a swap would compile. Pinned by the behaviour of the first two.
#[tokio::test(start_paused = true)]
async fn the_arguments_of_bounded_mean_what_their_names_say() {
    let engine = Engine6::with(running(12));
    // budget 50 s, width 3, stats limit 1 s: 12 calls of 100 ms in waves of 3 take 400 ms
    let mut sweep = Sweep::new(SweepConfig::bounded(
        Duration::from_secs(50),
        3,
        Duration::from_secs(1),
        Duration::from_secs(9),
    ));
    let start = tokio::time::Instant::now();
    let published = cycle(&mut sweep, &engine).await;
    assert_eq!(start.elapsed(), Duration::from_millis(400));
    assert_eq!(published.report.fresh, 12);
}
