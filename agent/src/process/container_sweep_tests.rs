//! The container sweep against a FAKE engine on a clock the tests own (VEZHA-208 E-CONT).
//!
//! Every test runs on tokio's paused clock: the fake engine answers after a delay of virtual time, a hung
//! container never answers, and the time a cycle takes is read off the same clock, so nothing here waits for
//! real and nothing depends on how loaded the machine is. The numbers asserted are the ones the timeline
//! of the scenario gives, worked out in the comment of the test.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::sleep;

use super::container_sweep::{ContainerStats, Engine, Listing, Published, Sweep, SweepConfig};
use crate::wire::{ContainerInfo, ContainerState, ProcessGroupKind};

pub(super) const MIB: u64 = 1024 * 1024;

/// What the fake engine does when the stats of a container are asked for.
#[derive(Clone)]
pub(super) enum Answer {
    After(Duration, Value),
    Hang,
    Error,
}

/// A fake engine: a list, an answer for each container and a record of what was asked.
pub(super) struct Fake {
    list: Mutex<Result<Option<Vec<Value>>, String>>,
    list_delay: Mutex<Duration>,
    answers: Mutex<HashMap<String, Answer>>,
    default: Mutex<Answer>,
    calls: Mutex<Vec<String>>,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
}

/// Counts a call in flight until it ends or is dropped (a call given up on is dropped).
struct InFlight<'a>(&'a AtomicUsize);

impl<'a> InFlight<'a> {
    fn enter(now: &'a AtomicUsize, peak: &AtomicUsize) -> Self {
        peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        Self(now)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Fake {
    pub(super) fn with(containers: Vec<Value>) -> Self {
        Self {
            list: Mutex::new(Ok(Some(containers))),
            list_delay: Mutex::new(Duration::ZERO),
            answers: Mutex::new(HashMap::new()),
            default: Mutex::new(Answer::After(
                Duration::from_millis(100),
                one_shot(0, 0, 64),
            )),
            calls: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }
    }

    pub(super) fn answer(&self, id: &str, answer: Answer) {
        self.answers.lock().unwrap().insert(id.to_string(), answer);
    }

    fn answer_all(&self, answer: Answer) {
        *self.default.lock().unwrap() = answer;
    }

    fn set_list(&self, list: Result<Option<Vec<Value>>, String>) {
        *self.list.lock().unwrap() = list;
    }

    fn slow_list(&self, delay: Duration) {
        *self.list_delay.lock().unwrap() = delay;
    }

    fn called(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn forget_calls(&self) {
        self.calls.lock().unwrap().clear();
    }

    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }
}

impl Engine for Fake {
    async fn list(&self) -> Result<Listing, String> {
        let delay = *self.list_delay.lock().unwrap();
        sleep(delay).await;
        match self.list.lock().unwrap().clone() {
            Ok(Some(containers)) => Ok(Listing::Containers(containers)),
            Ok(None) => Ok(Listing::NoEngine),
            Err(e) => Err(e),
        }
    }

    async fn stats(&self, id: &str) -> Result<Value, String> {
        self.calls.lock().unwrap().push(id.to_string());
        let _flight = InFlight::enter(&self.in_flight, &self.peak);
        let answer = self.answers.lock().unwrap().get(id).cloned();
        let answer = answer.unwrap_or_else(|| self.default.lock().unwrap().clone());
        match answer {
            Answer::After(delay, stats) => {
                sleep(delay).await;
                Ok(stats)
            }
            Answer::Hang => std::future::pending().await,
            Answer::Error => Err("no such container".to_string()),
        }
    }
}

/// A listed container in the shape of `/containers/json`.
pub(super) fn listed(id: &str, state: &str) -> Value {
    json!({
        "Id": id,
        "Names": [format!("/{id}-name")],
        "Image": "nginx:1",
        "State": state,
        "Status": if state == "running" { "Up 2 hours (healthy)" } else { "Exited (0) 5 minutes ago" },
        "Created": 1_700_000_000,
        "Labels": {
            "com.docker.compose.project": "shop",
            "com.docker.compose.service": "web"
        },
        "Ports": [{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp", "IP": "0.0.0.0"}]
    })
}

pub(super) fn running(count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| listed(&format!("c{n:02}"), "running"))
        .collect()
}

/// A one-shot answer: the engine's `precpu_stats` is empty (it has no `system_cpu_usage`).
pub(super) fn one_shot(total: u64, system: u64, mem_mib: u64) -> Value {
    json!({
        "cpu_stats": {
            "cpu_usage": {"total_usage": total},
            "system_cpu_usage": system,
            "online_cpus": 4
        },
        "precpu_stats": {"cpu_usage": {"total_usage": 0}},
        "memory_stats": {"usage": mem_mib * MIB, "limit": 1024 * MIB, "stats": {"cache": 0}},
        "blkio_stats": {"io_service_bytes_recursive": [
            {"op": "read", "value": 2048},
            {"op": "write", "value": 4096}
        ]}
    })
}

/// An answer of an engine that took two samples (it ignores `one-shot`): its own `precpu_stats`.
fn two_samples(before: (u64, u64), now: (u64, u64), mem_mib: u64) -> Value {
    let mut stats = one_shot(now.0, now.1, mem_mib);
    stats["precpu_stats"] = json!({
        "cpu_usage": {"total_usage": before.0},
        "system_cpu_usage": before.1
    });
    stats
}

pub(super) fn config(budget: u64, width: usize, stats_ms: u64) -> SweepConfig {
    SweepConfig::bounded(
        Duration::from_millis(budget),
        width,
        Duration::from_millis(stats_ms),
        Duration::from_millis(2000),
    )
}

/// The standard bounds: a 4 s budget, 6 calls at a time, 2 s for a call.
fn standard() -> Sweep {
    Sweep::new(config(4000, 6, 2000))
}

async fn cycle(sweep: &mut Sweep, fake: &Fake) -> Published {
    sweep.cycle(fake).await.expect("the fake engine is there")
}

fn by_id<'a>(published: &'a Published, id: &str) -> &'a ContainerInfo {
    let found = published.infos.iter().find(|c| c.container_id == id);
    found.unwrap_or_else(|| panic!("{id} is not in the list"))
}

/// The ids of the list that carry stats.
fn with_stats(published: &Published) -> Vec<String> {
    let ids = published.infos.iter().filter(|c| c.memory_mib > 0.0);
    ids.map(|c| c.container_id.clone()).collect()
}

/// The finding of the E2E run: 40 containers on the host, four of them hang, and the old collector
/// published nothing at all. Timeline (6 calls at a time, 100 ms for a good call, 2 s limit for a call, 4 s
/// budget): the hung containers c05, c17, c18 and c30 each hold one slot for 2 s, the other five slots
/// finish the 36 good ones in well under 2 s, the last hung call ends at 2 s from its start.
#[tokio::test(start_paused = true)]
async fn forty_containers_four_of_them_hung_the_list_is_whole_and_the_good_ones_have_stats() {
    let fake = Fake::with(running(40));
    for hung in ["c05", "c17", "c18", "c30"] {
        fake.answer(hung, Answer::Hang);
    }
    let mut sweep = standard();
    let published = cycle(&mut sweep, &fake).await;

    assert_eq!(
        published.infos.len(),
        40,
        "every listed container is published"
    );
    let report = published.report;
    assert_eq!((report.listed, report.fresh, report.timed_out), (40, 36, 4));
    assert_eq!((report.missing, report.carried, report.deferred), (4, 0, 0));
    for hung in ["c05", "c17", "c18", "c30"] {
        let info = by_id(&published, hung);
        assert_eq!(
            info.state,
            ContainerState::Running as i32,
            "{hung} keeps its state"
        );
        assert_eq!(info.image, "nginx:1");
        assert_eq!(info.memory_mib, 0.0, "{hung} has no stats");
    }
    assert_eq!(with_stats(&published).len(), 36);
    // the last hung call is c30, started at 0.7 s (the slots run 5, 5, 5, 3, 3, 3, 3 good calls a 100 ms step
    // while c17 and c18 sit in two of them) and given up 2 s later; every good call is long done by then
    assert_eq!(report.duration, Duration::from_millis(2700));
}

/// One hung container does not delay the others: with one slot per call the whole cycle is the sum of
/// the calls, with six it is not, and the good ones all finish while the hung one still sits in its slot.
#[tokio::test(start_paused = true)]
async fn a_hung_container_holds_one_slot_and_the_others_go_past_it() {
    let fake = Fake::with(running(13));
    fake.answer("c00", Answer::Hang);
    let mut sweep = Sweep::new(config(4000, 2, 1000));
    let published = cycle(&mut sweep, &fake).await;

    // two slots: c00 hangs in one for 1 s (its limit) while the other slot does c01..c10 (10 calls of 100 ms);
    // at 1 s both slots are free and take c11 and c12: 1.1 s, where one slot (c00 first) takes 1 s + 1.2 s
    assert_eq!(published.report.fresh, 12);
    assert_eq!(published.report.timed_out, 1);
    assert_eq!(published.report.duration, Duration::from_millis(1100));
    assert_eq!(fake.peak(), 2, "never more than the width");
}

#[tokio::test(start_paused = true)]
async fn the_calls_in_flight_never_pass_the_width_and_reach_it() {
    let fake = Fake::with(running(40));
    let mut sweep = standard();
    let published = cycle(&mut sweep, &fake).await;

    assert_eq!(fake.peak(), 6);
    assert_eq!(published.report.fresh, 40);
    // 40 calls of 100 ms, 6 at a time: 7 waves
    assert_eq!(published.report.duration, Duration::from_millis(700));
}

/// A budget that is spent: 40 containers of 900 ms a call, 4 at a time, a 4 s budget. Calls start at 0, 0.9,
/// 1.8, 2.7 and 3.6 s (20 started), the 3.6 s wave ends at 4.5 s, after the budget: 16 fresh, 4 given up, 20 never
/// started. The list is still whole. The cycles that follow start with the containers that have no answer:
/// after three cycles every container has been answered at least once.
#[tokio::test(start_paused = true)]
async fn a_spent_budget_still_publishes_the_list_and_the_next_cycles_reach_the_rest() {
    let fake = Fake::with(running(40));
    fake.answer_all(Answer::After(
        Duration::from_millis(900),
        one_shot(0, 0, 64),
    ));
    let mut sweep = Sweep::new(config(4000, 4, 2000));

    let first = cycle(&mut sweep, &fake).await;
    assert_eq!(
        first.infos.len(),
        40,
        "the list is whole when the budget is spent"
    );
    assert_eq!(
        (
            first.report.fresh,
            first.report.timed_out,
            first.report.deferred
        ),
        (16, 4, 20)
    );
    assert_eq!(first.report.duration, Duration::from_millis(4000));
    let second = cycle(&mut sweep, &fake).await;
    assert_eq!(
        (
            second.report.fresh,
            second.report.timed_out,
            second.report.deferred
        ),
        (16, 4, 20)
    );
    let third = cycle(&mut sweep, &fake).await;
    assert_eq!(
        third.report.missing, 0,
        "all 40 have been answered by the third cycle"
    );
    assert_eq!(with_stats(&third).len(), 40);
}

/// The order: never answered first, then the longest since an answer, then the longest since a try. A cycle
/// that ran out of budget therefore does not start its next one with the containers it just served.
#[tokio::test(start_paused = true)]
async fn the_next_cycle_starts_where_the_last_stopped() {
    let fake = Fake::with(running(10));
    fake.answer_all(Answer::After(
        Duration::from_millis(1000),
        one_shot(0, 0, 64),
    ));
    let mut sweep = Sweep::new(config(1500, 2, 2000));

    cycle(&mut sweep, &fake).await; // starts c00 c01 at 0 and c02 c03 at 1.0 s; the 1.0 s wave ends at 2.0 s
    assert_eq!(fake.called(), ["c00", "c01", "c02", "c03"]);
    fake.forget_calls();
    cycle(&mut sweep, &fake).await;
    assert_eq!(
        fake.called(),
        ["c04", "c05", "c06", "c07"],
        "the ones not tried come first"
    );
    fake.forget_calls();
    cycle(&mut sweep, &fake).await;
    // c08 c09 never tried; then c02 c03 (tried, no answer: the first cycle's second wave was given up) before c00 c01
    assert_eq!(fake.called()[..4], ["c08", "c09", "c02", "c03"]);
}

/// Seen only from outside: a container that is slow for ever does not take the whole budget from the others
/// and is still tried again each cycle.
#[tokio::test(start_paused = true)]
async fn a_container_that_never_answers_is_tried_again_each_cycle_and_blocks_nobody() {
    let fake = Fake::with(running(8));
    fake.answer("c03", Answer::Hang);
    let mut sweep = Sweep::new(config(4000, 3, 1000));
    for cycle_no in 1..=4 {
        let published = cycle(&mut sweep, &fake).await;
        assert_eq!(published.report.fresh, 7, "cycle {cycle_no}");
        assert_eq!(published.report.timed_out, 1, "cycle {cycle_no}");
    }
    let tries = fake.called().iter().filter(|id| *id == "c03").count();
    assert_eq!(tries, 4, "tried in each of the four cycles");
}

/// (Changed under rule 701.1 in VEZHA-208 E-CONT-2, approved by the orchestrator: the third stopped container
/// of this test was a PAUSED one, `p01`, which the E-CONT sweep gave no call; QA finding F4 says a paused
/// container is live again, so it has a call and its stats, tested in
/// `paused_and_restarting_containers_get_stats_and_exited_ones_do_not`. The test keeps its point, the
/// containers that are stopped, with a dead one, `x03`, in its place.)
#[tokio::test(start_paused = true)]
async fn the_ids_of_the_list_that_are_not_running_cost_no_call_and_keep_their_identity() {
    let mut containers = running(3);
    containers.push(listed("x01", "exited"));
    containers.push(listed("x02", "created"));
    containers.push(listed("x03", "dead"));
    let fake = Fake::with(containers);
    let published = cycle(&mut standard(), &fake).await;

    assert_eq!(published.infos.len(), 6);
    let calls = fake.called();
    for id in ["x01", "x02", "x03"] {
        assert!(!calls.contains(&id.to_string()), "no stats call for {id}");
    }
    let exited = by_id(&published, "x01");
    assert_eq!(exited.state, ContainerState::Exited as i32);
    assert_eq!(exited.name, "x01-name");
    assert_eq!((exited.cpu_pct, exited.memory_mib), (0.0, 0.0));
    assert_eq!(published.report.fresh, 3, "only running containers count");
    assert_eq!(published.report.missing, 0);
}

#[tokio::test(start_paused = true)]
async fn the_identity_of_a_container_does_not_depend_on_its_stats() {
    let fake = Fake::with(running(1));
    fake.answer("c00", Answer::Hang);
    let published = cycle(&mut standard(), &fake).await;
    let info = by_id(&published, "c00");

    assert_eq!(info.name, "c00-name");
    assert_eq!(info.image, "nginx:1");
    assert_eq!(info.status, "Up 2 hours (healthy)");
    assert_eq!(info.health_status, "healthy");
    assert_eq!(
        (info.stack_name.as_str(), info.service_name.as_str()),
        ("shop", "web")
    );
    assert_eq!(info.created, 1_700_000_000);
    assert_eq!(
        (info.ports[0].private_port, info.ports[0].public_port),
        (80, 8080)
    );
}

/// One-shot answers have no `precpu_stats`: the CPU is the delta against the previous answer of the same
/// container. 50 ms of CPU in 1 s of a 4-CPU machine (the counters are in ns): 0.05 / 1.0 * 4 * 100 = 20 %.
#[tokio::test(start_paused = true)]
async fn the_cpu_of_a_one_shot_answer_is_the_delta_against_the_previous_one() {
    let fake = Fake::with(running(1));
    let mut sweep = standard();
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(1_000_000_000, 100_000_000_000, 64),
        ),
    );
    let first = cycle(&mut sweep, &fake).await;
    assert_eq!(
        by_id(&first, "c00").cpu_pct,
        0.0,
        "the first answer has nothing to be a delta of"
    );

    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(1_050_000_000, 101_000_000_000, 64),
        ),
    );
    let second = cycle(&mut sweep, &fake).await;
    let cpu = by_id(&second, "c00").cpu_pct;
    assert!((cpu - 20.0).abs() < 1e-9, "cpu was {cpu}");
    assert_eq!(by_id(&second, "c00").memory_limit_mib, 1024.0);
    assert_eq!(
        (
            by_id(&second, "c00").read_kib_s,
            by_id(&second, "c00").write_kib_s
        ),
        (2.0, 4.0)
    );
}

/// The naive read of a one-shot answer (`total_usage - 0` over `system_cpu_usage - 0`) is the average over
/// the life of the container: 1.0e9 of 100e9 on 4 CPUs is 4 %, whatever it does now.
#[tokio::test(start_paused = true)]
async fn the_cpu_of_a_one_shot_answer_is_not_the_average_over_the_life_of_the_container() {
    let fake = Fake::with(running(1));
    let mut sweep = standard();
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(50_000_000_000, 100_000_000_000, 64),
        ),
    );
    cycle(&mut sweep, &fake).await;
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(50_000_000_000, 101_000_000_000, 64),
        ),
    );
    let idle = cycle(&mut sweep, &fake).await;
    assert_eq!(
        by_id(&idle, "c00").cpu_pct,
        0.0,
        "idle now, though 50 % busy over its life"
    );
}

/// An engine that does not know `one-shot` answers with two samples and its own `precpu_stats`: the CPU is
/// that delta, from the first answer on, and the calls get twice the limit.
#[tokio::test(start_paused = true)]
async fn an_engine_that_answers_with_two_samples_is_read_as_it_always_was() {
    let fake = Fake::with(running(1));
    let mut sweep = standard();
    let answer = two_samples(
        (2_000_000_000, 100_000_000_000),
        (2_100_000_000, 101_000_000_000),
        64,
    );
    fake.answer("c00", Answer::After(Duration::from_millis(1500), answer));
    let first = cycle(&mut sweep, &fake).await;
    assert!(
        (by_id(&first, "c00").cpu_pct - 40.0).abs() < 1e-9,
        "0.1 / 1.0 * 4 * 100"
    );

    // now an answer takes 3 s: over the 2 s of a one-shot call, inside the 4 s this engine has been given
    let answer = two_samples(
        (2_100_000_000, 101_000_000_000),
        (2_200_000_000, 102_000_000_000),
        64,
    );
    fake.answer("c00", Answer::After(Duration::from_millis(3000), answer));
    let second = cycle(&mut sweep, &fake).await;
    assert_eq!(second.report.fresh, 1, "{:?}", second.report);
    assert_eq!(second.report.timed_out, 0);
}

#[tokio::test(start_paused = true)]
async fn a_one_shot_engine_keeps_the_short_limit() {
    let fake = Fake::with(running(1));
    fake.answer(
        "c00",
        Answer::After(Duration::from_millis(3000), one_shot(1, 1, 64)),
    );
    let published = cycle(&mut standard(), &fake).await;
    assert_eq!((published.report.fresh, published.report.timed_out), (0, 1));
}

/// A restarted container's counters start again from zero: the delta would be negative. The CPU is not
/// invented from it; the previous value stands until the next answer.
#[tokio::test(start_paused = true)]
async fn counters_that_went_backwards_do_not_make_a_cpu_percentage() {
    let fake = Fake::with(running(1));
    let mut sweep = standard();
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(5_000_000_000, 100_000_000_000, 64),
        ),
    );
    cycle(&mut sweep, &fake).await;
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(5_100_000_000, 101_000_000_000, 64),
        ),
    );
    let busy = cycle(&mut sweep, &fake).await;
    let before = by_id(&busy, "c00").cpu_pct;
    assert!(before > 0.0);

    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(10_000_000, 102_000_000_000, 64),
        ),
    );
    let restarted = cycle(&mut sweep, &fake).await;
    assert_eq!(by_id(&restarted, "c00").cpu_pct, before);
}

/// A container whose stats miss a cycle keeps its last values for five cycles, then goes out with zeros.
#[tokio::test(start_paused = true)]
async fn stats_that_miss_a_cycle_are_carried_for_five_cycles_and_then_dropped() {
    let fake = Fake::with(running(2));
    let mut sweep = standard();
    fake.answer(
        "c00",
        Answer::After(Duration::from_millis(10), one_shot(0, 0, 200)),
    );
    let first = cycle(&mut sweep, &fake).await;
    assert_eq!(by_id(&first, "c00").memory_mib, 200.0);

    fake.answer("c00", Answer::Hang);
    for missed in 1..=5 {
        let published = cycle(&mut sweep, &fake).await;
        assert_eq!(
            by_id(&published, "c00").memory_mib,
            200.0,
            "missed {missed}: the last values"
        );
        assert_eq!((published.report.carried, published.report.missing), (1, 0));
        assert_eq!(published.report.fresh, 1, "the other one is fresh");
    }
    let sixth = cycle(&mut sweep, &fake).await;
    assert_eq!(
        by_id(&sixth, "c00").memory_mib,
        0.0,
        "after five cycles: none"
    );
    assert_eq!((sixth.report.carried, sixth.report.missing), (0, 1));
    assert_eq!(sixth.infos.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_error_answer_is_a_failure_and_not_stats() {
    let fake = Fake::with(running(3));
    fake.answer("c01", Answer::Error);
    let published = cycle(&mut standard(), &fake).await;
    assert_eq!(
        (
            published.report.fresh,
            published.report.failed,
            published.report.timed_out
        ),
        (2, 1, 0)
    );
    assert_eq!(by_id(&published, "c01").memory_mib, 0.0);
    assert_eq!(published.infos.len(), 3);
}

/// A container that leaves the list takes its memory with it, and one that comes back starts from nothing.
#[tokio::test(start_paused = true)]
async fn a_container_that_left_and_came_back_starts_from_nothing() {
    let fake = Fake::with(running(2));
    let mut sweep = standard();
    cycle(&mut sweep, &fake).await;
    fake.set_list(Ok(Some(running(1))));
    let alone = cycle(&mut sweep, &fake).await;
    assert_eq!(alone.infos.len(), 1);

    fake.set_list(Ok(Some(running(2))));
    fake.answer("c01", Answer::Hang);
    let back = cycle(&mut sweep, &fake).await;
    assert_eq!(
        by_id(&back, "c01").memory_mib,
        0.0,
        "the old values did not come back with it"
    );
    assert_eq!(back.report.missing, 1);
}

/// The list call failing is not "no containers": the last list stays for three cycles and is then emptied.
#[tokio::test(start_paused = true)]
async fn a_failing_list_keeps_the_last_list_for_three_cycles() {
    let fake = Fake::with(running(5));
    let mut sweep = standard();
    cycle(&mut sweep, &fake).await;
    fake.set_list(Err("connection refused".to_string()));
    for failed in 1..=3 {
        let held = cycle(&mut sweep, &fake).await;
        assert_eq!(held.infos.len(), 5, "failed cycle {failed}");
        assert!(held.report.list_failed);
    }
    let emptied = cycle(&mut sweep, &fake).await;
    assert!(emptied.infos.is_empty());
    assert!(emptied.report.list_failed);

    fake.set_list(Ok(Some(running(5))));
    let again = cycle(&mut sweep, &fake).await;
    assert_eq!((again.infos.len(), again.report.list_failed), (5, false));
}

#[tokio::test(start_paused = true)]
async fn a_list_that_does_not_come_is_a_failed_list_after_its_limit() {
    let fake = Fake::with(running(5));
    let mut sweep = standard();
    cycle(&mut sweep, &fake).await;
    fake.slow_list(Duration::from_secs(60));
    let held = cycle(&mut sweep, &fake).await;
    assert!(held.report.list_failed);
    assert_eq!(held.infos.len(), 5);
    assert_eq!(held.report.duration, Duration::from_millis(2000));
}

#[tokio::test(start_paused = true)]
async fn a_host_without_an_engine_publishes_nothing_and_no_self_metrics() {
    let fake = Fake::with(Vec::new());
    fake.set_list(Ok(None));
    let mut sweep = standard();
    assert!(sweep.cycle(&fake).await.is_none());
    // the engine appears
    fake.set_list(Ok(Some(running(1))));
    let published = cycle(&mut sweep, &fake).await;
    assert_eq!(published.infos.len(), 1);
    assert!(!published.report.metrics().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_list_that_failed_before_an_engine_ever_answered_has_no_self_metrics() {
    let fake = Fake::with(Vec::new());
    fake.set_list(Err("no pipe".to_string()));
    let published = cycle(&mut standard(), &fake).await;
    assert!(published.infos.is_empty());
    assert!(published.report.list_failed);
    assert!(published.report.metrics().is_empty());
}

/// The list takes time out of the budget of the cycle: 1.5 s for the list leaves 2.5 s for the calls.
#[tokio::test(start_paused = true)]
async fn the_budget_runs_from_the_start_of_the_cycle_and_the_list_is_part_of_it() {
    let fake = Fake::with(running(40));
    fake.slow_list(Duration::from_millis(1500));
    fake.answer_all(Answer::After(
        Duration::from_millis(1000),
        one_shot(0, 0, 64),
    ));
    let mut sweep = Sweep::new(config(4000, 5, 2000));
    let published = cycle(&mut sweep, &fake).await;

    // calls start at 1.5 and 2.5 s (the third wave would start at 3.5 s, still inside: 15 started), the 3.5 s
    // wave ends at 4.5 s, after the budget
    assert_eq!(published.report.fresh, 10);
    assert_eq!(published.report.timed_out, 5);
    assert_eq!(published.report.deferred, 25);
    assert_eq!(published.report.duration, Duration::from_millis(4000));
    assert_eq!(published.infos.len(), 40);
}

#[tokio::test(start_paused = true)]
async fn the_self_metrics_say_what_the_cycle_did() {
    let fake = Fake::with(running(10));
    fake.answer("c00", Answer::Hang);
    fake.answer("c01", Answer::Hang);
    let published = cycle(&mut Sweep::new(config(4000, 6, 1000)), &fake).await;
    let value = |key: &str| {
        let points = published.report.metrics();
        let point = points
            .iter()
            .find(|p| p.metric_key == format!("agent.docker.{key}"));
        point.unwrap_or_else(|| panic!("no {key}")).value
    };
    assert_eq!(value("containers_listed"), 10.0);
    assert_eq!(value("stats_fresh"), 8.0);
    assert_eq!(value("stats_timed_out"), 2.0);
    assert_eq!(value("stats_unavailable"), 2.0);
    assert_eq!(
        value("cycle_ms"),
        published.report.duration.as_millis() as f64
    );
    assert_eq!(published.report.metrics().len(), 5);
}

#[test]
fn a_container_without_stats_goes_out_with_zeros_and_all_its_identity() {
    let info = super::container_sweep::container_info_from("abc", &listed("abc", "running"), None);
    assert_eq!(
        (info.cpu_pct, info.memory_mib, info.memory_limit_mib),
        (0.0, 0.0, 0.0)
    );
    assert_eq!((info.read_kib_s, info.write_kib_s), (0.0, 0.0));
    assert_eq!(info.container_id, "abc");
    let stats = ContainerStats {
        cpu_pct: 1.5,
        mem_mib: 2.5,
        mem_limit_mib: 3.5,
        read_kib: 4.5,
        write_kib: 5.5,
    };
    let with =
        super::container_sweep::container_info_from("abc", &listed("abc", "running"), Some(&stats));
    assert_eq!(
        (with.cpu_pct, with.memory_mib, with.memory_limit_mib),
        (1.5, 2.5, 3.5)
    );
    assert_eq!((with.read_kib_s, with.write_kib_s), (4.5, 5.5));
}

/// The docker groups of the process list are the running containers that have stats: a stopped one and one
/// whose stats missed every cycle are not groups of zeros.
#[tokio::test(start_paused = true)]
async fn the_docker_groups_are_the_running_containers_that_have_stats() {
    let mut containers = running(3);
    containers.push(listed("x01", "exited"));
    let fake = Fake::with(containers);
    fake.answer("c01", Answer::Hang);
    let published = cycle(&mut standard(), &fake).await;

    let groups = published.docker_groups();
    let mut ids: Vec<&str> = groups.iter().map(|g| g.group_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["c00-name", "c02-name"]);
    let group = &groups[0];
    assert_eq!(group.group_kind, ProcessGroupKind::Docker as i32);
    assert_eq!(group.labels["image"], "nginx:1");
    assert_eq!(group.labels["stack"], "shop");
    assert_eq!(group.labels["service"], "web");
    let keys: Vec<&str> = group
        .metrics
        .iter()
        .map(|m| m.metric_key.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "proc.cpu_pct",
            "proc.rss_mib",
            "proc.read_kib_s",
            "proc.write_kib_s"
        ]
    );
    assert_eq!(group.metrics[1].value, 64.0);
    assert!(!group.is_watched);
}

// ---------------------------------------------------------------------------------------------------------
// VEZHA-208 E-CONT-2: the strike in the order of the calls (QA finding F1), live containers (QA finding F4)
// ---------------------------------------------------------------------------------------------------------

/// The ids called in the cycle just run (the record of calls is cleared before it).
async fn called_in(sweep: &mut Sweep, fake: &Fake) -> Vec<String> {
    fake.forget_calls();
    cycle(sweep, fake).await;
    fake.called()
}

/// A container whose call hit its limit goes behind all the others in the next cycle (the strike), and is still
/// called in it. Width 6: all five start at once, in the order of the list.
#[tokio::test(start_paused = true)]
async fn a_container_that_hit_its_limit_goes_after_the_others_in_the_next_cycle() {
    let fake = Fake::with(running(5));
    fake.answer("c00", Answer::Hang);
    let mut sweep = standard();
    assert_eq!(
        called_in(&mut sweep, &fake).await,
        ["c00", "c01", "c02", "c03", "c04"]
    );
    assert_eq!(
        called_in(&mut sweep, &fake).await,
        ["c01", "c02", "c03", "c04", "c00"],
        "the one that timed out last is called last"
    );
}

/// An error answer is a strike too (a container the engine cannot give stats for is no better than a hung one).
#[tokio::test(start_paused = true)]
async fn a_container_the_engine_answers_with_an_error_goes_after_the_others() {
    let fake = Fake::with(running(4));
    fake.answer("c00", Answer::Error);
    let mut sweep = standard();
    called_in(&mut sweep, &fake).await;
    assert_eq!(
        called_in(&mut sweep, &fake).await,
        ["c01", "c02", "c03", "c00"]
    );
}

/// A call the END OF THE BUDGET cut is no strike: the container did nothing wrong, it only came too late.
/// One slot, 1.5 s budget, 1 s a call: cycle 1 answers c00 and cuts c01 at 1.5 s (c02 is never started); cycle
/// 2 starts with c02 (never tried) and then c01 (tried, cut, not answered) before c00 (answered). With a strike
/// for c01 it would be called after c00, and never reached again while c00 and c02 use the budget.
#[tokio::test(start_paused = true)]
async fn a_call_cut_by_the_budget_is_no_strike() {
    let fake = Fake::with(running(3));
    fake.answer_all(Answer::After(
        Duration::from_millis(1000),
        one_shot(0, 0, 64),
    ));
    let mut sweep = Sweep::new(config(1500, 1, 2000));
    assert_eq!(called_in(&mut sweep, &fake).await, ["c00", "c01"]);
    assert_eq!(called_in(&mut sweep, &fake).await, ["c02", "c01"]);
}

/// An answer clears the strikes: a container that recovered is in the order of the others again.
#[tokio::test(start_paused = true)]
async fn an_answer_clears_the_strikes() {
    let fake = Fake::with(running(3));
    fake.answer("c00", Answer::Hang);
    let mut sweep = standard();
    called_in(&mut sweep, &fake).await;
    called_in(&mut sweep, &fake).await;
    fake.answer(
        "c00",
        Answer::After(Duration::from_millis(100), one_shot(0, 0, 64)),
    );
    let third = called_in(&mut sweep, &fake).await;
    assert_eq!(
        third,
        ["c01", "c02", "c00"],
        "still last in the cycle it recovers in"
    );
    // c00, c01 and c02 all answered in cycle 3: no strike, the order of the list again
    assert_eq!(called_in(&mut sweep, &fake).await, ["c00", "c01", "c02"]);
}

/// The way back, with the budget used up by the healthy ones: four containers of 300 ms a call and one slot do
/// not fit a 1 s budget (the fourth is cut), so c00, which hung once, is behind them in every cycle and is not
/// reached. After `PROBE_GAP` (4) cycles without a call it is called FIRST (a probe); here it has recovered and
/// answers, and its strike is gone.
///
/// Timeline of cycle 1: c00 first (never tried), given up at its 300 ms limit (strike); c01 0.3-0.6, c02
/// 0.6-0.9, c03 starts at 0.9 and is cut at 1.0; c04 is never started. Cycles 2 to 4 are the healthy ones (the
/// budget goes to them; c00 is behind and the queue ends before it); in cycle 5 c00 has waited 4 cycles since
/// cycle 1.
#[tokio::test(start_paused = true)]
async fn a_container_with_a_strike_is_called_first_after_four_cycles_and_comes_back() {
    let fake = Fake::with(running(5));
    fake.answer("c00", Answer::Hang);
    fake.answer_all(Answer::After(
        Duration::from_millis(300),
        one_shot(0, 0, 64),
    ));
    let mut sweep = Sweep::new(config(1000, 1, 300));
    assert_eq!(called_in(&mut sweep, &fake).await[0], "c00");
    for cycle_no in 2..=4 {
        let called = called_in(&mut sweep, &fake).await;
        assert!(
            !called.contains(&"c00".to_string()),
            "cycle {cycle_no}: the struck container is behind the healthy ones, which take the whole budget: {called:?}"
        );
    }
    fake.answer(
        "c00",
        Answer::After(Duration::from_millis(300), one_shot(0, 0, 50)),
    );
    fake.forget_calls();
    let fifth = cycle(&mut sweep, &fake).await;
    assert_eq!(fake.called()[0], "c00", "the probe goes first");
    assert!(fifth.measured.contains("c00"), "and it answered");
    assert_eq!(by_id(&fifth, "c00").memory_mib, 50.0);
}

/// The probe is at most ONE container a cycle: three hung containers with a strike, healthy ones that use the
/// whole budget, one probe in each of cycles 5, 6 and 7 (each has waited four cycles since cycle 1) and then the
/// round begins again at 9 (the first probed, in 5, has waited four cycles). Hung containers do not take the
/// budget back by being probed together.
#[tokio::test(start_paused = true)]
async fn at_most_one_container_with_a_strike_is_probed_in_a_cycle() {
    let fake = Fake::with(running(7));
    let hung_ids = ["c00", "c01", "c02"];
    for hung in hung_ids {
        fake.answer(hung, Answer::Hang);
    }
    fake.answer_all(Answer::After(
        Duration::from_millis(300),
        one_shot(0, 0, 64),
    ));
    let mut sweep = Sweep::new(config(1000, 1, 300));
    let mut hung_calls: Vec<Vec<String>> = Vec::new();
    for _ in 1..=9 {
        let called = called_in(&mut sweep, &fake).await;
        let hung = called
            .into_iter()
            .filter(|id| hung_ids.contains(&id.as_str()));
        hung_calls.push(hung.collect());
    }
    // cycle 1: the three hung ones, 300 ms each, in the order of the list; the healthy ones come after 0.9 s
    assert_eq!(hung_calls[0], ["c00", "c01", "c02"], "{hung_calls:?}");
    for (at, calls) in hung_calls.iter().enumerate().take(4).skip(1) {
        assert!(
            calls.is_empty(),
            "no probe before the gap, cycle {}: {hung_calls:?}",
            at + 1
        );
    }
    assert_eq!(hung_calls[4], ["c00"], "{hung_calls:?}");
    assert_eq!(hung_calls[5], ["c01"], "{hung_calls:?}");
    assert_eq!(hung_calls[6], ["c02"], "{hung_calls:?}");
    assert!(hung_calls[7].is_empty(), "{hung_calls:?}");
    assert_eq!(
        hung_calls[8],
        ["c00"],
        "the round begins again: {hung_calls:?}"
    );
}

/// A paused container and a restarting one are LIVE: the engine's list without `all` has them, the old docker
/// groups were made of them, and a paused container answers stats as usual. They get a stats call and their
/// stats; exited, created, removing and dead containers get none.
#[tokio::test(start_paused = true)]
async fn paused_and_restarting_containers_get_stats_and_exited_ones_do_not() {
    let mut containers = running(1);
    for (id, state) in [
        ("p01", "paused"),
        ("s01", "restarting"),
        ("x01", "exited"),
        ("x02", "created"),
        ("x03", "removing"),
        ("x04", "dead"),
    ] {
        containers.push(listed(id, state));
    }
    let fake = Fake::with(containers);
    let published = cycle(&mut standard(), &fake).await;

    let mut called = fake.called();
    called.sort();
    assert_eq!(called, ["c00", "p01", "s01"]);
    assert_eq!(published.infos.len(), 7);
    assert_eq!(by_id(&published, "p01").memory_mib, 64.0);
    assert_eq!(
        by_id(&published, "p01").state,
        ContainerState::Paused as i32
    );
    assert_eq!(
        by_id(&published, "s01").state,
        ContainerState::Restarting as i32
    );
    assert_eq!(by_id(&published, "x01").memory_mib, 0.0);
    assert_eq!((published.report.fresh, published.report.missing), (3, 0));
    let groups = published.docker_groups();
    let mut groups: Vec<String> = groups.into_iter().map(|g| g.group_id).collect();
    groups.sort();
    assert_eq!(groups, ["c00-name", "p01-name", "s01-name"]);
}

/// A container that is paused between two cycles keeps its memory: its counters stay, so the CPU of the
/// answer in the next cycle is a delta (here 20 %, as in the one-shot test) and not a first answer (0 %).
#[tokio::test(start_paused = true)]
async fn a_container_that_gets_paused_keeps_the_counters_of_its_cpu() {
    let fake = Fake::with(running(1));
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(1_000_000_000, 100_000_000_000, 64),
        ),
    );
    let mut sweep = standard();
    cycle(&mut sweep, &fake).await;
    fake.set_list(Ok(Some(vec![listed("c00", "paused")])));
    fake.answer(
        "c00",
        Answer::After(
            Duration::from_millis(10),
            one_shot(1_050_000_000, 101_000_000_000, 64),
        ),
    );
    let second = cycle(&mut sweep, &fake).await;
    let cpu = by_id(&second, "c00").cpu_pct;
    assert!((cpu - 20.0).abs() < 1e-9, "cpu was {cpu}");
}
