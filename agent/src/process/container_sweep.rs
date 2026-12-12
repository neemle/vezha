//! The container sweep (VEZHA-208 E-CONT): the list of containers of the engine, and their stats, one
//! cycle at a time.
//!
//! The old collector asked for the stats of EVERY container at once and dropped the whole list when the
//! slowest answer was not there within 5 s. A host with 30 containers has a `stats?stream=false` call per
//! container that waits 1 to 2 s for its second sample, and the engine serves them one after the other
//! under load: the budget was missed on every cycle and the page showed "0 containers" (the E2E finding 2
//! of VEZHA-208). The rules of this sweep:
//!
//! * the list is cheap and is ALWAYS published: every listed container goes out with its identity, state,
//!   image, ports and health, whatever happened to its stats;
//! * the stats are fetched `concurrency` at a time, each call with its own time limit, all of them within
//!   the budget of the cycle. A slow or hung container holds ONE slot for at most its limit; the others
//!   go past it (no head-of-line blocking);
//! * the containers are visited in this order (`fetch_order`): the ones whose last calls did not fail
//!   first, never answered before answered, then answered longest ago, then tried longest ago. A cycle that
//!   ran out of budget so leaves the rest at the head of the next one and every container gets fresh stats
//!   over a few cycles (a round robin that survives containers coming and going: no cursor to keep in step).
//!   A container whose last call failed, ran into its own limit, or was cut by the end of the budget after it
//!   had run for half of the base limit (E-CONT-3, F10 and F11) has a STRIKE (cleared by an answer) and
//!   goes after all the others: containers that hang for good cannot use up the budget in front of the
//!   healthy ones (VEZHA-208 E-CONT-2, QA finding F1: with 12 or more of them no healthy container was
//!   called at all). It is still called every cycle after the others, and one of them, the one tried longest
//!   ago, is called FIRST once it has waited `PROBE_GAP` cycles, so a container that recovered is found even
//!   when the healthy ones use the whole budget; as long as the probes are answered the number of probes a
//!   cycle makes doubles (1, 2, 4), so a burst of struck containers is over in a few cycles (E-CONT-3, F12:
//!   [`next_probe_quota`]);
//! * a container is "live" when the engine lists it as running, paused or restarting (what the old
//!   `/containers/json` without `all` listed, and what the docker groups of the process page were made of);
//!   exited, created, removing and dead containers cost no call;
//! * the call is `stream=false&one-shot=true`: the engine answers at once, from ONE sample. A one-shot
//!   answer has an empty `precpu_stats`, so the CPU is the delta against the counters of this container's
//!   previous answer (kept here); an engine that does not know `one-shot` (before API 1.41) answers with
//!   two samples and its own `precpu_stats`, which is used as it always was, and the slower answer
//!   gets a longer limit;
//! * a container whose stats missed the cycle keeps the values of its last answer for `carry_cycles`
//!   cycles; after that (or if it never had any) it goes out with zeros. The wire has no "no value"
//!   for a double: the report ([`CycleReport`]) says how many containers are in that state.
//!
//! The engine is a trait, so that the tests drive the sweep with a fake one on a clock they move.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;

use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
use futures::FutureExt;
use serde_json::Value;
use tokio::time::{timeout, timeout_at, Instant};

use super::docker::{
    compute_blkio, container_name, docker_get_status_max, docker_socket_exists, docker_socket_path,
    extract_health_status, online_cpus, parse_container_state, parse_ports, MAX_ENGINE_ANSWER,
    MAX_OBJECT_ANSWER,
};
use super::docker_input::validate_container_id;
use crate::wire::{
    ContainerInfo, ContainerState, MetricPoint, ProcessGroupKind, ProcessGroupSample,
};

/// Cycles a container keeps the values of its last stats when its stats miss a cycle.
const CARRY_CYCLES: u64 = 5;
/// Consecutive cycles whose list failed that keep publishing the last list before it is emptied.
const KEEP_ON_LIST_FAILURE: u32 = 3;
/// Cycles a container with a strike waits since its last call before it is called FIRST (a probe, at most
/// one container per cycle): the way back for a container that recovered while the healthy ones took the
/// whole budget.
const PROBE_GAP: u64 = 4;
/// The most probes (struck containers called first) one cycle makes, before the cap by the width of the sweep
/// (`Sweep::probe_cap`). The schedule of the number of probes is [`next_probe_quota`].
const MAX_PROBES: usize = 4;
/// Cycles between two warnings about a slow list (VEZHA-208 E-CONT-4, QA finding F-2): the first slow list of a
/// stretch warns at once, then at most one warning every `LIST_CLIFF_WARN_EVERY` cycles however many cycles are slow.
const LIST_CLIFF_WARN_EVERY: u64 = 30;

/// How many cycles had a list over the cliff ([`Sweep::list_cliff`]) since the agent started (VEZHA-208 E-CONT-4, QA
/// finding F-2). Every such cycle counts; the warning is rate-limited ([`list_cliff_warning_due`]).
static LIST_CLIFF_CYCLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The number of sweep cycles whose list took longer than the cliff (the part of the budget after which a hung
/// container can no longer earn a strike, so hung containers starve healthy ones) since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn list_cliff_cycles() -> u64 {
    LIST_CLIFF_CYCLES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether the warning about a slow list is due in cycle `cycle_no`: never warned yet, or the last warning was
/// `LIST_CLIFF_WARN_EVERY` cycles ago or more. Pure.
pub(super) fn list_cliff_warning_due(cycle_no: u64, last_warned: Option<u64>) -> bool {
    last_warned.is_none_or(|at| cycle_no.saturating_sub(at) >= LIST_CLIFF_WARN_EVERY)
}

/// The number of probes the NEXT cycle may make (VEZHA-208 E-CONT-3, QA finding F12). The schedule, in full:
///
/// * it starts at 1 (and is 1 in every cycle that follows a cycle with no probe);
/// * after a cycle in which every probe was answered it doubles, up to `cap`: 1, 2, 4, 4, ...;
/// * after a cycle in which any probe failed, hung or was cut (`answered < probed`) it is 1 again.
///
/// A burst of containers that were struck together (a load spike) is so probed 1, 2, 4, 4, ... a cycle and is
/// back in about a third of the cycles the one-a-cycle probe took, while containers that hang for good cost one
/// probe a cycle (the quota never leaves 1 while a probe hangs) and, at the worst, `cap` slots of one cycle.
pub(super) fn next_probe_quota(quota: usize, cap: usize, probed: usize, answered: usize) -> usize {
    match (probed, answered == probed) {
        (0, _) | (_, false) => 1,
        (_, true) => quota.saturating_mul(2).min(cap).max(1),
    }
}

/// What the list call found.
pub(crate) enum Listing {
    /// No engine on this host (no socket): nothing to publish, no self-metrics.
    NoEngine,
    /// The containers, as the engine lists them (`/containers/json?all=true`).
    Containers(Vec<Value>),
}

/// The container engine, as far as the sweep needs it.
pub(crate) trait Engine {
    fn list(&self) -> impl Future<Output = Result<Listing, String>> + Send;
    /// The JSON of one stats answer of the container.
    fn stats(&self, id: &str) -> impl Future<Output = Result<Value, String>> + Send;
}

/// How a sweep is bounded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SweepConfig {
    /// The cycle starts no stats call after this long from its start and gives up the calls in flight.
    budget: Duration,
    /// Stats calls in flight at once.
    concurrency: usize,
    /// The limit of one stats call (twice as long for an engine that answers with two samples).
    stats_timeout: Duration,
    /// The limit of the list call.
    list_timeout: Duration,
}

impl SweepConfig {
    pub(crate) fn bounded(
        budget: Duration,
        concurrency: usize,
        stats_timeout: Duration,
        list_timeout: Duration,
    ) -> Self {
        Self {
            budget,
            concurrency,
            stats_timeout,
            list_timeout,
        }
    }
}

/// The values of one answer (zeros are what the wire carries for "none").
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct ContainerStats {
    pub cpu_pct: f64,
    pub mem_mib: f64,
    pub mem_limit_mib: f64,
    pub read_kib: f64,
    pub write_kib: f64,
}

/// The cumulative CPU counters of an answer: what a one-shot CPU percentage is a delta of.
#[derive(Debug, Clone, Copy, PartialEq)]
struct CpuCounters {
    total: f64,
    system: f64,
}

/// What the sweep remembers of a container between cycles.
#[derive(Default)]
struct Memory {
    stats: Option<ContainerStats>,
    counters: Option<CpuCounters>,
    /// The cycle of the last answer (0 = none).
    sampled: u64,
    /// The cycle a call was last started for it (0 = never): the order of the next cycle.
    attempted: u64,
    /// Calls in a row that failed, ran into their own limit, or were cut by the end of the budget after they
    /// had run for at least half of the base limit (a call cut earlier is no strike: it only came too late).
    strikes: u32,
}

/// A listed container.
struct Entry {
    id: String,
    info: Value,
    /// Running, paused or restarting: the containers the engine lists without `all`.
    live: bool,
}

impl Entry {
    fn from_json(info: Value) -> Option<Self> {
        let id = info["Id"].as_str().filter(|id| !id.is_empty())?.to_string();
        let state = parse_container_state(&info);
        let live = [
            ContainerState::Running,
            ContainerState::Paused,
            ContainerState::Restarting,
        ]
        .iter()
        .any(|live| state == *live as i32);
        Some(Self { id, info, live })
    }
}

/// How a live container's stats stand in a cycle's list.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    Fresh,
    Carried,
    Missing,
    NotLive,
}

/// What one cycle did, for the self-metrics and the logs.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct CycleReport {
    /// Containers in the list (every state).
    pub listed: usize,
    /// Live containers whose stats are from this cycle.
    pub fresh: usize,
    /// Live containers published with the values of an earlier answer.
    pub carried: usize,
    /// Live containers published with no values (zeros).
    pub missing: usize,
    /// Stats calls that hit their limit or were given up at the end of the budget.
    pub timed_out: usize,
    /// Stats calls the engine answered with an error (or with something that is not stats).
    pub failed: usize,
    /// Live containers no call was started for before the budget was spent.
    pub deferred: usize,
    /// How long the cycle took, on the clock the sweep runs on.
    pub duration: Duration,
    /// The list call failed or timed out: the list is the previous one (or empty).
    pub list_failed: bool,
    /// An engine has answered the list call at least once (no self-metrics before that).
    engine_seen: bool,
}

impl CycleReport {
    /// The self-metrics of the collector: how many containers were listed, how many have fresh stats, how many
    /// calls timed out, how many live containers have no fresh stats, how long the cycle took.
    pub(crate) fn metrics(&self) -> Vec<MetricPoint> {
        if !self.engine_seen {
            return Vec::new();
        }
        let point = |key: &str, value: f64| MetricPoint {
            metric_key: format!("agent.docker.{key}"),
            labels: HashMap::new(),
            value,
        };
        vec![
            point("containers_listed", self.listed as f64),
            point("stats_fresh", self.fresh as f64),
            point("stats_timed_out", self.timed_out as f64),
            point("stats_unavailable", (self.carried + self.missing) as f64),
            point("cycle_ms", self.duration.as_secs_f64() * 1000.0),
        ]
    }

    fn count(&mut self, source: Source) {
        match source {
            Source::Fresh => self.fresh += 1,
            Source::Carried => self.carried += 1,
            Source::Missing => self.missing += 1,
            Source::NotLive => {}
        }
    }
}

/// A cycle's answer: the containers to publish and what the cycle did.
#[derive(Debug, Clone, Default)]
pub(crate) struct Published {
    pub infos: Vec<ContainerInfo>,
    /// The ids of the live containers whose stats are in `infos` (fresh or carried).
    pub measured: HashSet<String>,
    pub report: CycleReport,
}

impl Published {
    /// The docker groups of the process list: one per live container that has stats (a group with no
    /// stats would be a group of zeros, which the process list ranks by CPU; the container list is where
    /// a container without stats is shown).
    pub(crate) fn docker_groups(&self) -> Vec<ProcessGroupSample> {
        let measured = self
            .infos
            .iter()
            .filter(|c| self.measured.contains(&c.container_id));
        measured.map(docker_group_of).collect()
    }
}

fn docker_group_of(info: &ContainerInfo) -> ProcessGroupSample {
    let point = |key: &str, value: f64| MetricPoint {
        metric_key: key.to_string(),
        labels: HashMap::new(),
        value,
    };
    let labels = [
        ("image", &info.image),
        ("stack", &info.stack_name),
        ("service", &info.service_name),
    ];
    ProcessGroupSample {
        group_kind: ProcessGroupKind::Docker as i32,
        group_id: info.name.clone(),
        labels: labels
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect(),
        metrics: vec![
            point("proc.cpu_pct", info.cpu_pct),
            point("proc.rss_mib", info.memory_mib),
            point("proc.read_kib_s", info.read_kib_s),
            point("proc.write_kib_s", info.write_kib_s),
        ],
        is_watched: false,
    }
}

/// How one stats call ended.
enum Probe {
    Stats(Value),
    Failed,
    TimedOut,
}

#[derive(Default)]
struct Tally {
    fresh: usize,
    timed_out: usize,
    failed: usize,
    deferred: usize,
}

/// The state of a sweep between cycles.
pub(crate) struct Sweep {
    config: SweepConfig,
    cycle_no: u64,
    memory: HashMap<String, Memory>,
    /// The last engine answer had two samples (an engine without `one-shot`): its calls are slower.
    two_samples: bool,
    list_failures: u32,
    engine_seen: bool,
    last: Option<Published>,
    /// How many probes the next cycle may make ([`next_probe_quota`]).
    probe_quota: usize,
    /// Cycles of this sweep whose list took longer than [`Sweep::list_cliff`].
    list_cliff_cycles: u64,
    /// The cycle of the last warning about a slow list.
    list_cliff_warned: Option<u64>,
    /// How many warnings about a slow list this sweep has logged.
    list_cliff_warnings: u64,
}

impl Sweep {
    pub(crate) fn new(config: SweepConfig) -> Self {
        Self {
            config,
            cycle_no: 0,
            memory: HashMap::new(),
            two_samples: false,
            probe_quota: 1,
            list_failures: 0,
            engine_seen: false,
            last: None,
            list_cliff_cycles: 0,
            list_cliff_warned: None,
            list_cliff_warnings: 0,
        }
    }

    /// How long the LIST may take before it is too slow (VEZHA-208 E-CONT-4, QA finding F-2): the budget less
    /// [`Sweep::cut_strike_after`]. A call that starts when the list ends has the rest of the budget; one the end of
    /// the budget cuts before it has run for `cut_strike_after` is no strike, so with a list over this edge a hung
    /// container never earns one and 12 or more of them starve every healthy container (E-CONT-2, F1 again). The edge
    /// is a cliff, not a slope: at 3.000 s of a 4 s budget the starvation heals, at 3.001 s it does not.
    pub(super) fn list_cliff(&self) -> Duration {
        self.config.budget.saturating_sub(self.cut_strike_after())
    }

    /// A list that took `took`: over the cliff it is counted, and warned about, at most once in
    /// `LIST_CLIFF_WARN_EVERY` cycles.
    fn note_list_time(&mut self, took: Duration) {
        if took <= self.list_cliff() {
            return;
        }
        self.list_cliff_cycles += 1;
        let total = LIST_CLIFF_CYCLES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if !list_cliff_warning_due(self.cycle_no, self.list_cliff_warned) {
            return;
        }
        self.list_cliff_warned = Some(self.cycle_no);
        self.list_cliff_warnings += 1;
        tracing::warn!(
            list_ms = took.as_millis() as u64,
            budget_ms = self.config.budget.as_millis() as u64,
            cliff_ms = self.list_cliff().as_millis() as u64,
            slow_list_cycles_total = total,
            "container list took more than {} ms of the {} ms budget: stats calls of hung containers can no longer earn a strike, so they may starve the healthy ones (repeats at most every {LIST_CLIFF_WARN_EVERY} cycles)",
            self.list_cliff().as_millis(),
            self.config.budget.as_millis(),
        );
    }

    /// The cycles of this sweep whose list was over the cliff (for the tests).
    #[cfg(test)]
    pub(super) fn list_cliff_cycles(&self) -> u64 {
        self.list_cliff_cycles
    }

    /// The warnings about a slow list this sweep has logged (for the tests).
    #[cfg(test)]
    pub(super) fn list_cliff_warnings(&self) -> u64 {
        self.list_cliff_warnings
    }

    /// One cycle. `None`: this host has no engine (publish nothing).
    pub(crate) async fn cycle<E: Engine + Sync>(&mut self, engine: &E) -> Option<Published> {
        let started = Instant::now();
        self.cycle_no += 1;
        let entries = match self.list(engine).await {
            Ok(Some(entries)) => {
                self.note_list_time(started.elapsed());
                entries
            }
            Ok(None) => return None,
            Err(()) => return Some(self.list_failed(started)),
        };
        self.engine_seen = true;
        self.list_failures = 0;
        self.forget_gone(&entries);
        let (order, probes) = self.fetch_order(&entries);
        let tally = self.fetch(engine, order, started).await;
        self.settle_probes(&probes);
        let published = self.publish(&entries, &tally, started);
        self.last = Some(published.clone());
        Some(published)
    }

    async fn list<E: Engine>(&self, engine: &E) -> Result<Option<Vec<Entry>>, ()> {
        match timeout(self.config.list_timeout, engine.list()).await {
            Ok(Ok(Listing::NoEngine)) => Ok(None),
            Ok(Ok(Listing::Containers(raw))) => {
                Ok(Some(raw.into_iter().filter_map(Entry::from_json).collect()))
            }
            Ok(Err(e)) => {
                tracing::debug!("Container list unavailable: {e}");
                Err(())
            }
            Err(_) => {
                tracing::debug!("Container list timed out");
                Err(())
            }
        }
    }

    /// The list failed: the last list stays for a few cycles (a blip of the engine is not "no containers").
    fn list_failed(&mut self, started: Instant) -> Published {
        self.list_failures += 1;
        let keep = self.list_failures <= KEEP_ON_LIST_FAILURE;
        let mut held = match (&self.last, keep) {
            (Some(last), true) => last.clone(),
            _ => Published::default(),
        };
        held.report.list_failed = true;
        held.report.engine_seen = self.engine_seen;
        held.report.duration = started.elapsed();
        held
    }

    /// Containers that left the list, and stopped ones, start from nothing when they are seen live again.
    fn forget_gone(&mut self, entries: &[Entry]) {
        let live: HashSet<&str> = entries
            .iter()
            .filter(|e| e.live)
            .map(|e| e.id.as_str())
            .collect();
        self.memory.retain(|id, _| live.contains(id.as_str()));
    }

    /// The live containers: the ones without a strike first, among them the ones never answered, then the
    /// one answered longest ago, among equals the one tried longest ago (a stable sort: the list's order
    /// among the rest); then the ones with a strike in the same order. Sorting by the last TRY alone would
    /// send a container whose call was given up to the back of the queue behind ones it has just served, and
    /// leave it there. The probes (`probes_due`) go in front of all of them. Returns the order and the probes.
    fn fetch_order(&self, entries: &[Entry]) -> (Vec<String>, Vec<String>) {
        let mut live: Vec<&Entry> = entries.iter().filter(|e| e.live).collect();
        live.sort_by_key(|e| {
            let memory = self.memory.get(&e.id);
            memory.map_or((false, 0, 0), |m| (m.strikes > 0, m.sampled, m.attempted))
        });
        let mut order: Vec<String> = live.into_iter().map(|e| e.id.clone()).collect();
        let probes = self.probes_due(&order);
        order.retain(|id| !probes.contains(id));
        order.splice(0..0, probes.iter().cloned());
        (order, probes)
    }

    /// The containers to call first although they have a strike: the ones tried longest ago among those that
    /// have waited `PROBE_GAP` cycles since their last call, at most `probe_quota` of them (one in a cycle until
    /// probes are answered: [`next_probe_quota`]), so containers that hang for good cost one slot of the cycle
    /// and not the whole budget.
    fn probes_due(&self, order: &[String]) -> Vec<String> {
        let waited =
            |m: &Memory| m.strikes > 0 && self.cycle_no.saturating_sub(m.attempted) >= PROBE_GAP;
        let mut due: Vec<(u64, usize)> = order
            .iter()
            .enumerate()
            .filter_map(|(at, id)| {
                self.memory
                    .get(id)
                    .filter(|m| waited(m))
                    .map(|m| (m.attempted, at))
            })
            .collect();
        due.sort_unstable();
        due.truncate(self.probe_quota);
        due.into_iter().map(|(_, at)| order[at].clone()).collect()
    }

    /// The most probes a cycle may make: [`MAX_PROBES`], and always a slot left for the other containers.
    pub(super) fn probe_cap(&self) -> usize {
        MAX_PROBES
            .min(self.config.concurrency.saturating_sub(1))
            .max(1)
    }

    /// The number of probes the next cycle may make (for the tests of the schedule).
    #[cfg(test)]
    pub(super) fn probe_quota(&self) -> usize {
        self.probe_quota
    }

    /// The cycle is over: the quota of the next one follows from how the probes of this one ended.
    fn settle_probes(&mut self, probes: &[String]) {
        let answered = probes
            .iter()
            .filter(|id| {
                let memory = self.memory.get(*id);
                memory.is_some_and(|m| m.sampled == self.cycle_no)
            })
            .count();
        self.probe_quota =
            next_probe_quota(self.probe_quota, self.probe_cap(), probes.len(), answered);
    }

    fn call_limit(&self) -> Duration {
        match self.two_samples {
            true => self.config.stats_timeout * 2,
            false => self.config.stats_timeout,
        }
    }

    async fn fetch<E: Engine + Sync>(
        &mut self,
        engine: &E,
        order: Vec<String>,
        started: Instant,
    ) -> Tally {
        let deadline = started + self.config.budget;
        let mut round = Round::new(order, deadline, self.config.concurrency, self.call_limit());
        let mut tally = Tally::default();
        loop {
            for id in round.fill(engine) {
                self.memory.entry(id).or_default().attempted = self.cycle_no;
            }
            if round.flight.is_empty() || !self.step(&mut round, deadline, &mut tally).await {
                break;
            }
        }
        tally.deferred = round.queue.len();
        tally
    }

    /// Waits for the next call in flight to end (true) or for the end of the budget (false: the calls still in
    /// flight are given up, and the ones that had run long enough get a strike).
    async fn step(&mut self, round: &mut Round<'_>, deadline: Instant, tally: &mut Tally) -> bool {
        match timeout_at(deadline, round.flight.next()).await {
            Ok(Some((id, probe))) => {
                round.begun.remove(&id);
                self.record(&id, probe, tally);
                true
            }
            Ok(None) => false,
            Err(_) => {
                tally.timed_out += round.flight.len();
                self.strike_the_cut(round);
                false
            }
        }
    }

    /// How long a call must have run, when the end of the budget cuts it, to be a strike: half of the BASE limit
    /// (VEZHA-208 E-CONT-3, QA findings F10 and F11). A call that only started late (the budget was nearly
    /// spent) has done nothing wrong; one that had run this long and had no answer is a hung container as much
    /// as one that ran into its own limit. Without this, a slow list (the budget is counted from the start of the
    /// cycle) or an engine with two samples (the call limit doubles to the length of the budget) left every call of
    /// a hung container cut by the budget BEFORE its own limit, so none was ever a strike and 12 hung containers
    /// starved all the others. Half of the base limit, not of the doubled one: a call started at 2.1 s of a 4 s
    /// budget with a 2 s limit runs 1.9 s, which a full limit as the threshold would not reach.
    pub(super) fn cut_strike_after(&self) -> Duration {
        self.config.stats_timeout / 2
    }

    /// The calls in flight at the end of the budget: the ones that had run for `cut_strike_after` get a strike.
    fn strike_the_cut(&mut self, round: &Round<'_>) {
        let threshold = self.cut_strike_after();
        let now = Instant::now();
        for (id, began) in &round.begun {
            if now.saturating_duration_since(*began) >= threshold {
                self.strike(id);
            }
        }
    }

    fn record(&mut self, id: &str, probe: Probe, tally: &mut Tally) {
        match probe {
            Probe::Stats(value) => {
                self.absorb(id, &value);
                tally.fresh += 1;
            }
            Probe::Failed => {
                self.strike(id);
                tally.failed += 1;
            }
            Probe::TimedOut => {
                self.strike(id);
                tally.timed_out += 1;
            }
        }
    }

    /// A call that failed, ran into its own limit, or was cut by the end of the budget after at least
    /// `cut_strike_after`.
    fn strike(&mut self, id: &str) {
        let memory = self.memory.entry(id.to_string()).or_default();
        memory.strikes = memory.strikes.saturating_add(1);
    }

    /// An answer is in: the container's values, and the counters the next one is a delta against.
    fn absorb(&mut self, id: &str, value: &Value) {
        let memory = self.memory.entry(id.to_string()).or_default();
        let cpu = cpu_pct(value, memory.counters).or(memory.stats.map(|s| s.cpu_pct));
        memory.counters = cpu_counters(&value["cpu_stats"]);
        memory.stats = Some(stats_from(value, cpu.unwrap_or(0.0)));
        memory.sampled = self.cycle_no;
        memory.strikes = 0;
        self.two_samples = engine_gave_delta(value);
    }

    fn source(&self, entry: &Entry) -> (Option<ContainerStats>, Source) {
        let memory = self.memory.get(&entry.id);
        match (
            entry.live,
            memory.and_then(|m| m.stats.map(|s| (s, m.sampled))),
        ) {
            (false, _) => (None, Source::NotLive),
            (true, Some((stats, at))) if at == self.cycle_no => (Some(stats), Source::Fresh),
            (true, Some((stats, at))) if self.cycle_no - at <= CARRY_CYCLES => {
                (Some(stats), Source::Carried)
            }
            (true, _) => (None, Source::Missing),
        }
    }

    fn publish(&self, entries: &[Entry], tally: &Tally, started: Instant) -> Published {
        let mut report = CycleReport {
            listed: entries.len(),
            timed_out: tally.timed_out,
            failed: tally.failed,
            deferred: tally.deferred,
            engine_seen: true,
            ..CycleReport::default()
        };
        let mut infos = Vec::with_capacity(entries.len());
        let mut measured = HashSet::new();
        for entry in entries {
            let (stats, source) = self.source(entry);
            report.count(source);
            if matches!(source, Source::Fresh | Source::Carried) {
                measured.insert(entry.id.clone());
            }
            infos.push(container_info_from(&entry.id, &entry.info, stats.as_ref()));
        }
        report.duration = started.elapsed();
        Published {
            infos,
            measured,
            report,
        }
    }
}

/// The calls of one cycle: a queue to start from and the calls in flight.
struct Round<'e> {
    queue: std::vec::IntoIter<String>,
    flight: FuturesUnordered<BoxFuture<'e, (String, Probe)>>,
    /// When each call in flight started (removed when it ends): the end of the budget needs to know how long
    /// the calls it cuts had run.
    begun: HashMap<String, Instant>,
    deadline: Instant,
    width: usize,
    limit: Duration,
}

impl<'e> Round<'e> {
    fn new(order: Vec<String>, deadline: Instant, width: usize, limit: Duration) -> Self {
        Self {
            queue: order.into_iter(),
            flight: FuturesUnordered::new(),
            begun: HashMap::new(),
            deadline,
            width: width.max(1),
            limit,
        }
    }

    /// Start calls until `width` are in flight, the queue is empty or the budget is spent; the ids started.
    fn fill<E: Engine + Sync>(&mut self, engine: &'e E) -> Vec<String> {
        let mut started = Vec::new();
        while self.flight.len() < self.width && Instant::now() < self.deadline {
            let Some(id) = self.queue.next() else { break };
            started.push(id.clone());
            self.begun.insert(id.clone(), Instant::now());
            self.flight.push(probe(engine, id, self.limit).boxed());
        }
        started
    }
}

async fn probe<E: Engine + Sync>(engine: &E, id: String, limit: Duration) -> (String, Probe) {
    let outcome = match timeout(limit, engine.stats(&id)).await {
        Ok(Ok(value)) if is_stats(&value) => Probe::Stats(value),
        Ok(Ok(_)) => {
            tracing::debug!("Container stats answer is not a stats object");
            Probe::Failed
        }
        Ok(Err(e)) => {
            tracing::debug!("Container stats unavailable: {e}");
            Probe::Failed
        }
        Err(_) => Probe::TimedOut,
    };
    (id, outcome)
}

/// Whether an answer is a stats object. A status 200 with `{}`, `null` or a bare error message is not one: read
/// as stats it would replace the last good values with zeros and count as fresh. (A container that stopped
/// between the list and the call does answer with a stats object, all zeros: that is stats.)
fn is_stats(answer: &Value) -> bool {
    answer["cpu_stats"].is_object() || answer["memory_stats"].is_object()
}

/// A number of an answer as it goes on the wire: the backend drops a container whole for one that is not
/// finite, and a negative figure (a page cache read a moment after the usage) has no meaning.
fn sane(value: f64) -> f64 {
    match value.is_finite() {
        true => value.max(0.0),
        false => 0.0,
    }
}

fn cpu_counters(cpu: &Value) -> Option<CpuCounters> {
    Some(CpuCounters {
        total: cpu["cpu_usage"]["total_usage"].as_f64()?,
        system: cpu["system_cpu_usage"].as_f64()?,
    })
}

/// The answer carries the engine's own `precpu_stats` (two samples), not an empty one (one-shot).
fn engine_gave_delta(stats: &Value) -> bool {
    stats["precpu_stats"]["system_cpu_usage"]
        .as_f64()
        .is_some_and(|v| v > 0.0)
}

/// The CPU percentage of an answer: the engine's own delta when it gave one, else the delta against the
/// counters of the container's previous answer; `None` when there is none (the first answer) or the
/// counters did not move forward.
fn cpu_pct(stats: &Value, previous: Option<CpuCounters>) -> Option<f64> {
    let now = cpu_counters(&stats["cpu_stats"])?;
    let base = match engine_gave_delta(stats) {
        true => cpu_counters(&stats["precpu_stats"])?,
        false => previous?,
    };
    let (used, system) = (now.total - base.total, now.system - base.system);
    let cpus = online_cpus(&stats["cpu_stats"]) as f64;
    (system > 0.0 && used >= 0.0).then(|| used / system * cpus * 100.0)
}

fn stats_from(stats: &Value, cpu_pct: f64) -> ContainerStats {
    const MIB: f64 = 1024.0 * 1024.0;
    let memory = &stats["memory_stats"];
    let mem_mib = memory["usage"]
        .as_f64()
        .map(|usage| (usage - memory["stats"]["cache"].as_f64().unwrap_or(0.0)) / MIB)
        .unwrap_or(0.0);
    let (read_kib, write_kib) = compute_blkio(stats);
    ContainerStats {
        cpu_pct: sane(cpu_pct),
        mem_mib: sane(mem_mib),
        mem_limit_mib: sane(memory["limit"].as_f64().map_or(0.0, |limit| limit / MIB)),
        read_kib: sane(read_kib),
        write_kib: sane(write_kib),
    }
}

/// The stack and the service of a container from its labels. Docker Compose: com.docker.compose.{project,service};
/// Swarm: com.docker.stack.namespace and com.docker.swarm.service.name ("stack_service": the stack prefix is
/// stripped).
fn stack_and_service(labels: &Value) -> (String, String) {
    let stack_name = labels["com.docker.compose.project"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| labels["com.docker.stack.namespace"].as_str())
        .unwrap_or_default()
        .to_string();
    let service_name = labels["com.docker.compose.service"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            labels["com.docker.swarm.service.name"]
                .as_str()
                .map(|name| name.strip_prefix(&format!("{stack_name}_")).unwrap_or(name))
        })
        .unwrap_or_default()
        .to_string();
    (stack_name, service_name)
}

/// The wire message of a listed container, with its stats (zeros when `None`).
pub(crate) fn container_info_from(
    id: &str,
    info: &Value,
    stats: Option<&ContainerStats>,
) -> ContainerInfo {
    let stats = stats.copied().unwrap_or_default();
    let (stack_name, service_name) = stack_and_service(&info["Labels"]);
    ContainerInfo {
        container_id: id.to_string(),
        name: container_name(info),
        image: info["Image"].as_str().unwrap_or_default().to_string(),
        state: parse_container_state(info),
        status: info["Status"].as_str().unwrap_or_default().to_string(),
        created: info["Created"].as_i64().unwrap_or(0),
        stack_name,
        service_name,
        ports: parse_ports(info),
        cpu_pct: stats.cpu_pct,
        memory_mib: stats.mem_mib,
        memory_limit_mib: stats.mem_limit_mib,
        health_status: extract_health_status(info),
        read_kib_s: stats.read_kib,
        write_kib_s: stats.write_kib,
    }
}

/// The engine on this host: the socket `docker_socket_path` finds (or the pipe on Windows).
pub(crate) struct LiveEngine {
    socket: String,
}

impl LiveEngine {
    pub(crate) fn detect() -> Self {
        Self::at(docker_socket_path())
    }

    pub(crate) fn at(socket: &str) -> Self {
        Self {
            socket: socket.to_string(),
        }
    }

    /// A GET whose answer is at most `max` bytes (a list: [`MAX_ENGINE_ANSWER`]; the stats of ONE container:
    /// [`MAX_OBJECT_ANSWER`], 1 MiB, VEZHA-208 E-CONT-3 F14).
    async fn get(&self, path: &str, max: usize) -> Result<String, String> {
        let (status, body) = docker_get_status_max(&self.socket, path, max)
            .await
            .map_err(|e| e.to_string())?;
        match status.is_success() {
            true => Ok(body),
            false => Err(format!("the engine answered {status}")),
        }
    }
}

impl Engine for LiveEngine {
    async fn list(&self) -> Result<Listing, String> {
        if !docker_socket_exists(&self.socket) {
            return Ok(Listing::NoEngine);
        }
        let body = self
            .get("/containers/json?all=true", MAX_ENGINE_ANSWER)
            .await?;
        serde_json::from_str(&body)
            .map(Listing::Containers)
            .map_err(|e| e.to_string())
    }

    async fn stats(&self, id: &str) -> Result<Value, String> {
        let id = validate_container_id(id).map_err(|e| e.to_string())?;
        let body = self
            .get(
                &format!("/containers/{id}/stats?stream=false&one-shot=true"),
                MAX_OBJECT_ANSWER,
            )
            .await?;
        serde_json::from_str(&body).map_err(|e| e.to_string())
    }
}
