//! The offline condition's hysteresis and its closing words (VEZHA-208 E-INC-2, F-3 and F-7 of the E-INC QA review), as
//! pure functions of an injected clock.
//!
//! [`is_agent_offline`](crate::alerting_incident::is_agent_offline) says whether ONE server's column is stale at an
//! instant. A stale column is not yet an agent that is gone: a database outage longer than the cluster's threshold, an
//! ingress that starts after the evaluator, or a presence refresh that was shed leave EVERY column stale for a moment,
//! and an incident and two notices per server for that is a storm (the review measured 40 incidents and 80 notices in
//! one pass, then 80 `Resolved`). [`OfflineWatch`] holds the three guards between the passes of one evaluator process:
//!
//! 1. **No pass until some presence is fresh.** Nothing is opened (or repeated) until the newest `last_seen_at` of the
//!    whole installation is not older than the start of this evaluator: until then no agent has been able to speak to
//!    this stack since it started (the database, NATS or ingress is not up), so no silence means anything. Closing an
//!    incident is never held: a returning agent is fresh by definition.
//! 2. **Two sightings.** A server is offline for the evaluator only after it was seen stale at two passes at least
//!    [`OFFLINE_CONFIRM_SECS`] apart without a failed scan between (a failed scan forgets the first sighting): the
//!    presence refresh of a live stream is every 30 s, so one late beat can never make an incident.
//! 3. **No mass flip, per cluster and for the installation.** When more servers of one cluster than
//!    [`mass_flip_limit`] (more than the larger of [`MASS_FLIP_MIN`] and [`MASS_FLIP_PERCENT`] per cent of the
//!    cluster's servers) would open an incident at the same pass the pass holds them all and says so once; they open
//!    only if they are still stale when [`MASS_FLIP_GRACE_SECS`] have passed since the hold began (a real outage of
//!    the whole fleet is still reported, a database or network blip heals inside the grace). A hold ends when the
//!    number falls back under the limit. The same rule, with the same limit formula, the same one-time word and the
//!    same grace, applies to the servers that the clusters let through TOGETHER (E-INC-3, QF-2 of the E-INC-2 QA
//!    review: eight clusters of five are under every cluster's floor and are still forty incidents and eighty notices
//!    at one pass): the cap of one pass across clusters is `mass_flip_limit` of the number of servers of the whole
//!    installation that can be judged. A server whose own cluster's grace has run out is a real outage already
//!    waited for, and is not held a second time by the installation's rule.
//!
//! Every second a watch is given is on the DATABASE's clock (E-INC-3, QF-6): `last_seen_at` is stamped by the
//! database's `NOW()`, so the gate of the first guard compares two readings of one clock. The process's wall clock is
//! never an input; the watch learns its start as the database's reading minus the time that has elapsed since the
//! evaluator started (a duration, which a skewed wall clock cannot change): [`OfflineWatch::started_ago`].
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// How long the first sighting of a stale server must be old before a later pass may open its incident, in seconds.
pub const OFFLINE_CONFIRM_SECS: i64 = 30;

/// The floor of the mass-flip limit: up to this many servers of a cluster may open an incident at one pass.
pub const MASS_FLIP_MIN: usize = 5;

/// The share of a cluster's servers, per cent, above which a pass is a mass flip (when it is more than the floor).
pub const MASS_FLIP_PERCENT: usize = 25;

/// How long a held mass flip waits, in seconds, before the servers that are still stale open their incidents.
pub const MASS_FLIP_GRACE_SECS: i64 = 120;

/// The most servers of a cluster of `total` that may open an incident at one pass: `max(5, 25 % of total)`.
pub fn mass_flip_limit(total: usize) -> usize {
    MASS_FLIP_MIN.max(total.saturating_mul(MASS_FLIP_PERCENT) / 100)
}

/// A server whose column is stale at this pass (no open incident yet): the server and its cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleServer {
    pub server: Uuid,
    pub cluster: Uuid,
}

/// What a pass may do about the stale servers it saw.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OfflinePlan {
    /// The servers that open their incident now.
    pub open: HashSet<Uuid>,
    /// `true` while no presence is fresh since the evaluator started: the pass opens and repeats nothing.
    pub warming_up: bool,
    /// `true` on the FIRST pass that is warming up (to log it once).
    pub warming_up_first: bool,
    /// The clusters whose mass flip is held since this pass: (cluster, servers held, servers of the cluster), to log
    /// once.
    pub newly_held: Vec<(Uuid, usize, usize)>,
    /// The installation-wide hold that began at this pass: (servers held, servers of the installation that can be
    /// judged), to log once.
    pub newly_held_all: Option<(usize, usize)>,
}

/// The memory of the offline condition between two passes of one evaluator process.
#[derive(Debug)]
pub struct OfflineWatch {
    started_secs: i64,
    announced_warm_up: bool,
    /// server -> the second of the first pass that saw it stale.
    pending: HashMap<Uuid, i64>,
    /// cluster -> the second its mass flip was first held.
    held: HashMap<Uuid, i64>,
    /// The second the installation-wide mass flip was first held.
    held_all: Option<i64>,
}

impl OfflineWatch {
    /// A watch of an evaluator that started at `started_secs`, a reading of the DATABASE's clock in Unix seconds (the
    /// clock `last_seen_at` is stamped by).
    pub fn new(started_secs: i64) -> Self {
        Self {
            started_secs,
            announced_warm_up: false,
            pending: HashMap::new(),
            held: HashMap::new(),
            held_all: None,
        }
    }

    /// A watch of an evaluator that started `elapsed_secs` before the database's clock read `database_now_secs`: the
    /// start on the database's clock, made from one reading of it and a DURATION (the time elapsed since the start,
    /// which is the same on a clock that is wrong by an hour). A negative duration counts as none.
    pub fn started_ago(database_now_secs: i64, elapsed_secs: i64) -> Self {
        Self::new(database_now_secs.saturating_sub(elapsed_secs.max(0)))
    }

    /// The scan failed: what was seen before is not a sighting of the next pass any more.
    pub fn scan_failed(&mut self) {
        self.forget_everything();
    }

    /// The scan found no server that needs attention: no server is stale, so no sighting stands and no hold.
    pub fn nothing_stale(&mut self) {
        self.forget_everything();
    }

    fn forget_everything(&mut self) {
        self.pending.clear();
        self.held.clear();
        self.held_all = None;
    }

    /// The plan of a pass at `now_secs`. `newest_seen_secs` is the newest `last_seen_at` of every server of the
    /// installation (`None`: none was ever seen), `totals` the number of servers of each cluster that can be judged
    /// (seen at least once, not paused), `stale` the servers that are stale at this pass and have no open incident.
    /// The installation counts as the clusters of `totals`; [`OfflineWatch::plan_for`] takes its size from the caller.
    pub fn plan(
        &mut self,
        now_secs: i64,
        newest_seen_secs: Option<i64>,
        totals: &HashMap<Uuid, usize>,
        stale: &[StaleServer],
    ) -> OfflinePlan {
        let installation = totals
            .values()
            .fold(0usize, |sum, n| sum.saturating_add(*n));
        self.plan_for(now_secs, newest_seen_secs, (totals, installation), stale)
    }

    /// [`OfflineWatch::plan`] with the size of the whole installation (the servers of EVERY cluster that can be
    /// judged, also the clusters that have nothing to report at this pass): `census` is the per-cluster totals and
    /// that number.
    pub fn plan_for(
        &mut self,
        now_secs: i64,
        newest_seen_secs: Option<i64>,
        census: (&HashMap<Uuid, usize>, usize),
        stale: &[StaleServer],
    ) -> OfflinePlan {
        let (totals, installation) = census;
        if !newest_seen_secs.is_some_and(|newest| newest >= self.started_secs) {
            return self.warm_up();
        }
        let ready = self.sightings(now_secs, stale);
        self.held.retain(|cluster, _| ready.contains_key(cluster));
        let mut plan = OfflinePlan::default();
        let mut within = Vec::new();
        for (cluster, servers) in ready {
            let total = totals.get(&cluster).copied().unwrap_or(0);
            within.extend(self.judge_cluster(now_secs, (cluster, servers, total), &mut plan));
        }
        self.judge_installation(now_secs, (within, installation), &mut plan);
        plan
    }

    /// No presence is fresh since the evaluator started: nothing opens, nothing stands, the first such pass says so.
    fn warm_up(&mut self) -> OfflinePlan {
        self.scan_failed();
        let first = !self.announced_warm_up;
        self.announced_warm_up = true;
        OfflinePlan {
            warming_up: true,
            warming_up_first: first,
            ..OfflinePlan::default()
        }
    }

    /// Records the sightings of this pass (a server that is not stale any more is forgotten) and answers, per cluster,
    /// the servers whose FIRST sighting is at least [`OFFLINE_CONFIRM_SECS`] old.
    fn sightings(&mut self, now_secs: i64, stale: &[StaleServer]) -> HashMap<Uuid, Vec<Uuid>> {
        let still_stale: HashSet<Uuid> = stale.iter().map(|s| s.server).collect();
        self.pending
            .retain(|server, _| still_stale.contains(server));
        for server in &still_stale {
            self.pending.entry(*server).or_insert(now_secs);
        }
        let mut ready: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for s in stale {
            if now_secs - self.pending[&s.server] >= OFFLINE_CONFIRM_SECS {
                ready.entry(s.cluster).or_default().push(s.server);
            }
        }
        ready
    }

    /// The servers of one cluster that are ready to open (`cluster`, the servers, the cluster's size): all of them
    /// within the mass-flip limit, none inside the grace of a hold, all of them once the grace is over. The servers
    /// that are within the limit are RETURNED, for the installation's own limit to judge
    /// ([`OfflineWatch::judge_installation`]); the ones whose grace is over open at once, they have waited.
    fn judge_cluster(
        &mut self,
        now_secs: i64,
        (cluster, servers, total): (Uuid, Vec<Uuid>, usize),
        plan: &mut OfflinePlan,
    ) -> Vec<Uuid> {
        if servers.len() <= mass_flip_limit(total) {
            self.held.remove(&cluster);
            return servers;
        }
        let since = *self.held.entry(cluster).or_insert_with(|| {
            plan.newly_held.push((cluster, servers.len(), total));
            now_secs
        });
        if now_secs - since >= MASS_FLIP_GRACE_SECS {
            plan.open.extend(servers);
        }
        Vec::new()
    }

    /// The servers every cluster let through together (`within`, and the number of servers of the installation that
    /// can be judged): all of them within [`mass_flip_limit`] of that number, none inside the grace of a hold, all of
    /// them once the grace is over (E-INC-3, QF-2).
    fn judge_installation(
        &mut self,
        now_secs: i64,
        (within, installation): (Vec<Uuid>, usize),
        plan: &mut OfflinePlan,
    ) {
        if within.len() <= mass_flip_limit(installation) {
            self.held_all = None;
            plan.open.extend(within);
            return;
        }
        let since = *self.held_all.get_or_insert_with(|| {
            plan.newly_held_all = Some((within.len(), installation));
            now_secs
        });
        if now_secs - since >= MASS_FLIP_GRACE_SECS {
            plan.open.extend(within);
        }
    }
}

/// Why an open offline incident closes, which the words of its event and its notice must say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineClose {
    /// The agent spoke again after the incident opened.
    Returned,
    /// The platform paused the server: its silence is no longer an incident.
    Paused,
    /// The agent is as silent as before, but the cluster's offline threshold is now longer than its silence.
    ThresholdRaised,
}

/// Why the incident of a server closes: `seen_secs` is its `last_seen_at`, `opened_secs` the second the incident
/// opened (an agent that has not been seen since is not back).
pub fn offline_close_reason(paused: bool, seen_secs: i64, opened_secs: i64) -> OfflineClose {
    if paused {
        OfflineClose::Paused
    } else if seen_secs > opened_secs {
        OfflineClose::Returned
    } else {
        OfflineClose::ThresholdRaised
    }
}

impl OfflineClose {
    /// The message of the `AutoResolved` event.
    pub fn event_message(self) -> &'static str {
        match self {
            OfflineClose::Returned => "The agent is back online",
            OfflineClose::Paused => {
                "The server was paused by the platform: its silence is not an incident while it is paused"
            }
            OfflineClose::ThresholdRaised => {
                "The cluster's offline threshold is now longer than the agent's silence; \
                 the agent has not reported again"
            }
        }
    }

    /// The text of the `Resolved` notice, after the server's name.
    pub fn notice_text(self) -> &'static str {
        match self {
            OfflineClose::Returned => "the agent is back online",
            OfflineClose::Paused => {
                "the server was paused by the platform (the agent has not reported again)"
            }
            OfflineClose::ThresholdRaised => {
                "the offline threshold of the cluster is now longer than the agent's silence \
                 (the agent has not reported again)"
            }
        }
    }
}
