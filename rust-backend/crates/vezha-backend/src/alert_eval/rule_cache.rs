//! The evaluator's alert-rule cache (VEZHA-114).
//!
//! Before: one slot `(cluster, fetched_at, rules)` with a 30 s TTL. A rule edit, deletion or
//! disable was not seen until the TTL ran out, and two clusters evaluated in turn evicted each
//! other, so the busy case (telemetry of several clusters) reloaded the rules from the database
//! on nearly every message.
//!
//! Now: a map from cluster id to its rules, with
//!
//! * a bound: at most [`RULE_CACHE_MAX_CLUSTERS`] clusters (256). When a cluster that is not in the
//!   map arrives at the bound, the entries past their TTL go first; if the map is still full,
//!   the entry with the OLDEST fetch time goes (ties: the smaller cluster id, so the choice is
//!   deterministic). Memory is therefore bounded by 256 rule lists; the size of one list is not
//!   bounded here (it is every rule of the cluster, as `load_rules` returns them, and it is cloned
//!   on each hit), so a cluster with very many rules costs that many rules once per cached cluster;
//! * the TTL ([`RULE_CACHE_TTL_MS`], 30 s, unchanged) as the upper bound of staleness;
//! * [`invalidate`](RuleCache::invalidate): the write handlers of alert rules and groups drop the
//!   entry of THEIR cluster at once (through [`invalidate_cluster`]).
//!
//! Locking: the lock is a plain `std::sync::Mutex` that is only taken inside the synchronous
//! methods below, and never across an `.await` or a database call (a guard held over an await would
//! not compile in a spawned task). A miss is reloaded OUTSIDE the lock and installed afterwards;
//! two reloads of one cluster at the same time both finish and the entry is replaced as a
//! whole, never merged. A reload that raced with an invalidation OF ITS CLUSTER (each load holds a
//! ticket, the invalidation voids the tickets of its cluster only) is returned to its caller but
//! NOT installed, so a read that began before a write can never put the pre-write rules back into
//! the cache; an invalidation of another cluster does not touch it.
//!
//! Multi-node: the invalidation reaches the cache of THIS process only. Another node (or the
//! `alert-evaluator` service when it runs as its own process, as in `stack/stack.yml`) keeps
//! serving an entry for up to the TTL after a write; the TTL is the bound there.

use super::EvaluatorRule;
use crate::datetime::{self, Timestamp};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use uuid::Uuid;

/// The upper bound of the staleness of an entry, in milliseconds.
pub(crate) const RULE_CACHE_TTL_MS: i64 = 30_000;

/// The most clusters the cache holds; see the eviction rule in the module documentation.
pub(crate) const RULE_CACHE_MAX_CLUSTERS: usize = 256;

struct Entry {
    /// When the load that produced `rules` BEGAN (never later than the data it holds).
    fetched_at: Timestamp,
    rules: Vec<EvaluatorRule>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Uuid, Entry>,
    /// The loads in flight per cluster, by ticket. An invalidation of a cluster voids the tickets
    /// of ITS loads (an invalidation of another cluster does not); a load whose ticket is gone is
    /// not installed. Bounded by the number of loads in flight (a ticket is removed when its
    /// load installs, fails or is dropped).
    inflight: HashMap<Uuid, HashSet<u64>>,
    next_ticket: u64,
}

pub(crate) struct RuleCache {
    inner: Mutex<Inner>,
    max_clusters: usize,
}

/// What a lookup found.
enum Lookup<'a> {
    Hit(Vec<EvaluatorRule>),
    /// Reload; the guard is the load's ticket.
    Miss(Pending<'a>),
}

/// The ticket of a load in flight. Dropping it (the load installed, failed, or its future was
/// dropped) removes the ticket from the cache.
struct Pending<'a> {
    cache: &'a RuleCache,
    cluster: Uuid,
    id: u64,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut inner = self.cache.lock();
        if let Some(tickets) = inner.inflight.get_mut(&self.cluster) {
            tickets.remove(&self.id);
            if tickets.is_empty() {
                inner.inflight.remove(&self.cluster);
            }
        }
    }
}

fn is_fresh(entry: &Entry, now: Timestamp) -> bool {
    // an entry stamped in the future (the clock stepped back) is not fresh: the TTL stays an upper bound
    (0..RULE_CACHE_TTL_MS).contains(&datetime::millis_between(now, entry.fetched_at))
}

impl RuleCache {
    pub(crate) fn new() -> Self {
        Self::with_max_clusters(RULE_CACHE_MAX_CLUSTERS)
    }

    /// A cache with another bound (the tests use a small one).
    pub(crate) fn with_max_clusters(max_clusters: usize) -> Self {
        RuleCache {
            inner: Mutex::new(Inner::default()),
            max_clusters: max_clusters.max(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // every critical section leaves the map consistent, so a poisoned lock is still usable
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lookup(&self, cluster: Uuid, now: Timestamp) -> Lookup<'_> {
        let mut inner = self.lock();
        if let Some(entry) = inner
            .entries
            .get(&cluster)
            .filter(|entry| is_fresh(entry, now))
        {
            return Lookup::Hit(entry.rules.clone());
        }
        let id = inner.next_ticket;
        inner.next_ticket = inner.next_ticket.wrapping_add(1);
        inner.inflight.entry(cluster).or_default().insert(id);
        Lookup::Miss(Pending {
            cache: self,
            cluster,
            id,
        })
    }

    /// Installs a loaded entry unless an invalidation of the cluster voided the ticket of the
    /// load, or a load that began later already installed its own. Returns whether it was
    /// installed.
    fn install(
        &self,
        ticket: &Pending<'_>,
        started: Timestamp,
        rules: Vec<EvaluatorRule>,
        now: Timestamp,
    ) -> bool {
        let cluster = ticket.cluster;
        let mut inner = self.lock();
        let valid = inner
            .inflight
            .get(&cluster)
            .is_some_and(|tickets| tickets.contains(&ticket.id));
        if !valid {
            return false;
        }
        // an entry that is not fresh any more (including one stamped in the future after the clock
        // stepped back) never blocks an install: it could not be served, and refusing here would
        // leave the cluster uncached until the clock caught up (VEZHA-114 QA)
        if inner
            .entries
            .get(&cluster)
            .is_some_and(|held| held.fetched_at > started && is_fresh(held, now))
        {
            return false;
        }
        if !inner.entries.contains_key(&cluster) && inner.entries.len() >= self.max_clusters {
            inner.entries.retain(|_, entry| is_fresh(entry, now));
            while inner.entries.len() >= self.max_clusters {
                let oldest = inner
                    .entries
                    .iter()
                    .map(|(id, entry)| (entry.fetched_at, *id))
                    .min();
                match oldest {
                    Some((_, id)) => {
                        inner.entries.remove(&id);
                    }
                    None => break,
                }
            }
        }
        inner.entries.insert(
            cluster,
            Entry {
                fetched_at: started,
                rules,
            },
        );
        true
    }

    /// Drops the entry of `cluster` (a rule or group of it was written) and voids the tickets of
    /// the loads of THAT cluster that are in flight, so they are not installed.
    pub(crate) fn invalidate(&self, cluster: Uuid) {
        let mut inner = self.lock();
        inner.entries.remove(&cluster);
        inner.inflight.remove(&cluster);
    }

    /// The clusters held right now (tests).
    #[cfg(test)]
    pub(crate) fn clusters(&self) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = self.lock().entries.keys().copied().collect();
        ids.sort();
        ids
    }
}

/// The rules of `cluster` through `cache`: served while fresh, otherwise loaded by `load` (outside
/// the lock) and installed. `now` is the clock (the tests inject theirs); a failed load is the
/// caller's to handle and leaves the cache as it was.
pub(crate) async fn rules_through<E, F, Fut>(
    cache: &RuleCache,
    cluster: Uuid,
    now: impl Fn() -> Timestamp,
    load: F,
) -> Result<Vec<EvaluatorRule>, E>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Vec<EvaluatorRule>, E>>,
{
    let started = now();
    let ticket = match cache.lookup(cluster, started) {
        Lookup::Hit(rules) => return Ok(rules),
        Lookup::Miss(ticket) => ticket,
    };
    let rules = load().await?;
    cache.install(&ticket, started, rules.clone(), now());
    Ok(rules)
}

#[cfg(test)]
mod tests;

/// The cache of this process, the one the evaluator reads and the write handlers invalidate.
pub(crate) fn global() -> &'static RuleCache {
    static CACHE: OnceLock<RuleCache> = OnceLock::new();
    CACHE.get_or_init(RuleCache::new)
}

/// Called by the write handlers of alert rules and groups, after the write, for the cluster the
/// written row belongs to. Reaches this process only (see the module documentation).
pub(crate) fn invalidate_cluster(cluster: Uuid) {
    global().invalidate(cluster);
}
