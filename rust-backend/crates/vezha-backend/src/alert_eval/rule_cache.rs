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
//!   deterministic). Memory is therefore bounded by 256 rule lists;
//! * the TTL ([`RULE_CACHE_TTL_MS`], 30 s, unchanged) as the upper bound of staleness;
//! * [`invalidate`](RuleCache::invalidate): the write handlers of alert rules and groups drop the
//!   entry of THEIR cluster at once (through [`invalidate_cluster`]).
//!
//! Locking: the lock is a plain `std::sync::Mutex` that is only taken inside the synchronous
//! methods below, and never across an `.await` or a database call (a guard held over an await would
//! not compile in a spawned task). A miss is reloaded OUTSIDE the lock and installed afterwards;
//! two reloads of one cluster at the same time both finish and the entry is replaced as a
//! whole, never merged. A reload that raced with an invalidation (the invalidation counter moved
//! between the miss and the install) is returned to its caller but NOT installed, so a read that
//! began before a write can never put the pre-write rules back into the cache.
//!
//! Multi-node: the invalidation reaches the cache of THIS process only. Another node (or the
//! `alert-evaluator` service when it runs as its own process, as in `stack/stack.yml`) keeps
//! serving an entry for up to the TTL after a write; the TTL is the bound there.

use super::AlertRule;
use crate::datetime::{self, Timestamp};
use std::collections::HashMap;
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
    rules: Vec<AlertRule>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Uuid, Entry>,
    /// Counts the invalidations; a load that started at an older value is not installed.
    invalidations: u64,
}

pub(crate) struct RuleCache {
    inner: Mutex<Inner>,
    max_clusters: usize,
}

/// What a lookup found.
enum Lookup {
    Hit(Vec<AlertRule>),
    /// Reload; the value is the invalidation count at the moment of the miss.
    Miss(u64),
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

    fn lookup(&self, cluster: Uuid, now: Timestamp) -> Lookup {
        let inner = self.lock();
        match inner.entries.get(&cluster) {
            Some(entry) if is_fresh(entry, now) => Lookup::Hit(entry.rules.clone()),
            _ => Lookup::Miss(inner.invalidations),
        }
    }

    /// Installs a loaded entry unless an invalidation happened since `ticket`, or a load that
    /// began later already installed its own. Returns whether it was installed.
    fn install(
        &self,
        cluster: Uuid,
        ticket: u64,
        started: Timestamp,
        rules: Vec<AlertRule>,
        now: Timestamp,
    ) -> bool {
        let mut inner = self.lock();
        if inner.invalidations != ticket {
            return false;
        }
        if inner
            .entries
            .get(&cluster)
            .is_some_and(|held| held.fetched_at > started)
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

    /// Drops the entry of `cluster` (a rule or group of it was written) and makes every load that
    /// is in flight uninstallable.
    pub(crate) fn invalidate(&self, cluster: Uuid) {
        let mut inner = self.lock();
        inner.entries.remove(&cluster);
        inner.invalidations = inner.invalidations.wrapping_add(1);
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
) -> Result<Vec<AlertRule>, E>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Vec<AlertRule>, E>>,
{
    let started = now();
    let ticket = match cache.lookup(cluster, started) {
        Lookup::Hit(rules) => return Ok(rules),
        Lookup::Miss(ticket) => ticket,
    };
    let rules = load().await?;
    cache.install(cluster, ticket, started, rules.clone(), now());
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
