//! The collector registry (VEZHA-208 S1): the collectors of a stream, in the order they were
//! registered, and which of them are switched on.
//!
//! It replaces the hard-wired flags of `metrics::CollectorManager`. The backend's list of
//! `CollectionFeature`s ([`CollectorRegistry::apply_features`]; an empty list means every collector)
//! and a direct call ([`CollectorRegistry::set_enabled`]) switch collectors on and off; a collector
//! that goes on or off is told ([`Collector::on_enable`], [`Collector::on_disable`]) so that it
//! starts or stops its background work. Dropping the registry switches everything off, as dropping
//! the old manager did (a fresh registry is made for every stream; a stream that ended must not
//! leave threads behind).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use super::collector::{Collector, CollectorSpec, Platform};

struct Entry {
    collector: Arc<dyn Collector>,
    spec: CollectorSpec,
    enabled: bool,
}

/// Why a collector was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registered {
    /// In the registry, switched off until a feature list or a direct call switches it on.
    Added,
    /// The collector does not exist on this platform: left out, not an error.
    WrongPlatform,
    /// Another collector has the id: left out.
    DuplicateId,
}

pub struct CollectorRegistry {
    platform: Platform,
    entries: Mutex<Vec<Entry>>,
}

impl CollectorRegistry {
    pub fn new(platform: Platform) -> Self {
        Self {
            platform,
            entries: Mutex::new(Vec::new()),
        }
    }

    fn entries(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Add a collector after the ones already there. It starts switched off.
    pub fn register(&self, collector: Arc<dyn Collector>) -> Registered {
        let spec = collector.describe();
        if !spec.platforms.contains(self.platform) {
            return Registered::WrongPlatform;
        }
        let mut entries = self.entries();
        if entries.iter().any(|e| e.spec.id == spec.id) {
            return Registered::DuplicateId;
        }
        entries.push(Entry {
            collector,
            spec,
            enabled: false,
        });
        Registered::Added
    }

    /// Switch collectors on or off for the features of a `ConfigUpdate`: a collector with a feature
    /// is on when the list is empty or holds the feature; a collector without one is always on.
    /// Collectors that change state are told, in registration order; a collector that does not
    /// change is not (the same list twice starts nothing again).
    pub fn apply_features(&self, features: &[i32]) {
        let set: HashSet<i32> = features.iter().copied().collect();
        let all = features.is_empty();
        let changes: Vec<(Arc<dyn Collector>, bool)> = {
            let mut entries = self.entries();
            entries
                .iter_mut()
                .filter_map(|e| {
                    // what the backend asks for does not reach a collector the operator alone switches
                    if e.spec.local_only {
                        return None;
                    }
                    let want = match e.spec.feature {
                        None => true,
                        Some(f) => all || set.contains(&f),
                    };
                    (want != e.enabled).then(|| {
                        e.enabled = want;
                        (Arc::clone(&e.collector), want)
                    })
                })
                .collect()
        };
        // told outside the lock: a hook may start a thread or a task
        for (collector, on) in changes {
            if on {
                collector.on_enable();
            } else {
                collector.on_disable();
            }
        }
    }

    /// Switch one collector on or off by id. `false` = no such collector. A collector that is
    /// already in the state asked for is not told again. (The caller outside the tests: the declarative
    /// collectors of S2, which the operator's local configuration switches, not a backend feature.)
    pub fn set_enabled(&self, id: &str, on: bool) -> bool {
        let change = {
            let mut entries = self.entries();
            let Some(e) = entries.iter_mut().find(|e| e.spec.id == id) else {
                return false;
            };
            let changed = e.enabled != on;
            e.enabled = on;
            changed.then(|| Arc::clone(&e.collector))
        };
        if let Some(collector) = change {
            if on {
                collector.on_enable();
            } else {
                collector.on_disable();
            }
        }
        true
    }

    /// Switch every collector off (the stream ended).
    pub fn disable_all(&self) {
        let enabled: Vec<Arc<dyn Collector>> = {
            let mut entries = self.entries();
            entries
                .iter_mut()
                .filter(|e| e.enabled)
                .map(|e| {
                    e.enabled = false;
                    Arc::clone(&e.collector)
                })
                .collect()
        };
        for collector in enabled {
            collector.on_disable();
        }
    }

    #[allow(dead_code)]
    pub fn is_enabled(&self, id: &str) -> bool {
        self.entries().iter().any(|e| e.spec.id == id && e.enabled)
    }

    /// Every collector's spec and whether it is on, in registration order.
    #[allow(dead_code)]
    pub fn snapshot(&self) -> Vec<(CollectorSpec, bool)> {
        self.entries()
            .iter()
            .map(|e| (e.spec.clone(), e.enabled))
            .collect()
    }

    /// The collectors that are on, with their specs, in registration order.
    pub fn enabled(&self) -> Vec<(CollectorSpec, Arc<dyn Collector>)> {
        self.entries()
            .iter()
            .filter(|e| e.enabled)
            .map(|e| (e.spec.clone(), Arc::clone(&e.collector)))
            .collect()
    }
}

impl Drop for CollectorRegistry {
    fn drop(&mut self) {
        self.disable_all();
    }
}
