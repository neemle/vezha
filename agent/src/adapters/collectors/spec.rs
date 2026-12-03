//! The cadence and the budget of the breadth collectors (VEZHA-208 S1b), in one place.
//!
//! Two classes, the two the plan for the host metrics names:
//!
//! * **fast** (one second, like the natives): the cheap reads of a few small procfs files whose rates
//!   are worth a second of resolution (CPU states, memory and swap, the packet counters, the disk
//!   queues);
//! * **slow** (ten seconds, a first run spread over the first five): what is more expensive to read
//!   (the TCP tables, one `statvfs` per mount, the sysfs tree) or does not change in a second (sockets,
//!   inodes, sensors, pressure, uptime).
//!
//! (S1c) These are the periods of the families as the families describe themselves, and the periods
//! of the two classes of keys: `descriptors.rs` says which class each KEY is in, and `cadence.rs` runs a
//! family at the period of its fastest key and the rest at theirs, so a family that describes itself as
//! fast is registered every ten seconds when none of its keys needs the second (`network_detail`,
//! `disk_detail`).
//!
//! Both have a series budget: the scheduler cuts a run to it, and the collectors cap their entity
//! families below it (`MAX_*` in each file), so that the budget is a guard and not the rule. The budgets
//! are the documented bounds of the series the breadth can add to a sample; the natives of S1 keep
//! theirs (none).
//!
//! Timeout: five seconds for all of them. They read local files; a read that takes longer is a stuck
//! mount (a `statvfs` on a dead NFS server) and the scheduler gives up on it, once, and does not
//! start it again before it ended.

use std::time::Duration;

use crate::ports::collector::{CollectorSpec, Platforms, DEFAULT_INTERVAL};
use crate::wire::CollectionFeature;

/// How long a run of a breadth collector may take.
pub(super) const BREADTH_TIMEOUT: Duration = Duration::from_secs(5);

/// The period of the slow collectors.
pub(super) const SLOW_INTERVAL: Duration = Duration::from_secs(10);

/// The first runs of the slow collectors are spread over this long (a hash of the id).
pub(super) const SLOW_JITTER: Duration = Duration::from_secs(5);

/// A collector that runs every second. `feature` is the `CollectionFeature` of the backend that
/// switches it on and off together with the native collector of the same family.
pub(super) fn fast(id: &str, feature: CollectionFeature, series_budget: usize) -> CollectorSpec {
    CollectorSpec {
        id: id.to_string(),
        interval: DEFAULT_INTERVAL,
        timeout: BREADTH_TIMEOUT,
        jitter: Duration::ZERO,
        series_budget: Some(series_budget),
        platforms: Platforms::ALL,
        feature: Some(feature as i32),
        local_only: false,
    }
}

/// A collector that runs every ten seconds. `None` = always on (no `CollectionFeature` covers it:
/// the backend cannot switch it off; a feature of its own is a change of the contract).
pub(super) fn slow(
    id: &str,
    feature: Option<CollectionFeature>,
    series_budget: usize,
) -> CollectorSpec {
    CollectorSpec {
        id: id.to_string(),
        interval: SLOW_INTERVAL,
        timeout: BREADTH_TIMEOUT,
        jitter: SLOW_JITTER,
        series_budget: Some(series_budget),
        platforms: Platforms::ALL,
        feature: feature.map(|f| f as i32),
        local_only: false,
    }
}
