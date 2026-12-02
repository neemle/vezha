//! Inode usage per filesystem (VEZHA-208 S1b): `fs.inodes_total`, `fs.inodes_free`,
//! `fs.inodes_used_pct` per mount, every ten seconds (one `statvfs` per mount).
//!
//! The mounts are the ones the `filesystem` collector of S1 reports (the same list of mounts, the same
//! rule that leaves out virtual filesystems and system mounts), in mount-point order, at most
//! [`MAX_MOUNTS`] of them, a mount once. A filesystem with no inode table (btrfs and some FUSE ones
//! answer 0) has no inode series.

use std::collections::HashSet;
use std::sync::Arc;

use super::filesystem::should_skip;
use super::rate::{capped, percent, Points};
use super::spec::slow;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::CollectionFeature;

/// The mounts one run reports.
pub const MAX_MOUNTS: usize = 64;

/// Three series per mount: 192 at the cap.
const SERIES_BUDGET: usize = 192;

pub struct InodeCollector {
    probe: Arc<dyn PlatformProbe>,
}

impl InodeCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self { probe }
    }
}

impl Collector for InodeCollector {
    fn describe(&self) -> CollectorSpec {
        slow("inodes", Some(CollectionFeature::Filesystem), SERIES_BUDGET)
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut seen = HashSet::new();
        let mounts: Vec<String> = self
            .probe
            .filesystems()
            .into_iter()
            .filter(|fs| !should_skip(&fs.mount, &fs.fs_type))
            .map(|fs| fs.mount)
            .filter(|mount| seen.insert(mount.clone()))
            .collect();
        let (mounts, _left_out) = capped(mounts, MAX_MOUNTS, |m| m.as_str());
        let mut out = Points::new();
        for mount in mounts {
            let Some(inodes) = self.probe.inode_usage(&mount) else {
                continue;
            };
            let free = inodes.free.min(inodes.total);
            let used = inodes.total - free;
            let labels = [("mount", mount.as_str())];
            out.labelled("fs.inodes_total", &labels, inodes.total as f64);
            out.labelled("fs.inodes_free", &labels, free as f64);
            out.labelled(
                "fs.inodes_used_pct",
                &labels,
                percent(used as f64, inodes.total as f64),
            );
        }
        Samples::metrics(out.into_vec())
    }
}
