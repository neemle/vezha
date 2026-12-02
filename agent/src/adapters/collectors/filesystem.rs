//! Filesystems: total and free space and the free percent per mount (VEZHA-208 S1: the collector of
//! `metrics/filesystem.rs`, over the `PlatformProbe`). Virtual filesystems and system mounts are
//! left out: they would make misleading alert evaluations.

use std::collections::HashMap;
use std::sync::Arc;

use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::PlatformProbe;
use crate::wire::{CollectionFeature, MetricPoint};

/// Filesystem types to skip: virtual, tiny, or container-internal.
const SKIP_FS_TYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "overlay",
    "squashfs",
    "fuse.snapfuse",
    "nsfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "securityfs",
    "pstore",
    "efivarfs",
    "bpf",
    "tracefs",
    "debugfs",
    "hugetlbfs",
    "mqueue",
    "configfs",
    "fusectl",
    "ramfs",
    "autofs",
];

const SKIP_MOUNT_PREFIXES: &[&str] = &[
    "/boot",
    "/snap",
    "/sys",
    "/proc",
    "/dev",
    "/run",
    "/var/lib/docker",
];

pub(super) fn should_skip(mount: &str, fs_type: &str) -> bool {
    if SKIP_FS_TYPES
        .iter()
        .any(|t| fs_type.eq_ignore_ascii_case(t))
    {
        return true;
    }
    if SKIP_MOUNT_PREFIXES.iter().any(|p| mount.starts_with(p)) {
        return true;
    }
    false
}

pub struct FilesystemCollector {
    probe: Arc<dyn PlatformProbe>,
}

impl FilesystemCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>) -> Self {
        Self { probe }
    }
}

impl Collector for FilesystemCollector {
    fn describe(&self) -> CollectorSpec {
        CollectorSpec::native("filesystem", Some(CollectionFeature::Filesystem as i32))
    }

    /// Per mount: `fs.total_mib`, `fs.free_mib`, `fs.free_pct` (`{mount}`), in that order.
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut metrics = Vec::new();
        for fs in self.probe.filesystems() {
            if should_skip(&fs.mount, &fs.fs_type) {
                continue;
            }
            let total_mib = fs.total_bytes as f64 / (1024.0 * 1024.0);
            // available space can exceed the total on Linux (reserved blocks)
            let free_mib = (fs.available_bytes as f64 / (1024.0 * 1024.0)).min(total_mib);
            let free_pct = if total_mib > 0.0 {
                ((free_mib / total_mib) * 100.0).min(100.0)
            } else {
                0.0
            };
            let labels = HashMap::from([("mount".to_string(), fs.mount)]);
            metrics.push(MetricPoint {
                metric_key: "fs.total_mib".to_string(),
                labels: labels.clone(),
                value: total_mib,
            });
            metrics.push(MetricPoint {
                metric_key: "fs.free_mib".to_string(),
                labels: labels.clone(),
                value: free_mib,
            });
            metrics.push(MetricPoint {
                metric_key: "fs.free_pct".to_string(),
                labels,
                value: free_pct,
            });
        }
        Samples::metrics(metrics)
    }
}

#[cfg(test)]
mod tests {
    use super::should_skip;

    #[test]
    fn virtual_filesystems_and_system_mounts_are_skipped() {
        for fs in [
            "tmpfs",
            "devtmpfs",
            "overlay",
            "squashfs",
            "fuse.snapfuse",
            "nsfs",
            "proc",
            "sysfs",
            "cgroup",
            "cgroup2",
            "devpts",
            "securityfs",
            "pstore",
            "efivarfs",
            "bpf",
            "tracefs",
            "debugfs",
            "hugetlbfs",
            "mqueue",
            "configfs",
            "fusectl",
            "ramfs",
            "autofs",
        ] {
            assert!(should_skip("/data", fs), "{fs}");
        }
        // the type is compared without case
        assert!(should_skip("/data", "TMPFS"));
        for mount in [
            "/boot",
            "/boot/efi",
            "/snap/core",
            "/sys/fs",
            "/proc/x",
            "/dev/shm",
            "/run/user/1000",
            "/var/lib/docker/overlay2",
        ] {
            assert!(should_skip(mount, "ext4"), "{mount}");
        }
        for (mount, fs) in [
            ("/", "ext4"),
            ("/home", "xfs"),
            ("/mnt/data", "btrfs"),
            ("C:\\", "NTFS"),
            ("/var/lib", "ext4"),
        ] {
            assert!(!should_skip(mount, fs), "{mount} {fs}");
        }
        // a prefix match, not a path match: /bootleg starts with /boot
        assert!(should_skip("/bootleg", "ext4"));
    }
}
