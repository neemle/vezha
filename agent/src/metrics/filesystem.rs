use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use sysinfo::Disks;

use crate::grpc::proto::MetricPoint;

// See cpu.rs for the rationale: process-global Mutex<Disks> instead
// of `thread_local!` to avoid the Rust 1.80+ Windows abort on
// thread_local destructors that touch the System allocator.
fn disks_state() -> &'static Mutex<Disks> {
    static DISKS: OnceLock<Mutex<Disks>> = OnceLock::new();
    DISKS.get_or_init(|| Mutex::new(Disks::new_with_refreshed_list()))
}

/// Mount points and filesystem types to skip — these are virtual, tiny, or
/// Docker-internal and would produce misleading alert evaluations.
const SKIP_FS_TYPES: &[&str] = &[
    "tmpfs", "devtmpfs", "overlay", "squashfs", "fuse.snapfuse",
    "nsfs", "proc", "sysfs", "cgroup", "cgroup2", "devpts",
    "securityfs", "pstore", "efivarfs", "bpf", "tracefs",
    "debugfs", "hugetlbfs", "mqueue", "configfs", "fusectl",
    "ramfs", "autofs",
];

const SKIP_MOUNT_PREFIXES: &[&str] = &[
    "/boot", "/snap", "/sys", "/proc", "/dev", "/run",
    "/var/lib/docker",
];

fn should_skip(mount: &str, fs_type: &str) -> bool {
    if SKIP_FS_TYPES.iter().any(|t| fs_type.eq_ignore_ascii_case(t)) {
        return true;
    }
    if SKIP_MOUNT_PREFIXES.iter().any(|p| mount.starts_with(p)) {
        return true;
    }
    false
}

/// Collect per-mount-point filesystem free and total space in MiB.
/// Skips virtual, boot, snap, and Docker-overlay mount points.
pub fn collect_filesystem_metrics() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();

    {
        let mut disks = disks_state().lock().unwrap_or_else(|e| e.into_inner());
        disks.refresh();
        for disk in disks.iter() {
            let mount = disk.mount_point().to_string_lossy().to_string();
            let fs_type = disk.file_system().to_string_lossy().to_string();

            if should_skip(&mount, &fs_type) {
                continue;
            }

            let total_mib = disk.total_space() as f64 / (1024.0 * 1024.0);
            // available_space() can exceed total_space() on Linux (reserved blocks)
            let free_mib = (disk.available_space() as f64 / (1024.0 * 1024.0)).min(total_mib);
            let free_pct = if total_mib > 0.0 {
                ((free_mib / total_mib) * 100.0).min(100.0)
            } else {
                0.0
            };

            metrics.push(MetricPoint {
                metric_key: "fs.total_mib".to_string(),
                labels: HashMap::from([("mount".to_string(), mount.clone())]),
                value: total_mib,
            });
            metrics.push(MetricPoint {
                metric_key: "fs.free_mib".to_string(),
                labels: HashMap::from([("mount".to_string(), mount.clone())]),
                value: free_mib,
            });
            metrics.push(MetricPoint {
                metric_key: "fs.free_pct".to_string(),
                labels: HashMap::from([("mount".to_string(), mount)]),
                value: free_pct,
            });
        }
    }

    metrics
}

/// Characterization (VEZHA-208 S1): which mounts the filesystem collector leaves out.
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
