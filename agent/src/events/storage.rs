use crate::grpc::proto::RemovableStorageEvent;

#[cfg(target_os = "linux")]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    use std::sync::Mutex;
    use std::collections::HashMap;
    static KNOWN_MOUNTS: Mutex<Option<HashMap<String, MountInfo>>> = Mutex::new(None);

    let current = read_removable_mounts();
    let mut guard = KNOWN_MOUNTS.lock().unwrap();
    let events = match guard.as_ref() {
        Some(prev) => {
            let mut evts = Vec::new();
            for (key, info) in &current {
                if !prev.contains_key(key) {
                    evts.push(RemovableStorageEvent {
                        event_type: crate::grpc::proto::RemovableStorageEventType::Mounted.into(),
                        device_id: info.device.clone(),
                        mountpoint: info.mountpoint.clone(),
                        fs_type: info.fs_type.clone(),
                        total_bytes: info.total_bytes as i64,
                        free_bytes: info.free_bytes as i64,
                        free_delta_bytes: 0,
                        free_delta_available: false,
                        ..Default::default()
                    });
                }
            }
            for (key, info) in prev {
                if !current.contains_key(key) {
                    let delta = current
                        .get(key)
                        .map(|c| c.free_bytes as i64 - info.free_bytes as i64);
                    evts.push(RemovableStorageEvent {
                        event_type: crate::grpc::proto::RemovableStorageEventType::Unmounted.into(),
                        device_id: info.device.clone(),
                        mountpoint: info.mountpoint.clone(),
                        fs_type: info.fs_type.clone(),
                        total_bytes: info.total_bytes as i64,
                        free_bytes: info.free_bytes as i64,
                        free_delta_bytes: delta.unwrap_or(0),
                        free_delta_available: delta.is_some(),
                        ..Default::default()
                    });
                }
            }
            evts
        }
        None => Vec::new(),
    };
    *guard = Some(current);
    events
}

#[cfg(target_os = "linux")]
struct MountInfo {
    device: String,
    mountpoint: String,
    fs_type: String,
    total_bytes: u64,
    free_bytes: u64,
}

#[cfg(target_os = "linux")]
fn read_removable_mounts() -> std::collections::HashMap<String, MountInfo> {
    use std::collections::HashMap;
    let mut mounts = HashMap::new();
    let Ok(content) = std::fs::read_to_string("/proc/mounts") else {
        return mounts;
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let device = parts[0];
        let mountpoint = parts[1];
        let fs_type = parts[2];
        let is_removable = mountpoint.starts_with("/media/")
            || mountpoint.starts_with("/mnt/")
            || (device.starts_with("/dev/sd")
                && !mountpoint.starts_with("/boot"));
        if !is_removable {
            continue;
        }
        let (total, free) = get_mount_stats(mountpoint);
        let key = format!("{}:{}", device, mountpoint);
        mounts.insert(key, MountInfo {
            device: device.to_string(),
            mountpoint: mountpoint.to_string(),
            fs_type: fs_type.to_string(),
            total_bytes: total,
            free_bytes: free,
        });
    }
    mounts
}

#[cfg(target_os = "linux")]
fn get_mount_stats(path: &str) -> (u64, u64) {
    use std::ffi::CString;
    let Ok(cpath) = CString::new(path) else {
        return (0, 0);
    };
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut stat) == 0 {
            let total = stat.f_blocks * stat.f_frsize;
            let free = stat.f_bavail * stat.f_frsize;
            (total, free)
        } else {
            (0, 0)
        }
    }
}

#[cfg(target_os = "macos")]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    tracing::debug!("detect_removable_storage called on macOS (stub)");
    Vec::new()
}

#[cfg(target_os = "windows")]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    tracing::debug!("detect_removable_storage called on Windows (stub)");
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    tracing::debug!(
        "detect_removable_storage called on unsupported platform (stub)"
    );
    Vec::new()
}
