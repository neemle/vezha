use crate::grpc::proto::RemovableStorageEvent;

#[cfg(target_os = "linux")]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    // On Linux, monitor /dev/disk/by-id/ or udev events
    Vec::new()
}

#[cfg(target_os = "macos")]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    // On macOS, monitor DiskArbitration framework events
    Vec::new()
}

#[cfg(target_os = "windows")]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    // On Windows, monitor WMI for volume change events
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn detect_removable_storage() -> Vec<RemovableStorageEvent> {
    Vec::new()
}
