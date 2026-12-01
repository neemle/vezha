//! The small readers every procfs / sysfs parser of the breadth uses (VEZHA-208 S1b). A kernel file
//! is data from outside the agent: it may be cut off, hold a number that does not fit, hold bytes
//! that are not UTF-8 (a device name, a hwmon label) or not exist at all (a container without PSI, a
//! `hidepid` mount). None of it may panic or fail the collector: a file that cannot be read is
//! `None`, a field that cannot be read is skipped.

use std::path::Path;

/// The file as text (invalid UTF-8 replaced, not an error); `None` if it cannot be read.
pub(super) fn read_lossy(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The first line of a small sysfs file, trimmed.
pub(super) fn read_line(path: &Path) -> Option<String> {
    let text = read_lossy(path)?;
    Some(text.lines().next().unwrap_or("").trim().to_string())
}

/// An unsigned decimal; a number that does not fit in 64 bits, a sign and any other text are `None`.
pub(super) fn parse_u64(token: &str) -> Option<u64> {
    token.parse::<u64>().ok()
}

/// A finite decimal; `nan`, `inf` and the rest of what `f64::from_str` accepts but a metric must not
/// carry are `None`.
pub(super) fn parse_f64(token: &str) -> Option<f64> {
    token.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// kibibytes to bytes, saturating (a counter near `u64::MAX` is still a number, not an overflow).
pub(super) fn kib_to_bytes(kib: u64) -> u64 {
    kib.saturating_mul(1024)
}

/// The size of a page of memory in KiB (4 on x86, 16 or 64 on some arm64 kernels).
pub(super) fn page_size_kib() -> u64 {
    // SAFETY: `sysconf` reads a system constant and has no preconditions.
    let bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if bytes >= 1024 {
        (bytes as u64) / 1024
    } else {
        4
    }
}
