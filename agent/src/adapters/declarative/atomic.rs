//! One small thing the declarative layer needs twice (VEZHA-208 S3: the pack store and the discovery's
//! `suggestions.toml`): replacing a file atomically.
//!
//! The bytes go to a private temporary file next to `path` (`.<name>.tmp`, created NEW, mode 0600 on Unix
//! from its first byte, so an existing entry of that name, a link included, is never followed), are
//! flushed, and the temporary file is renamed over `path`: a reader sees the old file or the new one,
//! never half of one. Nothing is deleted but a stale temporary file of the same name.

use std::io::Write;
use std::path::Path;

pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    // create_new = O_CREAT | O_EXCL: it fails on any existing entry, a dangling link included
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}
