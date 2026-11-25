//! The directory walk of a snapshot, bound to the allowlist decision (VEZHA-23 QA-fix batch 2, F3).
//!
//! The policy (`policy.rs`) canonicalises the watch path and compares it with the allowed
//! directories. If the walk then opened the same PATH again, a component swapped in between (a
//! symlink flipped from a directory inside the allowed tree to one outside) escaped the list: the
//! QA reproduced it in 3 cycles of a flipper thread. The check and the read are now made on the
//! same OPEN directory:
//!
//! * Linux (with `/proc`): the root is opened once (`O_DIRECTORY`), the real path of the OPENED
//!   handle (`/proc/self/fd/N`) is verified against the allowed directories, and the whole walk
//!   runs through that handle. Every subdirectory is opened from its parent's handle with
//!   `O_NOFOLLOW | O_DIRECTORY`, every file with `O_NOFOLLOW` (and `O_NONBLOCK`, so that a fifo
//!   swapped in cannot block the walk), and what is hashed is what the opened handle says is a
//!   regular file. A path component swapped afterwards cannot change what is walked: a symlink
//!   planted in the tree is recorded as `symlink` (as it always was), never followed, and a
//!   directory or file swapped for a link after it was listed fails to open and is skipped.
//! * Elsewhere (macOS, Windows, or a Linux without `/proc`): the walk is the path-based one, but
//!   over the CANONICAL path that the policy verified, and each hashed file's canonical path is
//!   checked again. This narrows the window, it does not close it (residual, documented).

use std::fs;
use std::path::{Path, PathBuf};

use super::policy::Confinement;
use super::PatternFilter;

/// The text the refusal carries (the same as the policy's `NotPermitted`).
const NOT_PERMITTED: &str = "path not permitted by agent integrity_allowed_paths policy";

/// Deeper than this the walk does not go (an open directory handle is held per level; the old
/// walk had no bound and a path cannot be much longer than this anyway).
const MAX_DEPTH: usize = 512;

/// One TSV line per file (`<sha256>\t<size>\t<relative path>`) and per symlink
/// (`symlink\t0\t<relative path>`) under `root` that the filter admits, unsorted.
pub(super) fn collect_lines(
    root: &Path,
    filter: &PatternFilter,
    confine: &Confinement,
) -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    if pinned::available() {
        return pinned::collect(root, filter, confine);
    }
    path_based(root, filter, confine)
}

/// The relative path as it is recorded, or `None` when it is not recorded (a tab or a newline
/// would break the TSV line; the filter excludes it).
fn recorded_path(rel: &str, filter: &PatternFilter) -> Option<String> {
    let rel = rel.replace('\\', "/");
    if rel.contains('\n') || rel.contains('\t') || !filter.matches(&rel) {
        return None;
    }
    Some(rel)
}

/// The path-based walk (the fallback, see the module doc).
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(super) fn path_based(
    root: &Path,
    filter: &PatternFilter,
    confine: &Confinement,
) -> Result<Vec<String>, String> {
    use walkdir::WalkDir;
    // when confined, walk the canonical path the policy verified, not the path as spelt
    let walk_root: PathBuf = if confine.is_confined() {
        let canon = fs::canonicalize(root)
            .map_err(|e| format!("cannot resolve the watch path: {}", e.kind()))?;
        if !confine.permits(&canon) {
            return Err(NOT_PERMITTED.to_string());
        }
        canon
    } else {
        root.to_path_buf()
    };
    let mut lines = Vec::new();
    for entry in WalkDir::new(&walk_root).follow_links(false) {
        let Ok(entry) = entry else { continue };
        let ft = entry.file_type();
        if !ft.is_file() && !ft.is_symlink() {
            continue;
        }
        let abs = entry.path();
        let Ok(rel) = abs.strip_prefix(&walk_root) else {
            continue;
        };
        let Some(rel) = recorded_path(&rel.to_string_lossy(), filter) else {
            continue;
        };
        if ft.is_symlink() {
            lines.push(format!("symlink\t0\t{rel}"));
            continue;
        }
        if confine.is_confined() {
            match fs::canonicalize(abs) {
                Ok(real) if confine.permits(&real) => {}
                _ => continue,
            }
        }
        if let Ok((hash, size)) = super::hash_file(abs) {
            lines.push(format!("{hash}\t{size}\t{rel}"));
        }
    }
    Ok(lines)
}

#[cfg(target_os = "linux")]
pub(super) mod pinned {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    /// Is `/proc/self/fd` there (it is how an open directory is addressed)?
    pub(in crate::integrity) fn available() -> bool {
        Path::new("/proc/self/fd").is_dir()
    }

    /// The path that addresses an open handle, whatever happens to its name afterwards.
    pub(in crate::integrity) fn fd_path(f: &File) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
    }

    /// Opens the watch root (a symlink at the root path is followed: this is the one place where
    /// the path is resolved; the result is verified through the handle).
    pub(in crate::integrity) fn open_root(root: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(root)
    }

    /// The real path of an open handle (what the kernel resolved it to).
    pub(in crate::integrity) fn handle_path(f: &File) -> std::io::Result<PathBuf> {
        fs::read_link(fd_path(f))
    }

    fn open_dir_nofollow(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
    }

    fn open_file_nofollow(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }

    pub(in crate::integrity) fn collect(
        root: &Path,
        filter: &PatternFilter,
        confine: &Confinement,
    ) -> Result<Vec<String>, String> {
        let dir = match open_root(root) {
            Ok(d) => d,
            // an unreadable root gave an empty snapshot before (every error of the walk was
            // skipped); only a CONFINED watch must not go on without a verified root
            Err(_) if !confine.is_confined() => return Ok(Vec::new()),
            Err(e) => return Err(format!("cannot open the watch directory: {}", e.kind())),
        };
        collect_from(&dir, filter, confine)
    }

    /// The walk on an already open root: verifies the handle, then walks it.
    pub(in crate::integrity) fn collect_from(
        dir: &File,
        filter: &PatternFilter,
        confine: &Confinement,
    ) -> Result<Vec<String>, String> {
        if confine.is_confined() {
            let real = handle_path(dir)
                .map_err(|e| format!("cannot resolve the watch directory: {}", e.kind()))?;
            if !confine.permits(&real) {
                return Err(NOT_PERMITTED.to_string());
            }
        }
        let mut lines = Vec::new();
        walk_dir(dir, "", 0, filter, &mut lines)
            .map_err(|e| format!("cannot read the watch directory: {}", e.kind()))?;
        Ok(lines)
    }

    fn walk_dir(
        dir: &File,
        rel: &str,
        depth: usize,
        filter: &PatternFilter,
        lines: &mut Vec<String>,
    ) -> std::io::Result<()> {
        let base = fd_path(dir);
        for entry in fs::read_dir(&base)? {
            let Ok(entry) = entry else { continue };
            let Ok(ft) = entry.file_type() else { continue };
            let name = entry.file_name();
            let name_text = name.to_string_lossy();
            let child_rel = if rel.is_empty() {
                name_text.to_string()
            } else {
                format!("{rel}/{name_text}")
            };
            if ft.is_dir() {
                if depth < MAX_DEPTH {
                    // opened from the handle of its parent, never through a link
                    if let Ok(sub) = open_dir_nofollow(&base.join(&name)) {
                        let _ = walk_dir(&sub, &child_rel, depth + 1, filter, lines);
                    }
                }
            } else if ft.is_symlink() {
                if let Some(rel) = recorded_path(&child_rel, filter) {
                    lines.push(format!("symlink\t0\t{rel}"));
                }
            } else if ft.is_file() {
                let Some(rel) = recorded_path(&child_rel, filter) else {
                    continue;
                };
                let Ok(mut f) = open_file_nofollow(&base.join(&name)) else {
                    continue;
                };
                // what the OPENED handle is, not what the listing said
                if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
                    continue;
                }
                if let Ok((hash, size)) = super::super::hash_reader(&mut f) {
                    lines.push(format!("{hash}\t{size}\t{rel}"));
                }
            }
        }
        Ok(())
    }
}
