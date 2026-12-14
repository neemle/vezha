//! S-RAW-0b: the file universe of the repository, one list for every rule that must see files the module tree does not
//! (SQL files, Rust files nothing declares, Cargo manifests and lock files).
//!
//! The list is the UNION of two sources, so that neither hides what the other shows:
//!   * a walk of the working tree. It enters dot-directories (only `.git` is never entered), skips a directory named `target`
//!     only when its parent holds a `Cargo.toml` (cargo's own output directory) and a directory named `node_modules` only when
//!     its parent holds a `package.json`, never enters a nested git checkout (a directory with its own `.git`: another tree) or a
//!     configured skip directory, and never follows a symlinked directory;
//!   * `git ls-files` when the root is a git checkout: a TRACKED file is part of the repository wherever it lies, also in a
//!     directory the walk skips (`git add -f crates/x/target/evil.rs`). Names only: no file of `stack/` is read here.
//!
//! Without git (a throw-away fixture tree, a source archive) the walk alone is used.

use std::collections::BTreeSet;
use std::path::Path;

/// Is `rel` (a `/` path) at or below one of the skip directories?
fn under_skip(rel: &str, skip: &BTreeSet<&str>) -> bool {
    let mut prefix = String::new();
    for part in rel.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if skip.contains(prefix.as_str()) {
            return true;
        }
    }
    false
}

/// S-RAW-0c: is `dir` a cargo target directory, WHATEVER it is called? cargo writes `CACHEDIR.TAG` (the cache directory tagging
/// specification, signature `8a477f597d28d172789f06886806bc55`) at the top of every target directory it creates, so a
/// `CARGO_TARGET_DIR` inside the tree under any name (`qa-build`, `out`, `.t`) is build output and not source: its generated
/// `OUT_DIR` sources (`serde*/out/private.rs`) are not files of the repository. A TRACKED file below it is still listed (the
/// `git ls-files` half of `list`): only the walk skips the directory, so a planted tag cannot hide a tracked file.
pub fn is_cargo_target_dir(dir: &Path) -> bool {
    std::fs::read(dir.join("CACHEDIR.TAG"))
        .is_ok_and(|b| b.starts_with(b"Signature: 8a477f597d28d172789f06886806bc55"))
}

fn walk(dir: &Path, rel: &str, skip: &BTreeSet<&str>, out: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    let has_cargo = dir.join("Cargo.toml").is_file();
    let has_package_json = dir.join("package.json").is_file();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            // not followed through symlinks (a link is not a directory here), so the walk cannot loop
            if name == ".git"
                || (name == "target" && has_cargo)
                || (name == "node_modules" && has_package_json)
                || skip.contains(child.as_str())
                || is_cargo_target_dir(&path)
                || path.join(".git").exists()
            {
                continue;
            }
            walk(&path, &child, skip, out);
        } else if name != ".git" {
            out.insert(child);
        }
    }
}

/// S-RAW-0c: `--require-git` (the real run of `scripts/ci/arch-gate.sh`): a root without a `.git` is an ERROR, not a walk-only run.
/// A throw-away fixture tree or a source archive (the self-tests, the export) runs without it.
pub static REQUIRE_GIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The tracked files of a git checkout, `/` separated. `None` when `root` has no `.git` (a fixture tree, a source archive) and git
/// is not required; a directory that HAS a `.git` and whose file list cannot be read is a fatal error.
fn tracked(root: &Path) -> Option<Vec<String>> {
    if !root.join(".git").exists() {
        if REQUIRE_GIT.load(std::sync::atomic::Ordering::Relaxed) {
            crate::die(
                "--require-git: the root has no .git, so the list of tracked files cannot be read and the gate would judge the walk of the working tree only (a tracked file under a skipped directory would be invisible)",
            );
        }
        return None;
    }
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        })
        .args(["ls-files", "-z"])
        .output();
    match out {
        Ok(o) if o.status.success() => Some(
            String::from_utf8_lossy(&o.stdout)
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        ),
        // S-RAW-0c (QA finding 8 of S-RAW-0b): a repository whose file list cannot be read is a FAILURE, not a warning and a run
        // on the walk alone. `git add -f crates/x/target/evil.rs` is a tracked file the walk skips; with git broken (no git on the
        // PATH, `fatal: detected dubious ownership`, a shallow or damaged repository) the gate used to say `OK: nothing new`.
        Ok(o) => crate::die(&format!(
            "`git ls-files` failed in a directory that has a .git ({}): the list of tracked files cannot be read, so the gate cannot tell what the repository holds. Fix git (safe.directory, a readable .git) and run again",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => crate::die(&format!(
            "git cannot be run in a directory that has a .git ({e}): the list of tracked files cannot be read, so the gate cannot tell what the repository holds. Put git on the PATH and run again"
        )),
    }
}

/// Every file of the repository (a symlink counts as a file), repository-relative, sorted, no duplicate.
pub fn list(root: &Path, skip: &BTreeSet<&str>) -> Vec<String> {
    let mut all = BTreeSet::new();
    // the root `.` cleans to the empty path, which `read_dir` refuses
    let start = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    };
    walk(start, "", skip, &mut all);
    if let Some(tracked) = tracked(root) {
        for rel in tracked {
            let hidden = rel.split('/').any(|p| p == ".git");
            if !hidden
                && !under_skip(&rel, skip)
                && root
                    .join(&rel)
                    .symlink_metadata()
                    .is_ok_and(|m| !m.is_dir())
            {
                all.insert(rel);
            }
        }
    }
    all.into_iter().collect()
}

/// Is this a Rust source file (by extension)?
pub fn is_rust(rel: &str) -> bool {
    rel.rsplit('/').next().is_some_and(|f| f.ends_with(".rs"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_dirs_apply_to_every_prefix() {
        let skip: BTreeSet<&str> = ["tools/arch-check/fixtures"].into();
        assert!(under_skip("tools/arch-check/fixtures/a.sql", &skip));
        assert!(under_skip("tools/arch-check/fixtures", &skip));
        assert!(!under_skip("tools/arch-check/src/a.rs", &skip));
        assert!(!under_skip("tools/arch-check/fixtures2/a.sql", &skip));
    }

    /// S-RAW-0b (QA finding 4): which directories the walk enters.
    #[test]
    fn the_walk_skips_build_output_only_where_it_is_build_output() {
        let root =
            std::env::temp_dir().join(format!("arch-check-files-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (rel, text) in [
            ("a/src/target/x.rs", ""),
            ("b/Cargo.toml", ""),
            ("b/target/y.rs", ""),
            ("c/.hidden/z.rs", ""),
            ("d/package.json", ""),
            ("d/node_modules/w.rs", ""),
            ("e/node_modules/v.rs", ""),
            ("f/.git/HEAD", ""),
            ("f/q.rs", ""),
            ("g/skipme/s.rs", ""),
            ("g/keep.rs", ""),
            ("h/.git", "gitdir: elsewhere"),
            ("h/r.rs", ""),
        ] {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(&path, text).expect("a file");
        }
        let skip: BTreeSet<&str> = ["g/skipme"].into();
        let listed = list(&root, &skip);
        std::fs::remove_dir_all(&root).expect("cleanup");
        for yes in [
            "a/src/target/x.rs",
            "b/Cargo.toml",
            "c/.hidden/z.rs",
            "d/package.json",
            "e/node_modules/v.rs",
            "g/keep.rs",
        ] {
            assert!(
                listed.iter().any(|f| f == yes),
                "{yes} is listed: {listed:?}"
            );
        }
        for no in [
            "b/target/y.rs",
            "d/node_modules/w.rs",
            "f/q.rs",
            "g/skipme/s.rs",
            "h/r.rs",
        ] {
            assert!(
                !listed.iter().any(|f| f == no),
                "{no} is skipped: {listed:?}"
            );
        }
    }

    #[test]
    fn rust_files() {
        assert!(is_rust("a/b.rs"));
        assert!(is_rust("b.rs"));
        assert!(!is_rust("a/b.rs.txt"));
        assert!(!is_rust("a.rs/b"));
    }
}
