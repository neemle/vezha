//! The operator's `integrity_allowed_paths` policy (TASK-040-I; VEZHA-23 fix batch, item 4).
//!
//! What the policy says: an EMPTY list is the documented open default (any absolute directory the
//! agent can read); a NON-EMPTY list confines every watch to the directories under one of its
//! entries, after both sides are canonicalised (so `..` and symlinks cannot escape it).
//!
//! What changed in the fix batch:
//!
//! * **Fail closed.** The list is read from the agent's own configuration. A configuration that
//!   cannot be read or parsed used to count as "empty list", i.e. as "everything allowed": an
//!   attacker who can make `agent.toml` unreadable (or a half-written file) turned the policy off.
//!   Now an unreadable configuration refuses every watch ([`Refusal::ConfigError`]); the error is
//!   logged once per distinct text, not on every cycle.
//! * **Checked when it matters.** The policy used to be consulted only when a watch was created or
//!   changed. A watch created before the operator configured the list, or whose directory was
//!   later swapped for a symlink out of the allowed tree, kept being scanned. The check is now made
//!   again at every snapshot and at every diff (see `run_cycle` and `cmd_diff_start`): a watch whose
//!   path is no longer permitted is skipped, the reason is recorded in the watch's store
//!   (`skipped.json`, shown as `lastSkip` in the watch detail) and nothing is read.
//! * **Bound to the walk** (QA-fix batch 2, F3). Deciding on a canonicalised path and then walking
//!   the path again let a swapped component escape the list. The decision now returns the
//!   [`Confinement`] it was made against, and the snapshot walk (`walk.rs`) verifies the real path
//!   of the directory it actually OPENED against it (Linux) and walks through that handle.
//!   The error text of a configuration that cannot be loaded names the line and the class of the
//!   problem only, never a byte of `agent.toml` (F5, `AgentConfig::load_active_redacted`).

use std::fs;
use std::path::Path;
use std::sync::Mutex;

/// Why a path was not permitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The configuration holding the list could not be loaded: fail closed.
    ConfigError(String),
    /// The list is configured and the path is not under any of its entries (or cannot be resolved).
    NotPermitted,
}

impl Refusal {
    /// The reason as it is recorded and logged. Never contains file content.
    pub(super) fn reason(&self) -> String {
        match self {
            Refusal::ConfigError(_) => {
                "the agent configuration holding integrity_allowed_paths could not be loaded; \
                 integrity watches are refused until it can (fail closed)"
                    .to_string()
            }
            Refusal::NotPermitted => {
                "path not permitted by agent integrity_allowed_paths policy".to_string()
            }
        }
    }
}

/// The decision, from an already loaded list (`Err` = the configuration could not be loaded).
/// Pure apart from the canonicalisation of the paths, so the tests feed it every case.
#[cfg(test)]
pub(super) fn decide(allowed: &Result<Vec<String>, String>, p: &Path) -> Result<(), Refusal> {
    decide_confined(allowed, p).map(|_| ())
}

/// What a decision was made against: no confinement (the open default, an empty list) or the
/// CANONICAL allowed directories. The walk of a snapshot verifies the directory it really opens
/// against this (VEZHA-23 QA-fix batch 2, F3, `walk.rs`), so that a path component swapped between
/// the decision and the read cannot carry the read out of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Confinement(Option<Vec<std::path::PathBuf>>);

impl Confinement {
    /// No list is configured: nothing to verify.
    pub(super) fn open() -> Self {
        Confinement(None)
    }

    /// Only for tests: a confinement to exactly these canonical directories.
    #[cfg(test)]
    pub(super) fn to_dirs(dirs: Vec<std::path::PathBuf>) -> Self {
        Confinement(Some(dirs))
    }

    pub(super) fn is_confined(&self) -> bool {
        self.0.is_some()
    }

    /// Is the canonical path `real` under one of the allowed directories (by component)?
    pub(super) fn permits(&self, real: &Path) -> bool {
        match &self.0 {
            None => true,
            Some(dirs) => dirs.iter().any(|d| real.starts_with(d)),
        }
    }
}

/// [`decide`] that returns the [`Confinement`] it decided against.
pub(super) fn decide_confined(
    allowed: &Result<Vec<String>, String>,
    p: &Path,
) -> Result<Confinement, Refusal> {
    let allowed = match allowed {
        Ok(list) => list,
        Err(e) => return Err(Refusal::ConfigError(e.clone())),
    };
    if allowed.is_empty() {
        return Ok(Confinement::open());
    }
    // Canonicalise: resolves `..`, symlinks, and gives an absolute path we can reliably
    // prefix-check by COMPONENT (`starts_with` of a `Path` does not match `/var/wwwx` for `/var/www`).
    // A path that fails to canonicalise (deleted, no permission to traverse) is refused, never
    // compared lexically.
    let target = fs::canonicalize(p).map_err(|_| Refusal::NotPermitted)?;
    // only the entries that resolve count (one that does not exist permits nothing)
    let roots: Vec<std::path::PathBuf> = allowed
        .iter()
        .filter_map(|prefix| fs::canonicalize(prefix).ok())
        .collect();
    let confinement = Confinement(Some(roots));
    if confinement.permits(&target) {
        Ok(confinement)
    } else {
        Err(Refusal::NotPermitted)
    }
}

/// The list as the agent's active configuration has it right now.
fn load_allowlist() -> Result<Vec<String>, String> {
    // the redacted loader: the error text is logged, and the `toml` message quotes the file
    // (VEZHA-23 QA-fix batch 2, F5)
    crate::config::AgentConfig::load_active_redacted().map(|c| c.integrity_allowed_paths)
}

/// The error text last logged by [`check`]; a repeat is not logged again, and a success clears it.
static LAST_LOGGED: Mutex<Option<String>> = Mutex::new(None);

/// Logs `error` once per distinct text; `None` (the configuration loads again) re-arms the log.
/// Returns whether a line was logged.
fn log_config_error_once(error: Option<&str>) -> bool {
    let mut last = LAST_LOGGED.lock().unwrap_or_else(|e| e.into_inner());
    match error {
        Some(e) => {
            if last.as_deref() != Some(e) {
                tracing::error!(
                    error = e,
                    "integrity: the agent configuration could not be loaded, so integrity_allowed_paths \
                     cannot be checked: every watch is refused (fail closed); fix agent.toml"
                );
                *last = Some(e.to_string());
                return true;
            }
            false
        }
        None => {
            *last = None;
            false
        }
    }
}

/// Checks `p` against the configured policy: loads the configuration, decides, logs a
/// configuration error once.
pub(super) fn check(p: &Path) -> Result<(), Refusal> {
    check_confined(p).map(|_| ())
}

/// [`check`] that returns the [`Confinement`] the decision was made against.
pub(super) fn check_confined(p: &Path) -> Result<Confinement, Refusal> {
    let allowed = load_allowlist();
    match &allowed {
        Ok(_) => {
            log_config_error_once(None);
        }
        Err(e) => {
            log_config_error_once(Some(e));
        }
    }
    decide_confined(&allowed, p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::test_root::TestRoot;

    fn some(list: &[&str]) -> Result<Vec<String>, String> {
        Ok(list.iter().map(|s| s.to_string()).collect())
    }

    /// The default is open (an owner decision, documented), and a list confines by component.
    #[test]
    fn an_empty_list_is_the_open_default_and_a_list_confines_by_component() {
        let dir = tempfile::tempdir().unwrap();
        let www = dir.path().join("www");
        let www_evil = dir.path().join("wwwx");
        let inside = www.join("site");
        for d in [&www, &www_evil, &inside] {
            fs::create_dir_all(d).unwrap();
        }
        assert_eq!(decide(&some(&[]), dir.path()), Ok(()));
        let list = some(&[www.to_str().unwrap()]);
        assert_eq!(decide(&list, &www), Ok(()));
        assert_eq!(decide(&list, &inside), Ok(()));
        // a sibling that only shares the string prefix is outside
        assert_eq!(decide(&list, &www_evil), Err(Refusal::NotPermitted));
        assert_eq!(decide(&list, dir.path()), Err(Refusal::NotPermitted));
        // `..` out of the allowed tree is resolved before the comparison
        let dotdot = www.join("..").join("wwwx");
        assert_eq!(decide(&list, &dotdot), Err(Refusal::NotPermitted));
        // a path that does not exist is refused, not compared lexically
        assert_eq!(decide(&list, &www.join("gone")), Err(Refusal::NotPermitted));
        // an allowed entry that does not exist allows nothing
        let list = some(&[dir.path().join("missing").to_str().unwrap()]);
        assert_eq!(decide(&list, &www), Err(Refusal::NotPermitted));
    }

    /// A symlink inside the allowed tree that points out of it does not carry the watch out.
    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_allowed_tree_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let www = dir.path().join("www");
        let secret = dir.path().join("secret");
        fs::create_dir_all(&www).unwrap();
        fs::create_dir_all(&secret).unwrap();
        std::os::unix::fs::symlink(&secret, www.join("link")).unwrap();
        let list = some(&[www.to_str().unwrap()]);
        assert_eq!(decide(&list, &www.join("link")), Err(Refusal::NotPermitted));
    }

    /// Item 4: a configuration error is a refusal, whatever the path. Planted failure: map the
    /// `Err` to "allowed" (the old `Err(_) => Vec::new()`): this fails.
    #[test]
    fn a_config_error_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let err: Result<Vec<String>, String> = Err("expected a table".to_string());
        assert_eq!(
            decide(&err, dir.path()),
            Err(Refusal::ConfigError("expected a table".to_string()))
        );
        // the reason that is recorded names no detail of the file
        let reason = Refusal::ConfigError("secret detail".into()).reason();
        assert!(reason.contains("fail closed"), "{reason}");
        assert!(!reason.contains("secret detail"), "{reason}");
    }

    /// The loader end to end on the active configuration of the test root: a missing, an
    /// unparseable and a good `agent.toml`. (The old code read the machine's own `agent.toml` and
    /// treated every failure as an empty list.)
    #[test]
    fn the_loader_refuses_on_a_missing_or_broken_agent_toml_and_reads_a_good_one() {
        let root = TestRoot::new();
        let target = tempfile::tempdir().unwrap();
        let toml_path = root.agent_toml_path();

        // good, empty list: open
        assert_eq!(check(target.path()), Ok(()));
        // missing: the active configuration cannot be loaded
        fs::remove_file(&toml_path).unwrap();
        assert!(matches!(check(target.path()), Err(Refusal::ConfigError(_))));
        // unparseable (a torn write): refused too
        fs::write(&toml_path, "server_id = \"x\"\nendpoint = ").unwrap();
        assert!(matches!(check(target.path()), Err(Refusal::ConfigError(_))));
        // good with a list that does not contain the path: refused as not permitted
        root.write_agent_toml(&[root.dir().join("only-here").to_str().unwrap()]);
        assert_eq!(check(target.path()), Err(Refusal::NotPermitted));
        // and with the path in the list: allowed
        root.write_agent_toml(&[target.path().to_str().unwrap()]);
        assert_eq!(check(target.path()), Ok(()));
    }

    /// The error is logged once per distinct text, and logged again after the configuration
    /// loaded in between.
    #[test]
    fn a_config_error_is_logged_once() {
        let _root = TestRoot::new(); // serialises the tests that touch the process-wide slot
        *LAST_LOGGED.lock().unwrap_or_else(|e| e.into_inner()) = None;
        assert!(
            log_config_error_once(Some("a")),
            "the first error is logged"
        );
        assert!(
            !log_config_error_once(Some("a")),
            "the same error is not logged again"
        );
        assert!(!log_config_error_once(Some("a")));
        assert!(
            log_config_error_once(Some("b")),
            "a different error is logged"
        );
        assert!(!log_config_error_once(None), "a success logs nothing");
        assert!(
            log_config_error_once(Some("b")),
            "after a success the log is re-armed"
        );
    }
}
