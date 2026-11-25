//! VEZHA-23 agent fix batch, item 4: the integrity allowlist fails CLOSED on a configuration error
//! and is checked again at snapshot and diff time, not only when a watch is created. The pure
//! decision is tested in `policy.rs`; these tests drive the wiring (`cmd_watch_set`, `run_cycle`,
//! `cmd_diff_start`, the recorded reason) against a tempdir store and a tempdir `agent.toml`
//! (`test_root::TestRoot`): nothing here touches a machine path.

use super::*;
use test_root::TestRoot;

const WATCH_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

fn make_watch(path: &Path) -> WatchConfig {
    let w = WatchConfig {
        id: WATCH_ID.to_string(),
        name: "w".to_string(),
        path: path.to_path_buf(),
        includes: default_includes(),
        excludes: Vec::new(),
        created_at: clock::now(),
        last_reset_at: None,
    };
    w.save().unwrap();
    w
}

fn tree() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("a.txt"), b"alpha").unwrap();
    t
}

fn store() -> Store {
    Store::new(WATCH_ID)
}

fn no_baseline_or_snapshot(store: &Store) {
    assert!(!store.baseline_path().exists(), "a baseline was written");
    let n = fs::read_dir(store.snapshots_dir())
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    assert_eq!(n, 0, "a snapshot was written");
}

/// A configuration that cannot be loaded refuses the creation of a watch and runs nothing: no
/// watch is stored. Planted failure: turn the `Err` of the loader into an empty list (the old
/// behaviour): the watch is created.
#[test]
fn a_config_error_refuses_the_creation_of_a_watch() {
    let root = TestRoot::new();
    let t = tree();
    fs::remove_file(root.agent_toml_path()).unwrap();
    let r = cmd_watch_set("", t.path().to_str().unwrap(), "n", "", "");
    assert_eq!(r["ok"], false, "{r}");
    assert!(r["error"].as_str().unwrap().contains("fail closed"), "{r}");
    assert_eq!(list_watches().unwrap().len(), 0, "a watch was stored");
    // a torn file is the same
    fs::write(root.agent_toml_path(), "server_id = ").unwrap();
    let r = cmd_watch_set("", t.path().to_str().unwrap(), "n", "", "");
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(list_watches().unwrap().len(), 0);
}

/// A watch whose path is not permitted is refused at creation (the existing behaviour, with the
/// reason text), and with a list that contains it the creation passes the policy.
#[test]
fn creation_refuses_a_path_outside_the_list() {
    let root = TestRoot::new();
    let t = tree();
    root.write_agent_toml(&[root.dir().join("elsewhere").to_str().unwrap()]);
    let r = cmd_watch_set("", t.path().to_str().unwrap(), "n", "", "");
    assert_eq!(r["ok"], false, "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("integrity_allowed_paths"),
        "{r}"
    );
    assert_eq!(list_watches().unwrap().len(), 0);
}

/// The scan re-checks the policy: a watch created while its path was allowed is SKIPPED once the
/// operator's list no longer covers it: nothing is read or written (no baseline, no snapshot), the
/// reason is recorded in the store and shown as `lastSkip`; when the path is permitted again the
/// scan runs and the record goes. Planted failure: remove the `path_policy` check from
/// `run_cycle`: the baseline is written and the first assertion fails.
#[test]
fn a_path_that_stopped_being_allowed_is_skipped_with_a_recorded_reason() {
    let root = TestRoot::new();
    let t = tree();
    let w = make_watch(t.path());
    let store = store();

    // the list no longer covers the path
    root.write_agent_toml(&[root.dir().join("elsewhere").to_str().unwrap()]);
    let err = run_cycle(&w).unwrap_err();
    assert!(
        err.starts_with("skipped:") && err.contains("integrity_allowed_paths"),
        "{err}"
    );
    no_baseline_or_snapshot(&store);
    let skip = store.last_skip().expect("the reason is recorded");
    assert!(
        skip["reason"].as_str().unwrap().contains("not permitted"),
        "{skip}"
    );
    assert!(skip["at"].as_str().unwrap().contains('T'), "{skip}");
    // visible through the detail command
    let detail = cmd_watch_get(WATCH_ID);
    assert!(detail["lastSkip"]["reason"].as_str().is_some(), "{detail}");
    // a second cycle is skipped the same way
    assert!(run_cycle(&w).is_err());
    no_baseline_or_snapshot(&store);

    // permitted again: the scan runs, the record is cleared
    root.write_agent_toml(&[t.path().to_str().unwrap()]);
    run_cycle(&w).unwrap();
    assert!(store.baseline_path().exists());
    assert!(store.last_skip().is_none());
    assert!(cmd_watch_get(WATCH_ID).get("lastSkip").is_none());
}

/// A configuration that cannot be loaded skips the scan as well (fail closed at scan time), and
/// the recorded reason says so without any content of the file. Planted failure: a loader that
/// maps the error to an empty list: the baseline is written.
#[test]
fn a_config_error_skips_the_scan() {
    let root = TestRoot::new();
    let t = tree();
    let w = make_watch(t.path());
    let store = store();
    fs::remove_file(root.agent_toml_path()).unwrap();
    let err = run_cycle(&w).unwrap_err();
    assert!(
        err.starts_with("skipped:") && err.contains("fail closed"),
        "{err}"
    );
    no_baseline_or_snapshot(&store);
    let skip = store.last_skip().unwrap();
    assert!(
        skip["reason"].as_str().unwrap().contains("fail closed"),
        "{skip}"
    );

    // the scheduler's own entry point does the same for every watch
    run_cycle_best_effort();
    no_baseline_or_snapshot(&store);

    // the configuration is back: the next cycle runs
    root.write_agent_toml(&[]);
    run_cycle(&w).unwrap();
    assert!(store.baseline_path().exists());
}

/// The diff re-checks the policy too (it returns paths and hashes of the watched tree): refused
/// when the path is no longer permitted or the configuration cannot be loaded, and not refused by
/// the policy when it is (the control: the answer is then about the missing snapshot, with no
/// report started). Planted failure: remove the policy check from `cmd_diff_start`: the first
/// answer is a `reportId` (and a report file is written to the temporary directory).
#[test]
fn a_diff_is_refused_when_the_path_is_no_longer_allowed() {
    let root = TestRoot::new();
    let t = tree();
    let w = make_watch(t.path());
    run_cycle(&w).unwrap(); // a baseline to diff
    assert!(store().baseline_path().exists());

    // allowed: the policy passes, the (nonexistent) snapshot is what the answer is about
    let r = cmd_diff_start(WATCH_ID, "20200101T000000Z", "baseline");
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("from snapshot not found"),
        "{r}"
    );

    // not allowed any more
    root.write_agent_toml(&[root.dir().join("elsewhere").to_str().unwrap()]);
    let r = cmd_diff_start(WATCH_ID, "baseline", "baseline");
    assert!(r.get("reportId").is_none(), "a diff was started: {r}");
    assert!(
        r["error"].as_str().unwrap().contains("not permitted"),
        "{r}"
    );
    assert!(store().last_skip().is_some());

    // configuration unreadable
    fs::remove_file(root.agent_toml_path()).unwrap();
    let r = cmd_diff_start(WATCH_ID, "baseline", "baseline");
    assert!(r.get("reportId").is_none(), "a diff was started: {r}");
    assert!(r["error"].as_str().unwrap().contains("fail closed"), "{r}");
}

/// A watch whose configuration is missing is not diffed (the old code only needed the store
/// directory): "watch not found".
#[test]
fn a_diff_of_a_store_without_a_watch_config_is_not_found() {
    let _root = TestRoot::new();
    fs::create_dir_all(store().root()).unwrap();
    let r = cmd_diff_start(WATCH_ID, "baseline", "baseline");
    assert_eq!(r["error"], "watch not found", "{r}");
}

/// Everything the store writes is private: the watch config, the baseline and the skip record are
/// 0600 once written (the first-byte property is pinned in `qa23_tests`).
#[cfg(unix)]
#[test]
fn the_store_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let root = TestRoot::new();
    let t = tree();
    let w = make_watch(t.path());
    run_cycle(&w).unwrap();
    root.write_agent_toml(&[root.dir().join("elsewhere").to_str().unwrap()]);
    let _ = run_cycle(&w);
    let store = store();
    for p in [
        WatchConfig::config_path(WATCH_ID),
        store.baseline_path(),
        store.skip_path(),
    ] {
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", p.display());
    }
}
// the QA tests of this module use Unix-only APIs (symlinks, FIFOs, modes, the pinned-handle walk): the Windows
// job of CI compiles the tests too, so the module is Unix-only
#[cfg(unix)]
mod qa8;
