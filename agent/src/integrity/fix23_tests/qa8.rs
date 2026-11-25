//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`), item 4: the integrity
//! allowlist attacked with what the dev's tests do not try (a list entry that does not exist, a
//! path that vanished, a symlink inside the tree, the race between the check and the walk) and the
//! private-store claim on files that already exist world-readable.
//!
//! Tests named `pinned_*` document what the code does today (findings of
//! `rust-backend/TESTING.md ## VEZHA-23 fix batch (agent) QA (independent)`).

use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

/// The decision on its edges: a list entry that does not exist permits NOTHING (it must not be
/// read as "no restriction"), only the entries that resolve count, `any` and not `all`, a path that
/// vanished or never existed is refused (never compared as text), and an entry that is the empty
/// string resolves to nothing. Kills P03, P05, P08.
#[test]
fn a_list_entry_that_does_not_exist_permits_nothing() {
    let t = tree();
    let gone = t.path().join("gone");
    let ghost = "/definitely/not/here".to_string();
    assert_eq!(
        policy::decide(&Ok(vec![ghost.clone()]), t.path()),
        Err(policy::Refusal::NotPermitted)
    );
    assert_eq!(
        policy::decide(&Ok(vec![ghost.clone(), String::new()]), t.path()),
        Err(policy::Refusal::NotPermitted)
    );
    // one good entry among ghosts is enough
    assert_eq!(
        policy::decide(&Ok(vec![ghost.clone(), s(t.path())]), t.path()),
        Ok(())
    );
    assert_eq!(
        policy::decide(&Ok(vec![s(t.path()), ghost]), t.path()),
        Ok(())
    );
    // a path that does not exist is refused although it lies lexically under a good entry
    assert_eq!(
        policy::decide(&Ok(vec![s(t.path())]), &gone),
        Err(policy::Refusal::NotPermitted)
    );
    // ... and a vanished watch directory too
    let w = tempfile::tempdir().unwrap();
    let list = Ok(vec![s(w.path())]);
    let inside = w.path().join("site");
    fs::create_dir(&inside).unwrap();
    assert_eq!(policy::decide(&list, &inside), Ok(()));
    fs::remove_dir(&inside).unwrap();
    assert_eq!(
        policy::decide(&list, &inside),
        Err(policy::Refusal::NotPermitted)
    );
}

/// A symlink INSIDE the watched tree that points out of it is recorded as a symlink and never
/// followed: nothing of the outside tree reaches the snapshot (the check at the root is not
/// enough if the walk followed links).
#[test]
fn a_symlink_inside_the_watched_tree_is_recorded_not_followed() {
    let root = TestRoot::new();
    let t = tree();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
    symlink(outside.path(), t.path().join("link")).unwrap();
    symlink(
        outside.path().join("secret.txt"),
        t.path().join("link-file"),
    )
    .unwrap();
    root.write_agent_toml(&[t.path().to_str().unwrap()]);
    let w = make_watch(t.path());
    run_cycle(&w).unwrap();
    let text = snapshot_text(&store().baseline_path());
    assert!(
        text.contains("symlink\t0\tlink\n") && text.contains("symlink\t0\tlink-file\n"),
        "{text}"
    );
    assert!(!text.contains("secret.txt"), "{text}");
    assert!(text.contains("a.txt"), "{text}");
}

fn snapshot_text(p: &Path) -> String {
    use std::io::Read;
    let mut out = String::new();
    flate2::read::GzDecoder::new(fs::File::open(p).unwrap())
        .read_to_string(&mut out)
        .unwrap();
    out
}

/// Files that already exist world-readable (an install from before the fix) are replaced by 0600
/// ones, not rewritten in place: the watch config, the recorded skip, and the snapshots.
#[test]
fn world_readable_store_files_are_replaced_by_private_ones() {
    let root = TestRoot::new();
    let t = tree();
    let w = make_watch(t.path());
    let cfg = WatchConfig::config_path(WATCH_ID);
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o644)).unwrap();
    w.save().unwrap();
    assert_eq!(mode(&cfg), 0o600);

    // skipped.json, pre-existing and loose, is replaced when the policy skips the watch again
    let st = store();
    fs::create_dir_all(st.root()).unwrap();
    fs::write(st.skip_path(), b"{}").unwrap();
    fs::set_permissions(st.skip_path(), fs::Permissions::from_mode(0o666)).unwrap();
    root.write_agent_toml(&[root.dir().join("elsewhere").to_str().unwrap()]);
    assert!(run_cycle(&w).is_err());
    assert_eq!(mode(&st.skip_path()), 0o600);

    // a baseline and a snapshot next to it
    root.write_agent_toml(&[]);
    run_cycle(&w).unwrap();
    fs::set_permissions(st.baseline_path(), fs::Permissions::from_mode(0o644)).unwrap();
    run_cycle(&w).unwrap();
    assert_eq!(
        mode(&st.baseline_path()),
        0o644,
        "the baseline is only written once (documented)"
    );
    let snaps: Vec<_> = fs::read_dir(st.snapshots_dir())
        .unwrap()
        .flatten()
        .collect();
    assert!(!snaps.is_empty());
    for e in snaps {
        assert_eq!(mode(&e.path()), 0o600, "{}", e.path().display());
    }
}

// ----------------------------------------------------------------------------------------------
// the configuration error and the log
// ----------------------------------------------------------------------------------------------

#[derive(Clone)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the refusal, the recorded skip and the log say when `agent.toml` is torn: the refusal and
/// `skipped.json` carry the fixed text only. FINDING (low): the LOG line of the configuration
/// error carries the parser's message, and the `toml` parser quotes the offending line of the
/// file, which in `agent.toml` is where `server_id` (the identity of the gRPC stream session)
/// lives: the id reaches the service log. Flip when the error is logged without the quoted line.
#[test]
fn pinned_defect_the_config_error_log_quotes_the_file() {
    let root = TestRoot::new();
    let t = tree();
    let w = make_watch(t.path());
    fs::write(
        root.agent_toml_path(),
        "server_id = \"LEAKED-SERVER-ID-123\" garbage\n",
    )
    .unwrap();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    // re-arm the once-per-text log (a global), whatever a test before left
    let _ = policy::check(t.path());
    assert!(run_cycle(&w).is_err());
    let r = cmd_watch_set("", t.path().to_str().unwrap(), "n", "", "");
    drop(guard);
    let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    // the fixed text is all that reaches the caller and the store
    assert!(!r.to_string().contains("LEAKED-SERVER-ID"), "{r}");
    let skip = fs::read_to_string(store().skip_path()).unwrap();
    assert!(!skip.contains("LEAKED-SERVER-ID"), "{skip}");
    // today the log quotes the file (the line appears at most once: the error is logged once)
    assert!(log.contains("LEAKED-SERVER-ID-123"), "{log}");
    assert!(log.contains("fail closed"), "{log}");
}

// ----------------------------------------------------------------------------------------------
// the race between the check and the walk (exploratory, ignored in the suite)
// ----------------------------------------------------------------------------------------------

/// EXPLORATORY (run with `--ignored`): the policy canonicalises the watch path and the walk then
/// opens the path again, so a path component swapped between the two steps escapes the list. The
/// watch path is a symlink that a second thread flips between a directory inside the allowed tree
/// and a directory outside it, atomically (`rename` of a fresh link). The test stops at the first
/// snapshot that holds the outside file and prints how many cycles it took. FINDING (low: the
/// attacker needs write access to the parent of the watch path, and learns file names, sizes and
/// SHA-256 hashes, not content): the check is not atomic with the read, as the module doc of
/// `exec_guard` says of its own time of check; `policy.rs` does not say it. Asserts that the race
/// is REAL on this machine (flip to asserting the opposite when the walk is made on an opened
/// directory).
#[test]
#[ignore = "exploratory race; run with --ignored"]
fn exploratory_the_allowlist_check_and_the_walk_race() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let root = TestRoot::new();
    let base = tempfile::tempdir().unwrap();
    let allowed = base.path().join("allowed");
    let inside = allowed.join("inside");
    let outside = base.path().join("outside");
    fs::create_dir_all(&inside).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(inside.join("ok.txt"), b"in").unwrap();
    fs::write(outside.join("secret.txt"), b"out").unwrap();
    let link = allowed.join("w");
    symlink(&inside, &link).unwrap();
    root.write_agent_toml(&[allowed.to_str().unwrap()]);
    let w = make_watch(&link);
    let st = store();

    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let stop = stop.clone();
        let (allowed, inside, outside, link) = (
            allowed.clone(),
            inside.clone(),
            outside.clone(),
            link.clone(),
        );
        std::thread::spawn(move || {
            let tmp = allowed.join("w.tmp");
            let mut to_outside = true;
            while !stop.load(Ordering::Relaxed) {
                let _ = fs::remove_file(&tmp);
                symlink(if to_outside { &outside } else { &inside }, &tmp).unwrap();
                fs::rename(&tmp, &link).unwrap();
                to_outside = !to_outside;
            }
        })
    };
    let mut hit = None;
    for i in 0..30_000u32 {
        if run_cycle(&w).is_err() {
            continue;
        }
        for p in [st.baseline_path()].into_iter().chain(
            fs::read_dir(st.snapshots_dir())
                .unwrap()
                .flatten()
                .map(|e| e.path()),
        ) {
            if p.exists() && snapshot_text(&p).contains("secret.txt") {
                hit = Some(i);
            }
            let _ = fs::remove_file(&p);
        }
        if hit.is_some() {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().unwrap();
    eprintln!("race result: outside file reached a snapshot at cycle {hit:?}");
    assert!(hit.is_some(), "the race was not reproduced in 30000 cycles");
}
