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
    // Re-arm the once-per-text log FIRST, deterministically: `policy::LAST_LOGGED` is a process-wide
    // static that holds the error text last logged, and a test run before this one (with the same
    // torn file, in a filtered run such as `cargo test config`) leaves exactly this text in it, so the
    // `check` below would log nothing and the capture would be empty (the flake of the TL review of
    // VEZHA-25 A1: 5 to 11 of 25 filtered runs, never a whole-binary run, whose order differs). A
    // configuration that LOADS clears the slot (`log_config_error_once(None)`).
    root.write_agent_toml(&[]);
    let _ = policy::check(t.path());
    fs::write(
        root.agent_toml_path(),
        "server_id = \"LEAKED-SERVER-ID-123\" garbage\n",
    )
    .unwrap();
    // the one global subscriber of the test process first (E-CONT-10: see process/docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    // the one `check` that logs (the slot was cleared above); the two calls below repeat the text
    let _ = policy::check(t.path());
    assert!(run_cycle(&w).is_err());
    let r = cmd_watch_set("", t.path().to_str().unwrap(), "n", "", "");
    drop(guard);
    let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    // the fixed text is all that reaches the caller and the store
    assert!(!r.to_string().contains("LEAKED-SERVER-ID"), "{r}");
    let skip = fs::read_to_string(store().skip_path()).unwrap();
    assert!(!skip.contains("LEAKED-SERVER-ID"), "{skip}");
    // the log names the line and the class, and quotes nothing of the file (F5)
    assert!(!log.contains("LEAKED-SERVER-ID"), "{log}");
    assert!(!log.contains("garbage"), "{log}");
    assert!(log.contains("fail closed"), "{log}");
    assert!(log.contains("agent.toml is not valid"), "{log}");
    assert!(log.contains("at line 1"), "{log}");
}

/// The class and the line for the ways a configuration can be wrong, and the secret in the line
/// never reaches the text: a syntax error on line 3, a wrong type (the parser quotes the VALUE of
/// the key in its message), a missing key, an unknown key, a duplicate key, an unreadable file.
#[test]
fn the_redacted_config_error_has_a_line_and_a_class_and_never_the_value() {
    let root = TestRoot::new();
    let toml_path = root.agent_toml_path();
    let cases: &[(&str, &str, &str)] = &[
        // (file content, expected class, expected line)
        (
            "# one\nendpoint = \"x\"\nserver_id = \"SECRET-ONE\" trailing\n",
            "a syntax error",
            "line 3",
        ),
        (
            "server_id = \"SECRET-TWO\"\nendpoint = \"x\"\ntopn_size = \"SECRET-THREE\"\n",
            "a value of the wrong type or range",
            "line 3",
        ),
        (
            "server_id = \"SECRET-FOUR\"\nendpoint = \"x\"\nserver_id = \"SECRET-FIVE\"\n",
            "a duplicate key",
            "line 3",
        ),
    ];
    for (content, class, line) in cases {
        fs::write(&toml_path, content).unwrap();
        let e = crate::config::AgentConfig::load_active_redacted().unwrap_err();
        assert!(e.contains(class), "{e}");
        assert!(e.contains(line), "{e}");
        assert!(!e.contains("SECRET"), "{e}");
        assert!(e.len() < 120, "a fixed sentence: {e}");
    }
    // a missing required key
    fs::write(&toml_path, "server_id = \"SECRET-SIX\"\n").unwrap();
    let e = crate::config::AgentConfig::load_active_redacted().unwrap_err();
    assert!(e.contains("a required key is missing"), "{e}");
    assert!(!e.contains("SECRET"), "{e}");
    // not UTF-8 and missing: the kind of the error only
    fs::write(&toml_path, [0xff, 0xfe, b'S', b'E']).unwrap();
    let e = crate::config::AgentConfig::load_active_redacted().unwrap_err();
    assert!(e.starts_with("cannot read agent.toml: "), "{e}");
    fs::remove_file(&toml_path).unwrap();
    let e = crate::config::AgentConfig::load_active_redacted().unwrap_err();
    assert_eq!(e, "cannot read agent.toml: entity not found", "{e}");
    // a good file loads
    root.write_agent_toml(&[]);
    assert!(crate::config::AgentConfig::load_active_redacted().is_ok());
}

// ----------------------------------------------------------------------------------------------
// the race between the check and the walk (F3: closed; the QA's experiment now asserts it)
// ----------------------------------------------------------------------------------------------

/// FLIPPED (VEZHA-23 QA-fix batch 2, F3; the QA's experiment, `#[ignore]`d, asserted that the race
/// was REAL and found the outside file at the third cycle): the watch path is a symlink that a
/// second thread flips, atomically (`rename` of a fresh link), between a directory inside the
/// allowed tree and one outside it, while the agent snapshots it 200 times. The allowlist decision
/// is now bound to the directory the walk opens (`walk.rs`), so NO snapshot, baseline or later,
/// ever holds the outside file (a cycle either snapshots the inside tree or is refused).
#[test]
fn the_allowlist_check_and_the_walk_no_longer_race() {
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
    let (mut taken, mut refused, mut hit) = (0u32, 0u32, None);
    for i in 0..200u32 {
        match run_cycle(&w) {
            Ok(()) => taken += 1,
            Err(_) => {
                refused += 1;
                continue;
            }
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
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().unwrap();
    eprintln!("race: {taken} snapshots taken, {refused} cycles refused, outside file at {hit:?}");
    assert_eq!(hit, None, "the outside file reached a snapshot");
    assert!(
        taken > 0,
        "the experiment is vacuous: every cycle was refused ({refused})"
    );
}

/// The race, made deterministic through the test seam of `run_cycle`: the policy decides while the
/// watch path points INSIDE the allowed tree, and the path is flipped to the OUTSIDE tree after the
/// decision and before the walk. The cycle must be refused (the opened directory is outside the
/// list), no snapshot or baseline is written, and the outside file is in none. Kills the mutant that
/// does not hand the decision to the walk (`Confinement::open()` instead of the decided one).
#[test]
fn a_path_flipped_between_the_decision_and_the_walk_is_refused_deterministically() {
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

    let flip = {
        let (link, outside) = (link.clone(), outside.clone());
        move || {
            let tmp = link.with_extension("flip");
            let _ = fs::remove_file(&tmp);
            symlink(&outside, &tmp).unwrap();
            fs::rename(&tmp, &link).unwrap();
        }
    };
    *AFTER_DECISION_HOOK
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(flip));
    let outcome = run_cycle(&w);
    *AFTER_DECISION_HOOK
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    let err = outcome.expect_err("the flipped path must be refused");
    assert!(err.contains("not permitted"), "{err}");
    no_baseline_or_snapshot(&st);
    // and without the flip the same watch is snapshotted (the experiment is not vacuous)
    fs::remove_file(&link).unwrap();
    symlink(&inside, &link).unwrap();
    run_cycle(&w).unwrap();
    let text = snapshot_text(&st.baseline_path());
    assert!(
        text.contains("ok.txt") && !text.contains("secret.txt"),
        "{text}"
    );
    // the same flip once a baseline exists: the SNAPSHOT branch of the cycle is the other call
    let flip_again = {
        let (link, outside) = (link.clone(), outside.clone());
        move || {
            let tmp = link.with_extension("flip");
            let _ = fs::remove_file(&tmp);
            symlink(&outside, &tmp).unwrap();
            fs::rename(&tmp, &link).unwrap();
        }
    };
    *AFTER_DECISION_HOOK
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(flip_again));
    let outcome = run_cycle(&w);
    *AFTER_DECISION_HOOK
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    let err = outcome.expect_err("the flipped path must be refused (snapshot branch)");
    assert!(err.contains("not permitted"), "{err}");
    let snapshots = fs::read_dir(st.snapshots_dir())
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    assert_eq!(snapshots, 0, "a snapshot was written for the flipped path");
}

fn lines_of(files: &[&str]) -> std::collections::BTreeSet<String> {
    files.iter().map(|s| s.to_string()).collect()
}

fn rel_paths(lines: Vec<String>) -> std::collections::BTreeSet<String> {
    lines
        .iter()
        .map(|l| l.splitn(3, '\t').nth(2).unwrap().to_string())
        .collect()
}

/// The walk is on the OPEN handle: a root opened while the path pointed inside keeps walking the
/// inside tree after the path is flipped to the outside tree, and the handle's real path is what is
/// verified. The deterministic form of the race above.
#[test]
fn the_walk_follows_the_opened_handle_and_not_the_path() {
    let base = tempfile::tempdir().unwrap();
    let inside = base.path().join("inside");
    let outside = base.path().join("outside");
    fs::create_dir_all(inside.join("sub")).unwrap();
    fs::create_dir_all(outside.join("sub")).unwrap();
    fs::write(inside.join("ok.txt"), b"in").unwrap();
    fs::write(inside.join("sub/deep.txt"), b"in-deep").unwrap();
    fs::write(outside.join("secret.txt"), b"out").unwrap();
    fs::write(outside.join("sub/secret-deep.txt"), b"out-deep").unwrap();
    let link = base.path().join("w");
    symlink(&inside, &link).unwrap();
    let filter = WatchConfig::build_filter(&default_includes(), &[]).unwrap();
    let confine = policy::Confinement::to_dirs(vec![fs::canonicalize(&inside).unwrap()]);

    let handle = walk::pinned::open_root(&link).unwrap();
    // the path is flipped AFTER the decision and the open
    fs::remove_file(&link).unwrap();
    symlink(&outside, &link).unwrap();
    let lines = walk::pinned::collect_from(&handle, &filter, &confine).unwrap();
    assert_eq!(
        rel_paths(lines),
        lines_of(&["ok.txt", "sub/deep.txt"]),
        "the opened directory was walked"
    );
    // opening the path NOW gives the outside tree: refused by the handle check, never walked
    let e = walk::collect_lines(&link, &filter, &confine).unwrap_err();
    assert!(e.contains("not permitted"), "{e}");
    let handle = walk::pinned::open_root(&link).unwrap();
    assert!(walk::pinned::collect_from(&handle, &filter, &confine).is_err());
    // a root outside, with no list at all: walked (the open default)
    let open = walk::collect_lines(&link, &filter, &policy::Confinement::open()).unwrap();
    assert_eq!(
        rel_paths(open),
        lines_of(&["secret.txt", "sub/secret-deep.txt"])
    );
}

/// Inside the tree: a symlink (to a file, to a directory, dangling) is recorded and never
/// followed, a fifo does not block the walk and is not listed, a sub-directory is walked from its
/// parent's handle, and the Linux walk and the path-based fallback agree line for line (hash,
/// size, relative path), with and without a confinement.
#[test]
fn the_pinned_and_the_path_based_walk_agree_and_a_fifo_does_not_hang_the_walk() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"out").unwrap();
    let t = tree();
    fs::create_dir_all(t.path().join("d/e")).unwrap();
    fs::write(t.path().join("d/b.txt"), b"bravo").unwrap();
    fs::write(t.path().join("d/e/c.bin"), vec![7u8; 200_000]).unwrap();
    fs::write(t.path().join("with space.txt"), b"s").unwrap();
    symlink(outside.path(), t.path().join("dirlink")).unwrap();
    symlink(outside.path().join("secret.txt"), t.path().join("filelink")).unwrap();
    symlink("/nonexistent/dangling", t.path().join("dangling")).unwrap();
    let fifo = CString::new(t.path().join("pipe").as_os_str().as_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let filter = WatchConfig::build_filter(&default_includes(), &[]).unwrap();
    let canon = fs::canonicalize(t.path()).unwrap();
    for confine in [
        policy::Confinement::open(),
        policy::Confinement::to_dirs(vec![canon.clone()]),
    ] {
        let mut pinned = walk::collect_lines(t.path(), &filter, &confine).unwrap();
        let mut based = walk::path_based(t.path(), &filter, &confine).unwrap();
        pinned.sort();
        based.sort();
        assert_eq!(pinned, based, "confined: {}", confine.is_confined());
        let text = pinned.join("\n");
        for symlink_line in [
            "symlink\t0\tdirlink",
            "symlink\t0\tfilelink",
            "symlink\t0\tdangling",
        ] {
            assert!(
                pinned.iter().any(|l| l == symlink_line),
                "{symlink_line}: {text}"
            );
        }
        assert!(!text.contains("secret.txt"), "a link was followed: {text}");
        assert!(!text.contains("pipe"), "a fifo is not a file: {text}");
        assert_eq!(
            rel_paths(pinned),
            lines_of(&[
                "a.txt",
                "d/b.txt",
                "d/e/c.bin",
                "with space.txt",
                "dirlink",
                "filelink",
                "dangling"
            ])
        );
    }
    // the hash and size are those of the file
    let lines = walk::collect_lines(t.path(), &filter, &policy::Confinement::open()).unwrap();
    use sha2::{Digest, Sha256};
    let want = format!(
        "{:x}\t200000\td/e/c.bin",
        Sha256::digest(vec![7u8; 200_000])
    );
    assert!(lines.contains(&want), "{lines:?}");
}

/// A root that cannot be opened: the open default still gives an empty snapshot (as before the
/// change: every error of the walk was skipped), a confined watch is an error, and a root outside
/// the list or a file instead of a directory is refused / empty.
#[test]
fn an_unopenable_root_is_empty_when_open_and_an_error_when_confined() {
    let t = tree();
    let filter = WatchConfig::build_filter(&default_includes(), &[]).unwrap();
    let gone = t.path().join("gone");
    assert_eq!(
        walk::collect_lines(&gone, &filter, &policy::Confinement::open()).unwrap(),
        Vec::<String>::new()
    );
    let confine = policy::Confinement::to_dirs(vec![fs::canonicalize(t.path()).unwrap()]);
    assert!(walk::collect_lines(&gone, &filter, &confine).is_err());
    // a path that is a FILE is not a directory
    assert!(walk::collect_lines(&t.path().join("a.txt"), &filter, &confine).is_err());
    // the sibling tree whose name only shares a string prefix is outside (by component)
    let sibling = tempfile::tempdir().unwrap();
    assert!(walk::collect_lines(sibling.path(), &filter, &confine)
        .unwrap_err()
        .contains("not permitted"));
}

// ----------------------------------------------------------------------------------------------
// F11: the leftovers of a diff report
// ----------------------------------------------------------------------------------------------

/// The startup sweep of the diff reports: a stale `vezha-integrity-diff-*.json` and the
/// `.json.tmp` a crash left (F11) are removed, fresh ones (a diff in progress) and everything
/// else are not, a link is removed and never its target, a directory of that name is left alone.
#[test]
fn the_sweeper_removes_stale_diff_reports_and_their_tmp_siblings_and_only_those() {
    use std::time::{Duration, SystemTime};
    let dir = tempfile::tempdir().unwrap();
    let victim = tempfile::tempdir().unwrap();
    fs::write(victim.path().join("keep.json"), b"{}").unwrap();
    let age = |name: &str, hours: u64| {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join(name))
            .unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(hours * 3600 + 60))
            .unwrap();
    };
    for (name, hours) in [
        ("vezha-integrity-diff-a.json", 7),
        ("vezha-integrity-diff-a.json.tmp", 7),
        ("vezha-integrity-diff-b.json", 0),
        ("vezha-integrity-diff-b.json.tmp", 0),
        ("vezha-integrity-diff-c.json.tmp", 5), // under the bound
        ("vezha-integrity-diff-d.txt", 7),
        ("vezha-integrity-diff-e.json.tmp.bak", 7),
        ("vezha-integrity-diff-.json", 7),
        ("vezha-forensic-a.json", 7), // the forensic sweeper's, not this one's
        ("other-a.json", 7),
        ("vezha-integrity-dif-a.json", 7),
    ] {
        fs::write(dir.path().join(name), b"{}").unwrap();
        if hours > 0 {
            age(name, hours);
        }
    }
    fs::create_dir(dir.path().join("vezha-integrity-diff-dir.json")).unwrap();
    symlink(
        victim.path().join("keep.json"),
        dir.path().join("vezha-integrity-diff-link.json.tmp"),
    )
    .unwrap();
    // a stale LINK: its own mtime is judged (a fresh link to anything stays)
    let removed = sweep_stale_diff_reports(dir.path(), Duration::from_secs(6 * 3600));
    let left: std::collections::BTreeSet<String> = fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().into_string().unwrap())
        .collect();
    let want: std::collections::BTreeSet<String> = [
        "vezha-integrity-diff-b.json",
        "vezha-integrity-diff-b.json.tmp",
        "vezha-integrity-diff-c.json.tmp",
        "vezha-integrity-diff-d.txt",
        "vezha-integrity-diff-e.json.tmp.bak",
        "vezha-forensic-a.json",
        "other-a.json",
        "vezha-integrity-dif-a.json",
        "vezha-integrity-diff-dir.json",
        "vezha-integrity-diff-link.json.tmp", // fresh: kept
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(left, want);
    assert_eq!(removed, 3, "a.json, a.json.tmp and the empty-id one");
    assert!(victim.path().join("keep.json").exists());
    // a missing directory is not an error
    assert_eq!(
        sweep_stale_diff_reports(&dir.path().join("nope"), Duration::from_secs(1)),
        0
    );
    // zero bound: everything of the pattern that is a file or a link goes, the target of the
    // link stays, the directory stays
    let removed = sweep_stale_diff_reports(dir.path(), Duration::ZERO);
    assert!(removed >= 3);
    assert!(!dir.path().join("vezha-integrity-diff-b.json").exists());
    assert!(!dir
        .path()
        .join("vezha-integrity-diff-link.json.tmp")
        .exists());
    assert!(dir.path().join("vezha-integrity-diff-dir.json").is_dir());
    assert!(victim.path().join("keep.json").exists());
    assert!(dir.path().join("other-a.json").exists());
}
