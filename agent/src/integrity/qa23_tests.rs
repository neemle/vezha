//! VEZHA-23 QA (independent): tests of the claims of the agent security review (TASK-040) that had
//! no test, and of the one that is still vulnerable (finding H).
//!
//! The file-mode tests need to see a file at the moment it is CREATED. A normal write finishes in
//! microseconds and ends with the final mode, which hides the order "create, write, chmod". So the
//! operation runs in a CHILD process (this test binary, one test, `--exact`) whose files may not
//! grow (`RLIMIT_FSIZE` = 0, `SIGXFSZ` ignored, umask 022): `File::create` succeeds, the first
//! `write_all` fails with EFBIG, and whatever mode the file had at that moment is what stays on
//! disk. A writer that chmods only after writing leaves a 0644 file; one that creates it 0600 (or
//! tightens it before the first byte) leaves 0600.

use std::path::Path;

/// Set in the child process: the directory the child writes into.
#[cfg(unix)]
pub(crate) const CHILD_DIR_ENV: &str = "VEZHA_QA23_CHILD_DIR";

/// Re-runs the test `libtest_name` (for example `integrity::qa23_tests::x`) in a child process under
/// the limits above, with `dir` in [`CHILD_DIR_ENV`], and asserts the child exited cleanly.
#[cfg(unix)]
pub(crate) fn run_in_child(libtest_name: &str, dir: &Path) {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([
        libtest_name,
        "--exact",
        "--test-threads",
        "1",
        "--nocapture",
    ])
    .env(CHILD_DIR_ENV, dir);
    // SAFETY: only async-signal-safe libc calls (umask, signal, getrlimit, setrlimit) run between
    // fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0o022);
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let mut lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_FSIZE, &mut lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            lim.rlim_cur = 0;
            if libc::setrlimit(libc::RLIMIT_FSIZE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "the child test failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // the filter must have matched exactly one test (a renamed test would run nothing and pass)
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("1 passed"),
        "the child ran no test (wrong name?):\n{stdout}"
    );
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// Credential files (`tls::write_atomic`, finding F): the temporary file is private BEFORE a
    /// single byte is written. Planted failure: remove both `options.mode(0o600)` and the
    /// `set_permissions` that follows the open (the pre-fix `File::create` ... chmod pattern): the
    /// failed write leaves a 0644 temporary file and this test fails.
    #[test]
    fn a_credential_file_is_private_before_the_first_byte_is_written() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let target = Path::new(&dir).join("client.key");
            let err = crate::tls::write_atomic(&target, b"-----BEGIN PRIVATE KEY-----")
                .expect_err("the write must fail under RLIMIT_FSIZE=0");
            assert!(!err.to_string().is_empty());
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "integrity::qa23_tests::unix::a_credential_file_is_private_before_the_first_byte_is_written",
            dir.path(),
        );
        // Whatever the writer leaves behind after the failed write (today `client.key.tmp`; a
        // writer that removes its temporary file on error leaves nothing, which is also fine) must
        // be private. The name and the existence of the leftover are not part of the contract.
        for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
            assert_eq!(
                mode_of(&entry.path()),
                0o600,
                "{} was left with a mode other than 0600 after the failed write",
                entry.path().display()
            );
        }
        assert!(
            !dir.path().join("client.key").exists(),
            "the target is never created torn"
        );
    }

    /// The files a failed write left in `dir`: the experiment ran (there IS a leftover, so the
    /// assertion below is not vacuous), and every one of them is private (0600, no group or
    /// other bit), and the target itself was never created torn.
    fn assert_the_failed_write_left_only_private_files(dir: &Path, target_name: &str) {
        let left: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
        assert!(
            !left.is_empty(),
            "the child left nothing behind: the experiment did not observe the file"
        );
        for entry in left {
            assert_eq!(
                mode_of(&entry.path()),
                0o600,
                "{} existed with a mode other than 0600 at the failed write (readable before any chmod)",
                entry.path().display()
            );
        }
        assert!(
            !dir.join(target_name).exists(),
            "the target is never created torn"
        );
    }

    /// TASK-040-H, integrity diff report (`write_json`), FIXED (VEZHA-23 fix batch, item 1). It
    /// used to be `pinned_defect_the_diff_report_is_world_readable_while_it_is_written`: the file
    /// was created with the default mode (0644 under umask 022) and chmodded 0600 only AFTER the
    /// content was written. Flipped: the report is written through the agent's private-file writer
    /// (`tls::write_atomic`), so what the failed write (EFBIG at the first `write_all`) leaves is
    /// 0600. Planted failure: `File::create` + write + chmod in `write_json`: 0644 leftover, red.
    #[test]
    fn the_diff_report_is_private_from_the_first_byte() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let path = Path::new(&dir).join("vezha-integrity-diff-x.json");
            let json = serde_json::json!({ "changed": ["/etc/shadow"], "sha256": "ab" });
            let err = super::super::write_json(&path, &json).expect_err("the write must fail");
            assert!(err.starts_with("write:"), "{err}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "integrity::qa23_tests::unix::the_diff_report_is_private_from_the_first_byte",
            dir.path(),
        );
        assert_the_failed_write_left_only_private_files(dir.path(), "vezha-integrity-diff-x.json");
    }

    /// F10 (LOW, the same class as H), FIXED (VEZHA-23 fix batch, item 1). It used to be
    /// `pinned_defect_the_integrity_store_writer_creates_files_with_the_default_mode`: the integrity
    /// store's own writer (`write_atomic`: watch configs) created its temporary file with the
    /// default mode and never chmodded it. Flipped: it is the agent's private-file writer now, the
    /// temporary file is 0600 from its first byte. Planted failure: `File::create` in
    /// `integrity::write_atomic`: 0644 leftover, red. (`config.rs::save_default` is covered by
    /// `config::tests::agent_toml_is_private_from_the_first_byte`.)
    #[test]
    fn the_integrity_store_writer_is_private_from_the_first_byte() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let path = Path::new(&dir).join("watch.json");
            let err = super::super::write_atomic(&path, b"{\"id\":\"x\"}")
                .expect_err("the write must fail under RLIMIT_FSIZE=0");
            assert!(!err.to_string().is_empty());
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "integrity::qa23_tests::unix::the_integrity_store_writer_is_private_from_the_first_byte",
            dir.path(),
        );
        assert_the_failed_write_left_only_private_files(dir.path(), "watch.json");
    }

    /// The snapshot writer is private from the first byte too (item 1: the snapshot temporary
    /// file was `File::create` with the default mode). The child writes a snapshot of a small tree
    /// under `RLIMIT_FSIZE` = 0: the write fails and the leftover must be 0600. Planted failure:
    /// `File::create` for the snapshot temporary file in `write_snapshot`: red.
    #[test]
    fn a_snapshot_is_private_from_the_first_byte() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let dir = Path::new(&dir);
            let src = dir.join("src");
            // the tree to hash lives in a sub directory, the output in `out` (which the parent checks)
            std::fs::create_dir_all(&src).unwrap();
            // (creating a file is allowed under RLIMIT_FSIZE=0; writing a byte is not)
            std::fs::File::create(src.join("empty")).unwrap();
            let filter = super::super::WatchConfig::build_filter(
                &super::super::default_includes(),
                &[],
            )
            .unwrap();
            let out = dir.join("out").join("baseline.tsv.gz");
            let err = super::super::write_snapshot(&src, &out, &filter)
                .expect_err("the write must fail under RLIMIT_FSIZE=0");
            assert!(err.starts_with("write snapshot:"), "{err}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "integrity::qa23_tests::unix::a_snapshot_is_private_from_the_first_byte",
            dir.path(),
        );
        assert_the_failed_write_left_only_private_files(&dir.path().join("out"), "baseline.tsv.gz");
    }

    /// The end state the review promised does hold: after a successful write the report is 0600.
    /// (Planted failure: delete the `set_permissions` call in `write_json`.)
    #[test]
    fn the_diff_report_is_private_once_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vezha-integrity-diff-y.json");
        let json = serde_json::json!({ "changed": ["/etc/shadow"] });
        let n = super::super::write_json(&path, &json).unwrap();
        assert_eq!(n, std::fs::metadata(&path).unwrap().len());
        assert_eq!(mode_of(&path), 0o600);
    }
}

/// Finding A, the wiring: every `cmd_*` handler that derives a path from a cloud-supplied id
/// refuses a traversal id BEFORE it touches the file system. The validators were pinned
/// (`is_safe_uuid_*`); nothing pinned that each handler calls them. The expected answer is the
/// exact `invalid_id_error`, so a handler that lost its guard answers something else ("watch not
/// found", a result of the file system) and the test fails. Planted failure: delete the
/// `is_safe_uuid` check of any of the handlers.
///
/// SAFE WHEN IT FAILS (VEZHA-23 fix batch, F1): the destructive handlers (`cmd_watch_delete`
/// removes a directory tree) run against a tempdir store (`test_root::TestRoot`), never against
/// `{config_dir}/integrity`. The test seam also confines an id that is not a clean UUID to a
/// directory inside the tempdir (an absolute id such as `/etc/passwd` would otherwise replace the
/// root in `Path::join`), and records it. After the calls the test asserts (a) no path was ever
/// built from an unsafe id, and (b) the sentinel files planted exactly where `../..`, `..` and the
/// empty id would land (outside the store, at its parent, and the store itself) are intact.
#[test]
fn every_handler_that_builds_a_path_from_an_id_refuses_a_traversal_id_first() {
    use crate::integrity::*;
    let root = test_root::TestRoot::new();
    // `{dir}/config/integrity` is the store; `../../etc` from a watch directory is `{dir}/etc`
    let victim_etc = root.dir().join("etc");
    std::fs::create_dir_all(&victim_etc).unwrap();
    let sentinels = [
        victim_etc.join("passwd"),
        root.dir().join("config").join("sentinel-parent"),
        root.dir()
            .join("config")
            .join("integrity")
            .join("sentinel-root"),
        root.dir().join("sentinel-top"),
    ];
    for s in &sentinels {
        std::fs::write(s, b"must survive").unwrap();
    }
    // a real directory for `cmd_watch_set` to be pointed at: never `/`, so that a regressed guard
    // would snapshot a tempdir and not the whole file system
    let watched = tempfile::tempdir().unwrap();
    std::fs::write(watched.path().join("f"), b"x").unwrap();
    let watched_path = watched.path().to_str().unwrap().to_string();
    let bad_ids = [
        "../../etc",
        "..",
        "/etc/passwd",
        "550e8400-e29b-41d4-a716-446655440000/..",
        "550E8400-E29B-41D4-A716-446655440000",
        "",
    ];
    let invalid = |v: serde_json::Value, what: &str, id: &str| {
        assert_eq!(
            v["error"], "invalid watch_id",
            "{what}({id:?}) answered {v}"
        );
    };
    for id in bad_ids {
        invalid(cmd_watch_get(id), "cmd_watch_get", id);
        invalid(cmd_watch_delete(id), "cmd_watch_delete", id);
        invalid(cmd_watch_reset_baseline(id), "cmd_watch_reset_baseline", id);
        invalid(cmd_snapshot_list(id), "cmd_snapshot_list", id);
        invalid(cmd_snapshot_run_now(id), "cmd_snapshot_run_now", id);
        invalid(
            cmd_diff_start(id, "baseline", "baseline"),
            "cmd_diff_start",
            id,
        );
    }
    // cmd_watch_set: an empty id means "create"; any other id must be clean (checked first)
    for id in &bad_ids[..5] {
        let v = cmd_watch_set(id, &watched_path, "n", "", "");
        assert_eq!(
            v["error"], "invalid watch_id",
            "cmd_watch_set({id:?}) answered {v}"
        );
    }
    // the snapshot timestamps of a diff: a good watch id with a traversal timestamp
    let good = "550e8400-e29b-41d4-a716-446655440000";
    for ts in ["../../x", "..", "20260422T040000Z/..", "baseline/../x", ""] {
        let from = cmd_diff_start(good, ts, "baseline");
        assert!(
            from["error"].as_str().unwrap_or("").starts_with("invalid"),
            "from {ts:?}: {from}"
        );
        let to = cmd_diff_start(good, "baseline", ts);
        assert!(
            to["error"].as_str().unwrap_or("").starts_with("invalid"),
            "to {ts:?}: {to}"
        );
    }
    // give a regressed handler's worker thread a moment to act before looking at the disk
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        root.unsafe_ids(),
        Vec::<String>::new(),
        "a path was built from an id that is not a clean UUID: a handler lost its guard"
    );
    for s in &sentinels {
        assert_eq!(
            std::fs::read(s).unwrap_or_default(),
            b"must survive",
            "{} was touched",
            s.display()
        );
    }
    assert!(
        std::fs::read_dir(root.dir().join("config").join("integrity"))
            .unwrap()
            .flatten()
            .all(|e| e.file_name() == "sentinel-root"),
        "the store holds nothing but the sentinel: no handler created or moved anything"
    );
}

/// The test seam itself (F1): with a `TestRoot` the integrity store is a tempdir, and an id that
/// is not a clean UUID can not leave it, whatever the id is: not through `..`, not through an
/// absolute path (which `Path::join` would let REPLACE the root), not through the empty string.
/// A clean UUID is a plain join (the production behaviour). The test fails if the seam stops
/// confining, which is what makes the destructive handler test above safe.
#[test]
fn the_test_store_confines_every_id_that_is_not_a_clean_uuid() {
    use crate::integrity::*;
    let root = test_root::TestRoot::new();
    let store = root.dir().join("config").join("integrity");
    assert_eq!(WatchConfig::integrity_root(), store);
    let good = "550e8400-e29b-41d4-a716-446655440000";
    assert_eq!(WatchConfig::watch_dir(good), store.join(good));
    assert_eq!(
        WatchConfig::config_path(good),
        store.join(good).join("config.json")
    );
    let bad = [
        "../../etc",
        "..",
        "../..",
        "/etc/passwd",
        "/",
        "",
        "550e8400-e29b-41d4-a716-446655440000/../..",
        "C:\\Windows",
    ];
    for id in bad {
        for p in [
            WatchConfig::watch_dir(id),
            WatchConfig::config_path(id),
            Store::new(id).root().to_path_buf(),
        ] {
            assert!(
                p.starts_with(&store),
                "{id:?} escaped the store: {}",
                p.display()
            );
            assert!(
                p.components()
                    .all(|c| !matches!(c, std::path::Component::ParentDir)),
                "{id:?} left a `..` in {}",
                p.display()
            );
        }
    }
    assert_eq!(
        root.unsafe_ids().len(),
        bad.len() * 3,
        "every use was recorded"
    );
}

/// Finding D: the agent makes no third-party call that could reveal the host's public IP, and the
/// Hello's `agent_public_ip` is the empty string. Pinned by reading the sources (the Hello is built
/// inside a 400 line async function that needs a live server).
///
/// Two properties, both independent of how many times a name occurs (VEZHA-23 fix batch, F6):
/// (1) no line of code in `src/` names a generic public-IP lookup service (the ipify host the
/// agent once called and the other well-known ones), and (2) in `grpc/stream.rs` the only
/// definition of `agent_public_ip` is the empty string and every other use is the bare field
/// shorthand of the Hello. Planted failures: put a call to any of the hosts back; assign a value
/// (`let agent_public_ip = discover();`, `agent_public_ip = ...`, `agent_public_ip: x`).
#[test]
fn the_agent_calls_no_public_ip_service_and_sends_no_self_discovered_ip() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // built from pieces so that this file does not contain the names it forbids
    let services: Vec<String> = [
        ["ifconfig", ".me"],
        ["ip", "ify"],
        ["api.ip", "ify"],
        ["icanhaz", "ip"],
        ["check", "ip"],
        ["ident", ".me"],
        ["ipinfo", ".io"],
        ["myexternal", "ip"],
        ["wtfis", "myip"],
    ]
    .iter()
    .map(|p| p.concat())
    .collect();
    let mut files = 0;
    for entry in walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
    {
        files += 1;
        let text = std::fs::read_to_string(entry.path()).unwrap();
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue; // the explanatory comments of the removal name the service
            }
            let lower = code.to_lowercase();
            for service in &services {
                assert!(
                    !lower.contains(service.as_str()),
                    "{}:{} names a public IP service ({service}) in code: {line}",
                    entry.path().display(),
                    n + 1
                );
            }
        }
    }
    assert!(files > 20, "the scan found the source tree ({files} files)");

    let stream = std::fs::read_to_string(root.join("grpc").join("stream.rs")).unwrap();
    let mut definitions = 0;
    let mut uses = 0;
    for line in stream.lines() {
        let code = line.trim();
        if code.starts_with("//") || !code.contains("agent_public_ip") {
            continue;
        }
        if code == "let agent_public_ip = String::new();" {
            definitions += 1;
        } else if code == "agent_public_ip," {
            uses += 1; // the Hello's field shorthand
        } else {
            panic!(
                "agent_public_ip is assigned or used in a way other than the empty string: {line}"
            );
        }
    }
    assert_eq!(
        definitions, 1,
        "the Hello's public IP is defined as the empty string"
    );
    assert!(
        uses >= 1,
        "the Hello still carries the field (the empty string)"
    );
}
