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
        let tmp = dir.path().join("client.key.tmp");
        assert!(tmp.exists(), "the temporary file was created");
        assert_eq!(
            std::fs::metadata(&tmp).unwrap().len(),
            0,
            "nothing was written"
        );
        assert_eq!(
            mode_of(&tmp),
            0o600,
            "private at the moment the write failed"
        );
        assert!(
            !dir.path().join("client.key").exists(),
            "the target is never created torn"
        );
    }

    /// TASK-040-H, integrity diff report (`write_json`): STILL VULNERABLE (VEZHA-23). The file is
    /// created with the default mode (0644 under umask 022) and only chmodded to 0600 AFTER the
    /// content is written, so for the whole write it is readable by every local user. This test
    /// PINS THE DEFECT (it passes today): when the writer is fixed (create with `mode(0o600)`),
    /// the assertion fails: flip it to `mode == 0o600` and drop the "pinned_defect" prefix.
    #[test]
    fn pinned_defect_the_diff_report_is_world_readable_while_it_is_written() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let path = Path::new(&dir).join("vezha-integrity-diff-x.json");
            let json = serde_json::json!({ "changed": ["/etc/shadow"], "sha256": "ab" });
            let err = super::super::write_json(&path, &json).expect_err("the write must fail");
            assert!(err.starts_with("write:"), "{err}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "integrity::qa23_tests::unix::pinned_defect_the_diff_report_is_world_readable_while_it_is_written",
            dir.path(),
        );
        let path = dir.path().join("vezha-integrity-diff-x.json");
        assert_eq!(
            mode_of(&path) & 0o044,
            0o044,
            "DEFECT H: the file existed with group and other read permission before the chmod"
        );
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
#[test]
fn every_handler_that_builds_a_path_from_an_id_refuses_a_traversal_id_first() {
    use crate::integrity::*;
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
        let v = cmd_watch_set(id, "/", "n", "", "");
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
}

/// Finding D: the agent makes no third-party call that could reveal the host's public IP, and the
/// Hello's `agent_public_ip` is the empty string. Pinned by reading the sources (the Hello is built
/// inside a 400 line async function that needs a live server). Planted failure: put a call to the
/// service back, or assign a value to `agent_public_ip`.
#[test]
fn the_agent_calls_no_public_ip_service_and_sends_no_self_discovered_ip() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // built from pieces so that this file does not contain the word it forbids
    let service = ["ip", "ify"].concat();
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
            assert!(
                !code.to_lowercase().contains(&service),
                "{}:{} names a public IP service in code: {line}",
                entry.path().display(),
                n + 1
            );
        }
    }
    assert!(files > 20, "the scan found the source tree ({files} files)");
    let stream = std::fs::read_to_string(root.join("grpc").join("stream.rs")).unwrap();
    assert!(
        stream.contains("let agent_public_ip = String::new();"),
        "the Hello's public IP is the empty string"
    );
    assert_eq!(
        stream.matches("agent_public_ip").count(),
        // the comment mentions no field name; the let, the Hello field
        2,
        "agent_public_ip is declared once and used once (the Hello)"
    );
}
