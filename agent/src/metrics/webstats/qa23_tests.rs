//! VEZHA-23 QA (independent): TASK-040-H for the forensic report (`write_report`). The method
//! (a child process whose files may not grow) is described in `integrity/qa23_tests.rs`.

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use crate::integrity::qa23_tests::{run_in_child, CHILD_DIR_ENV};

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// FIXED (VEZHA-23 fix batch, item 1; finding H). It used to be
    /// `pinned_defect_the_forensic_report_is_world_readable_while_it_is_written`: `write_report`
    /// created the file with the default mode (0644 under umask 022), wrote the raw web-log lines
    /// (client IPs, URLs, user agents) and only then chmodded 0600. Flipped: the report goes
    /// through the agent's private-file writer, so what the failed write leaves is 0600. Planted
    /// failure: `File::create` + write + chmod in `write_report`: 0644 leftover, red.
    #[test]
    fn the_forensic_report_is_private_from_the_first_byte() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let path = Path::new(&dir).join("vezha-forensic-x.json");
            let json = serde_json::json!({ "ips": ["203.0.113.9"], "reports": [] });
            let err = super::super::write_report(&path, &json).expect_err("the write must fail");
            assert!(err.starts_with("write report:"), "{err}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "metrics::webstats::qa23_tests::unix::the_forensic_report_is_private_from_the_first_byte",
            dir.path(),
        );
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert!(!left.is_empty(), "the experiment did not observe the file");
        for entry in left {
            assert_eq!(
                mode_of(&entry.path()),
                0o600,
                "{} existed with a mode other than 0600 at the failed write",
                entry.path().display()
            );
        }
        assert!(
            !dir.path().join("vezha-forensic-x.json").exists(),
            "the report is never created torn"
        );
    }

    /// The end state holds: after a successful write the report is 0600 (planted failure: delete
    /// the `set_permissions` call in `write_report`).
    #[test]
    fn the_forensic_report_is_private_once_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vezha-forensic-y.json");
        let json = serde_json::json!({ "ips": [], "reports": [] });
        let n = super::super::write_report(&path, &json).unwrap();
        assert_eq!(n, std::fs::metadata(&path).unwrap().len());
        assert_eq!(mode_of(&path), 0o600);
    }
}
mod qa8;
