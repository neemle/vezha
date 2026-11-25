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

    /// STILL VULNERABLE (VEZHA-23, finding H): `write_report` creates the file with the default mode
    /// (0644 under umask 022), writes the raw web-log lines (client IPs, URLs, user agents), and
    /// only then chmods 0600. PINS THE DEFECT (passes today): when the writer is fixed, flip the
    /// assertion to `0o600` and drop the "pinned_defect" prefix.
    #[test]
    fn pinned_defect_the_forensic_report_is_world_readable_while_it_is_written() {
        if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
            let path = Path::new(&dir).join("vezha-forensic-x.json");
            let json = serde_json::json!({ "ips": ["203.0.113.9"], "reports": [] });
            let err = super::super::write_report(&path, &json).expect_err("the write must fail");
            assert!(err.starts_with("write report:"), "{err}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        run_in_child(
            "metrics::webstats::qa23_tests::unix::pinned_defect_the_forensic_report_is_world_readable_while_it_is_written",
            dir.path(),
        );
        let path = dir.path().join("vezha-forensic-x.json");
        assert_eq!(
            mode_of(&path) & 0o044,
            0o044,
            "DEFECT H: the file existed with group and other read permission before the chmod"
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
