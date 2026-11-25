//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`): the forensic sweeper's
//! new `.json.tmp` pattern, which the dev's batch says has no test ("its directory is the machine's
//! temporary directory and there is no seam"). The seam is `TMPDIR`: `std::env::temp_dir()` reads
//! it at call time, so the test runs the sweeper in a CHILD process whose `TMPDIR` is a tempdir
//! (no process-wide environment change in the parent, no machine path touched). Kills mutant W02
//! (the sweeper skips `.json.tmp`).

#[cfg(unix)]
mod unix {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    const CHILD_ENV: &str = "VEZHA_QA8_SWEEP_CHILD";

    fn age(p: &Path, hours: u64) {
        let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(hours * 3600 + 60))
            .unwrap();
    }

    fn touch(dir: &Path, name: &str, hours: u64) {
        std::fs::write(dir.join(name), b"{}").unwrap();
        if hours > 0 {
            age(&dir.join(name), hours);
        }
    }

    #[test]
    fn the_sweeper_removes_a_stale_json_tmp_and_only_what_it_names() {
        if std::env::var_os(CHILD_ENV).is_some() {
            // the child: TMPDIR is the tempdir of the parent
            crate::metrics::webstats::cleanup_stale_forensic_files();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for (name, hours) in [
            ("vezha-forensic-stale.json", 7),
            ("vezha-forensic-stale.json.tmp", 7), // a crash during the write left it
            ("vezha-forensic-fresh.json", 0),
            ("vezha-forensic-fresh.json.tmp", 0), // a write in progress
            ("vezha-forensic-other.txt", 7),
            ("vezha-forensic-x.json.tmp.bak", 7),
            ("other-stale.json", 7),
            ("other-stale.json.tmp", 7),
            ("vezha-integrity-diff-x.json.tmp", 7), // not the sweeper's business
        ] {
            touch(dir.path(), name, hours);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "metrics::webstats::qa23_tests::qa8::unix::the_sweeper_removes_a_stale_json_tmp_and_only_what_it_names",
                "--exact",
                "--test-threads",
                "1",
                "--nocapture",
            ])
            .env("TMPDIR", dir.path())
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "the child ran exactly the one test: {stdout}"
        );
        let left: std::collections::BTreeSet<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().into_string().unwrap())
            .collect();
        let want: std::collections::BTreeSet<String> = [
            "vezha-forensic-fresh.json",
            "vezha-forensic-fresh.json.tmp",
            "vezha-forensic-other.txt",
            "vezha-forensic-x.json.tmp.bak",
            "other-stale.json",
            "other-stale.json.tmp",
            "vezha-integrity-diff-x.json.tmp",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(left, want);
    }
}
