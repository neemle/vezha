//! VEZHA-36 O6e QA (an independent reviewer's tests, added next to the author's; nothing of the author's is changed):
//! the tick probe of `http/ws_session.rs` is a test-only hook. These tests read the SOURCE (plain tier: no database,
//! no sockets) and fail when the probe is reachable from a production build: its module and every call of it in the
//! production watchdog carry `#[cfg(test)]`, and no file that is not a test file mentions it.

use std::path::{Path, PathBuf};

const WS_SESSION: &str = include_str!("http/ws_session.rs");

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a readable source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// A file of tests by its name or by the directory it is in (`*_tests.rs`, `*_tests/`, `qa_*`, `*_qa*`).
fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let in_tests_dir = path
        .parent()
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with("_tests"));
    name.contains("tests") || name.starts_with("qa_") || name.contains("_qa") || in_tests_dir
}

/// The text of the module `tick_probe` (from its `mod` line to the closing brace at column 0).
fn probe_module_range() -> (usize, usize) {
    let lines: Vec<&str> = WS_SESSION.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.contains("mod tick_probe {"))
        .expect("the probe module");
    let end = lines[start..]
        .iter()
        .position(|l| *l == "}")
        .expect("the end of the probe module")
        + start;
    (start, end)
}

/// The previous line of `lines[at]` that is not blank.
fn previous_code_line<'a>(lines: &[&'a str], at: usize) -> &'a str {
    lines[..at]
        .iter()
        .rev()
        .copied()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
}

#[test]
fn the_probe_module_is_declared_under_cfg_test() {
    let lines: Vec<&str> = WS_SESSION.lines().collect();
    let (start, end) = probe_module_range();
    // the attributes and doc comments just above `pub(crate) mod tick_probe {` include `#[cfg(test)]`
    let above: Vec<&str> = lines[..start]
        .iter()
        .rev()
        .take_while(|l| l.trim_start().starts_with("///") || l.trim_start().starts_with("#["))
        .copied()
        .collect();
    assert!(
        above.iter().any(|l| l.trim() == "#[cfg(test)]"),
        "the module is not under #[cfg(test)]: {above:?}"
    );
    assert!(end > start + 20, "the probe module looks empty");
}

#[test]
fn every_call_of_the_probe_in_the_production_watchdog_is_under_cfg_test() {
    let lines: Vec<&str> = WS_SESSION.lines().collect();
    let (start, end) = probe_module_range();
    let mut calls = 0;
    for (at, line) in lines.iter().enumerate() {
        let outside = at < start || at > end;
        let is_use = line.contains("probe");
        let is_comment = line.trim_start().starts_with("//");
        if outside && is_use && !is_comment {
            calls += 1;
            assert_eq!(
                previous_code_line(&lines, at).trim(),
                "#[cfg(test)]",
                "line {}: `{}` is a call of the probe that production compiles",
                at + 1,
                line.trim()
            );
        }
    }
    // `Live::start`, `Tick::begin` and the `probe.outcome` that reads the tick's answer
    assert_eq!(calls, 3, "the watchdog's use of the probe changed");
}

#[test]
fn no_file_that_is_not_a_test_file_mentions_the_probe() {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let me = Path::new(file!()).file_name().expect("this file's name");
    let strays: Vec<&PathBuf> = files
        .iter()
        .filter(|p| p.file_name() != Some(me))
        .filter(|p| !p.ends_with("http/ws_session.rs") && !is_test_file(p))
        .filter(|p| std::fs::read_to_string(p).is_ok_and(|text| text.contains("tick_probe")))
        .collect();
    assert!(
        strays.is_empty(),
        "production files that name the probe: {strays:?}"
    );
    assert!(
        files.len() > 100,
        "the walk found only {} files",
        files.len()
    );
}
