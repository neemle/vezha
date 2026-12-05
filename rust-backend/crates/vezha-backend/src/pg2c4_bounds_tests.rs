//! VEZHA-35 PG2c-4 (the F-8 of the PG2c-3 QA), plain tier: a caller's deadline in the pools is `min(acquire_timeout, connect_timeout)`
//! (`GateLimits::limit_for` of the adapter, `PgPool::get_as` of the in-tree pool), so a test that raises the acquire bound ALONE has a
//! bound no longer than the connect bound (10 s in the product): the "300 s" of the PG2c-3 storm test was 10 s and a "30 s" stall bound was
//! 10 s, with a margin of 2 s over the 8 s of that test's polling instead of 22. The rule: every place of the backend's tests that sets an
//! `acquire_timeout` of a repository pool sets its `connect_timeout` with it (or says why not). A source scan of `src/**/*.rs`, with the
//! tests of its own for the shapes it exists for.

use std::path::{Path, PathBuf};

/// The sources of the backend crate (this file's own directory, recursively), as `(path, text)`.
fn sources(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).expect("read the source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).expect("read a source");
            out.push((path, text));
        }
    }
}

/// The lines (1-based) of `text` that assign an `acquire_timeout` of a pool configuration with no assignment of the `connect_timeout` of the
/// same configuration within the next `WINDOW` lines or the previous `WINDOW`. A line that says `// bound-alone:` just above it is a
/// deliberate exception (its reason is the comment).
fn raised_alone(text: &str) -> Vec<usize> {
    const WINDOW: usize = 8;
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if !code.contains(".acquire_timeout =") || code.contains("==") {
            continue;
        }
        if at > 0 && lines[at - 1].contains("bound-alone:") {
            continue;
        }
        let from = at.saturating_sub(WINDOW);
        let to = (at + WINDOW + 1).min(lines.len());
        // (QA PG2c-4: the twin must be an ASSIGNMENT of the connect bound; a mention of it, in a print or an
        // assertion, is no twin)
        let twin = lines[from..to].iter().any(|neighbour| {
            let code = neighbour.split("//").next().unwrap_or("");
            code.match_indices(".connect_timeout").any(|(at, field)| {
                let after = &code[at + field.len()..];
                after.starts_with(" =") && !after.starts_with(" ==")
            })
        });
        if !twin {
            found.push(at + 1);
        }
    }
    found
}

/// The production configuration functions are the one place that sets the acquire bound without the connect bound: the connect bound is
/// the product's 10 s there, and the acquire bound is meant to be the shorter one.
const PRODUCTION: &str = "bootstrap/config.rs";

#[test]
fn no_test_raises_the_acquire_bound_of_a_pool_without_the_connect_bound() {
    let mut all = Vec::new();
    sources(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src").as_path(),
        &mut all,
    );
    assert!(all.len() > 100, "the scan sees the sources: {}", all.len());
    let mut found = Vec::new();
    for (path, text) in &all {
        let relative = path
            .strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")).join("src"))
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        if relative == PRODUCTION || relative == "pg2c4_bounds_tests.rs" {
            continue;
        }
        for line in raised_alone(text) {
            found.push(format!("src/{relative}:{line}"));
        }
    }
    assert!(
        found.is_empty(),
        "a deadline is min(acquire, connect): raise the connect bound with the acquire bound (or write `bound-alone: <why>` above the line): {found:#?}"
    );
}

#[test]
fn the_scan_of_the_bounds_is_red_on_the_shape_it_exists_for() {
    let alone = "let mut directory = config();\ndirectory.acquire_timeout = Duration::from_secs(300);\nlet favorites = other();\n";
    let together = "directory.acquire_timeout = acquire;\ndirectory.connect_timeout = directory.connect_timeout.max(acquire);\n";
    let excused = "// bound-alone: the test is about the acquire bound of a pool whose connect never runs\nconfig.acquire_timeout = Duration::from_millis(300);\n";
    let a_comparison = "assert_eq!(config.acquire_timeout == bound);\n";
    // QA PG2c-4: a mention of the connect bound is not its assignment (the twin the first version of the scan took)
    let mentioned =
        "directory.acquire_timeout = acquire;\nlet _unused = directory.connect_timeout;\n";
    let compared =
        "directory.acquire_timeout = acquire;\nassert!(directory.connect_timeout == acquire);\n";
    assert_eq!(raised_alone(mentioned), vec![1]);
    assert_eq!(raised_alone(compared), vec![1]);
    assert_eq!(raised_alone(alone), vec![2]);
    assert!(raised_alone(together).is_empty());
    assert!(raised_alone(excused).is_empty());
    assert!(raised_alone(a_comparison).is_empty());
}
