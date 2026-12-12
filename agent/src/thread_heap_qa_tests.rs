//! VEZHA-26 E-VIEW-6 QA: attacks on the guard test
//! `no_thread_or_runtime_of_the_agent_is_started_outside_thread_heap` and on its scanner
//! (`unhooked_sites`, a line-by-line substring scan), and the pin that `thread_heap` stays a leaf.
//!
//! This module is declared INSIDE `thread_heap_tests.rs` (`mod qa;`), so that it can call the dev's
//! private scanner and not a copy of it.
//!
//! Layout: for every construct, one characterisation test says what the scanner does TODAY (these pass
//! and are the evidence), and the shapes that start a thread or a runtime without being flagged are
//! also in ONE `#[ignore]`d red repro (`the_scanner_flags_every_way_to_start_a_thread`), which fails
//! on the tip and is the acceptance test of the fix (a scanner that resolves paths, or clippy's
//! `disallowed_methods`, see the QA section of TESTING.md).

use super::*;

/// Shapes that START A THREAD OR A RUNTIME outside `thread_heap` and are NOT flagged by the scanner
/// (false negatives). Each is valid Rust of the kind a rename, a `use` list or rustfmt produces.
const MISSED: &[(&str, &str)] = &[
    ("use thread as a module alias", "use std::thread as t;\nfn f() { t::spawn(|| {}); }"),
    (
        "use list of the function (the `use` line has `thread::{`, not `thread::spawn`)",
        "use std::thread::{spawn};\nfn f() { spawn(|| {}); }",
    ),
    (
        "use list with self and Builder, then Builder::new()",
        "use std::thread::{self, Builder};\nfn f() { Builder::new().name(\"x\".into()).spawn(|| {}).unwrap(); }",
    ),
    (
        "use list that renames Builder",
        "use std::thread::{Builder as B};\nfn f() { B::new().spawn(|| {}).unwrap(); }",
    ),
    (
        "a tokio Builder renamed",
        "use tokio::runtime::{Builder as Rt};\nfn f() { let _ = Rt::new_current_thread().build(); }",
    ),
    (
        "a scope under another name",
        "fn f() { std::thread::scope(|sc| { sc.spawn(|| {}); }); }",
    ),
    (
        "scope.spawn broken over two lines by rustfmt",
        "fn f() { std::thread::scope(|scope| {\n    scope\n        .spawn(|| {});\n}); }",
    ),
    (
        "path broken over two lines",
        "fn f() { std::thread::\n    spawn(|| {}); }",
    ),
    (
        "a multi-thread runtime through a renamed Builder",
        "use tokio::runtime::Builder as Rt;\nfn f() { let _ = Rt::new_multi_thread().build(); }",
    ),
    (
        "production code AFTER a test module whose closing brace has a trailing comment (the skip never ends)",
        "#[cfg(test)]\nmod tests {\n    fn t() {}\n} // end of tests\nfn z() { std::thread::spawn(|| {}); }",
    ),
];

/// Shapes that are NOT a thread or runtime of the agent, or are test-only, and ARE flagged (false
/// positives: the scanner cries wolf and the author is pushed to a `thread_heap` call he does not
/// need, or to reword a string).
const CRIED: &[(&str, &str)] = &[
    (
        "a #[cfg(test)] fn helper that spawns a raw thread",
        "#[cfg(test)]\nfn helper() {\n    std::thread::spawn(|| {});\n}",
    ),
    (
        "a #[cfg(all(test, windows))] inline module",
        "#[cfg(all(test, windows))]\nmod win_tests {\n    fn t() { std::thread::spawn(|| {}); }\n}",
    ),
    (
        "#[cfg(test)] and mod on one line",
        "#[cfg(test)] mod tests {\n    fn t() { std::thread::spawn(|| {}); }\n}",
    ),
    (
        "the text in a string literal",
        "fn f() { tracing::info!(\"never call thread::spawn here\"); }",
    ),
    (
        "the text in a block comment",
        "/*\n * thread::spawn is forbidden\n */\nfn f() {}",
    ),
    (
        "the text after code on a line",
        "fn f() { g(); } // not std::thread::spawn",
    ),
];

fn flagged(text: &str) -> bool {
    !unhooked_sites(text).is_empty()
}

/// CHARACTERISATION: what the scanner misses TODAY. Passing means "the blind spot is there"; when the
/// scanner is fixed this test fails and is deleted together with the `#[ignore]` below.
#[test]
fn characterise_the_shapes_the_scanner_does_not_see() {
    let mut seen = Vec::new();
    for (name, text) in MISSED {
        if flagged(text) {
            seen.push(*name);
        }
    }
    // a shape that is flagged now is not a blind spot any more: list which
    assert!(
        seen.is_empty(),
        "these shapes ARE flagged now (the scanner improved; update the QA tables): {seen:?}"
    );
}

/// CHARACTERISATION: what the scanner flags that it need not.
#[test]
fn characterise_the_shapes_the_scanner_flags_without_a_thread() {
    let mut quiet = Vec::new();
    for (name, text) in CRIED {
        if !flagged(text) {
            quiet.push(*name);
        }
    }
    assert!(
        quiet.is_empty(),
        "these shapes are NOT flagged now (the scanner improved; update the QA tables): {quiet:?}"
    );
}

/// RED REPRO (ignored on purpose): every shape of `MISSED` starts a thread or a runtime that the
/// guard test does not see, so a PR can add one and stay green. Run by hand:
/// `cargo test -p vezha-agent thread_heap::tests::qa::the_scanner_flags_every_way -- --ignored`.
#[test]
#[ignore = "QA red repro (E6-QA-1): the guard's scanner is blind to renamed imports, use lists, a renamed scope and a line break; fix = resolve paths (clippy disallowed_methods) instead of grepping lines"]
fn the_scanner_flags_every_way_to_start_a_thread() {
    let missed: Vec<&str> = MISSED
        .iter()
        .filter(|(_, text)| !flagged(text))
        .map(|(name, _)| *name)
        .collect();
    assert!(
        missed.is_empty(),
        "the scanner misses {} shape(s):\n  {}",
        missed.len(),
        missed.join("\n  ")
    );
}

/// What the scanner is right about, to keep the table honest: the plain forms, a module that spawns
/// in `#[cfg(test)] mod tests {`, a nested block, and a raw string are all as the dev says.
#[test]
fn the_scanner_still_does_what_the_dev_pinned() {
    assert!(flagged("fn f() { std::thread::spawn(|| {}); }"));
    assert!(flagged(
        "fn f() { thread::Builder::new().spawn(|| {}).unwrap(); }"
    ));
    // an inline test module is skipped, and only it
    let text = "#[cfg(test)]\nmod tests {\n    fn t() { std::thread::spawn(|| {}); }\n}\n";
    assert!(!flagged(text));
    // `use std::thread::spawn;` and `use std::thread::Builder;` name the construct and are flagged
    assert!(flagged("use std::thread::spawn;"));
    assert!(flagged("use std::thread::Builder;"));
    // the helpers themselves are never flagged
    assert!(!flagged("fn f() { crate::thread_heap::spawn(|| {}); }"));
    assert!(!flagged(
        "let rt = crate::thread_heap::runtime_builder().build();"
    ));
}

/// The file selection: a production file is skipped when ANY path part ends in `_tests`/`_tests.rs`,
/// is `tests.rs`, starts with `testkit` or is `doubles.rs`. These names are a convention the dev did
/// not choose, and a production module named like that is invisible to the guard. Pinned for the
/// agent as it is: the list of skipped files holds ONLY files that are test code (each carries
/// `#[cfg(test)]` at the module declaration that loads it, or lives under a `#[cfg(test)]` parent).
#[test]
fn every_skipped_file_is_test_code() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let src = std::env::var_os("VEZHA_AGENT_SRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    let mut files = Vec::new();
    walk(&src, &mut files);
    // every file with its path relative to `src` and its lines
    let texts: Vec<(String, Vec<String>)> = files
        .iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            let text = std::fs::read_to_string(f).expect("read");
            (rel, text.lines().map(str::to_string).collect())
        })
        .collect();
    // is the file `stem` declared (by `#[path = "..stem.rs"]` or `mod stem;`/`mod stem {`) by a file that
    // is itself test code, or under a `cfg(..test..)` attribute within the 4 lines above?
    let declared_as_test_code = |stem: &str| -> bool {
        let path_attr = format!("{stem}.rs\"");
        let mod_semi = format!("mod {stem};");
        let mod_brace = format!("mod {stem} {{");
        texts.iter().any(|(rel, lines)| {
            lines.iter().enumerate().any(|(i, l)| {
                let t = l.trim();
                let hit = (t.starts_with("#[path") && t.contains(&path_attr))
                    || t.ends_with(&mod_semi)
                    || t.ends_with(&mod_brace);
                if !hit {
                    return false;
                }
                let above = &lines[i.saturating_sub(4)..=i];
                is_test_or_kit(rel)
                    || above
                        .iter()
                        .any(|a| a.contains("cfg(") && a.contains("test"))
            })
        })
    };
    let mut bad = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if rel == "thread_heap.rs" || !is_test_or_kit(&rel) {
            continue;
        }
        // `ports/doubles.rs` is skipped by NAME but is compiled into the production binary
        // (`pub mod doubles;` in ports/mod.rs has no cfg): it is scanned by its own test below.
        if rel == "ports/doubles.rs" {
            continue;
        }
        let stem = file.file_stem().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(file).unwrap();
        // an inner `#![cfg(test)]`, or a file under a `*_tests/` directory (its parent is test code)
        let inner = text.contains("#![cfg(test)]");
        let in_test_dir = rel.contains("_tests/") || rel.starts_with("tests/");
        if !(declared_as_test_code(&stem) || inner || in_test_dir) {
            bad.push(rel);
        }
    }
    assert!(
        bad.is_empty(),
        "files the guard skips that are not declared under `#[cfg(test)]` (a production module with a \
         test-like name is invisible to the guard):\n  {}",
        bad.join("\n  ")
    );
}

/// `thread_heap.rs` is a LEAF (E6-1): the declarative engine may name `crate::thread_heap` (and only it)
/// because the module imports nothing of the agent. Nothing in the repository enforced that; this does:
/// no `crate::` or `super::` path outside `#[cfg(test)]` code, and every `use` is `std` or `tokio`. A
/// `use crate::vnc::..` added here would give the engine a back door into any subsystem.
#[test]
fn thread_heap_stays_a_leaf_of_std_and_tokio() {
    let text = include_str!("thread_heap.rs");
    for (n, line) in production_lines(text) {
        let t = line.trim();
        assert!(
            !t.contains("crate::") || t.starts_with("///") || t.starts_with("//!"),
            "thread_heap.rs:{n} names the rest of the agent: {t}"
        );
        assert!(
            !t.contains("super::") || t.starts_with("///") || t.starts_with("//!"),
            "thread_heap.rs:{n} names a parent module: {t}"
        );
        if let Some(rest) = t.strip_prefix("use ") {
            assert!(
                rest.starts_with("std::") || rest.starts_with("tokio::"),
                "thread_heap.rs:{n} imports from neither std nor tokio: {t}"
            );
        }
    }
}

/// A hooked runtime that is dropped while a blocking task is still running: the drop waits for the
/// task, and the blocking thread has called the production hook by the time `drop` returns (the heap
/// of that thread is not left behind because the runtime was dropped under it).
#[test]
fn a_runtime_dropped_with_a_blocking_task_running_still_hooks_that_thread() {
    seen_in_tests::start();
    let (tx, rx) = std::sync::mpsc::channel();
    let rt = runtime_builder().build().unwrap();
    rt.block_on(async move {
        tokio::task::spawn_blocking(move || {
            // still running when the runtime is dropped below
            let _ = tx.send(id());
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    });
    let blocking = rx.recv().unwrap();
    assert_eq!(
        seen_in_tests::calls_on(blocking),
        0,
        "the task is still running"
    );
    drop(rt);
    assert_eq!(
        seen_in_tests::calls_on(blocking),
        1,
        "the drop returned before the blocking thread gave its heap back"
    );
}

/// WHEN the hook of a current-thread runtime runs: at the STOP of the blocking thread, not at its
/// start. A hook at the start would give nothing back (the heap of the thread is made by the work that
/// follows) and pass every test that only counts calls. The dev's test of this builder
/// (`the_current_thread_runtime_calls_the_hook_as_a_blocking_thread_stops`) has no "not before" half
/// (the multi-thread one has); plant Q9 survives it. Through the recorder and through the production
/// hook of `runtime_builder()`.
#[test]
fn the_current_thread_hook_runs_when_the_thread_stops_not_when_it_starts() {
    static STOPPED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    fn record() {
        STOPPED.lock().unwrap().push(id());
    }
    let mut builder = current_thread_builder_with(record);
    builder.thread_keep_alive(std::time::Duration::from_secs(3600));
    let rt = builder.build().unwrap();
    let blocking = rt.block_on(async { tokio::task::spawn_blocking(id).await.unwrap() });
    assert!(
        !STOPPED.lock().unwrap().contains(&blocking),
        "the hook ran before the blocking thread stopped"
    );
    drop(rt);
    assert!(STOPPED.lock().unwrap().contains(&blocking));

    // the production builder, through the production hook
    seen_in_tests::start();
    let mut builder = runtime_builder();
    builder.thread_keep_alive(std::time::Duration::from_secs(3600));
    let rt = builder.build().unwrap();
    let blocking = rt.block_on(async { tokio::task::spawn_blocking(id).await.unwrap() });
    assert_eq!(
        seen_in_tests::calls_on(blocking),
        0,
        "the production hook ran before the blocking thread stopped"
    );
    drop(rt);
    assert_eq!(seen_in_tests::calls_on(blocking), 1);
}

/// A blocking task that panics does not stop the thread's hook from running when the runtime goes
/// (tokio catches the panic and keeps the thread; the hook runs when the thread stops).
#[test]
fn a_panicking_blocking_task_does_not_skip_the_hook_of_its_thread() {
    seen_in_tests::start();
    let rt = runtime_builder().build().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let joined = rt.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let _ = tx.send(id());
            panic!("QA: a blocking task that panics (expected in this test)");
        })
        .await
    });
    assert!(joined.is_err());
    let blocking = rx.recv().unwrap();
    drop(rt);
    assert_eq!(seen_in_tests::calls_on(blocking), 1);
}

/// `ports/doubles.rs` ships in the production binary (`pub mod doubles;` has no `cfg(test)`), yet the
/// guard skips it because of its NAME. It holds no unhooked thread today: pinned, so that the next one
/// that is added there is seen.
#[test]
fn the_doubles_module_that_ships_in_production_holds_no_unhooked_thread() {
    let mod_rs = include_str!("ports/mod.rs");
    assert!(
        mod_rs.lines().any(|l| l.trim() == "pub mod doubles;"),
        "ports/mod.rs declares doubles"
    );
    let doubles = include_str!("ports/doubles.rs");
    let sites = unhooked_sites(doubles);
    assert!(
        sites.is_empty(),
        "ports/doubles.rs starts a thread or a runtime: {sites:?}"
    );
}
