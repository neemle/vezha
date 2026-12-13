//! VEZHA-26 E-VIEW-7: the thread guard of the agent is clippy's `disallowed-methods` (F1 of the
//! E-VIEW-6 QA), with the text scan as its backstop. What is pinned here, apart from the config itself
//! (`tests/clippy_disallowed_canary.rs`, which also holds the canary that makes clippy flag each path):
//!
//! * where `clippy::disallowed_methods` may be allowed: the helpers of `thread_heap.rs` and the one
//!   `cfg_attr(test, ..)` of `main.rs`, nowhere else in the agent's sources;
//! * the scanner of `thread_heap_scan_tests.rs`: what it blanks, where a `#[cfg(test)]` item ends (also
//!   when the closing brace carries a comment: the F1 hole), and that it refuses what it cannot end.
//!
//! Declared INSIDE `thread_heap_tests.rs` (`mod eview7;`), next to the QA module.

use super::scan::{mask, without_test_items};
use super::*;

/// Every `.rs` file of the agent's source, with its path relative to `src/`.
fn sources() -> Vec<(String, String)> {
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
    // `VEZHA_AGENT_SRC`: where the source is at RUN time (a cross-built test executable), as in the guard
    let src = std::env::var_os("VEZHA_AGENT_SRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    let mut files = Vec::new();
    walk(&src, &mut files);
    files
        .into_iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&src)
                .expect("under src")
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            let text = std::fs::read_to_string(&f).expect("read");
            (rel, text)
        })
        .collect()
}

/// `clippy::disallowed_methods` is silenced in exactly these places of the agent's production text:
/// the five helpers of `thread_heap.rs` (an `#[allow(clippy::disallowed_methods)]` on each) and the inner
/// `#![cfg_attr(test, allow(..))]` of `main.rs` (test code starts raw threads of its own). A new
/// allow anywhere else is a raw thread that clippy no longer sees.
#[test]
fn the_thread_guard_is_allowed_only_in_thread_heap_and_for_test_code() {
    let mut elsewhere = Vec::new();
    let mut in_thread_heap = 0;
    let mut in_main = Vec::new();
    for (rel, text) in sources() {
        if is_test_or_kit(&rel) && rel != "thread_heap.rs" {
            continue; // test code: compiled under cfg(test), where main.rs allows it anyway
        }
        for (n, line) in production_lines(&text) {
            if !line.contains("disallowed_methods") {
                continue;
            }
            match rel.as_str() {
                "thread_heap.rs" => {
                    assert!(
                        line.trim_start()
                            .starts_with("#[allow(clippy::disallowed_methods)]"),
                        "thread_heap.rs:{n}: {line}"
                    );
                    in_thread_heap += 1;
                }
                "main.rs" => in_main.push(line.trim().to_string()),
                _ => elsewhere.push(format!("{rel}:{n}: {}", line.trim())),
            }
        }
    }
    assert!(
        elsewhere.is_empty(),
        "`clippy::disallowed_methods` is silenced outside thread_heap.rs, so a raw thread or runtime there \
         would not be seen:\n{}",
        elsewhere.join("\n")
    );
    assert_eq!(
        in_main,
        ["#![cfg_attr(test, allow(clippy::disallowed_methods))]"],
        "main.rs allows the lint for test code, and only that"
    );
    assert_eq!(
        in_thread_heap, 5,
        "thread_heap.rs: one allow for each of the five helpers that start a thread or build a runtime \
         (multi_thread_builder_with, current_thread_builder_with, spawn_guarded, spawn_named_guarded, \
         spawn_scoped_guarded)"
    );
}

/// The allows of `thread_heap.rs` sit on the five functions that really start a thread or build a
/// runtime, and on nothing else: each is directly above a `pub(crate) fn` whose body holds the call.
#[test]
fn the_allows_of_thread_heap_sit_on_the_functions_that_start_threads() {
    let text = include_str!("thread_heap.rs");
    let code = without_test_items(&mask(text));
    let lines: Vec<&str> = code.lines().collect();
    let mut seen = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if !l.contains("disallowed_methods") {
            continue;
        }
        let f = lines[i + 1].trim();
        assert!(f.starts_with("pub(crate) fn "), "{f}");
        seen.push(
            f.trim_start_matches("pub(crate) fn ")
                .split(['<', '('])
                .next()
                .unwrap()
                .to_string(),
        );
    }
    assert_eq!(
        seen,
        [
            "multi_thread_builder_with",
            "current_thread_builder_with",
            "spawn_guarded",
            "spawn_named_guarded",
            "spawn_scoped_guarded"
        ]
    );
}

/// The scanner sees the spawners of `thread_heap.rs` itself (which the guard skips by name): it is not
/// blind on the one file that is full of them.
#[test]
fn the_scanner_sees_the_spawners_of_thread_heap_itself() {
    let sites = unhooked_sites(include_str!("thread_heap.rs"));
    let lines: Vec<&str> = sites.iter().map(|(_, l)| l.as_str()).collect();
    for needle in [
        "Builder::new_multi_thread()",
        "Builder::new_current_thread()",
        "std::thread::spawn(guarded(done, f))",
        "scope.spawn(guarded(done, f))",
        "use std::thread::{Builder as ThreadBuilder",
    ] {
        assert!(
            lines.iter().any(|l| l.contains(needle)),
            "not seen: {needle}: {lines:?}"
        );
    }
}

/// What `mask` blanks and what it leaves, at the same line numbers.
#[test]
fn mask_blanks_comments_and_literals_and_keeps_the_lines() {
    let src = [
        "let a = 1; // thread::spawn in a comment",
        "/* thread::spawn",
        "   /* nested */ still a comment */ let b = 2;",
        "let s = \"thread::spawn \\\" still in the string\";",
        "let r = r#\"thread::spawn \"quoted\" \"#;",
        "let c = '\"'; let d = '\\''; let life: &'a str = x;",
        "real::code();",
    ]
    .join("\n");
    let m = mask(&src);
    assert_eq!(m.lines().count(), 7, "the lines are kept");
    assert!(!m.contains("thread::spawn"), "{m}");
    assert!(m.contains("let a = 1;") && m.contains("let b = 2;"));
    assert!(
        m.contains("let life: &'a str = x;"),
        "a lifetime is not a char: {m}"
    );
    assert!(m.lines().nth(6).unwrap().contains("real::code();"));
}

/// F1, the last hole of the E-VIEW-6 scanner: a test module closed by `} // comment` hid the REST OF
/// THE FILE. Now the item ends at its matching brace, whatever follows the brace.
#[test]
fn a_test_module_ends_at_its_matching_brace_not_at_a_bare_line() {
    for closing in [
        "} // end of tests",
        "} /* end */",
        "}  // x",
        "}",
        "    } // not even at the column of the mod",
    ] {
        let text = format!(
            "#[cfg(test)]\nmod tests {{\n    fn t() {{ if true {{ }} std::thread::spawn(|| {{}}); }}\n    mod inner {{ fn u() {{}} }}\n{closing}\nfn z() {{ std::thread::spawn(|| {{}}); }}\n"
        );
        let sites = unhooked_sites(&text);
        assert_eq!(sites.len(), 1, "{closing:?}: {sites:?}");
        assert_eq!(sites[0].0, 6, "{closing:?}: the line after the module");
    }
    // braces inside strings and comments inside the module do not end it early
    let text = "#[cfg(test)]\nmod tests {\n    fn t() { let _ = \"}\"; /* } */ std::thread::spawn(|| {}); }\n}\nfn z() { std::thread::spawn(|| {}); }\n";
    let sites = unhooked_sites(text);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].0, 5);
    // a `;` item, an attribute in between, `all(test, ..)`, `not(test)`
    let text = [
        "#[cfg(test)]",
        "mod a;",
        "#[cfg(all(test, windows))]",
        "#[path = \"x.rs\"]",
        "mod b;",
        "#[cfg(not(test))]",
        "fn production() { std::thread::spawn(|| {}); }",
        "#[cfg(test)]",
        "use std::thread::spawn;",
        "fn z() { std::thread::spawn(|| {}); }",
    ]
    .join("\n");
    let lines: Vec<usize> = unhooked_sites(&text).iter().map(|s| s.0).collect();
    assert_eq!(
        lines,
        [7, 10],
        "`not(test)` is production, the `use` under cfg(test) is not"
    );
}

/// A `#[cfg(test)]` on something the scan does not know how to end stops the scan (a hidden production
/// item would be a silent hole): it panics. Here the last field has no comma, so nothing but the end of
/// the struct tells where it ends.
#[test]
#[should_panic(expected = "does not know where an item")]
fn a_cfg_test_on_an_unknown_target_stops_the_scan() {
    let _ = unhooked_sites("struct S {\n    y: u8,\n    #[cfg(test)]\n    x: u8\n}\n");
}

/// A `#[cfg(test)]` statement ends at its `;`, or at its block and the `else` branches of it.
#[test]
fn a_cfg_test_statement_ends_at_its_semicolon_or_its_block() {
    let text = [
        "fn f() {",
        "    #[cfg(test)]",
        "    seen_in_tests::record();",
        "    #[cfg(test)]",
        "    if x { a(); } else if y { b(); } else { c(); }",
        "    std::thread::spawn(|| {});",
        "}",
    ]
    .join("\n");
    let lines: Vec<usize> = unhooked_sites(&text).iter().map(|s| s.0).collect();
    assert_eq!(lines, [6]);
}

/// ... and a struct field, an enum variant or a match arm under `#[cfg(test)]` ends at its comma (or its
/// block), as in `mcp/fs.rs`: what follows it is production code and is seen.
#[test]
fn a_cfg_test_field_variant_or_arm_ends_at_its_comma_or_its_block() {
    let text = [
        "enum E {",
        "    A,",
        "    #[cfg(test)]",
        "    B(u8, u8),",
        "    #[cfg(test)]",
        "    C { x: u8 },",
        "    D,",
        "}",
        "fn f(m: E) -> u8 {",
        "    match m {",
        "        E::A => 1,",
        "        #[cfg(test)]",
        "        E::B(..) => std::thread::spawn(|| {}),",
        "        #[cfg(test)]",
        "        E::C { .. } => {",
        "            std::thread::spawn(|| {});",
        "            2",
        "        }",
        "        E::D => 3,",
        "    }",
        "}",
        "struct S {",
        "    #[cfg(test)]",
        "    pub x: u8,",
        "    y: u8,",
        "}",
        "fn z() { std::thread::spawn(|| {}); }",
    ]
    .join("\n");
    let lines: Vec<usize> = unhooked_sites(&text).iter().map(|s| s.0).collect();
    assert_eq!(lines, [27]);
}

/// The test-only `cfg`s of the real tree are all understood: the scan runs over the whole agent without
/// stopping, and sees test modules cut out (the guard test relies on both).
#[test]
fn the_scanner_understands_every_file_of_the_agent() {
    let mut cut = 0;
    for (rel, text) in sources() {
        let code = without_test_items(&mask(&text));
        assert_eq!(code.lines().count(), text.lines().count(), "{rel}");
        if code != mask(&text) {
            cut += 1;
        }
    }
    assert!(
        cut > 20,
        "only {cut} files hold a `cfg(test)` item to cut: the scan is broken"
    );
}
