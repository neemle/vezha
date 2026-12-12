//! VEZHA-26 E-VIEW-8: the E-VIEW-7 QA's findings on the thread guard, closed.
//!
//! * E7-QA-3, the backstop scan: a predicate that holds only in tests (`test_only`), an inner `cfg` of the FILE
//!   (`file_is_test_only`), a glob import of `std::thread`;
//! * E7-QA-4: the names of the raw OS thread starters;
//! * E7-QA-8: the allows of the thread guard OUTSIDE `src/` (`tests/`, `tools/`, `build.rs`) are pinned like
//!   the ones inside it (`thread_heap_eview7_tests.rs`);
//! * E7-QA-1 and E7-QA-4 in the config: the exact list of `clippy.toml` (the canary crate pins the same list
//!   from its side; `scripts/ci/test-check-agent-thread-lint.sh` pins the script's copy of it).
//!
//! Declared INSIDE `thread_heap_tests.rs` (`mod eview8;`), next to the QA modules.

use super::scan::{file_is_test_only, mask, test_only, without_test_items};
use super::*;

/// The directory of the agent crate at RUN time: the parent of `src/` (`VEZHA_AGENT_SRC` names `src/` for a
/// cross-built test executable, as for the other pins).
fn agent_dir() -> std::path::PathBuf {
    let src = std::env::var_os("VEZHA_AGENT_SRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    src.parent().expect("src has a parent").to_path_buf()
}

/// What `test_only` says for the predicates of a `cfg`.
#[test]
fn a_cfg_predicate_hides_an_item_only_when_it_holds_only_in_tests() {
    for hidden in [
        "test",
        " test ",
        "all(test, windows)",
        "all(windows, test)",
        "all(test, not(windows))",
        "all(test, any(windows, unix))",
        "any(test, all(test, windows))",
        "any(test)",
        "all(any(test, test), windows)",
    ] {
        assert!(test_only(hidden), "should be test-only: {hidden}");
    }
    for code in [
        "any(test, windows)",
        "any(test, target_os = \" \")",
        "any(windows, test)",
        "not(test)",
        "all(not(test), windows)",
        "all(any(test, windows), unix)",
        "windows",
        "feature = \" \"",
        "all()",
        "any()",
        "",
        "any(test, any(unix, test))",
        "attest",
        "all(test",
    ] {
        assert!(!test_only(code), "must be scanned as code: {code}");
    }
}

/// An item under `#[cfg(any(test, X))]` is compiled whenever X holds: for the scan it is code.
#[test]
fn a_cfg_any_test_item_is_scanned_and_a_cfg_all_test_item_is_not() {
    let item = |cfg: &str| {
        format!("{cfg}\nfn f() {{ let _ = std::thread::spawn(|| {{}}); }}\nfn g() {{}}\n")
    };
    for code in [
        "#[cfg(any(test, windows))]",
        "#[cfg(any(windows, test))]",
        "#[cfg(any(test, target_os = \"macos\"))]",
        "#[cfg(all(any(test, windows), unix))]",
    ] {
        assert_eq!(unhooked_sites(&item(code)).len(), 1, "hidden: {code}");
    }
    for test_code in [
        "#[cfg(test)]",
        "#[cfg(all(test, windows))]",
        "#[cfg(any(test, all(test, windows)))]",
        "#[cfg(all(test, not(windows)))]",
    ] {
        assert!(
            unhooked_sites(&item(test_code)).is_empty(),
            "shown: {test_code}"
        );
    }
}

/// The inner `#![cfg(..)]` of the FILE hides the file (also `all(test, ..)`, and after other inner
/// attributes), one that belongs to a nested module or that holds outside tests does not.
#[test]
fn an_inner_cfg_hides_the_file_only_at_its_head_and_only_when_it_is_test_only() {
    let body = "fn f() { let _ = std::thread::spawn(|| {}); }\n";
    for hidden in [
        "#![cfg(test)]\n",
        "#![cfg(all(test, windows))]\n",
        "#![allow(dead_code)]\n#![cfg(test)]\n",
        "// a comment\n//! a doc line\n#![cfg(test)]\n",
        "  \n#![cfg( test )]\n",
    ] {
        let text = format!("{hidden}{body}");
        assert!(
            file_is_test_only(&mask(&text)),
            "not seen as test code: {hidden:?}"
        );
        assert!(unhooked_sites(&text).is_empty(), "scanned: {hidden:?}");
    }
    for shown in [
        "",
        "#![cfg(any(test, windows))]\n",
        "#![cfg(not(test))]\n",
        "#![cfg_attr(test, allow(dead_code))]\n",
        "#![allow(dead_code)]\n",
        // an inner attribute after the first item, or of a module, is not the file's
        "mod x {\n    #![cfg(test)]\n}\n",
        "use std::io;\n#![cfg(test)]\n",
        "fn g() {}\n",
    ] {
        let text = format!("{shown}{body}");
        assert!(
            !file_is_test_only(&mask(&text)),
            "seen as test code: {shown:?}"
        );
        assert_eq!(unhooked_sites(&text).len(), 1, "hidden: {shown:?}");
    }
}

/// A nested module with an inner `#![cfg(test)]` is not blanked as a whole file, and the code after it is
/// scanned (the repro of the QA); the scan does not blank the module either (when in doubt: code).
#[test]
fn a_nested_inner_cfg_test_blanks_neither_the_file_nor_the_code_after_it() {
    let text = "mod x {\n    #![cfg(test)]\n    fn t() {}\n}\nfn f() { let _ = std::thread::spawn(|| {}); }\n";
    let code = without_test_items(&mask(text));
    assert_eq!(code.lines().count(), text.lines().count());
    assert!(code.contains("fn f()"), "the code after the module is kept");
    assert_eq!(
        unhooked_sites(text).iter().map(|s| s.0).collect::<Vec<_>>(),
        [5]
    );
}

/// `use std::thread::*` and the other glob shapes are a spawner import; the harmless imports are not.
#[test]
fn a_glob_import_of_std_thread_is_flagged_and_the_harmless_imports_are_not() {
    for bad in [
        "use std::thread::*;",
        "use std::{thread::*, io};",
        "use std::{io, thread::*};",
        "use ::std::thread::*;",
        "use std::thread::{self, *};",
    ] {
        assert_eq!(unhooked_sites(bad).len(), 1, "not flagged: {bad}");
    }
    for good in [
        "use std::thread;",
        "use std::thread::sleep;",
        "use std::thread::{current, sleep};",
        "use std::io::*;",
        "use crate::thread_heap::*;",
        "use std::collections::*;",
        "use crate::thread_pool::*;",
    ] {
        assert!(unhooked_sites(good).is_empty(), "flagged: {good}");
    }
}

/// The names of the raw OS thread starters are flagged wherever they appear as code (a call, a path of any
/// crate, a local `extern` declaration), and not in comments or strings, and not as part of a longer name.
#[test]
fn the_scan_flags_the_raw_os_thread_starters_by_name() {
    for bad in [
        "unsafe { libc::pthread_create(&mut t, std::ptr::null(), entry, std::ptr::null_mut()) };",
        "let h = unsafe { winapi::um::processthreadsapi::CreateThread(a, 0, f, p, 0, id) };",
        "unsafe { windows_sys::Win32::System::Threading::CreateThread(a, 0, f, p, 0, id) };",
        "unsafe { winapi::um::process::_beginthreadex(a, 0, f, p, 0, id) };",
        "unsafe { _beginthread(f, 0, p) };",
        "extern \"system\" { fn CreateThread(a: *mut u8) -> *mut u8; }",
        "use libc::pthread_create;",
        "let f = libc::pthread_create;",
        "unsafe {\n    libc::pthread_create\n}",
    ] {
        assert_eq!(unhooked_sites(bad).len(), 1, "not flagged: {bad}");
    }
    for good in [
        "// libc::pthread_create is how it ends",
        "/// CreateThread in a doc comment",
        "let s = \"pthread_create CreateThread _beginthreadex\";",
        "let x = CreateThreadpoolWork(a, b, c);",
        "let x = my_pthread_create_wrapper();",
        "let _beginthreadex_count = 1;",
        "let created_thread = 1;",
    ] {
        assert!(unhooked_sites(good).is_empty(), "flagged: {good}");
    }
    // under a `#[cfg(test)]` item it is test code, as for a spawn
    assert!(unhooked_sites(
        "#[cfg(test)]\nfn t() { unsafe { libc::pthread_create(a, b, c, d) }; }\n"
    )
    .is_empty());
}

/// E7-QA-8: the allows of the thread guard outside `src/`. `tests/` holds the canary (only
/// `#[expect(clippy::disallowed_methods)]`, never an allow) and one integration test that starts raw threads
/// of its own (an inner `#![allow(clippy::disallowed_methods)]`, once). `tools/` and `build.rs` hold none.
/// A new allow, and any group-level allow, anywhere in these is a raw thread clippy no longer sees.
#[test]
fn the_allows_of_the_thread_guard_outside_src_are_pinned() {
    let root = agent_dir();
    let mut files = vec![root.join("build.rs")];
    for dir in ["tests", "tools"] {
        for entry in std::fs::read_dir(root.join(dir)).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    assert!(files.len() >= 8, "the walk is broken: {files:?}");
    let mut allows: Vec<String> = Vec::new();
    let mut expects: Vec<String> = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(&root)
            .expect("under the agent")
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let text = std::fs::read_to_string(file).expect("read");
        let masked = mask(&text);
        // a lint GROUP lowered anywhere hides `disallowed_methods`
        assert!(
            super::qa7::group_level_attributes(&masked).is_empty(),
            "{rel}: a clippy group is allowed here, which hides a raw thread from clippy"
        );
        let attrs = regex::Regex::new(
            r"#!?\[\s*(allow|expect|warn)\s*\(\s*clippy\s*::\s*disallowed_methods\s*\)\s*\]",
        )
        .unwrap();
        for m in attrs.captures_iter(&masked) {
            let entry = format!("{rel}: {}", m[0].replace(' ', ""));
            if &m[1] == "expect" {
                expects.push(entry);
            } else {
                allows.push(entry);
            }
        }
        // no other spelling of the lint level either (`cfg_attr(.., allow(..))`, an `allow` in a list with
        // other lints): every mention of the name in code is one of the attributes above
        let mentions = masked.matches("disallowed_methods").count();
        let known = attrs.find_iter(&masked).count();
        assert_eq!(mentions, known, "{rel}: another use of the lint name");
    }
    assert_eq!(
        allows,
        ["tests/vezha61bq_run_refusal.rs: #![allow(clippy::disallowed_methods)]"],
        "the allows of the thread guard under tests/, tools/ and build.rs"
    );
    assert!(
        expects
            .iter()
            .all(|e| e.starts_with("tests/clippy_disallowed_canary.rs: #[expect(")),
        "an `expect` of the lint outside the canary: {expects:?}"
    );
    assert!(
        expects.len() >= 11,
        "the canary has one expectation per path of clippy.toml that can be written ({} found)",
        expects.len()
    );
}

/// The list of `clippy.toml`, once more from the agent's own tests (the canary crate and the script's
/// self-test pin it from their sides): the hook-replacing method and the raw OS thread starters are on it.
#[test]
fn clippy_toml_lists_the_replaced_hook_and_the_raw_thread_starters() {
    let toml = include_str!("../clippy.toml");
    for path in [
        "tokio::runtime::Builder::on_thread_stop",
        "libc::pthread_create",
        "winapi::um::processthreadsapi::CreateThread",
        "winapi::um::process::_beginthreadex",
        "winapi::um::process::_beginthread",
    ] {
        let line = toml
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(&format!("{{ path = \"{path}\"")))
            .unwrap_or_else(|| panic!("agent/clippy.toml does not disallow {path}"));
        // only the foreign functions may not exist on a target
        assert_eq!(
            line.contains("allow-invalid = true"),
            !path.starts_with("tokio::"),
            "{path}: {line}"
        );
    }
    // the two helpers that set the hook are the only users of `on_thread_stop`, each under its allow
    let helpers = include_str!("thread_heap.rs");
    let code = without_test_items(&mask(helpers));
    let lines: Vec<&str> = code.lines().collect();
    let users: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("on_thread_stop"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(users.len(), 2, "{users:?}");
    for i in users {
        // the nearest `fn` above carries `#[allow(clippy::disallowed_methods)]` right over it
        let f = (0..i)
            .rev()
            .find(|&k| lines[k].trim_start().starts_with("pub(crate) fn "))
            .expect("a function");
        assert!(
            lines[f - 1].contains("#[allow(clippy::disallowed_methods)]"),
            "on_thread_stop outside an allowed helper: {}",
            lines[i]
        );
    }
}
