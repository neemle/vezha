//! VEZHA-26 E-VIEW-7 QA: attacks on the clippy thread guard and on the text scan that backs it up.
//!
//! What was measured (a throw-away copy of the tip, plants in `src/wire.rs`, `cargo clippy --bins` with the
//! guard's own flags, Linux and `--target x86_64-pc-windows-gnu`; the table is in TESTING.md): clippy
//! resolves the path of every call (type alias, `use .. as`, a macro, a function pointer, `.map(spawn)`,
//! UFCS, a closure, an async fn, a generic function), and is blind to exactly these:
//!
//! * a lint GROUP allow on the item, the module or the crate (`#[allow(clippy::all)]`, `#[allow(clippy::style)]`,
//!   `#![allow(clippy::all)]`, `#[cfg_attr(.., allow(clippy::all))]`): an item-level allow wins over the `-D`
//!   of the command line and over `[lints.clippy]` (`#[allow(warnings)]` does not: it is flagged);
//! * a thread that is not on the list: `libc::pthread_create`, `CreateThread`;
//! * a runtime builder of the helpers whose hook is REPLACED by the caller (`.on_thread_stop(|| ..)`
//!   after `thread_heap::multi_thread_builder()`): the builder is the hooked one, the hook is gone.
//!
//! The text scan sees the first (it greps the call, whatever allow stands above it) and not the others.
//! This module holds what is true today as passing tests, and the red repros (`#[ignore]`d, each says what
//! fixes it) for what is not.

use super::*;

/// The `.rs` files under `src/` with their text (the same walk as `eview7::sources`, which is private).
fn source_files() -> Vec<(String, String)> {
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
    files
        .into_iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&src)
                .expect("under src")
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            (rel, std::fs::read_to_string(&f).expect("read"))
        })
        .collect()
}

/// A lint-level attribute that names a clippy GROUP (`all`, `style`, `restriction`, `nursery`, `pedantic`,
/// `complexity`, `perf`, `correctness`, `suspicious`, `cargo`) or `clippy` as a whole, with `allow`, `expect`
/// or `warn`: any of them lowers or hides `disallowed_methods`, which is in `clippy::style`.
fn group_level_attributes(masked: &str) -> Vec<String> {
    let re = regex::Regex::new(
        r"(?s)\b(allow|expect|warn)\s*\(([^)]*\bclippy\s*::\s*(all|style|restriction|nursery|pedantic|complexity|perf|correctness|suspicious|cargo)\b[^)]*|\s*clippy\s*)\)",
    )
    .unwrap();
    re.find_iter(masked)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// TODAY: nothing in the agent's sources (production, test and kit files alike) lowers a clippy group, so the
/// path guard cannot be blinded by one. The pin of the allows (`eview7::the_thread_guard_is_allowed_only_in_
/// thread_heap_and_for_test_code`) looks for the text `disallowed_methods`; `#[allow(clippy::all)]` does not
/// contain it and hides every raw spawn below it from clippy (plant p10, p11, p13, p22 of the QA record).
/// This test is what closes that: a group-level allow anywhere in `src/` must be a decision, not an accident.
#[test]
fn no_clippy_group_is_allowed_anywhere_in_the_agent() {
    let mut found = Vec::new();
    for (rel, text) in source_files() {
        let masked = scan::mask(&text);
        for attr in group_level_attributes(&masked) {
            found.push(format!("{rel}: {attr}"));
        }
    }
    assert!(
        found.is_empty(),
        "an `allow(clippy::<group>)` hides `disallowed_methods` (a raw thread) from clippy as well as the lint it \
         was written for: name the lint instead, or add the file to this test with the reason:\n{}",
        found.join("\n")
    );
}

/// The detector of the test above sees the shapes of the QA plants (and not the allow of one lint).
#[test]
fn the_group_allow_detector_sees_every_shape_that_blinds_clippy() {
    for text in [
        "#[allow(clippy::all)] fn f() {}",
        "#[allow(clippy::style)]\nfn f() {}",
        "mod m { #![allow(clippy::all)] }",
        "#[cfg_attr(not(feature = \"x\"), allow(clippy::all))] fn f() {}",
        "#[allow(dead_code, clippy::all)] fn f() {}",
        "#[expect(clippy::style)] fn f() {}",
        "#![allow(clippy)]",
        "#[allow( clippy :: all )] fn f() {}",
        "#[warn(clippy::all)] fn f() {}",
    ] {
        assert_eq!(
            group_level_attributes(&scan::mask(text)).len(),
            1,
            "not seen: {text}"
        );
    }
    for text in [
        "#[allow(clippy::too_many_arguments)] fn f() {}",
        "#[allow(clippy::disallowed_methods)] fn f() {}",
        "#[allow(dead_code)] fn f() {}",
        "// #[allow(clippy::all)] in a comment",
        "let s = \"allow(clippy::all)\";",
    ] {
        assert!(
            group_level_attributes(&scan::mask(text)).is_empty(),
            "cried wolf: {text}"
        );
    }
}

/// What the text scan does see of the shapes that blind clippy: a raw spawn under a group allow is still a
/// raw spawn in the text.
#[test]
fn the_scan_still_sees_a_spawn_under_a_group_allow() {
    for text in [
        "#[allow(clippy::all)]\nfn f() { let _ = std::thread::spawn(|| {}); }",
        "mod m {\n    #![allow(clippy::all)]\n    pub fn f() { let _ = std::thread::spawn(|| {}); }\n}",
        "#[cfg_attr(not(feature = \"x\"), allow(clippy::all))]\nfn f() { let _ = std::thread::Builder::new().spawn(|| {}); }",
    ] {
        assert!(!unhooked_sites(text).is_empty(), "not seen: {text}");
    }
}

// ---------------------------------------------------------------------------
// RED REPROS (#[ignore]d): what neither guard sees. Each says what closes it.
// ---------------------------------------------------------------------------

/// A glob import of `std::thread` followed by a bare `spawn(..)`: clippy resolves it (a hit), but for code under a
/// `cfg` that no clippy run compiles (macOS-only code, a feature the gate does not enable) the scan is the only
/// guard, and it does not see it: the `use` is read only for `spawn|spawn_scoped|spawn_unchecked|Builder|as`,
/// not for `*`. Fix: add `\*` to the `thread` alternative of `SPAWNER` in `thread_heap_scan_tests.rs`.
#[test]
#[ignore = "QA red repro (E7-QA-2): the scan does not read `use std::thread::*;` (fix: `*` in the SPAWNER regex for thread)"]
fn the_scan_sees_a_glob_import_of_std_thread() {
    for text in [
        "use std::thread::*;\nfn f() { let _ = spawn(|| {}); }",
        "use std::{thread::*, io};\nfn f() { let _ = spawn(|| {}); }",
    ] {
        assert!(!unhooked_sites(text).is_empty(), "not seen: {text}");
    }
}

/// `#[cfg(any(test, X))]` is code that is compiled when X holds even outside the tests (macOS-only code, say);
/// `without_test_items` reads the word `test` and blanks it as test code. Fix: blank an item only when `test`
/// is the whole predicate or a conjunct of `all(..)` (an `any(..)` that names `test` keeps the item).
#[test]
#[ignore = "QA red repro (E7-QA-3): `#[cfg(any(test, ..))]` is treated as test code and hidden from the scan"]
fn the_scan_does_not_hide_a_cfg_any_test_item() {
    for text in [
        "use std::thread;\n#[cfg(any(test, target_os = \"macos\"))]\nfn f() { let _ = thread::spawn(|| {}); }",
        "#[cfg(any(test, windows))]\nmod m { pub fn f() { let _ = std::thread::spawn(|| {}); } }",
    ] {
        assert!(!unhooked_sites(text).is_empty(), "hidden: {text}");
    }
}

/// An inner `#![cfg(test)]` anywhere in a file (here: in an inline module) blanks the WHOLE file for the scan
/// (`masked.contains("#![cfg(test)]")`). Fix: only an inner attribute before the first item counts.
#[test]
#[ignore = "QA red repro (E7-QA-4): an inner #![cfg(test)] of a nested module hides the rest of the file from the scan"]
fn an_inner_cfg_test_of_a_nested_module_does_not_blank_the_file() {
    let text = "mod x {\n    #![cfg(test)]\n}\nfn f() { let _ = std::thread::spawn(|| {}); }\n";
    assert!(
        !unhooked_sites(text).is_empty(),
        "the file after the module is hidden"
    );
}

/// `tokio::runtime::Builder::on_thread_stop` REPLACES the hook: `thread_heap::multi_thread_builder()
/// .on_thread_stop(|| ..).build()` is a runtime whose threads never hand their heap back, and neither clippy (the
/// path is not on the list) nor the scan sees it. It is the one plausible accident of the class (someone adds
/// their own thread-stop cleanup to the hooked builder). Fix: list `tokio::runtime::Builder::on_thread_stop` in
/// `agent/clippy.toml` (the two helpers that call it already carry the allow), with its canary in
/// `tests/clippy_disallowed_canary.rs`. Proven on a copy: the real tree stays green on both targets and the
/// plant is flagged (QA record, section 1).
#[test]
#[ignore = "QA red repro (E7-QA-1): clippy.toml does not list tokio::runtime::Builder::on_thread_stop (a replaced hook is invisible)"]
fn the_config_forbids_replacing_the_heap_hook() {
    let toml = include_str!("../clippy.toml");
    assert!(
        toml.contains("path = \"tokio::runtime::Builder::on_thread_stop\""),
        "agent/clippy.toml does not disallow Builder::on_thread_stop"
    );
}

/// A raw OS thread (`libc::pthread_create`, `winapi::um::processthreadsapi::CreateThread`) runs Rust code with a
/// heap that nothing hands back, exactly as a `std::thread` does; neither is on the list, neither guard sees it,
/// and the agent depends on `libc` and on `winapi` with `processthreadsapi`. Nothing calls them today
/// (grep: none). Fix: list both with `allow-invalid = true` (the path does not exist on the other platform):
/// the prototype flags both and leaves the real tree green on Linux and on windows-gnu.
#[test]
#[ignore = "QA red repro (E7-QA-5): clippy.toml does not list libc::pthread_create / CreateThread (raw OS threads)"]
fn the_config_lists_the_raw_os_thread_starters() {
    let toml = include_str!("../clippy.toml");
    for path in [
        "libc::pthread_create",
        "winapi::um::processthreadsapi::CreateThread",
    ] {
        assert!(
            toml.contains(&format!("path = \"{path}\"")),
            "agent/clippy.toml does not disallow {path}"
        );
    }
}
