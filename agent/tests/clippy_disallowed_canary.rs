//! Canary for the thread guard of the agent (VEZHA-26 E-VIEW-7): `disallowed-methods` in
//! `agent/clippy.toml`, `disallowed_methods = "deny"` in `agent/Cargo.toml` (`[lints.clippy]`).
//!
//! On the windows-gnu build the heap of a thread that ends is never handed back to mimalloc, so every
//! thread and every runtime of the agent is started through `src/thread_heap.rs`; clippy refuses the raw
//! calls (it resolves the path of the call, which a text scan cannot). This file is a separate crate, so
//! the `#![cfg_attr(test, allow(..))]` of the agent does not reach it: the config must be read for it.
//!
//! One function per path of the list, each under `#[expect(clippy::disallowed_methods)]`: the call must
//! be flagged HERE. If a path is deleted from clippy.toml, the file is no longer read, or the lint is
//! turned off, the expectation is unfulfilled (`unfulfilled_lint_expectations`), a new warning that
//! `scripts/ci/clippy-gate.sh agent` rejects (the same mechanism as `clippy_threshold_canary.rs`). The
//! functions are never called.
//!
//! `the_config_lists_exactly_the_paths_of_the_canary` is the part that runs under `cargo test`: it reads
//! clippy.toml and Cargo.toml and compares them with the list below, so a path added to the config
//! without a canary (or the lint level lowered) fails too.
#![allow(dead_code)]

#[expect(clippy::disallowed_methods)]
pub fn std_thread_spawn() {
    let _ = std::thread::spawn(|| {});
}

#[expect(clippy::disallowed_methods)]
pub fn std_thread_builder_spawn() {
    let _ = std::thread::Builder::new().spawn(|| {});
}

#[expect(clippy::disallowed_methods)]
pub fn std_thread_builder_spawn_scoped() {
    std::thread::scope(|scope| {
        let _ = std::thread::Builder::new().spawn_scoped(scope, || {});
    });
}

#[expect(clippy::disallowed_methods)]
pub fn std_thread_builder_spawn_unchecked() {
    // SAFETY: never called, and the closure borrows nothing and returns nothing
    let _ = unsafe { std::thread::Builder::new().spawn_unchecked(|| {}) };
}

#[expect(clippy::disallowed_methods)]
pub fn std_thread_scope_spawn() {
    // not called `scope`: the lint is on the resolved method, whatever the variable is called
    std::thread::scope(|anything| {
        anything.spawn(|| {});
    });
}

#[expect(clippy::disallowed_methods)]
pub fn tokio_builder_new_current_thread() {
    let _ = tokio::runtime::Builder::new_current_thread();
}

#[expect(clippy::disallowed_methods)]
pub fn tokio_builder_new_multi_thread() {
    let _ = tokio::runtime::Builder::new_multi_thread();
}

#[expect(clippy::disallowed_methods)]
pub fn tokio_runtime_new() {
    let _ = tokio::runtime::Runtime::new();
}

/// The paths of the canary above, as clippy.toml spells them.
const PATHS: [&str; 8] = [
    "std::thread::spawn",
    "std::thread::Builder::spawn",
    "std::thread::Builder::spawn_scoped",
    "std::thread::Builder::spawn_unchecked",
    "std::thread::Scope::spawn",
    "tokio::runtime::Builder::new_current_thread",
    "tokio::runtime::Builder::new_multi_thread",
    "tokio::runtime::Runtime::new",
];

#[test]
fn the_config_lists_exactly_the_paths_of_the_canary() {
    let toml = include_str!("../clippy.toml");
    // the entries of the `disallowed-methods` array: lines that start with `{ path = "..."`
    let entries: Vec<&str> = toml
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("{ path = \""))
        .filter_map(|l| l.split('"').next())
        .collect();
    for path in PATHS {
        assert!(
            entries.contains(&path),
            "agent/clippy.toml does not disallow {path}"
        );
    }
    assert_eq!(
        entries.len(),
        PATHS.len(),
        "agent/clippy.toml disallows a path that has no canary function here: {entries:?}"
    );
    assert!(
        toml.lines()
            .any(|l| l.trim_start().starts_with("disallowed-methods = [")),
        "agent/clippy.toml has no `disallowed-methods` array"
    );
}

#[test]
fn the_lint_is_denied_for_the_whole_package() {
    let cargo = include_str!("../Cargo.toml");
    let mut in_table = false;
    let mut denied = false;
    for line in cargo.lines().map(str::trim) {
        if line.starts_with('[') {
            in_table = line == "[lints.clippy]";
        } else if in_table && line.replace(' ', "") == "disallowed_methods=\"deny\"" {
            denied = true;
        }
    }
    assert!(
        denied,
        "agent/Cargo.toml: `[lints.clippy] disallowed_methods = \"deny\"` is gone"
    );
}
