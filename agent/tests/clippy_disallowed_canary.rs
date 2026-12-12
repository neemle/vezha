//! Canary for the thread guard of the agent (VEZHA-26 E-VIEW-7): `disallowed-methods` in
//! `agent/clippy.toml`, `disallowed_methods = "deny"` in `agent/Cargo.toml` (`[lints.clippy]`).
//!
//! On the windows-gnu build the heap of a thread that ends is never handed back to mimalloc, so every
//! thread and every runtime of the agent is started through `src/thread_heap.rs`; clippy refuses the raw
//! calls (it resolves the path of the call, which a text scan cannot). This file is a separate crate, so
//! the `#![cfg_attr(test, allow(..))]` of the agent does not reach it: the config must be read for it.
//!
//! One function per path of the list (E-VIEW-8: but the two `winapi::um::process` ones, whose winapi feature
//! the agent does not enable, so no call of them compiles; and `CreateThread`, which only a Windows build
//! sees), each under `#[expect(clippy::disallowed_methods)]`: the call must be flagged HERE. If a path is deleted from clippy.toml, the file is no longer read, or the lint is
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

/// E-VIEW-8 (E7-QA-1): `on_thread_stop` REPLACES the heap hook of a `thread_heap` builder. The builder comes
/// in as a parameter, so that the ONLY listed call here is `on_thread_stop` (a `Builder::new_*` in the
/// same function would be flagged too and hide an unlisted `on_thread_stop`).
#[expect(clippy::disallowed_methods)]
pub fn tokio_builder_on_thread_stop(builder: &mut tokio::runtime::Builder) {
    builder.on_thread_stop(|| {});
}

/// E-VIEW-8 (E7-QA-4): a raw OS thread, Unix. Never called.
#[cfg(unix)]
#[expect(clippy::disallowed_methods)]
pub fn libc_pthread_create() {
    extern "C" fn entry(_arg: *mut libc::c_void) -> *mut libc::c_void {
        std::ptr::null_mut()
    }
    // SAFETY: never called
    unsafe {
        let mut thread: libc::pthread_t = std::mem::zeroed();
        let _ = libc::pthread_create(&mut thread, std::ptr::null(), entry, std::ptr::null_mut());
    }
}

/// E-VIEW-8 (E7-QA-4): a raw OS thread, Windows. Never called (and only compiled for a Windows target:
/// `cargo clippy --all-targets --target x86_64-pc-windows-gnu` is what checks the expectation).
#[cfg(windows)]
#[expect(clippy::disallowed_methods)]
pub fn winapi_create_thread() {
    // SAFETY: never called; no start routine
    unsafe {
        let _ = winapi::um::processthreadsapi::CreateThread(
            std::ptr::null_mut(),
            0,
            None,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
        );
    }
}

/// The paths of the canary above that exist on every target, as clippy.toml spells them.
const PATHS: [&str; 9] = [
    "std::thread::spawn",
    "std::thread::Builder::spawn",
    "std::thread::Builder::spawn_scoped",
    "std::thread::Builder::spawn_unchecked",
    "std::thread::Scope::spawn",
    "tokio::runtime::Builder::new_current_thread",
    "tokio::runtime::Builder::new_multi_thread",
    "tokio::runtime::Runtime::new",
    "tokio::runtime::Builder::on_thread_stop",
];

/// Raw OS thread starters, foreign functions: `allow-invalid = true` in clippy.toml, a canary function above
/// on the platform where the path exists (`libc::pthread_create` under `cfg(unix)`, `CreateThread` under
/// `cfg(windows)`).
const FOREIGN_PATHS: [&str; 2] = [
    "libc::pthread_create",
    "winapi::um::processthreadsapi::CreateThread",
];

/// Listed, but NO canary can be written: the winapi feature `process` is not enabled for the agent, so no
/// call of them compiles. Proven once on a throw-away copy with the feature on (TESTING.md, E-VIEW-8). If the
/// agent ever enables the feature, move them to `FOREIGN_PATHS` with a canary function.
const UNCANARIED_FOREIGN_PATHS: [&str; 2] = [
    "winapi::um::process::_beginthreadex",
    "winapi::um::process::_beginthread",
];

#[test]
fn the_config_lists_exactly_the_paths_of_the_canary() {
    let toml = include_str!("../clippy.toml");
    // the entries of the `disallowed-methods` array: lines that start with `{ path = "..."`
    let lines: Vec<&str> = toml
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("{ path = \""))
        .collect();
    let entries: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("{ path = \""))
        .filter_map(|l| l.split('"').next())
        .collect();
    let all_listed = PATHS
        .iter()
        .chain(&FOREIGN_PATHS)
        .chain(&UNCANARIED_FOREIGN_PATHS);
    let mut expected = 0;
    for path in all_listed {
        expected += 1;
        assert!(
            entries.contains(path),
            "agent/clippy.toml does not disallow {path}"
        );
    }
    assert_eq!(
        entries.len(),
        expected,
        "agent/clippy.toml disallows a path that has no canary function here: {entries:?}"
    );
    // a foreign function does not exist on every target: the path must be allowed to be invalid there
    for path in FOREIGN_PATHS.iter().chain(&UNCANARIED_FOREIGN_PATHS) {
        let line = lines
            .iter()
            .find(|l| l.starts_with(&format!("{{ path = \"{path}\"")))
            .expect("listed above");
        assert!(
            line.contains("allow-invalid = true"),
            "{path} is a foreign function of one platform: it needs `allow-invalid = true`"
        );
    }
    for path in PATHS {
        let line = lines
            .iter()
            .find(|l| l.starts_with(&format!("{{ path = \"{path}\"")))
            .expect("listed above");
        assert!(
            !line.contains("allow-invalid"),
            "{path} exists on every target: `allow-invalid` would hide a misspelled path"
        );
    }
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
