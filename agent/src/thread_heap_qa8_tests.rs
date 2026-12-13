//! VEZHA-26 E-VIEW-8 QA: more shapes against the backstop scan (`thread_heap_scan_tests.rs`): what must be
//! flagged (cfg predicates that are not test-only, literals that must not confuse the masking, renamed
//! imports, scope variables, the raw OS thread starters), what must not be (comments, strings, raw strings,
//! test-only items and files, words that only look like a spawner), and one red repro of a masking bug
//! (`#[ignore]`d, it says what fixes it; clippy still sees the code, the scan is only the backstop).
//!
//! The scan is a text scan: what it cannot see by design (a macro that pastes the name of the function, a
//! type alias of a builder, a scope variable bound to a second name, the thread pool APIs) is listed in the
//! QA record, not asserted here.

use super::*;

fn flagged(text: &str) -> bool {
    !unhooked_sites(text).is_empty()
}

#[test]
fn the_scan_flags_these_shapes() {
    let shapes: &[(&str, &str)] = &[
        (
            "cfg(not(test))",
            "#[cfg(not(test))]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg_attr(test, cfg(test)) is not a cfg",
            "#[cfg_attr(test, cfg(test))]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg(all(not(test), unix))",
            "#[cfg(all(not(test), unix))]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg(any(\n test,\n windows)) over several lines",
            "#[cfg(\n    any(\n        test,\n        windows\n    )\n)]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg(feature = \"test\")",
            "#[cfg(feature = \"test\")]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg(all()) holds always",
            "#[cfg(all())]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "a cfg(test) use, then production code",
            "#[cfg(test)]\nuse std::thread;\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "a cfg(test) statement, then a spawn in the same function",
            "fn f() {\n    #[cfg(test)]\n    let x = 1;\n    let _ = std::thread::spawn(|| {});\n}\n",
        ),
        (
            "a cfg(test) impl, then a production impl",
            "struct X; struct Y;\n#[cfg(test)]\nimpl X { fn a(&self) {} }\nimpl Y { fn b(&self) { let _ = std::thread::spawn(|| {}); } }\n",
        ),
        (
            "a cfg(test) static, then production code",
            "#[cfg(test)]\nstatic X: std::sync::Mutex<()> = std::sync::Mutex::new(());\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "a cfg(test) match arm, then the other arm",
            "fn f(x: u8) {\n    match x {\n        #[cfg(test)]\n        1 => {}\n        _ => { let _ = std::thread::spawn(|| {}); }\n    }\n}\n",
        ),
        (
            "an inner cfg(test) AFTER an item",
            "fn f() { let _ = std::thread::spawn(|| {}); }\n#[cfg(test)]\nmod t { #![cfg(test)] }\n",
        ),
        (
            "the cfg macro of test is an expression, not an item",
            concat!(
                "fn f() { if cfg!(",
                "test) { let _ = std::thread::spawn(|| {}); } }\n"
            ),
        ),
        (
            "a char literal of a double quote, twice",
            "fn f() { let q = '\"'; let _ = std::thread::spawn(|| {}); let r = '\"'; }\n",
        ),
        (
            "a byte literal of a double quote",
            "fn f() { let q = b'\"'; let _ = std::thread::spawn(|| {}); let r = \"x\"; }\n",
        ),
        (
            "an escaped single quote, spaced as rustfmt does",
            "fn f() { let t = ('\\'', '\"'); let _ = std::thread::spawn(|| {}); let u = \"x\"; }\n",
        ),
        (
            "a raw string with a quote inside, then code",
            "fn f() { let s = r#\"a\"b\"#; let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "a raw identifier, then code",
            "fn f() { let r#type = 1; let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "an escaped backslash at the end of a string",
            "fn f() { let a = \"\\\\\"; let _ = std::thread::spawn(|| {}); let b = \"\\\\\"; }\n",
        ),
        (
            "lifetimes and an apostrophe in a string",
            "fn f<'a, 'b>(x: &'a str, y: &'b str) -> &'a str { let s = \"it's\"; let _ = std::thread::spawn(|| {}); x }\n",
        ),
        (
            "use std::thread as th",
            "use std::thread as th;\nfn f() { let _ = th::spawn(|| {}); }\n",
        ),
        (
            "an absolute-path import renamed",
            "use ::std::thread::spawn as sp;\nfn f() { let _ = sp(|| {}); }\n",
        ),
        (
            "the function as a value",
            "fn f() { let g = std::thread::spawn::<fn(), ()>; let _ = g; }\n",
        ),
        (
            "Builder::spawn as a path call",
            "fn f() { let _ = std::thread::Builder::spawn(std::thread::Builder::new(), || {}); }\n",
        ),
        (
            "a scope handle as a typed parameter",
            "fn f(sc: &std::thread::Scope<'_, '_>) { sc.spawn(|| {}); }\n",
        ),
        (
            "a scope handle in a struct field",
            "struct S<'a> { scope: &'a std::thread::Scope<'a, 'a> }\nimpl S<'_> { fn f(&self) { self.scope.spawn(|| {}); } }\n",
        ),
        (
            "a runtime builder renamed by a use",
            "use tokio::runtime::Builder as B;\nfn f() { let _ = B::new_multi_thread(); }\n",
        ),
        (
            "a runtime renamed by a use",
            "use tokio::runtime::Runtime as Rt;\nfn f() { let _ = Rt::new(); }\n",
        ),
        (
            "#[tokio::main] with an argument",
            "#[tokio::main(flavor = \"current_thread\")]\nasync fn main() {}\n",
        ),
        (
            "#[::tokio::main]",
            "#[::tokio::main]\nasync fn main() {}\n",
        ),
        (
            "a windows-sys binding of CreateThread",
            "use windows_sys::Win32::System::Threading::CreateThread;\n",
        ),
        (
            "a local extern declaration of pthread_create",
            "extern \"C\" { fn pthread_create(a: *mut u8) -> i32; }\n",
        ),
        (
            "a nested glob import of the thread module",
            "use std::{io, thread::{self, *}};\nfn f() { let _ = spawn(|| {}); }\n",
        ),
        (
            "spawn_scoped split over lines",
            "fn f(b: std::thread::Builder, s: &std::thread::Scope<'_, '_>) {\n    let _ = b\n        .spawn_scoped\n        (s, || {});\n}\n",
        ),
        (
            "a macro body that spells the path",
            "macro_rules! m { () => { ::std::thread::spawn(|| {}) }; }\n",
        ),
    ];
    for (what, text) in shapes {
        assert!(flagged(text), "the scan misses: {what}\n{text}");
    }
}

#[test]
fn the_scan_passes_these_shapes() {
    let shapes: &[(&str, &str)] = &[
        (
            "cfg(all(test, windows))",
            "#[cfg(all(test, windows))]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg(any(test)) holds only in tests",
            "#[cfg(any(test))]\nfn f() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "a line comment",
            "// std::thread::spawn(|| {}) CreateThread pthread_create\nfn f() {}\n",
        ),
        (
            "doc comments",
            "/// std::thread::spawn(|| {})\n/** tokio::runtime::Runtime::new() */\nfn f() {}\n",
        ),
        (
            "a string",
            "fn f() { let _ = \"std::thread::spawn(|| {}) CreateThread\"; }\n",
        ),
        (
            "raw strings",
            "fn f() { let _ = r#\"thread::spawn(|| {})\"#; let _ = r\"pthread_create\"; let _ = br##\"x\"y thread::Builder\"##; }\n",
        ),
        (
            "a doc attribute with a string",
            "#[doc = \"std::thread::spawn(|| {})\"]\nfn f() {}\n",
        ),
        (
            "a nested block comment",
            "/* /* */ std::thread::spawn(|| {}); */\nfn f() {}\n",
        ),
        (
            "names that only contain a starter",
            "fn my_pthread_create_wrapper() {}\nfn pthread_create_ex() {}\nfn f() { my_pthread_create_wrapper(); }\n",
        ),
        (
            "tokio's own spawns run on the runtime's threads",
            "async fn f() { tokio::spawn(async {}); let _ = tokio::task::spawn_blocking(|| {}); }\n",
        ),
        (
            "thread functions that start nothing",
            "fn f() { std::thread::sleep(std::time::Duration::ZERO); let _ = std::thread::current().id(); let _ = std::thread::available_parallelism(); std::thread::yield_now(); let _: std::thread::Result<u8> = Ok(1); }\n",
        ),
        (
            "imports of the thread module that name no spawner",
            "use std::thread::JoinHandle;\nuse std::thread::{self, sleep};\nuse crate::thread_heap::{spawn, runtime_builder};\nuse crate::thread_heap::*;\nfn f() {}\n",
        ),
        (
            "thread_local is not thread",
            "use thread_local::ThreadLocal;\nuse std::thread_local;\nfn f() {}\n",
        ),
        (
            "methods that only start like a spawner",
            "fn spawn_scoped_x() {}\nfn f() { spawn_scoped_x(); foo.spawn_scoped_x(1); foo.spawn_uncheckedly(2); }\n",
        ),
        (
            "a cfg(test) module with every construct in it",
            "fn real() {}\n#[cfg(test)]\nmod tests {\n    use std::thread;\n    #[test]\n    fn t() { let _ = thread::spawn(|| {}); let _ = std::thread::Builder::new().spawn(|| {}); tokio::runtime::Builder::new_multi_thread(); }\n}\n",
        ),
        (
            "a file that is test code as a whole",
            "//! test only\n#![cfg(test)]\nfn t() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "an inner cfg(all(test, windows)) after other inner attributes",
            "//! doc\n#![allow(dead_code)]\n#![cfg(all(test, windows))]\nfn t() { let _ = std::thread::spawn(|| {}); }\n",
        ),
        (
            "cfg(test) on a field and on a variant",
            "struct S { #[cfg(test)] a: u8, b: u8 }\nenum E { #[cfg(test)] A(u8), B }\nfn f() {}\n",
        ),
        (
            "builders of other crates",
            "fn f() { let _ = tokio::runtime::Handle::current(); let _ = hyper::server::conn::http1::Builder::new(); let _ = reqwest::Client::builder(); }\n",
        ),
        (
            "char literals that look like comment and raw-string starts",
            "fn f() { let a = '/'; let b = '/'; let c = '*'; let d = '#'; let e = r'x'; }\n",
        ),
        (
            "a parameter called scope that is a string",
            "fn f(scope: &str, s: &str) { let _ = scope.len(); let _ = s.split(','); let _ = scope.spawned; }\n",
        ),
    ];
    for (what, text) in shapes {
        assert!(!flagged(text), "the scan cries wolf: {what}\n{text}");
    }
}

/// RED REPRO (E8QA-4): `'\''` is read as a character literal that ends at the escaped quote itself
/// (`literal_end` looks for the closing quote from `i + 2`, which is the escaped `'`), so the real closing
/// quote is left over and pairs with the next `'`: `('\'','"')` (no space after the comma; rustfmt writes one)
/// turns the `"` of the second literal into the start of a string that runs to the next `"` and hides the code
/// in between. Clippy still sees such code; the scan is only the backstop for code no clippy run compiles.
/// Fix: in `mask`, look for the closing quote of an escaped character literal from `i + 3`.
#[test]
#[ignore = "QA red repro (E8QA-4): the mask pairs the quotes of `'\\''` wrongly when a quote follows without a space"]
fn an_escaped_quote_char_literal_does_not_desync_the_mask() {
    for text in [
        "fn f() { let t = ('\\'','\"'); let _ = std::thread::spawn(|| {}); let u = \"x\"; }\n",
        "const A: [char; 2] = ['\\'','\"'];\nfn f() { let _ = std::thread::spawn(|| {}); let _ = \"x\"; }\n",
    ] {
        assert!(flagged(text), "hidden by the mask:\n{text}");
    }
}
