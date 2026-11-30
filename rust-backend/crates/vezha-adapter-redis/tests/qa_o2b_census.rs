//! VEZHA-36 O2b QA: a second census of the backend's sources, built to close the holes the QA's plants found in `backend_census.rs`
//! (`## VEZHA-36 O2b QA and TL review`, F-B, F-C):
//!
//! * `backend_census.rs` tells a test file from a production file by its NAME (`stub`, `harness`, `legacy`, `_tests`, ...) and cuts a file at the
//!   first `#[cfg(test)]` followed by `mod`, out-of-line `mod x_tests;` declarations included. So a literal or a call in a file called
//!   `legacy_*.rs` / `*_stub*.rs`, in the part of a file that follows an out-of-line test module (all of `main.rs` after its line 35) or in
//!   a file that is not named like a test, was invisible to it;
//! * it counts the text `cache_from_addr(redis_addr).await` and `cache_from_env().await`, so a SECOND cache built by a direct
//!   `RedisCache::connect(..)` anywhere (a connection and a background reconnect loop per request, say) was invisible to it;
//! * the adapter's `keys` module is public, so the backend could spell a key through it.
//!
//! This census decides what is TEST code from the declarations: a file is a test file when a `#[cfg(test)]` module declaration names it (and
//! everything declared inside a test file is test code too), whatever its name; inline `#[cfg(test)] mod name { .. }` blocks are cut by brace
//! matching, and nothing else is. Everything else is production, read whole, comments removed.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn backend_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vezha-backend/src")
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read a backend directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            walk(&path, base, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(
                path.strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
}

/// The module declarations of a file, as `(name, gated_by_cfg_test)`: `mod name;` / `pub(crate) mod name;` with or without a body.
/// `#[cfg(test)]` may be followed by other attributes and doc comments before the `mod`.
fn declarations(text: &str) -> Vec<(String, bool, bool)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut gated = false;
    for line in lines {
        let t = line.trim();
        if t.starts_with("#[cfg(test)]") {
            gated = true;
            continue;
        }
        if t.starts_with("#[") || t.starts_with("///") || t.starts_with("//") || t.is_empty() {
            continue;
        }
        let rest = t
            .strip_prefix("pub(crate) ")
            .or_else(|| t.strip_prefix("pub(super) "))
            .or_else(|| t.strip_prefix("pub "))
            .unwrap_or(t);
        if let Some(rest) = rest.strip_prefix("mod ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let tail = rest[name.len()..].trim_start();
            let out_of_line = tail.starts_with(';');
            if !name.is_empty() {
                out.push((name, gated, out_of_line));
            }
        }
        gated = false;
    }
    out
}

/// The file a `mod name;` declared in `rel` names, relative to the source root (`x.rs` or `x/mod.rs` under the declaring module's directory).
fn child_of(rel: &str, name: &str, all: &BTreeSet<String>) -> Option<String> {
    let (dir, file) = rel.rsplit_once('/').unwrap_or(("", rel));
    let stem = file.trim_end_matches(".rs");
    let base = if ["mod", "main", "lib"].contains(&stem) {
        dir.to_string()
    } else if dir.is_empty() {
        stem.to_string()
    } else {
        format!("{dir}/{stem}")
    };
    let join = |tail: &str| {
        if base.is_empty() {
            tail.to_string()
        } else {
            format!("{base}/{tail}")
        }
    };
    [join(&format!("{name}.rs")), join(&format!("{name}/mod.rs"))]
        .into_iter()
        .find(|candidate| all.contains(candidate))
}

/// The test files: those a `#[cfg(test)]` out-of-line declaration names, and everything declared (gated or not) inside them.
fn test_files(all: &BTreeSet<String>) -> BTreeSet<String> {
    let mut tests = BTreeSet::new();
    let mut work: Vec<(String, bool)> = all.iter().map(|f| (f.clone(), false)).collect();
    // breadth: a production file's gated declarations name test files; a test file's declarations are all test files
    let mut seen_as_test: BTreeSet<String> = BTreeSet::new();
    while let Some((rel, inside_test)) = work.pop() {
        if inside_test && !seen_as_test.insert(rel.clone()) {
            continue;
        }
        if !inside_test && !all.contains(&rel) {
            continue;
        }
        let text = fs::read_to_string(backend_src().join(&rel)).expect("read a backend file");
        for (name, gated, out_of_line) in declarations(&text) {
            if !out_of_line {
                continue;
            }
            if let Some(child) = child_of(&rel, &name, all) {
                if gated || inside_test {
                    tests.insert(child.clone());
                    work.push((child, true));
                }
            }
        }
    }
    tests
}

/// Removes inline `#[cfg(test)] mod name { .. }` blocks (brace matching over code with strings and comments skipped), and `//` comments.
fn production_text(text: &str) -> String {
    let stripped = strip_comments(text);
    cut_inline_test_modules(&stripped)
}

fn strip_comments(text: &str) -> String {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == '"' {
            // a string literal (an escape skips the next char); raw strings are rare in these files and read as ordinary text
            out.push(c);
            i += 1;
            while i < b.len() {
                out.push(b[i]);
                if b[i] == '\\' && i + 1 < b.len() {
                    out.push(b[i + 1]);
                    i += 2;
                    continue;
                }
                if b[i] == '"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn cut_inline_test_modules(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    loop {
        let Some(at) = rest.find("#[cfg(test)]") else {
            out.push_str(rest);
            return out;
        };
        // is it `#[cfg(test)]` (attributes) `mod name {`?
        let after = &rest[at + "#[cfg(test)]".len()..];
        let mut probe = after.trim_start();
        while probe.starts_with("#[") {
            let end = probe.find(']').map_or(probe.len(), |n| n + 1);
            probe = probe[end..].trim_start();
        }
        let probe = probe
            .strip_prefix("pub(crate) ")
            .or_else(|| probe.strip_prefix("pub "))
            .unwrap_or(probe);
        // inline: a `{` comes before any `;` (`mod name { .. }`); `mod name;` is out of line
        let is_inline_mod = probe.starts_with("mod ")
            && match (probe.find('{'), probe.find(';')) {
                (Some(brace), Some(semi)) => brace < semi,
                (Some(_), None) => true,
                _ => false,
            };
        if !is_inline_mod {
            // an out-of-line `mod x;` or a gated item: the attribute is dropped, the code after it stays production text
            out.push_str(&rest[..at]);
            rest = after;
            continue;
        }
        let Some(open_rel) = after.find('{') else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..at]);
        let body = &after[open_rel..];
        let mut depth = 0usize;
        let mut end = None;
        let mut in_string = false;
        let chars: Vec<(usize, char)> = body.char_indices().collect();
        let mut k = 0;
        while k < chars.len() {
            let (pos, c) = chars[k];
            if in_string {
                if c == '\\' {
                    k += 1;
                } else if c == '"' {
                    in_string = false;
                }
            } else if c == '"' {
                in_string = true;
            } else if c == '{' {
                depth += 1;
            } else if c == '}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(pos + 1);
                    break;
                }
            }
            k += 1;
        }
        match end {
            Some(end) => rest = &body[end..],
            // unbalanced: keep the rest as production text (the conservative reading)
            None => {
                out.push_str(body);
                return out;
            }
        }
    }
}

fn squash(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn production_files() -> Vec<(String, String)> {
    let base = backend_src();
    let mut all = Vec::new();
    walk(&base, &base, &mut all);
    let set: BTreeSet<String> = all.iter().cloned().collect();
    let tests = test_files(&set);
    all.sort();
    all.into_iter()
        .filter(|rel| !tests.contains(rel))
        .map(|rel| {
            let text = fs::read_to_string(base.join(&rel)).expect("read a backend file");
            let text = squash(&production_text(&text));
            (rel, text)
        })
        .collect()
}

fn files_containing(needle: &str) -> Vec<(String, usize)> {
    let needle = squash(needle);
    production_files()
        .into_iter()
        .filter_map(|(rel, text)| {
            let n = text.matches(&needle).count();
            (n > 0).then_some((rel, n))
        })
        .collect()
}

// ------------------------------------------------------------------------------------------------ the classification itself

#[test]
fn the_classification_follows_the_declarations_not_the_file_names() {
    let base = backend_src();
    let mut all = Vec::new();
    walk(&base, &base, &mut all);
    let set: BTreeSet<String> = all.iter().cloned().collect();
    let tests = test_files(&set);
    for known_test in [
        "grpc_modes/nats_dispatch/redis_golden_tests.rs",
        "grpc_modes/nats_dispatch/qa_o2b_diff_tests.rs",
        "grpc_modes/nats_dispatch/qa_o2b_diff_seam_tests.rs",
        "redis_stub.rs",
        "nonce_cache_tests.rs",
    ] {
        assert!(tests.contains(known_test), "{known_test} is test code");
    }
    for known_production in [
        "main.rs",
        "nonce_cache.rs",
        "grpc_modes/nats_dispatch.rs",
        "bootstrap/config.rs",
        "bootstrap/enrolment_ingress.rs",
        "http/telemetry_live.rs",
    ] {
        assert!(
            !tests.contains(known_production),
            "{known_production} is production code"
        );
    }
    // the part of `main.rs` that follows its first test-module declaration is production code (the old census dropped 385 lines of it)
    let (_, main) = production_files()
        .into_iter()
        .find(|(rel, _)| rel == "main.rs")
        .expect("main.rs is production");
    assert!(
        main.contains(&squash("fn main")),
        "the tail of main.rs is read"
    );
}

#[test]
fn an_inline_test_module_is_cut_and_the_code_after_it_is_kept() {
    let text = "const A: u8 = 1;\n#[cfg(test)]\nmod tests {\n    const B: &str = \"} not the end\";\n    fn t() { if true { } }\n}\nconst AFTER: u8 = 2;\n#[cfg(test)]\nmod out_of_line_tests;\nconst LAST: u8 = 3;\n";
    let cut = production_text(text);
    assert!(cut.contains("const A") && cut.contains("AFTER") && cut.contains("LAST"));
    assert!(!cut.contains("not the end") && !cut.contains("fn t()"));
    // a gated function is dropped by its attribute only: the function itself stays (conservative)
    let gated = production_text("#[cfg(test)]\nfn only_in_tests() {}\nfn production() {}\n");
    assert!(gated.contains("production") && gated.contains("only_in_tests"));
    // comments are not code
    assert!(
        !production_text("// vezha:telemetry:x\nfn a() {}\n/* redis::cmd */\n")
            .contains("redis::cmd")
    );
    assert!(production_text("let url = \"http://x\"; fn kept() {}").contains("kept"));
}

// ------------------------------------------------------------------------------------------------------ the census

/// F-B: ONE cache per process is built in ONE place. `cache_from_addr` (bootstrap/config.rs) calls `RedisCache::connect`; nothing else in the
/// production code of the backend names the adapter's cache type or its constructors, whatever the file is called and wherever it sits.
#[test]
fn the_redis_cache_is_built_in_exactly_one_place_of_the_backend() {
    let hits = files_containing("RedisCache");
    assert_eq!(
        hits,
        vec![("bootstrap/config.rs".to_string(), 1)],
        "a direct use of the adapter's RedisCache outside `cache_from_addr` is a second cache (a second connection and a second background \
         loop): build it through `cache_from_addr` / `cache_from_env`"
    );
    assert_eq!(
        files_containing("vezha_adapter_redis::RedisCache::connect("),
        vec![("bootstrap/config.rs".to_string(), 1)]
    );
}

/// F-B: the key builders are the adapter's; the backend never spells a key, through the adapter's public `keys` module or otherwise.
#[test]
fn the_backend_does_not_build_a_key_through_the_adapters_keys_module() {
    for needle in [
        "vezha_adapter_redis::keys",
        "keys::telemetry_key",
        "keys::hello_nonce_key",
        "telemetry_key(",
        "hello_nonce_key(",
        "TELEMETRY_PREFIX",
        "HELLO_NONCE_PREFIX",
    ] {
        let hits = files_containing(needle);
        assert!(hits.is_empty(), "{needle}: {hits:?}");
    }
}

/// F-C: the client, the commands and the key literals in the backend's PRODUCTION code, over every file that is not a test module by
/// declaration (the old census skipped files by name and everything after the first test-module declaration).
#[test]
fn the_backends_production_code_names_no_redis_client_command_or_key_by_declaration() {
    let mut found = Vec::new();
    for (rel, text) in production_files() {
        // `redis::` as a PATH of the client, not the tail of `vezha_adapter_redis::`
        let client_path = text.match_indices("redis::").any(|(at, _)| {
            !text[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if client_path {
            found.push((rel.clone(), "redis::"));
        }
        for needle in [
            "externcrateredis",
            "useredis",
            "\"vezha:",
            "vezha:telemetry",
            "vezha:hello-nonce",
            "connect_redis",
            "ConnectionManager",
            "redis::cmd",
        ] {
            if text.contains(needle) {
                found.push((rel.clone(), needle));
            }
        }
    }
    assert_eq!(found, Vec::<(String, &str)>::new());
}

/// `REDIS_CONNECTION` is read in the two places that build the cache (the business API's configuration and the enrollment / ingress
/// modes), and nowhere else in production code.
#[test]
fn the_redis_connection_variable_is_read_in_two_places() {
    let mut hits = files_containing("REDIS_CONNECTION");
    hits.sort();
    let names: Vec<&str> = hits.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        names,
        vec!["bootstrap/config.rs", "bootstrap/modes.rs"],
        "the places that name REDIS_CONNECTION in production code: {hits:?}"
    );
}
