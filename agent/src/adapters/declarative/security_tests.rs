//! The security rules of the declarative engine (VEZHA-208 S2), one test per rule that no other test
//! file already pins end to end; the table of rules and the test of each is in TESTING.md.
//!
//! Rules that are properties of the SOURCE TEXT (nothing in the engine runs a program; only the
//! stream's composition point names the engine) are pinned here by reading the files, with the same
//! character scanner idea as the guard `scripts/ci/check-agent-ports.sh`: comments and string literals
//! do not count.

use std::path::{Path, PathBuf};

use super::definition::Definition;
use super::emit::Emitter;
use super::naming::*;
use super::testkit::*;

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The text of a Rust file without comments and without the contents of string literals.
fn code_of(text: &str) -> String {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '/' if b.get(i + 1) == Some(&'/') => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            }
            '/' if b.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            '"' => {
                i += 1;
                while i < b.len() && b[i] != '"' {
                    if b[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                out.push_str("\"\"");
            }
            // a char literal ('x', '\n', '\'', '"') is skipped whole; a lifetime ('a) is left alone
            '\'' => {
                if b.get(i + 1) == Some(&'\\') {
                    let mut j = i + 3;
                    while j < b.len() && j < i + 12 && b[j] != '\'' {
                        j += 1;
                    }
                    if j < b.len() && b[j] == '\'' {
                        i = j + 1;
                        out.push_str("''");
                        continue;
                    }
                } else if b.get(i + 2) == Some(&'\'') {
                    i += 3;
                    out.push_str("''");
                    continue;
                }
                out.push('\'');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().unwrap().to_string_lossy();
    name == "tests.rs" || name.ends_with("_tests.rs") || name == "testkit.rs"
}

fn declarative_production_files() -> Vec<PathBuf> {
    let mut all = Vec::new();
    rust_files(&src_dir().join("adapters").join("declarative"), &mut all);
    all.retain(|p| !is_test_file(p));
    assert!(all.len() >= 15, "found {} files", all.len());
    all
}

// ── rule: no shell, no exec, no program of any kind ──────────────────────────────────────────────

#[test]
fn rule_no_source_runs_a_program() {
    for path in declarative_production_files() {
        let code = code_of(&std::fs::read_to_string(&path).unwrap());
        for forbidden in [
            "std::process",
            "Command::new",
            "tokio::process",
            "libc::system",
            "libc::exec",
            "libc::fork",
            "posix_spawn",
            "portable_pty",
        ] {
            assert!(
                !code.contains(forbidden),
                "{} names {forbidden}",
                path.display()
            );
        }
    }
    // and the format has no kind that could: pinned end to end in definition_tests
    // (`there_is_no_exec_or_shell_source_kind`)
    let kinds = [
        "openmetrics",
        "http_json",
        "statsd",
        "log_parse",
        "file_parse",
        "probe",
    ];
    let def =
        std::fs::read_to_string(src_dir().join("adapters/declarative/definition.rs")).unwrap();
    for kind in kinds {
        assert!(def.contains(kind));
    }
}

// ── rule: targets come from the local configuration only ────────────────────────────────────────

#[test]
fn rule_only_the_composition_point_of_the_stream_names_the_engine() {
    let mut all = Vec::new();
    rust_files(&src_dir(), &mut all);
    let engine_dir = src_dir().join("adapters").join("declarative");
    let mut namers = Vec::new();
    for path in all {
        if path.starts_with(&engine_dir) || is_test_file(&path) {
            continue;
        }
        let code = code_of(&std::fs::read_to_string(&path).unwrap());
        if code.contains("declarative") {
            namers.push(
                path.strip_prefix(src_dir())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    namers.sort();
    assert_eq!(
        namers,
        vec!["adapters/mod.rs".to_string(), "grpc/stream.rs".to_string()],
        "nothing but the module list and the stream's one call may name the engine: no command handler, \
         no message of the backend, no other adapter can start a collector or give it a target"
    );
    let stream = std::fs::read_to_string(src_dir().join("grpc/stream.rs")).unwrap();
    assert_eq!(stream.matches("declarative::register(").count(), 1);
}

#[test]
fn rule_the_engine_imports_of_the_rest_of_the_agent_only_the_ports_and_the_contract() {
    for path in declarative_production_files() {
        let code = code_of(&std::fs::read_to_string(&path).unwrap());
        let mut rest = code.as_str();
        while let Some(at) = rest.find("crate::") {
            let tail = &rest[at + "crate::".len()..];
            let name: String = tail
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            // `thread_heap` (VEZHA-26 E-VIEW-6): the leaf that starts every thread and runtime of the
            // agent so that its allocator heap goes back when it ends (std and tokio, no subsystem)
            assert!(
                matches!(name.as_str(), "ports" | "wire" | "adapters" | "thread_heap"),
                "{} names crate::{name}",
                path.display()
            );
            if name == "adapters" {
                assert!(
                    tail.starts_with("adapters::declarative"),
                    "{} names an adapter other than itself",
                    path.display()
                );
            }
            rest = &tail[name.len()..];
        }
    }
}

#[test]
fn rule_a_definition_cannot_carry_a_target_or_a_secret_and_a_binding_carries_files_not_secrets() {
    // the definition: pinned in definition_tests (a list of 20 keys refused at three levels);
    // the binding: a secret is a file path, an inline secret is not a key
    for text in [
        "auth = { kind = \"bearer\", token = \"x\" }",
        "auth = { kind = \"basic\", username = \"u\", password = \"p\" }",
        "token = \"x\"",
        "password = \"x\"",
        "headers = { Authorization = \"x\" }",
    ] {
        assert!(
            toml::from_str::<super::binding::Binding>(text).is_err(),
            "{text}"
        );
    }
}

// ── rule: key and label caps, namespace ──────────────────────────────────────────────────────────

#[test]
fn rule_every_valid_id_and_metric_name_gives_a_key_inside_the_ingest_cap() {
    let longest = metric_key(&"i".repeat(MAX_ID_LEN), &"m".repeat(MAX_METRIC_NAME_LEN));
    assert!(longest.len() <= MAX_KEY_BYTES, "{}", longest.len());
    assert!(longest.starts_with("app."));
    // the caps are the backend's (telemetry_ingest.rs): a change on either side shows here
    assert_eq!(
        (MAX_KEY_BYTES, MAX_LABELS, MAX_LABEL_KEY_BYTES),
        (256, 32, 128)
    );
    const _: () = assert!(MAX_LABEL_VALUE_BYTES <= 4096);
}

#[test]
fn rule_whatever_a_target_sends_the_points_stay_inside_the_caps() {
    // a hostile exposition: huge names, many labels (but the allow-list keeps 2), control characters
    // and bidi marks in values, thousands of series
    let def = SCRAPE_DEF.replace("series_budget = 50", "series_budget = 100");
    let src =
        super::sources::scrape::ScrapeSource::new(&plan(&def, "target = \"http://127.0.0.1:1/m\""))
            .unwrap();
    let mut body = String::new();
    for i in 0..5000 {
        body.push_str(&format!(
            "room_temperature{{room=\"{}\\n\u{202E}{i}\",junk=\"{}\"}} {i}\n",
            "R".repeat(5000),
            "j".repeat(3000)
        ));
    }
    let mut em = Emitter::new("app1", "inst", 100);
    let _ = src.map(body.as_bytes(), &mut em, std::time::Instant::now());
    let points = em.into_points();
    assert!(points.len() <= 100);
    for p in &points {
        assert!(p.metric_key.len() <= MAX_KEY_BYTES);
        assert!(p.labels.len() <= MAX_LABELS);
        assert!(p.labels.iter().all(|(k, v)| k.len() <= MAX_LABEL_KEY_BYTES
            && v.len() <= MAX_LABEL_VALUE_BYTES
            && !v.chars().any(char::is_control)
            && !v.contains('\u{202E}')));
        assert!(p.value.is_finite());
        assert!(p.metric_key.starts_with("app.app1."));
        assert!(
            !p.labels.contains_key("junk"),
            "a label outside the allow-list does not come through"
        );
    }
}

#[test]
fn rule_a_budget_is_per_collector_and_bounded_by_the_ingest() {
    // one collector may not fill a sample; all of them together stay under the ingest's cap of a sample
    const _: () =
        assert!(super::definition::MAX_SERIES_BUDGET + super::collector::OWN_POINTS < 10_000);
    const _: () = assert!(super::loader::TOTAL_BUDGET_CAP < 10_000);
}

#[test]
fn rule_the_reserved_points_of_the_collector_cannot_be_forged_by_a_definition() {
    for name in super::definition::RESERVED_METRICS {
        let text = format!(
            "schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"openmetrics\"\n[metrics.{name}]\nexpr = \"a\"\n"
        );
        assert!(Definition::from_toml(&text).is_err(), "{name}");
    }
}

// ── rule: no credential in any message the engine builds ─────────────────────────────────────────

#[test]
fn rule_error_strings_of_the_engine_never_hold_what_they_were_given() {
    let secret = &["S3CR3T", "VALUE", "9f2c"].join("-");
    // every kind of bad input that carries the secret in a value position
    let mut messages: Vec<String> = Vec::new();
    for def in [
        format!("schema = 1\nid = \"{secret}\"\nname = \"X\"\n"),
        format!("schema = \"{secret}\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"{secret}\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\nplatforms = [\"{secret}\"]\n[source]\nkind = \"statsd\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"{secret}{{\"\nlabels = [\"{secret}\"]\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"log_parse\"\n[metrics.m]\nexpr = \"{secret}(\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"file_parse\"\npath = \"/etc/{secret}\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"http_json\"\n[metrics.m]\nexpr = \"$.{secret}[\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"probe\"\ncheck = \"{secret}\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\nbogus = \"{secret}\"\n"),
        format!("schema = 1\nid = \"x\"\nname = \"X\"\n[source]\nkind = \"statsd\"\n[metrics.m]\nexpr = \"{secret}:zz\"\n"),
    ] {
        match Definition::from_toml(&def) {
            Err(e) => messages.push(e.to_string()),
            Ok(_) => panic!("accepted: {def}"),
        }
    }
    for binding in [
        format!("target = \"http://user:{secret}@example.com/\""),
        format!("target = \"{secret}\""),
        format!("target = \"ftp://{secret}/\""),
        format!("target = \"http://127.0.0.1/\"\nauth = {{ kind = \"bearer\", token_file = \"{secret}\" }}"),
    ] {
        match try_plan("i", SCRAPE_DEF, &binding).and_then(|p| super::sources::build(&p).map(|_| ())) {
            Err(e) => messages.push(e),
            Ok(()) => panic!("accepted: {binding}"),
        }
    }
    for m in &messages {
        assert!(!m.contains(secret), "a message holds the secret: {m}");
    }
    assert!(messages.len() >= 15);
}
