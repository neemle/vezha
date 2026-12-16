//! arch-check: the architecture checker of the Vezha backend (VEZHA-39, slice A1).
//!
//!   arch-check --root <repo> --config <architecture.toml> [--baseline <file>] [--emit <file>]
//!              [--mode report|ratchet|strict] [--verbose]
//!
//! It reads the committed layer map (see ci/arch/architecture.toml), scans the Rust sources of the configured
//! crates with syn and reports per rule. `--emit` writes the counted findings as `<count> <rule> <file>` lines
//! (the grammar of ci/baselines/clippy-backend.txt, read by scripts/ci/baseline.py); `--baseline` is a file in
//! that grammar.
//!
//!   report   print everything, exit 0 (a config or I/O error still exits 2)
//!   ratchet  exit 1 when a (rule, file) group is new or has MORE findings than the baseline
//!   strict   exit 1 on any finding (the baseline is ignored)
//!
//! Exit codes: 0 ok, 1 findings fail the mode, 2 usage / configuration / I/O error.

mod alias;
mod cfgrange;
mod config;
mod dbdeps;
mod dbgraph;
mod files;
mod glob;
mod sqlfiles;
mod sqlshape;
mod tree;
mod visit;

use config::Config;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use visit::{CrateInfo, FileCtx, Visitor, World, norm};

pub mod rules {
    pub const CRATE_EDGE: &str = "crate-edge";
    pub const CRATE_CYCLE: &str = "crate-cycle";
    pub const FORBIDDEN_CRATE: &str = "forbidden-crate";
    pub const FORBIDDEN_USE: &str = "forbidden-crate-use";
    pub const BANNED_CRATE: &str = "banned-crate";
    pub const BANNED_USE: &str = "banned-crate-use";
    pub const LAYER_EDGE: &str = "layer-edge";
    pub const UNMAPPED: &str = "unmapped-file";
    pub const UNMAPPED_CRATE: &str = "unmapped-crate";
    pub const WAIVER_EXPIRED: &str = "waiver-expired";
    pub const AMBIGUOUS: &str = "ambiguous-layer";
    pub const RAW_SQL_LITERAL: &str = "raw-sql-literal";
    pub const RAW_SQL_CALL: &str = "raw-sql-call";
    pub const RAW_SQL_LITERAL_TEST: &str = "raw-sql-literal-test";
    pub const RAW_SQL_CALL_TEST: &str = "raw-sql-call-test";
    pub const RAW_SQL_IN_ADAPTER: &str = "raw-sql-in-adapter";
    pub const SQL_INTERPOLATED: &str = "sql-interpolated";
    pub const DB_HANDLE: &str = "db-handle-outside-adapter";
    pub const ORM_ESCAPE: &str = "orm-escape-hatch";
    /// S-RAW-0: a raw-string escape hatch of diesel / diesel-async in ANY crate, the Postgres adapter included.
    pub const DIESEL_RAW_ESCAPE: &str = "diesel-raw-escape";
    /// S-RAW-0: a SQL file outside the migrations directory (and the explicit operator-script list), or an
    /// `include_str!` of one in production code.
    pub const SQL_FILE_OUTSIDE_MIGRATIONS: &str = "sql-file-outside-migrations";
    /// S-RAW-0: `embed_migrations!` / `diesel_migrations` outside the Postgres adapter.
    pub const EMBED_MIGRATIONS: &str = "embed-migrations-outside-adapter";
    pub const INFRA_NATS: &str = "infra-literal-nats";
    pub const INFRA_REDIS: &str = "infra-literal-redis";
    pub const INFRA_URL: &str = "infra-literal-url";
    pub const FILE_SIZE: &str = "file-size";
    pub const PARSE_ERROR: &str = "parse-error";
    /// Test-code twins of the S-RAW-0 code rules: always informational (see `ALWAYS_INFORMATIONAL`).
    pub const DIESEL_RAW_ESCAPE_TEST: &str = "diesel-raw-escape-test";
    pub const EMBED_MIGRATIONS_TEST: &str = "embed-migrations-outside-adapter-test";
    /// S-RAW-0b: a database sink no other rule knows (a database client process, a foreign-function block, a client library).
    pub const UNKNOWN_DB_SINK: &str = "unknown-db-sink";
    pub const UNKNOWN_DB_SINK_TEST: &str = "unknown-db-sink-test";
    /// S-RAW-0b: a Rust file of the repository that no module tree reaches (dead, or hidden), or an `include!` whose file the
    /// checker cannot locate.
    pub const UNREACHABLE_RUST: &str = "unreachable-rust-file";
    /// S-RAW-0c: a macro that crosses a crate border (`#[macro_export]`, a proc-macro crate). S-RAW-12d measured that clippy DOES report a
    /// disallowed call that the expansion of a macro of ANOTHER crate makes (at the call site), so the compiler-resolved guard
    /// (scripts/ci/check-sql-lint.sh) is not blind to it; the rule stays as its twin (a call that a proc macro builds from text is no path
    /// the compiler can resolve), and no macro of the workspace may leave its crate.
    pub const EXPORTED_MACRO: &str = "exported-macro";
    /// S-RAW-0b: a dependency on a database driver / ORM crate that no `[[db_crate_allow]]` entry of the manifest allows.
    pub const DB_DEPENDENCY: &str = "db-dependency-not-allowed";
    /// S-RAW-0e: a raw-SQL finding of production code that sits under a `cfg(..)` predicate no configuration of the compiler guard
    /// satisfies (`windows`, a macOS target, a feature): clippy never compiled it, so the scan is its only reader.
    pub const CFG_UNCOMPILED: &str = "raw-sql-under-uncompiled-cfg";
    /// S-RAW-0e: a package of the resolved graph whose `Cargo.lock` source is not on `settings.cargo_allowed_sources` (a git repository,
    /// another registry), or a path package that is not a workspace member.
    pub const DEPENDENCY_SOURCE: &str = "dependency-source-not-allowed";
}

/// The test-code twins of the S-RAW-0 rules are informational BY CONSTRUCTION, not by `settings.informational_rules`:
/// an entry there is a loosening of the config that the PR guard (`baseline-guard`) refuses, and the twins are new rules
/// that never had a counted state. They are counted and printed like `raw-sql-literal-test`, never fail a mode and are not
/// part of the baseline.
pub const ALWAYS_INFORMATIONAL: &[&str] = &[
    rules::DIESEL_RAW_ESCAPE_TEST,
    rules::EMBED_MIGRATIONS_TEST,
    rules::UNKNOWN_DB_SINK_TEST,
];

/// The rules of the "no raw SQL" program: an `[[ignore]]` may not waive them (a waiver of one is a hole of the gate, not a
/// time-boxed exception; QA finding 10 of S-RAW-0). `[[allow_sql]]` may not cover the Postgres adapter either.
pub const NO_WAIVER_RULES: &[&str] = &[
    rules::RAW_SQL_IN_ADAPTER,
    rules::DIESEL_RAW_ESCAPE,
    rules::SQL_FILE_OUTSIDE_MIGRATIONS,
    rules::EMBED_MIGRATIONS,
    rules::UNKNOWN_DB_SINK,
    rules::UNREACHABLE_RUST,
    rules::DB_DEPENDENCY,
    rules::EXPORTED_MACRO,
    rules::CFG_UNCOMPILED,
    rules::DEPENDENCY_SOURCE,
];

/// Every rule id with its one-line meaning (the report prints this order).
pub const RULES: &[(&str, &str)] = &[
    (
        rules::CRATE_EDGE,
        "Cargo dependency between workspace crates that the edge list does not allow",
    ),
    (
        rules::CRATE_CYCLE,
        "workspace crates that depend on each other in a cycle",
    ),
    (
        rules::FORBIDDEN_CRATE,
        "Cargo dependency on a crate forbidden for the layer of the crate",
    ),
    (
        rules::BANNED_CRATE,
        "Cargo dependency on a crate of ci/baselines/banned-crates.txt",
    ),
    (
        rules::UNMAPPED,
        "production file with no layer in the map (fail closed)",
    ),
    (
        rules::UNMAPPED_CRATE,
        "workspace member crate that is not a [[crate]] of the map (its sources are not scanned; fail closed)",
    ),
    (
        rules::WAIVER_EXPIRED,
        "an [[ignore]] / [[allow_sql]] waiver past its `expires` date (it no longer applies)",
    ),
    (
        rules::AMBIGUOUS,
        "production file matched by more than one [[module]] entry",
    ),
    (
        rules::LAYER_EDGE,
        "use / path from a file to a module or crate of a layer the edge list does not allow",
    ),
    (
        rules::FORBIDDEN_USE,
        "source path into a crate forbidden for the layer of the file",
    ),
    (
        rules::BANNED_USE,
        "source path into a banned crate (production and test code)",
    ),
    (
        rules::RAW_SQL_LITERAL,
        "SQL-shaped string literal in production code outside the Postgres adapter",
    ),
    (
        rules::RAW_SQL_CALL,
        "database call site (query/execute/batch_execute/..) in production code outside the adapter",
    ),
    (
        rules::SQL_INTERPOLATED,
        "SQL literal that is built with format!/concat!/+ (subset of raw-sql-literal)",
    ),
    (
        rules::RAW_SQL_IN_ADAPTER,
        "raw SQL inside the Postgres adapter (the interim debt counter, rulebook 202.10)",
    ),
    (
        rules::DB_HANDLE,
        "PgPool / PgConn / tokio_postgres::Client / sqlx:: outside the adapter",
    ),
    (
        rules::ORM_ESCAPE,
        "ORM escape hatch: Statement::from_string, Expr::cust, sea_query:: outside the adapter",
    ),
    (
        rules::DIESEL_RAW_ESCAPE,
        "diesel / diesel-async raw-string escape hatch (sql_query, sql::<T>, .sql(), SqlLiteral, push_sql, ..) in production code of ANY crate, the adapter included",
    ),
    (
        rules::SQL_FILE_OUTSIDE_MIGRATIONS,
        "SQL file outside the migrations directory (operator scripts need an exact [[sql_file_allow]] entry), or include_str! of one in production code",
    ),
    (
        rules::EMBED_MIGRATIONS,
        "embed_migrations! / diesel_migrations outside the Postgres adapter",
    ),
    (
        rules::UNKNOWN_DB_SINK,
        "database sink no SQL rule reads: a database client process (psql, ..), any Command::new outside the allow list, a foreign-function extern block, a database client library",
    ),
    (
        rules::UNREACHABLE_RUST,
        "tracked Rust file that no module tree reaches (dead or hidden), or an include! whose file cannot be located",
    ),
    (
        rules::DB_DEPENDENCY,
        "dependency on a database driver / ORM crate that no [[db_crate_allow]] entry of the manifest allows",
    ),
    (
        rules::EXPORTED_MACRO,
        "a macro that leaves its crate (#[macro_export], a proc-macro crate or function): the compiler-resolved raw-SQL guard reports a banned call that its expansion makes (at the call site), but not one built from text inside it, so no macro of the workspace may leave its crate",
    ),
    (
        rules::DEPENDENCY_SOURCE,
        "a package of the resolved dependency graph that comes from a git repository or a registry other than crates.io, or a path package outside the workspace (Cargo.lock `source`)",
    ),
    (
        rules::CFG_UNCOMPILED,
        "a raw-SQL finding of production code under a cfg(..) that no configuration of the compiler guard compiles (windows, a macOS target, a feature): clippy never read it",
    ),
    (
        rules::INFRA_NATS,
        "NATS subject literal (\"vezha.\") outside an integration adapter",
    ),
    (
        rules::INFRA_REDIS,
        "Redis key literal (\"vezha:\") outside an integration adapter",
    ),
    (
        rules::INFRA_URL,
        "HTTP URL literal outside an integration adapter",
    ),
    (
        rules::FILE_SIZE,
        "production file over the size limit (count = its number of lines)",
    ),
    (
        rules::PARSE_ERROR,
        "a file syn cannot parse (nothing in it was checked)",
    ),
    (
        rules::RAW_SQL_LITERAL_TEST,
        "SQL-shaped literal in test code (informational)",
    ),
    (
        rules::RAW_SQL_CALL_TEST,
        "database call site in test code (informational)",
    ),
    (
        rules::DIESEL_RAW_ESCAPE_TEST,
        "diesel / diesel-async raw-string escape hatch in test code (always informational)",
    ),
    (
        rules::EMBED_MIGRATIONS_TEST,
        "embed_migrations! / diesel_migrations outside the adapter in test code (always informational)",
    ),
    (
        rules::UNKNOWN_DB_SINK_TEST,
        "database sink no SQL rule reads, in test code (always informational)",
    ),
];

pub struct Finding {
    pub rule: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Report,
    Ratchet,
    Strict,
}

struct Args {
    root: PathBuf,
    config: PathBuf,
    baseline: Option<PathBuf>,
    emit: Option<PathBuf>,
    /// S-RAW-0e: `--emit-text FILE`: one `<file><TAB><normalised literal>` line per counted SQL literal (hashed by scripts/ci/baseline.py).
    emit_text: Option<PathBuf>,
    mode: Mode,
    verbose: bool,
}

fn die(message: &str) -> ! {
    eprintln!("arch-check: {message}");
    std::process::exit(2);
}

fn parse_args() -> Args {
    let mut args = std::env::args().skip(1);
    let (mut root, mut config, mut baseline, mut emit) = (None, None, None, None);
    let mut mode = Mode::Report;
    let mut verbose = false;
    let mut emit_text = None;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .unwrap_or_else(|| die(&format!("{name} needs a value")))
        };
        match arg.as_str() {
            "--root" => root = Some(PathBuf::from(value("--root"))),
            "--config" => config = Some(PathBuf::from(value("--config"))),
            "--baseline" => baseline = Some(PathBuf::from(value("--baseline"))),
            "--emit" => emit = Some(PathBuf::from(value("--emit"))),
            "--emit-text" => emit_text = Some(PathBuf::from(value("--emit-text"))),
            "--mode" => {
                mode = match value("--mode").as_str() {
                    "report" => Mode::Report,
                    "ratchet" => Mode::Ratchet,
                    "strict" => Mode::Strict,
                    other => die(&format!("unknown mode '{other}' (report|ratchet|strict)")),
                }
            }
            "--verbose" => verbose = true,
            "--require-git" => {
                files::REQUIRE_GIT.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            other => die(&format!(
                "unknown argument '{other}'; see the header of tools/arch-check/src/main.rs"
            )),
        }
    }
    let root = root.unwrap_or_else(|| die("--root is required"));
    let config = config.unwrap_or_else(|| die("--config is required"));
    if mode == Mode::Ratchet && baseline.is_none() {
        die("--mode ratchet needs --baseline");
    }
    Args {
        root,
        config,
        baseline,
        emit,
        emit_text,
        mode,
        verbose,
    }
}

/// S-RAW-0e: the normalised text of every SQL literal that was counted as a finding (`raw-sql-literal`, `raw-sql-in-adapter`), with its file.
static SQL_TEXTS: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

pub fn record_sql_text(file: &str, text: String) {
    if let Ok(mut texts) = SQL_TEXTS.lock() {
        texts.push((file.to_string(), text));
    }
}

fn read_banned(root: &Path, file: &Option<String>) -> HashSet<String> {
    let Some(file) = file else {
        return HashSet::new();
    };
    let text = std::fs::read_to_string(root.join(file))
        .unwrap_or_else(|e| die(&format!("banned crates file {file}: {e}")));
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(norm)
        .collect()
}

fn rel_of(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// The Rust files below a crate directory. S-RAW-0b (QA finding 4c): a dot-directory is entered (`#[path = ".h/x.rs"] mod h;` is
/// a module like any other); `target` is skipped only where it is cargo's build directory (its parent holds a `Cargo.toml`),
/// so `src/target/mod.rs` is read; `.git`, a `node_modules` next to a `package.json` and a nested git checkout are not entered.
fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let has_cargo = dir.join("Cargo.toml").is_file();
    let has_package_json = dir.join("package.json").is_file();
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if name != ".git"
                && !(name == "target" && has_cargo)
                && !(name == "node_modules" && has_package_json)
                && !files::is_cargo_target_dir(&path)
                && !path.join(".git").exists()
            {
                collect_rs(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// One dependency of a Cargo.toml: its (renamed-resolved, normalised) name, the table it sits in and whether
/// that is a dev table.
struct ManifestDep {
    name: String,
    section: String,
    dev: bool,
}

/// Dependencies of one Cargo.toml, `package = ".."` renames resolved, `[target.'cfg(..)'.dependencies]` included.
fn manifest_deps(path: &Path) -> Vec<ManifestDep> {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    let value: toml::Value = text
        .parse()
        .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    const KINDS: [&str; 5] = [
        "dependencies",
        "build-dependencies",
        "dev-dependencies",
        "build_dependencies",
        "dev_dependencies",
    ];
    let mut tables: Vec<(String, &toml::value::Table)> = Vec::new();
    for kind in KINDS {
        if let Some(table) = value.get(kind).and_then(|v| v.as_table()) {
            tables.push((kind.to_string(), table));
        }
        if let Some(targets) = value.get("target").and_then(|v| v.as_table()) {
            for (cfg, target) in targets {
                if let Some(table) = target.get(kind).and_then(|v| v.as_table()) {
                    tables.push((format!("target.{cfg}.{kind}"), table));
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (section, table) in tables {
        for (key, dep) in table {
            if !seen.insert((section.clone(), key.clone())) {
                continue;
            }
            let name = dep.get("package").and_then(|p| p.as_str()).unwrap_or(key);
            out.push(ManifestDep {
                name: norm(name),
                dev: section.contains("dev"),
                section: section.clone(),
            });
        }
    }
    out
}

/// One dependency as the manifest spells it (`package = ".."` resolved, not normalised): for the database-crate rule.
pub struct RawDep {
    pub name: String,
    pub section: String,
}

/// Every dependency of a manifest, any table: `[dependencies]`, `[build-dependencies]`, `[dev-dependencies]` (also under
/// `[target.*]`) and `[workspace.dependencies]`. A manifest that cannot be read or parsed stops the run (exit 2).
pub fn manifest_deps_all(path: &Path) -> Vec<RawDep> {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    let value: toml::Value = text
        .parse()
        .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    const KINDS: [&str; 5] = [
        "dependencies",
        "build-dependencies",
        "dev-dependencies",
        "build_dependencies",
        "dev_dependencies",
    ];
    let mut tables: Vec<(String, &toml::value::Table)> = Vec::new();
    for kind in KINDS {
        if let Some(table) = value.get(kind).and_then(|v| v.as_table()) {
            tables.push((kind.to_string(), table));
        }
        if let Some(targets) = value.get("target").and_then(|v| v.as_table()) {
            for (cfg, target) in targets {
                if let Some(table) = target.get(kind).and_then(|v| v.as_table()) {
                    tables.push((format!("target.{cfg}.{kind}"), table));
                }
            }
        }
    }
    if let Some(table) = value
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        tables.push(("workspace.dependencies".to_string(), table));
    }
    let mut out = Vec::new();
    for (section, table) in tables {
        for (key, dep) in table {
            let mut name = dep
                .get("package")
                .and_then(|p| p.as_str())
                .unwrap_or(key)
                .to_string();
            // S-RAW-0c (QA finding 7a of S-RAW-0b): `neutral = { workspace = true }` INHERITS the entry of the workspace table, whose
            // `package = ".."` may rename a database crate; the key says nothing
            if dep.get("package").is_none()
                && dep.get("workspace").and_then(|w| w.as_bool()) == Some(true)
                && let Some(real) = workspace_package_of(path, key)
            {
                name = real;
            }
            out.push(RawDep {
                name,
                section: section.clone(),
            });
        }
    }
    out
}

/// The package a `workspace = true` dependency `key` of the manifest at `path` resolves to: the `package` of the entry of the nearest
/// enclosing `[workspace.dependencies]` table (the manifest itself excluded), or `key` when the entry names none.
fn workspace_package_of(path: &Path, key: &str) -> Option<String> {
    let mut dir = path.parent()?.parent();
    while let Some(d) = dir {
        let manifest = d.join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&manifest)
            && let Ok(value) = text.parse::<toml::Value>()
            && let Some(table) = value
                .get("workspace")
                .and_then(|w| w.get("dependencies"))
                .and_then(|t| t.as_table())
        {
            let entry = table.get(key)?;
            return Some(
                entry
                    .get("package")
                    .and_then(|p| p.as_str())
                    .unwrap_or(key)
                    .to_string(),
            );
        }
        dir = d.parent();
    }
    None
}

/// Directories below `dir` that hold a Cargo.toml (relative to `root`, `/` separated).
fn manifest_dirs(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    if dir.join("Cargo.toml").is_file() {
        out.push(rel_of(root, dir));
    }
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir()
            && name != "target"
            && name != "node_modules"
            && !name.starts_with('.')
        {
            manifest_dirs(root, &entry.path(), out);
        }
    }
}

fn join_rel(dir: &str, part: &str) -> String {
    let part = part.trim_start_matches("./").trim_end_matches('/');
    let joined = if dir.is_empty() || dir == "." {
        part.to_string()
    } else {
        format!("{dir}/{part}")
    };
    joined.trim_start_matches("./").to_string()
}

/// Lexical normalisation of a `/` path (`a/b/../c` -> `a/c`); leading `..` segments are kept.
fn normalize_rel(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// The `path = ".."` dependencies of one manifest, as directories relative to `root` (`dir` is the manifest's own
/// directory, relative to `root`): `[dependencies]` / `[build-dependencies]` / `[dev-dependencies]` (also under
/// `[target.*]`), `[workspace.dependencies]`, `[patch.*]` and `[replace]`.
fn manifest_path_deps(root: &Path, dir: &str) -> Vec<String> {
    let path = if dir.is_empty() {
        root.join("Cargo.toml")
    } else {
        root.join(dir).join("Cargo.toml")
    };
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    let value: toml::Value = text
        .parse()
        .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    let mut tables: Vec<&toml::value::Table> = Vec::new();
    const KINDS: [&str; 5] = [
        "dependencies",
        "build-dependencies",
        "dev-dependencies",
        "build_dependencies",
        "dev_dependencies",
    ];
    for kind in KINDS {
        if let Some(t) = value.get(kind).and_then(|v| v.as_table()) {
            tables.push(t);
        }
        if let Some(targets) = value.get("target").and_then(|v| v.as_table()) {
            for target in targets.values() {
                if let Some(t) = target.get(kind).and_then(|v| v.as_table()) {
                    tables.push(t);
                }
            }
        }
    }
    if let Some(t) = value
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        tables.push(t);
    }
    if let Some(patch) = value.get("patch").and_then(|v| v.as_table()) {
        for registry in patch.values() {
            if let Some(t) = registry.as_table() {
                tables.push(t);
            }
        }
    }
    if let Some(t) = value.get("replace").and_then(|v| v.as_table()) {
        tables.push(t);
    }
    let mut out = Vec::new();
    for table in tables {
        for dep in table.values() {
            if let Some(p) = dep.get("path").and_then(|p| p.as_str()) {
                out.push(normalize_rel(&join_rel(dir, p)));
            }
        }
    }
    out
}

/// `unmapped-crate`: every member of each configured Cargo workspace must be a `[[crate]]` of the map. The
/// members come from the `[workspace] members` / `exclude` lists of the manifest itself (a glob member such as
/// `crates/*` is expanded against the directories that hold a Cargo.toml); a manifest that cannot be read or
/// has no `[workspace]` table stops the run (exit 2): an unreadable member list must not read as "all mapped".
fn workspace_check(root: &Path, config: &Config, findings: &mut Vec<Finding>) {
    let mapped: HashSet<String> = config.krate.iter().map(|c| join_rel("", &c.path)).collect();
    for manifest in &config.settings.workspace_manifests {
        let path = root.join(manifest);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| die(&format!("workspace manifest {manifest}: {e}")));
        let value: toml::Value = text
            .parse()
            .unwrap_or_else(|e| die(&format!("workspace manifest {manifest}: {e}")));
        let Some(workspace) = value.get("workspace").and_then(|w| w.as_table()) else {
            die(&format!(
                "workspace manifest {manifest} has no [workspace] table (settings.workspace_manifests)"
            ));
        };
        let strings = |key: &str| -> Vec<String> {
            workspace
                .get(key)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let base = manifest
            .rsplit_once('/')
            .map_or(String::new(), |(dir, _)| dir.to_string());
        let mut all_dirs = Vec::new();
        manifest_dirs(root, path.parent().unwrap_or(root), &mut all_dirs);
        let expand = |pattern: &str| -> Vec<String> {
            let full = join_rel(&base, pattern);
            all_dirs
                .iter()
                .filter(|d| glob::matches(&full, d))
                .cloned()
                .collect()
        };
        let mut members: BTreeSet<String> = BTreeSet::new();
        if value.get("package").is_some() {
            members.insert(if base.is_empty() {
                ".".into()
            } else {
                base.clone()
            });
        }
        for pattern in strings("members") {
            let found = expand(&pattern);
            if found.is_empty() {
                die(&format!(
                    "workspace manifest {manifest}: member '{pattern}' matches no directory with a Cargo.toml"
                ));
            }
            members.extend(found);
        }
        for pattern in strings("exclude") {
            for dir in expand(&pattern) {
                members.remove(&dir);
            }
        }
        // A crate that is only a `path` dependency (of a member or of the workspace manifest, `[patch]` and
        // `[workspace.dependencies]` included) is built into the product, and cargo makes one below the workspace
        // directory a workspace member by itself: it is not in `members`, yet its sources must be scanned. Follow the
        // path dependencies transitively; every crate reached must be a `[[crate]]` too.
        let member_keys: BTreeSet<String> = members
            .iter()
            .map(|m| if m == "." { String::new() } else { m.clone() })
            .collect();
        let mut via: BTreeMap<String, String> = BTreeMap::new();
        let mut visited: BTreeSet<String> = member_keys.clone();
        visited.insert(base.clone());
        let mut queue: Vec<String> = visited.iter().cloned().collect();
        while let Some(dir) = queue.pop() {
            for target in manifest_path_deps(root, &dir) {
                if !visited.insert(target.clone()) {
                    continue;
                }
                if !root.join(&target).join("Cargo.toml").is_file() {
                    continue; // cargo itself fails on a path that holds no package
                }
                via.insert(target.clone(), dir.clone());
                queue.push(target);
            }
        }
        let mut reached: Vec<(String, Option<String>)> =
            member_keys.iter().map(|m| (m.clone(), None)).collect();
        reached.extend(
            via.into_iter()
                .filter(|(t, _)| !member_keys.contains(t))
                .map(|(t, d)| (t, Some(d))),
        );
        for (key, from) in reached {
            if !mapped.contains(&key) {
                let dir = if key.is_empty() {
                    String::new()
                } else {
                    format!("{key}/")
                };
                let shown = if key.is_empty() { "." } else { key.as_str() };
                let message = match from {
                    None => format!(
                        "workspace member {shown} of {manifest} has no [[crate]] entry in the map"
                    ),
                    Some(d) => format!(
                        "crate {shown} is a path dependency of {} (cargo builds it into the workspace of {manifest}) and has no [[crate]] entry in the map",
                        if d.is_empty() { "." } else { d.as_str() }
                    ),
                };
                findings.push(Finding {
                    rule: rules::UNMAPPED_CRATE,
                    file: format!("{dir}Cargo.toml"),
                    line: 0,
                    message,
                });
            }
        }
    }
}

struct Scan {
    findings: Vec<Finding>,
    files_total: usize,
    files_test: usize,
    ignored: usize,
}

fn scan(root: &Path, config: &Config, config_rel: &str, today: i64) -> Scan {
    let banned = read_banned(root, &config.settings.banned_crates_file);
    let edges = config.edges();
    let deny_same = config.deny_same_layer();
    let crate_layers: BTreeMap<String, String> = config
        .krate
        .iter()
        .map(|c| (norm(&c.name), c.layer.clone()))
        .collect();
    let world = World {
        edges: edges.clone(),
        deny_same: deny_same.clone(),
        crate_layers: crate_layers.clone(),
    };
    let mut findings: Vec<Finding> = Vec::new();
    let mut files_total = 0;
    let mut files_test = 0;

    // ---- waivers: one past its `expires` date stops applying and is itself a finding (config validation
    // already guaranteed the dates parse and lie at most 180 days ahead)
    let live = |expires: &str| config::parse_date(expires).is_some_and(|d| d >= today);
    let allow_sql: Vec<&config::AllowSql> = config
        .allow_sql
        .iter()
        .filter(|a| live(&a.expires))
        .collect();
    let ignores: Vec<&config::Ignore> = config.ignore.iter().filter(|i| live(&i.expires)).collect();
    for a in config.allow_sql.iter().filter(|a| !live(&a.expires)) {
        findings.push(Finding {
            rule: rules::WAIVER_EXPIRED,
            file: config_rel.to_string(),
            line: 0,
            message: format!(
                "[[allow_sql]] {} (owner {}) expired {}",
                a.file, a.owner, a.expires
            ),
        });
    }
    for i in config.ignore.iter().filter(|i| !live(&i.expires)) {
        findings.push(Finding {
            rule: rules::WAIVER_EXPIRED,
            file: config_rel.to_string(),
            line: 0,
            message: format!(
                "[[ignore]] {} {} (owner {}) expired {}",
                i.rule, i.file, i.owner, i.expires
            ),
        });
    }

    workspace_check(root, config, &mut findings);
    // S-RAW-0 / S-RAW-0b: the file universe of the repository (the walk of the tree united with `git ls-files`)
    let skip_dirs: BTreeSet<&str> = config
        .settings
        .sql_file_skip_dirs
        .iter()
        .map(String::as_str)
        .collect();
    let universe = files::list(root, &skip_dirs);
    // S-RAW-0: SQL files outside the migrations directory (a walk of the tree, not of the Rust sources)
    findings.extend(sqlfiles::scan(config, &universe));
    // S-RAW-0d: a library file the tree does not hold is not a library (the compiler guard subtracts the typed bindings of these files
    // from its pin, so a name that exists nowhere would pre-authorise whoever creates the file): the run stops
    for f in &config.settings.sql_library_files {
        if !universe.iter().any(|u| u == f) {
            die(&format!(
                "settings.sql_library_files '{f}' is not a file of the tree: a library file that does not exist yet is not authorised in advance; add it in the change that creates the file"
            ));
        }
    }
    // S-RAW-0c (QA finding 5 of S-RAW-0b): a place list that names a file the tree does not hold pre-authorises that file for whoever
    // creates it later (`functions.rs`, `catalog.rs`, `channels.rs` of the plan were listed before they existed). The run stops.
    for (what, globs) in [
        ("sql_binding_globs", &config.settings.sql_binding_globs),
        ("process_spawn_globs", &config.settings.process_spawn_globs),
        ("ffi_extern_globs", &config.settings.ffi_extern_globs),
    ] {
        for g in globs {
            if !universe.iter().any(|f| glob::matches(g, f)) {
                die(&format!(
                    "settings.{what} '{g}' matches no file of the tree: a place that does not exist yet is not authorised in advance; add it in the change that creates the file"
                ));
            }
        }
    }
    // S-RAW-0b: database-capable dependencies of every manifest
    dbdeps::check(root, config, &universe, &mut findings);
    // S-RAW-0c: the same rule over the RESOLVED dependency graph (renames, `workspace = true`, transitive drivers)
    dbgraph::check(root, config, &mut findings);

    let forbidden_for = |layer: &str| -> HashSet<String> {
        config
            .forbid
            .iter()
            .filter(|f| f.layers.iter().any(|l| l == layer))
            .flat_map(|f| f.crates.iter().map(|c| norm(c)))
            .collect()
    };

    // ---- Cargo.toml level: crate edges, cycles, forbidden and banned crates
    let mut crate_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for def in &config.krate {
        let manifest = root.join(&def.path).join("Cargo.toml");
        let rel = rel_of(root, &manifest);
        let forbidden = forbidden_for(&def.layer);
        for ManifestDep {
            name: dep,
            section,
            dev,
        } in manifest_deps(&manifest)
        {
            if banned.contains(&dep) {
                findings.push(Finding {
                    rule: rules::BANNED_CRATE,
                    file: rel.clone(),
                    line: 0,
                    message: format!("{dep} in [{section}]"),
                });
            }
            if dev {
                continue;
            }
            // S-RAW-0: the migration facility belongs to the Postgres adapter and to no other crate (a dev-dependency
            // is test code and is not counted)
            if dep == "diesel_migrations"
                && !config
                    .settings
                    .sql_adapter_globs
                    .iter()
                    .any(|g| glob::matches(g, &rel))
            {
                findings.push(Finding {
                    rule: rules::EMBED_MIGRATIONS,
                    file: rel.clone(),
                    line: 0,
                    message: format!(
                        "diesel_migrations in [{section}] of {}, outside the Postgres adapter",
                        def.name
                    ),
                });
            }
            if forbidden.contains(&dep) {
                findings.push(Finding {
                    rule: rules::FORBIDDEN_CRATE,
                    file: rel.clone(),
                    line: 0,
                    message: format!("{dep} in [{section}] of a {} crate", def.layer),
                });
            }
            if let Some(to) = crate_layers.get(&dep) {
                crate_edges
                    .entry(norm(&def.name))
                    .or_default()
                    .insert(dep.clone());
                if *to != def.layer && !edges.contains(&(def.layer.clone(), to.clone())) {
                    findings.push(Finding {
                        rule: rules::CRATE_EDGE,
                        file: rel.clone(),
                        line: 0,
                        message: format!(
                            "{} ({}) -> {dep} ({to}) is not an allowed edge",
                            def.name, def.layer
                        ),
                    });
                } else if *to == def.layer
                    && deny_same.contains(&def.layer)
                    && dep != norm(&def.name)
                {
                    findings.push(Finding {
                        rule: rules::CRATE_EDGE,
                        file: rel.clone(),
                        line: 0,
                        message: format!(
                            "{} -> {dep}: two {} crates may not depend on each other (same_layer = \"deny\")",
                            def.name, def.layer
                        ),
                    });
                }
            }
        }
    }
    // a cycle = a group of crates that reach each other; one finding per group, at its smallest name
    let reach = |from: &str| -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from.to_string()];
        while let Some(n) = stack.pop() {
            for next in crate_edges.get(&n).into_iter().flatten() {
                if seen.insert(next.clone()) {
                    stack.push(next.clone());
                }
            }
        }
        seen
    };
    let mut in_group: BTreeSet<String> = BTreeSet::new();
    for def in &config.krate {
        let name = norm(&def.name);
        if in_group.contains(&name) || !reach(&name).contains(&name) {
            continue;
        }
        let group: BTreeSet<String> = reach(&name)
            .into_iter()
            .filter(|other| reach(other).contains(&name))
            .collect();
        in_group.extend(group.iter().cloned());
        let first = group.iter().next().cloned().unwrap_or(name);
        if let Some(def) = config.krate.iter().find(|c| norm(&c.name) == first) {
            let rel = rel_of(root, &root.join(&def.path).join("Cargo.toml"));
            findings.push(Finding {
                rule: rules::CRATE_CYCLE,
                file: rel,
                line: 0,
                message: format!(
                    "cycle through {}",
                    group.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }

    // ---- source level
    // Phase 1: every crate directory's Rust files (every dot-directory entered, `target` skipped only where cargo builds it),
    // parsed once into a skeleton. The skeletons are shared by every crate: a `#[path]` or an `include!` may reach a file of
    // another crate or outside the crates (S-RAW-0b, QA finding 4).
    let exempt = |rel: &str| {
        config.rust_out_of_scope.iter().any(|e| {
            rel == e.dir
                || rel
                    .strip_prefix(e.dir.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        })
    };
    let mut sk = tree::Skeletons::new(root);
    let mut run_files: Vec<Vec<PathBuf>> = Vec::new();
    let mut owner: HashMap<PathBuf, usize> = HashMap::new();
    for (idx, def) in config.krate.iter().enumerate() {
        let crate_dir = tree::clean(&root.join(&def.path));
        let mut files = Vec::new();
        collect_rs(&crate_dir, &mut files);
        for path in &files {
            let rel = rel_of(root, path);
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t.replace("\r\n", "\n"),
                Err(e) => {
                    // S-RAW-0c: a Rust file the checker cannot read (invalid UTF-8, no permission) is a FINDING, never a skip and
                    // never a quiet pass: nothing in it was checked, and rustc refuses such a file too
                    findings.push(Finding {
                        rule: rules::PARSE_ERROR,
                        file: rel,
                        line: 0,
                        message: format!("the file cannot be read as UTF-8 Rust source ({e}): nothing in it was checked"),
                    });
                    owner.entry(path.clone()).or_insert(idx);
                    continue;
                }
            };
            if let Err((line, message)) = sk.add(path.clone(), text) {
                findings.push(Finding {
                    rule: rules::PARSE_ERROR,
                    file: rel,
                    line,
                    message,
                });
            }
            owner.entry(path.clone()).or_insert(idx);
        }
        run_files.push(files);
    }
    // Phase 2: the module tree of each crate (the roots: the primary one, a second main/lib, binaries, the build script,
    // examples, benches and the integration-test targets, test code all the way down).
    struct Run {
        crate_dir: PathBuf,
        root_file: Option<PathBuf>,
        tree: tree::Tree,
    }
    let mut runs: Vec<Run> = Vec::new();
    for (idx, def) in config.krate.iter().enumerate() {
        let crate_dir = tree::clean(&root.join(&def.path));
        let files = &run_files[idx];
        let root_file = ["src/main.rs", "src/lib.rs"]
            .iter()
            .map(|f| crate_dir.join(f))
            .find(|p| sk.map.contains_key(p));
        let mut roots: Vec<tree::Root> = Vec::new();
        if let Some(file) = &root_file {
            roots.push(tree::Root {
                file: file.clone(),
                test: false,
                primary: true,
            });
        }
        for path in files {
            let in_crate = rel_of(&crate_dir, path);
            let other_main = matches!(in_crate.as_str(), "src/main.rs" | "src/lib.rs")
                && root_file.as_ref() != Some(path);
            if other_main {
                roots.push(tree::Root {
                    file: path.clone(),
                    test: false,
                    primary: false,
                });
            } else if let Some(test) = tree::aux_root(&in_crate) {
                roots.push(tree::Root {
                    file: path.clone(),
                    test,
                    primary: false,
                });
            }
        }
        let tree = tree::build(&roots, &crate_dir, &mut sk);
        runs.push(Run {
            crate_dir,
            root_file,
            tree,
        });
    }
    // files that a `#[path]` / `include!` loaded from outside the crate directories belong to the first crate whose tree reaches them
    for path in sk.loaded.clone() {
        if owner.contains_key(&path) {
            continue;
        }
        if let Some(idx) = runs.iter().position(|r| r.tree.files.contains_key(&path)) {
            owner.insert(path.clone(), idx);
            run_files[idx].push(path);
        }
    }
    for (path, line, message) in sk.parse_errors.clone() {
        findings.push(Finding {
            rule: rules::PARSE_ERROR,
            file: rel_of(root, &path),
            line,
            message,
        });
    }
    // Test code is what NO production path of ANY crate reaches: a file that one crate's tree reaches through a production
    // declaration or `include!` is production, whatever else names it (S-RAW-0b, QA finding 4a).
    let mut reached: HashSet<PathBuf> = HashSet::new();
    let mut production: HashSet<PathBuf> = HashSet::new();
    for run in &runs {
        for (path, info) in &run.tree.files {
            reached.insert(path.clone());
            if !info.test {
                production.insert(path.clone());
            }
        }
        for (path, line) in &run.tree.unresolved {
            findings.push(Finding {
                rule: rules::UNREACHABLE_RUST,
                file: rel_of(root, path),
                line: *line,
                message: "include! of a file the checker cannot locate (not a literal path): the Rust it pulls in is not read".into(),
            });
        }
    }

    // The names the `use` items of the whole workspace give to watched paths (`use diesel::dsl as d;`), in a fixed order
    let aliases = {
        let mut keys: Vec<&PathBuf> = sk.map.keys().collect();
        keys.sort();
        let mut raw = Vec::new();
        for key in keys {
            raw.extend(sk.map[key].aliases.iter().cloned());
        }
        alias::Aliases::build(raw)
    };

    // Phase 3: the scan of every file of every crate
    let mut allow_hits = vec![0usize; allow_sql.len()];
    let mut inert_hits = vec![0usize; config.inert_connection_impl.len()];
    let mut inert_seen: Vec<String> = Vec::new();
    for (idx, def) in config.krate.iter().enumerate() {
        let run = &runs[idx];
        let crate_dir = run.crate_dir.clone();
        let root_file = run.root_file.clone();
        let tree = &run.tree;
        let files = &run_files[idx];

        let layer_of = |rel: &str| -> Result<Option<String>, usize> {
            let hits: Vec<&config::Module> = config
                .module
                .iter()
                .filter(|m| glob::matches(&m.glob, rel))
                .collect();
            match hits.len() {
                0 => Ok(None),
                1 => Ok(Some(hits[0].layer.clone())),
                n => Err(n),
            }
        };
        let rel_root = root_file.as_ref().map(|p| rel_of(root, p));
        let top_layer: BTreeMap<String, Option<String>> = tree
            .top_files
            .iter()
            .map(|(name, path)| (name.clone(), layer_of(&rel_of(root, path)).ok().flatten()))
            .collect();
        let root_layer = rel_root.as_deref().and_then(|r| layer_of(r).ok().flatten());
        // VEZHA-35 PG0b: a crate whose every mapped file is in the layer of the crate itself (the Postgres adapter) is ONE
        // module for `same_layer = "deny"`: the rule keeps two adapter CRATES (Cargo.toml, `use other_crate`) and two
        // adapter MODULES of a mixed crate (the backend: `integration/`, `nats_auth.rs`, ...) apart; it does not
        // forbid the files of a single-layer adapter crate from using each other.
        let uniform = root_layer.as_deref().is_none_or(|l| l == def.layer)
            && top_layer
                .values()
                .all(|l| l.as_deref().is_none_or(|l| l == def.layer));
        let ci = CrateInfo {
            name_norm: norm(&def.name),
            root_layer,
            top_names: tree.top_names.clone(),
            top_layer,
            uniform,
        };
        let forbidden_cache: HashMap<String, HashSet<String>> = config
            .layer
            .iter()
            .map(|l| (l.name.clone(), forbidden_for(&l.name)))
            .collect();
        let none: HashSet<String> = HashSet::new();

        let mut sorted: Vec<&PathBuf> = files.iter().collect();
        sorted.sort();
        sorted.dedup();
        for path in sorted {
            // S-RAW-0c: a file that could not be read was reported as a `parse-error` finding above; there is no text to judge
            if !sk.texts.contains_key(path) {
                continue;
            }
            let rel = rel_of(root, path);
            for (hits, a) in allow_hits.iter_mut().zip(&allow_sql) {
                if glob::matches(&a.file, &rel) {
                    *hits += 1;
                }
            }
            let in_crate = rel_of(&crate_dir, path);
            let info = tree
                .files
                .get(path)
                .or_else(|| runs.iter().find_map(|r| r.tree.files.get(path)));
            // Test code is what only `#[cfg(test)]` declarations reach, the crate-level `tests/` directory, or a
            // `[[test_glob]]` file that holds nothing but test items. A file NAME proves nothing.
            let file_is_test = if reached.contains(path) {
                !production.contains(path)
            } else {
                tree::in_crate_tests_dir(&in_crate)
                    || (config
                        .test_glob
                        .iter()
                        .any(|t| glob::matches(&t.glob, &rel))
                        && sk.map.get(path).is_some_and(|s| s.test_only))
            };
            files_total += 1;
            if file_is_test {
                files_test += 1;
            }
            let text = &sk.texts[path];
            let layer = if file_is_test {
                None
            } else {
                match layer_of(&rel) {
                    Ok(Some(l)) => Some(l),
                    Ok(None) => {
                        findings.push(Finding {
                            rule: rules::UNMAPPED,
                            file: rel.clone(),
                            line: 0,
                            message: "no [[module]] glob matches this file".into(),
                        });
                        None
                    }
                    Err(n) => {
                        findings.push(Finding {
                            rule: rules::AMBIGUOUS,
                            file: rel.clone(),
                            line: 0,
                            message: format!("{n} [[module]] globs match this file"),
                        });
                        None
                    }
                }
            };
            if !file_is_test {
                let lines = text.lines().count();
                if lines > config.settings.size_limit_lines {
                    findings.push(Finding {
                        rule: rules::FILE_SIZE,
                        file: rel.clone(),
                        line: lines,
                        message: format!(
                            "{lines} lines, limit {}",
                            config.settings.size_limit_lines
                        ),
                    });
                }
            }
            if !sk.map.contains_key(path) {
                continue; // parse error, already reported
            }
            // Phase 2: parse again and visit; the syntax tree lives for this file only.
            let Ok(ast) = syn::parse_file(text) else {
                continue;
            };
            let modpath = match info {
                Some(i) => i.modpath.clone(),
                None => derive_modpath(&in_crate),
            };
            let in_adapter_sql = config
                .settings
                .sql_adapter_globs
                .iter()
                .any(|g| glob::matches(g, &rel));
            let any_glob = |globs: &[String]| globs.iter().any(|g| glob::matches(g, &rel));
            let cx = FileCtx {
                rel: &rel,
                layer: layer.as_deref(),
                file_is_test,
                in_adapter_sql,
                sql_allowed: allow_sql.iter().any(|a| glob::matches(&a.file, &rel)),
                infra_ok: layer
                    .as_deref()
                    .is_some_and(|l| config.settings.infra_allowed_layers.iter().any(|x| x == l)),
                forbidden: layer
                    .as_deref()
                    .and_then(|l| forbidden_cache.get(l))
                    .unwrap_or(&none),
                banned: &banned,
                modpath,
                is_root: root_file.as_ref() == Some(path),
                crate_dir: &def.path,
                migration_globs: &config.settings.sql_migration_globs,
                aliases: &aliases,
                diesel_file: text.contains("diesel"),
                source: text,
                binding_ok: any_glob(&config.settings.sql_binding_globs),
                library: config
                    .settings
                    .sql_library_files
                    .iter()
                    .any(|f| f.as_str() == rel.as_str()),
                operator_tokens: &config.settings.sql_operator_tokens,
                process_ok: any_glob(&config.settings.process_spawn_globs),
                ffi_ok: any_glob(&config.settings.ffi_extern_globs),
                dangerous: &config.settings.sql_dangerous_functions,
                inert: &config.inert_connection_impl,
            };
            let mut visitor = Visitor::new(&cx, &ci, &world);
            syn::visit::Visit::visit_file(&mut visitor, &ast);
            for entry in visitor.inert_used {
                inert_hits[entry] += 1;
            }
            inert_seen.extend(visitor.inert_seen);
            findings.extend(visitor.out);
            drop(ast);
        }
    }

    // S-RAW-0b (QA finding 4): every Rust file of the repository that no module tree reaches is dead or hidden
    for rel in universe.iter().filter(|r| files::is_rust(r)) {
        let abs = tree::clean(&root.join(rel));
        if reached.contains(&abs) || exempt(rel) {
            continue;
        }
        // a file a `[[test_glob]]` declares test-only is the one orphan the map allows
        let declared_test = config.test_glob.iter().any(|t| glob::matches(&t.glob, rel))
            && sk.map.get(&abs).is_some_and(|s| s.test_only);
        if declared_test {
            continue;
        }
        findings.push(Finding {
            rule: rules::UNREACHABLE_RUST,
            file: rel.clone(),
            line: 0,
            message: "Rust file that no module tree reaches (no `mod`, `#[path]` or `include!` of a crate names it): dead, or hidden from the scan".into(),
        });
    }

    // S-RAW-0f: every [[inert_connection_impl]] entry pins exactly one impl that exists in the scanned tree. A stale entry (the file is gone, the
    // type was renamed, the body changed: the impl is a finding again) stops the run, so the pin never outlives what it was written for.
    for (entry, hits) in config.inert_connection_impl.iter().zip(&inert_hits) {
        if *hits != 1 {
            die(&format!(
                "config {config_rel}: [[inert_connection_impl]] {} {} matches {hits} impl(s) of SimpleConnection (exactly one: the file, the type and the tokens of the whole impl must equal the entry's; the entry is stale when the impl changed or went){}",
                entry.file,
                entry.type_name,
                if inert_seen.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; the impl(s) found where the entry points: {}",
                        inert_seen.join(" ||| ")
                    )
                }
            ));
        }
    }

    // an [[allow_sql]] glob is a waiver of a handful of files, never of a tree: it may match at most
    // MAX_ALLOW_SQL_FILES of the scanned files (QA finding 6 of VEZHA-39 A2)
    for (a, hits) in allow_sql.iter().zip(&allow_hits) {
        if *hits > config::MAX_ALLOW_SQL_FILES {
            die(&format!(
                "config {config_rel}: [[allow_sql]] glob '{}' matches {hits} files (at most {} may be waived by one entry; list the files one by one)",
                a.file,
                config::MAX_ALLOW_SQL_FILES
            ));
        }
    }

    let before = findings.len();
    findings.retain(|f| {
        !ignores
            .iter()
            .any(|i| i.rule == f.rule && glob::matches(&i.file, &f.file))
    });
    let ignored = before - findings.len();
    findings.sort_by(|a, b| (a.rule, &a.file, a.line).cmp(&(b.rule, &b.file, b.line)));
    Scan {
        findings,
        files_total,
        files_test,
        ignored,
    }
}

fn derive_modpath(in_crate: &str) -> Vec<String> {
    let trimmed = in_crate
        .strip_prefix("src/")
        .unwrap_or(in_crate)
        .trim_end_matches(".rs");
    let mut parts: Vec<String> = trimmed.split('/').map(str::to_string).collect();
    if parts.last().is_some_and(|p| p == "mod") {
        parts.pop();
    }
    if parts == ["main"] || parts == ["lib"] {
        parts.clear();
    }
    parts
}

type Counts = BTreeMap<(String, String), usize>;

fn count(findings: &[Finding], informational: &HashSet<&str>, want_informational: bool) -> Counts {
    let mut counts = Counts::new();
    for f in findings {
        if informational.contains(f.rule) != want_informational {
            continue;
        }
        // file-size counts lines, everything else counts occurrences
        let n = if f.rule == rules::FILE_SIZE {
            f.line
        } else {
            1
        };
        *counts
            .entry((f.rule.to_string(), f.file.clone()))
            .or_default() += n;
    }
    counts
}

fn read_baseline(path: &Path) -> Counts {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        die(&format!("baseline file {} cannot be read ({e}); create it with scripts/ci/arch-gate.sh --refresh", path.display()))
    });
    let mut counts = Counts::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // any run of blanks separates the fields (an editor that re-aligns the columns must not turn every
        // group into a "new" one), but the rule must be a rule of this tool, spelled exactly
        let mut fields = line.split_whitespace();
        let count = fields.next().unwrap_or("");
        let rule = fields.next().unwrap_or("");
        let file = fields.collect::<Vec<_>>().join(" ");
        let valid = !count.is_empty()
            && count.chars().all(|c| c.is_ascii_digit())
            && !rule.is_empty()
            && !file.is_empty();
        if !valid {
            die(&format!(
                "{}:{}: expected '<count> <rule> <file>', got: {line}",
                path.display(),
                number + 1
            ));
        }
        if !RULES.iter().any(|(r, _)| *r == rule) {
            die(&format!(
                "{}:{}: unknown rule '{rule}' (rule ids are lowercase, spelled as in the report)",
                path.display(),
                number + 1
            ));
        }
        let key = (rule.to_string(), file.clone());
        if counts.insert(key, count.parse().unwrap_or(0)).is_some() {
            die(&format!(
                "{}:{}: duplicate entry for '{rule} {file}'",
                path.display(),
                number + 1,
            ));
        }
    }
    counts
}

/// The comparison of scripts/ci/baseline.py `compare-counted`: new or larger groups fail, smaller are reported.
fn compare(baseline: &Counts, current: &Counts) -> bool {
    let mut worse = Vec::new();
    let mut better = Vec::new();
    for (key, now) in current {
        let was = baseline.get(key).copied().unwrap_or(0);
        if *now > was {
            worse.push((key, was, *now));
        } else if *now < was {
            better.push((key, was, *now));
        }
    }
    for (key, was) in baseline {
        if !current.contains_key(key) {
            better.push((key, *was, 0));
        }
    }
    println!(
        "ratchet: {} in {} (rule, file) groups now; baseline {} in {}",
        current.values().sum::<usize>(),
        current.len(),
        baseline.values().sum::<usize>(),
        baseline.len()
    );
    if !better.is_empty() {
        println!(
            "{} group(s) improved on the baseline (tolerated):",
            better.len()
        );
        for ((rule, file), was, now) in better.iter().take(20) {
            println!("  -{}  {rule}  {file}  ({was} -> {now})", was - now);
        }
        if better.len() > 20 {
            println!("  ... and {} more", better.len() - 20);
        }
        println!(
            "  Lock the improvement in: scripts/ci/arch-gate.sh --refresh   # then review 'git diff ci/arch' and commit"
        );
    }
    if !worse.is_empty() {
        println!(
            "FAIL: {} group(s) are new or got worse than the baseline:",
            worse.len()
        );
        for ((rule, file), was, now) in &worse {
            println!("  +{}  {rule}  {file}  ({was} -> {now})", now - was);
        }
        println!(
            "Fix them. Only if the owner accepts the new finding(s), refresh the baseline and commit it:"
        );
        println!(
            "  scripts/ci/arch-gate.sh --refresh --allow-increase   # then review 'git diff ci/arch' and commit"
        );
        return false;
    }
    println!("OK: nothing new relative to the baseline.");
    true
}

fn main() {
    // syn recurses on nested expressions: a 25k-line main.rs needs more than the default 2 MiB stack.
    let child = std::thread::Builder::new()
        .stack_size(128 * 1024 * 1024)
        .spawn(run)
        .unwrap_or_else(|e| die(&e.to_string()));
    std::process::exit(child.join().unwrap_or(2));
}

fn run() -> i32 {
    let args = parse_args();
    let text = std::fs::read_to_string(&args.config)
        .unwrap_or_else(|e| die(&format!("config {}: {e}", args.config.display())));
    let today = config::today().unwrap_or_else(|e| die(&e));
    let config = Config::parse(&text, today)
        .unwrap_or_else(|e| die(&format!("config {}: {e}", args.config.display())));
    // a root spelled `./x/../y` or with a trailing `/.` names the same files as `y`: every path below is built from this one
    let root = tree::clean(&args.root);
    let config_rel = rel_of(&root, &tree::clean(&args.config));
    let scan = scan(&root, &config, &config_rel, today);
    let informational: HashSet<&str> = config
        .settings
        .informational_rules
        .iter()
        .map(String::as_str)
        .chain(ALWAYS_INFORMATIONAL.iter().copied())
        .collect();
    let counted = count(&scan.findings, &informational, false);
    let info_counts = count(&scan.findings, &informational, true);

    println!(
        "arch-check: mode={} config={}",
        match args.mode {
            Mode::Report => "report",
            Mode::Ratchet => "ratchet",
            Mode::Strict => "strict",
        },
        args.config.display()
    );
    println!(
        "files scanned: {} ({} production, {} test) in {} crate(s); {} finding(s) dropped by [[ignore]]",
        scan.files_total,
        scan.files_total - scan.files_test,
        scan.files_test,
        config.krate.len(),
        scan.ignored
    );
    println!();
    println!("{:<38} {:>7} {:>6}  meaning", "rule", "count", "files");
    for (rule, meaning) in RULES {
        let (map, tag) = if informational.contains(rule) {
            (&info_counts, " [informational]")
        } else {
            (&counted, "")
        };
        let (total, files) = map
            .iter()
            .filter(|((r, _), _)| r == rule)
            .fold((0, 0), |(t, f), (_, n)| (t + n, f + 1));
        println!("{rule:<38} {total:>7} {files:>6}  {meaning}{tag}");
    }
    println!();
    for (rule, _) in RULES {
        let map = if informational.contains(rule) {
            &info_counts
        } else {
            &counted
        };
        let mut rows: Vec<(&String, &usize)> = map
            .iter()
            .filter(|((r, _), _)| r == rule)
            .map(|((_, f), n)| (f, n))
            .collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let limit = if args.verbose { rows.len() } else { 8 };
        println!(
            "{rule}: top {} of {} file(s)",
            limit.min(rows.len()),
            rows.len()
        );
        for (file, n) in rows.iter().take(limit) {
            println!("  {n:>6}  {file}");
        }
        if args.verbose {
            for f in scan.findings.iter().filter(|f| f.rule == *rule) {
                println!("      {}:{}  {}", f.file, f.line, f.message);
            }
        }
    }

    if let Some(path) = &args.emit {
        let mut lines: Vec<String> = counted
            .iter()
            .map(|((rule, file), n)| format!("{n} {rule} {file}"))
            .collect();
        lines.sort_by(|a, b| {
            let key = |s: &str| {
                let mut p = s.splitn(3, ' ');
                let (_, rule, file) = (p.next(), p.next().unwrap_or(""), p.next().unwrap_or(""));
                (file.to_string(), rule.to_string())
            };
            key(a).cmp(&key(b))
        });
        let mut body = lines.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        std::fs::write(path, body).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    }
    if let Some(path) = &args.emit_text {
        let mut texts = SQL_TEXTS.lock().map(|t| t.clone()).unwrap_or_default();
        texts.sort();
        let mut body = String::new();
        for (file, text) in texts {
            body.push_str(&file);
            body.push('\t');
            body.push_str(&text.replace(['\t', '\n', '\r'], " "));
            body.push('\n');
        }
        std::fs::write(path, body).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    }

    println!();
    match args.mode {
        Mode::Report => {
            if let Some(baseline) = &args.baseline {
                // shown, never failing in report mode
                compare(&read_baseline(baseline), &counted);
            }
            println!("report mode: exit 0 whatever was found.");
            0
        }
        Mode::Ratchet => {
            let baseline = args
                .baseline
                .as_deref()
                .unwrap_or_else(|| die("--mode ratchet needs --baseline"));
            if compare(&read_baseline(baseline), &counted) {
                0
            } else {
                1
            }
        }
        Mode::Strict => {
            if counted.is_empty() {
                println!("OK: strict mode, no finding.");
                0
            } else {
                println!(
                    "FAIL: strict mode, {} group(s) with findings.",
                    counted.len()
                );
                1
            }
        }
    }
}
