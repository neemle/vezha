//! The committed layer map (`ci/arch/architecture.toml`): the frozen artifact of rulebook 201.2 and the
//! input of this checker at once.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub settings: Settings,
    #[serde(default)]
    pub layer: Vec<Layer>,
    #[serde(default)]
    pub edge: Vec<Edge>,
    #[serde(default, rename = "crate")]
    pub krate: Vec<CrateDef>,
    #[serde(default)]
    pub module: Vec<Module>,
    #[serde(default)]
    pub forbid: Vec<Forbid>,
    #[serde(default)]
    pub allow_sql: Vec<AllowSql>,
    #[serde(default)]
    pub ignore: Vec<Ignore>,
    /// Files that no module path reaches but that are test-only (`#[test]` / `#[cfg(test)]` items and imports).
    #[serde(default)]
    pub test_glob: Vec<TestGlob>,
    /// S-RAW-0 (rule `sql-file-outside-migrations`): the operator scripts that may be SQL files outside the migrations
    /// directory, by EXACT path (no glob), each with the owner decision that carries it.
    #[serde(default)]
    pub sql_file_allow: Vec<SqlFileAllow>,
    /// S-RAW-0b (rule `db-dependency-not-allowed`): the database-capable crates a manifest may depend on, per manifest.
    #[serde(default)]
    pub db_crate_allow: Vec<DbCrateAllow>,
    /// S-RAW-0b (rule `unreachable-rust-file`): directories of Rust sources that are deliberately not part of the scanned
    /// workspace (a separate Cargo workspace, the checker's own fixtures), each with the decision that carries it.
    #[serde(default)]
    pub rust_out_of_scope: Vec<RustOutOfScope>,
    /// S-RAW-0c (rule `db-dependency-not-allowed`): the database-capable packages of the RESOLVED dependency graph of each workspace
    /// member (`dbgraph.rs`), per member: an allow-list of the whole closure, not only the direct edges.
    #[serde(default)]
    pub db_graph_allow: Vec<DbGraphAllow>,
    /// S-RAW-0e (rule `db-dependency-not-allowed`): EVERY package (a workspace member or an external one) of a judged graph that
    /// depends DIRECTLY on a database-capable package, per manifest. `db_graph_allow` lists the database packages in a member's closure;
    /// it cannot see a package with a neutral name that wraps a driver the member already names. A new dependent is a finding.
    #[serde(default)]
    pub db_dependents_allow: Vec<DbDependentsAllow>,
    /// S-RAW-0f (rule `diesel-raw-escape`): the INERT implementations of diesel's `SimpleConnection` / `SimpleAsyncConnection` that production
    /// code may hold, each pinned by file, type and the tokens of the whole `impl` item.
    #[serde(default)]
    pub inert_connection_impl: Vec<InertConnectionImpl>,
}

/// One `impl SimpleConnection for T` whose `batch_execute` runs NOTHING (S-RAW-0f): `migrator.rs`'s `Recorder` keeps the text of a migration
/// script in a `Vec` so that the migrator can read which index the script builds (`Migration::run` takes a `BoxableConnection`, whose
/// supertrait is `SimpleConnection`, so reading a migration needs a type that implements the trait). It is not a way to the store: there is no
/// connection behind it. The exemption is as narrow as it can be made: the file, the `Self` type, and the TOKENS of the whole `impl` item
/// (comments and layout aside) are pinned, so a body that does anything else, a second impl, a generic or a renamed one is a finding again, and
/// the trait is not imported by the file (a `use` of `SimpleConnection` stays a finding, so `.batch_execute(..)` cannot be called there).
/// An entry that matches no impl stops the run (a stale pin).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InertConnectionImpl {
    /// The one source file, an exact repository-relative path of a `.rs` file.
    pub file: String,
    /// The `Self` type of the impl.
    #[serde(rename = "type")]
    pub type_name: String,
    /// The tokens of the whole `impl` item, from `impl` to its closing brace, as `arch-check` flattens them: every identifier, punctuation
    /// character, literal and group delimiter, one space apart (see `visit::item_tokens`).
    pub tokens: String,
    pub reason: String,
    pub approval: String,
    pub owner: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// A production file with more lines than this is a `file-size` finding (the count is its line count).
    pub size_limit_lines: usize,
    /// One crate name per line, `#` comments (the format of ci/baselines/banned-crates.txt), relative to the root.
    #[serde(default)]
    pub banned_crates_file: Option<String>,
    /// Rules that are counted and printed but never fail a mode and are not part of the baseline.
    #[serde(default)]
    pub informational_rules: Vec<String>,
    /// The Postgres adapter: raw SQL found here is `raw-sql-in-adapter` (the interim debt counter), not exempt.
    #[serde(default)]
    pub sql_adapter_globs: Vec<String>,
    /// Layers whose production code may hold NATS subject / Redis key / URL literals (the integration adapters).
    #[serde(default)]
    pub infra_allowed_layers: Vec<String>,
    /// Cargo manifests (relative to the root) whose `[workspace] members` must all be listed as `[[crate]]`
    /// (rule `unmapped-crate`). Required: a crate that is not scanned is a crate that is not governed.
    #[serde(default)]
    pub workspace_manifests: Vec<String>,
    /// S-RAW-0: globs of the ONE place where SQL files may live (the migrations of the Postgres adapter). A tracked
    /// `*.sql` / `*.psql` file anywhere else is `sql-file-outside-migrations`; an `include_str!` of a SQL file that
    /// resolves outside these globs is the same finding in application code.
    #[serde(default)]
    pub sql_migration_globs: Vec<String>,
    /// S-RAW-0: directories (exact paths relative to the root, no glob) the SQL file scan does not enter. Only for trees
    /// that hold planted violations by design (the checker's own fixtures). `.git`, `target` and `node_modules` are
    /// never entered, and neither is a nested git checkout (a directory with its own `.git`: another tree).
    #[serde(default)]
    pub sql_file_skip_dirs: Vec<String>,
    /// S-RAW-0b: the ONLY modules (file globs) that may declare a typed binding whose declaration carries text that diesel
    /// splices into the statement: `define_sql_function!` / `sql_function!` / `#[declare_sql_function]` and the operator
    /// macros. A declaration anywhere else is `diesel-raw-escape`; the `sql_name` of one anywhere is validated.
    #[serde(default)]
    pub sql_binding_globs: Vec<String>,
    /// S-RAW-0d: the typed function LIBRARY, the ONE explicit home of the typed-binding macros that holds nothing else: exact
    /// files (no glob), each also matched by `sql_binding_globs`, each existing in the tree (the run stops otherwise). A binding
    /// macro in these files is not raw SQL (a Rust signature, no string reaches the store) and the compiler guard
    /// (`scripts/ci/check-sql-lint.sh`) counts it as zero; in return the file may hold DECLARATIONS ONLY: no free function with a
    /// body, no `impl QueryFragment`, no string literal outside the binding macros, no macro but the typed-declaration ones, no
    /// `mod` (each a `diesel-raw-escape` finding). The PR guard refuses a new entry; the same list is read by the compiler guard.
    #[serde(default)]
    pub sql_library_files: Vec<String>,
    /// S-RAW-0b: the operator strings an `infix_operator!` / `prefix_operator!` / `postfix_operator!` may declare (one space on
    /// each side is allowed). A closed list: another operator needs a change of this file, which the PR guard refuses.
    #[serde(default)]
    pub sql_operator_tokens: Vec<String>,
    /// S-RAW-0b: the modules (file globs) that may spawn a process with `Command::new`. Empty: none may.
    #[serde(default)]
    pub process_spawn_globs: Vec<String>,
    /// S-RAW-0b: the modules (file globs) that may hold a foreign-function `extern` block. Empty: none may.
    #[serde(default)]
    pub ffi_extern_globs: Vec<String>,
    /// S-RAW-0b: names of crates that are database drivers, ORMs, query builders or pools (exact, `-` and `_` alike).
    #[serde(default)]
    pub db_crate_names: Vec<String>,
    /// S-RAW-0b: a crate whose normalised name CONTAINS one of these is a database crate too (`postgres`, `sql`, `pq`, ..): the
    /// curated list cannot know the crate that is published tomorrow. A false positive is allowed by a `[[db_crate_allow]]`.
    #[serde(default)]
    pub db_crate_name_parts: Vec<String>,
    /// S-RAW-0b (QA finding 10): the program's plan says `[[allow_sql]]` "is empty and stays empty" and that no waiver may cover a
    /// rule of the no-raw-SQL program; only the PR guard enforced it. With this switch on, a non-empty `[[allow_sql]]` and an
    /// `[[ignore]]` of one of [`crate::NO_WAIVER_RULES`] are configuration errors (exit 2). The fixtures leave it off (they test the
    /// waiver mechanism itself); the repository's map turns it on, and the PR guard refuses to turn it off.
    #[serde(default)]
    pub no_sql_waivers: bool,
    /// S-RAW-0c: the Cargo manifests (a workspace manifest or a package) whose RESOLVED dependency graph is judged
    /// (`cargo metadata --offline --locked`, or `Cargo.lock` when cargo cannot run). Empty: no graph is judged (the fixtures).
    #[serde(default)]
    pub db_graph_manifests: Vec<String>,
    /// S-RAW-0c (QA finding 5 of S-RAW-0b): the closed deny-list of SQL FUNCTION NAMES that a typed binding may not declare, even in a
    /// pinned module: the names that run SQL given as a value (`query_to_xml`), reach other servers (`dblink*`), read or write files
    /// (`lo_import`, `pg_read_file`, `pg_ls_dir`), end sessions (`pg_terminate_backend`), sleep or reconfigure (`pg_sleep`, `set_config`).
    /// An entry is an exact name or a prefix with a trailing `*`. The PR guard refuses an entry that goes.
    #[serde(default)]
    pub sql_dangerous_functions: Vec<String>,
    /// S-RAW-0c: `links` values of native libraries that are database client libraries (`pq`, `sqlite3`, `mysqlclient`, ..): a package
    /// of the graph that links one is database-capable whatever it is called.
    #[serde(default)]
    pub db_links: Vec<String>,
    /// S-RAW-0c: words whose presence in the `description` of a package of the graph (case-insensitive) make it database-capable.
    #[serde(default)]
    pub db_description_parts: Vec<String>,
    /// S-RAW-0e (QA finding 3 of round 3): the `source` values of `Cargo.lock` a package of a judged graph may come from
    /// (`registry+https://github.com/rust-lang/crates.io-index`). A package from a git repository or another registry is a finding
    /// (rule `dependency-source-not-allowed`); a package without a source must be a workspace member of the resolved graph. Empty:
    /// sources are not judged (the fixtures). This is the registry-less twin of cargo-deny's `[sources]`.
    #[serde(default)]
    pub cargo_allowed_sources: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    pub name: String,
    pub description: String,
    /// `deny`: a module or crate of this layer may not depend on a DIFFERENT module or crate of the same layer
    /// (inside one module it is fine). Default `allow`.
    #[serde(default)]
    pub same_layer: SameLayer,
}

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SameLayer {
    #[default]
    Allow,
    Deny,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrateDef {
    pub name: String,
    pub path: String,
    pub layer: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub glob: String,
    pub layer: String,
    /// Why the module is in this layer (documentation of the frozen map; not read by the checker).
    #[serde(default)]
    #[allow(dead_code)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forbid {
    pub layers: Vec<String>,
    pub crates: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowSql {
    pub file: String,
    pub reason: String,
    pub approval: String,
    pub owner: String,
    /// `YYYY-MM-DD` (UTC) in quotes, at most [`MAX_WAIVER_DAYS`] days ahead; past it the waiver is a finding.
    pub expires: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ignore {
    pub file: String,
    pub rule: String,
    pub reason: String,
    pub owner: String,
    pub expires: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestGlob {
    pub glob: String,
    pub reason: String,
}

/// One operator script (run by hand with `psql`, never by the application) that may sit outside the migrations
/// directory. An exact path, never a glob. The entry has no expiry (it is a decision, not a waiver) but it names the
/// decision that carries it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlFileAllow {
    pub file: String,
    pub reason: String,
    pub approval: String,
    pub owner: String,
}

/// The database-capable crates one manifest may name (S-RAW-0b). An allow-list, not a deny-list: a database crate that is not
/// listed for the manifest fails the gate, whatever its name. An entry that names a crate the manifest does not declare stops the
/// run (the list is kept equal to reality: removing the dependency removes the entry).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbCrateAllow {
    /// The manifest, an exact repository-relative path ending in `Cargo.toml`.
    pub manifest: String,
    pub crates: Vec<String>,
    pub reason: String,
    pub approval: String,
    pub owner: String,
}

/// The database-capable packages one workspace member's RESOLVED closure may hold (S-RAW-0c), an allow-list of package names
/// (normalised: `-` and `_` alike). A database package in the closure that is not listed fails the gate; an entry for a package that
/// is not in the closure, or for a member that does not exist, stops the run.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbGraphAllow {
    /// An entry of `settings.db_graph_manifests`.
    pub manifest: String,
    /// The package names of the workspace members (the roots) the entry applies to. A member is in at most one entry.
    pub members: Vec<String>,
    pub packages: Vec<String>,
    pub reason: String,
    pub approval: String,
    pub owner: String,
}

/// The packages of a judged graph that may depend directly on a database-capable package (S-RAW-0e), one entry per manifest.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDependentsAllow {
    /// An entry of `settings.db_graph_manifests`.
    pub manifest: String,
    pub packages: Vec<String>,
    pub reason: String,
    pub approval: String,
    pub owner: String,
}

/// A directory of Rust sources the scan does not read (an exact path).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustOutOfScope {
    pub dir: String,
    pub reason: String,
    pub approval: String,
    pub owner: String,
}

/// An `[[allow_sql]]` glob may match at most this many scanned files (checked by the scan, which knows the files).
pub const MAX_ALLOW_SQL_FILES: usize = 3;

/// An `approval` is a pointer to the decision, never free text: a work item key (`VEZHA-29`) or an http(s) URL.
pub fn approval_is_reference(approval: &str) -> bool {
    let text = approval.trim();
    if let Some(number) = text.strip_prefix("VEZHA-") {
        return !number.is_empty()
            && number.len() <= 6
            && number.bytes().all(|b| b.is_ascii_digit());
    }
    (text.starts_with("https://") || text.starts_with("http://"))
        && text.len() > 10
        && !text.contains(char::is_whitespace)
}

/// Extra shape rules of an `[[allow_sql]]` glob (on top of [`check_waiver_glob`]): no `**` right below `crates/`
/// (it would span every crate), and never a file called `main.rs`, `lib.rs` or `mod.rs` (the largest files of a crate:
/// a waiver there silences the largest debt).
pub fn check_allow_sql_glob(glob: &str) -> Result<(), String> {
    let parts: Vec<&str> = glob.split('/').collect();
    let bad = |why: &str| Err(format!("[[allow_sql]] glob '{glob}' is too broad: {why}"));
    if parts.windows(2).any(|w| w[0] == "crates" && w[1] == "**") {
        return bad("`**` directly below `crates/` spans every crate");
    }
    if matches!(parts.last().copied(), Some("main.rs" | "lib.rs" | "mod.rs")) {
        return bad(
            "a crate root or `mod.rs` file may not be waived (name the module file that holds the SQL)",
        );
    }
    Ok(())
}

/// A `[[sql_file_allow]]` path: one concrete file (no wildcard, no `..`, not absolute, no backslash) with a SQL
/// extension, inside a directory.
pub fn check_sql_file_path(file: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("[[sql_file_allow]] file '{file}': {why}"));
    if file.trim().is_empty() || file != file.trim() {
        return bad("empty or padded path");
    }
    if file.contains(['*', '?', '\\']) || file.starts_with('/') {
        return bad("a concrete relative path with `/` separators, no wildcard");
    }
    if file
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return bad("no empty, `.` or `..` segment");
    }
    if !crate::sqlfiles::has_sql_ext(file) {
        return bad("it is not a SQL file (extension .sql, .psql, .pgsql, .plpgsql or .ddl)");
    }
    if !file.contains('/') {
        return bad(
            "name the directory too (a file at the repository root is not an operator script)",
        );
    }
    Ok(())
}

/// A migrations glob: a literal directory prefix of at least 3 segments and nothing but a trailing `/**`
/// (`rust-backend/crates/vezha-adapter-postgres/migrations/**`), never a wildcard in a directory name.
pub fn check_migration_glob(glob: &str) -> Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "settings.sql_migration_globs '{glob}' is too broad: {why}"
        ))
    };
    let Some(dir) = glob.strip_suffix("/**") else {
        return bad("it must be a directory followed by `/**`");
    };
    let parts: Vec<&str> = dir.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || p.contains(['*', '?']) || *p == "." || *p == "..")
    {
        return bad("only literal directory names before the final `/**`");
    }
    if parts.len() < 3 {
        return bad(
            "name at least three literal directories (the crate directory and the migrations directory included)",
        );
    }
    Ok(())
}

pub const MAX_WAIVER_DAYS: i64 = 180;
pub const MIN_REASON_CHARS: usize = 20;

/// A calendar day as days since 1970-01-01 (proleptic Gregorian, UTC).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `YYYY-MM-DD` strictly (a real calendar day) -> days since the epoch.
pub fn parse_date(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |s: &str| -> Option<i64> {
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let (y, m, d) = (num(&text[0..4])?, num(&text[5..7])?, num(&text[8..10])?);
    let days = days_from_civil(y, m, d);
    (civil_from_days(days) == (y, m, d)).then_some(days)
}

/// Today in UTC as days since the epoch. `ARCH_CHECK_TODAY=YYYY-MM-DD` pins it (the self-test; arch-gate.sh
/// unsets it, so the gate always runs on the real date).
pub fn today() -> Result<i64, String> {
    if let Ok(pinned) = std::env::var("ARCH_CHECK_TODAY") {
        return parse_date(&pinned)
            .ok_or_else(|| format!("ARCH_CHECK_TODAY '{pinned}' is not a YYYY-MM-DD date"));
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    Ok((secs / 86_400) as i64)
}

/// A waiver glob must stay narrow: a concrete file, one directory level (`dir/*_x.rs`) or
/// `<literal prefix of 2+ segments>/**/<file>`; never `**` alone, a trailing `**`, a bare `*.rs`, or a wildcard in a
/// directory name.
pub fn check_waiver_glob(what: &str, glob: &str) -> Result<(), String> {
    let parts: Vec<&str> = glob.split('/').collect();
    let wild = |s: &str| s.contains('*') || s.contains('?');
    let bad = |why: &str| Err(format!("{what} glob '{glob}' is too broad: {why}"));
    if glob.trim().is_empty() || parts.iter().any(|p| p.is_empty()) {
        return bad("empty path segment");
    }
    if parts.len() < 2 {
        return bad("a waiver names a file inside a directory, not a bare name");
    }
    let file = parts[parts.len() - 1];
    let dirs = &parts[..parts.len() - 1];
    if file == "**" {
        return bad("it ends in `**` (a whole tree)");
    }
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    if stem.chars().filter(|c| !matches!(c, '*' | '?')).count() < 3 {
        return bad("the file name needs at least 3 literal characters (no `*`, `*.rs`)");
    }
    let doubles = dirs.iter().filter(|p| **p == "**").count();
    if doubles > 1 {
        return bad("more than one `**`");
    }
    if dirs.iter().any(|p| *p != "**" && wild(p)) {
        return bad("a wildcard in a directory name");
    }
    if doubles == 1 {
        if wild(file) {
            return bad("`**` needs a concrete file name after it");
        }
        let at = dirs.iter().position(|p| *p == "**").unwrap_or(0);
        if at < 2 {
            return bad("`**` needs a literal prefix of at least 2 directories");
        }
        if at != dirs.len() - 1 {
            return bad("`**` must be the last directory before the file name");
        }
    }
    Ok(())
}

impl Config {
    pub fn parse(text: &str, today: i64) -> Result<Config, String> {
        let config: Config = toml::from_str(text).map_err(|error| error.to_string())?;
        config.validate(today)?;
        Ok(config)
    }

    pub fn layer_names(&self) -> BTreeSet<&str> {
        self.layer.iter().map(|l| l.name.as_str()).collect()
    }

    pub fn edges(&self) -> BTreeSet<(String, String)> {
        self.edge
            .iter()
            .map(|e| (e.from.clone(), e.to.clone()))
            .collect()
    }

    /// Layers with `same_layer = "deny"`.
    pub fn deny_same_layer(&self) -> BTreeSet<String> {
        self.layer
            .iter()
            .filter(|l| l.same_layer == SameLayer::Deny)
            .map(|l| l.name.clone())
            .collect()
    }

    fn validate_waiver(
        what: &str,
        file: &str,
        reason: &str,
        owner: &str,
        expires: &str,
        today: i64,
    ) -> Result<(), String> {
        check_waiver_glob(what, file)?;
        if reason.trim().chars().count() < MIN_REASON_CHARS {
            return Err(format!(
                "{what} {file}: `reason` needs at least {MIN_REASON_CHARS} characters"
            ));
        }
        if owner.trim().is_empty() {
            return Err(format!("{what} {file}: `owner` is required"));
        }
        let Some(date) = parse_date(expires) else {
            return Err(format!(
                "{what} {file}: `expires` must be a quoted YYYY-MM-DD date, got '{expires}'"
            ));
        };
        if date > today + MAX_WAIVER_DAYS {
            return Err(format!(
                "{what} {file}: `expires` {expires} is more than {MAX_WAIVER_DAYS} days ahead"
            ));
        }
        Ok(())
    }

    fn validate(&self, today: i64) -> Result<(), String> {
        let names = self.layer_names();
        if names.len() != self.layer.len() {
            return Err("two [[layer]] entries share a name".into());
        }
        if self.layer.iter().any(|l| l.description.trim().is_empty()) {
            return Err("a [[layer]] has an empty description".into());
        }
        let known = |layer: &str, what: &str| -> Result<(), String> {
            if names.contains(layer) {
                Ok(())
            } else {
                Err(format!("{what} names the undefined layer '{layer}'"))
            }
        };
        for edge in &self.edge {
            known(&edge.from, "an [[edge]] 'from'")?;
            known(&edge.to, "an [[edge]] 'to'")?;
            if edge.from == edge.to {
                return Err(format!(
                    "[[edge]] {0} -> {0}: a layer needs no edge to itself (use same_layer on the [[layer]])",
                    edge.from
                ));
            }
        }
        for c in &self.krate {
            known(&c.layer, &format!("[[crate]] {}", c.name))?;
        }
        for m in &self.module {
            known(&m.layer, &format!("[[module]] {}", m.glob))?;
        }
        for f in &self.forbid {
            for l in &f.layers {
                known(l, "a [[forbid]]")?;
            }
            if f.reason.trim().is_empty() {
                return Err("a [[forbid]] has no reason".into());
            }
        }
        for l in &self.settings.infra_allowed_layers {
            known(l, "settings.infra_allowed_layers")?;
        }
        if self.settings.workspace_manifests.is_empty() {
            return Err(
                "settings.workspace_manifests is required (the Cargo manifests whose workspace members must all be [[crate]] entries)"
                    .into(),
            );
        }
        for a in &self.allow_sql {
            if a.approval.trim().is_empty() {
                return Err(format!(
                    "[[allow_sql]] {} needs the approval that carries it (rulebook 5.3.3 waiver)",
                    a.file
                ));
            }
            if !approval_is_reference(&a.approval) {
                return Err(format!(
                    "[[allow_sql]] {}: `approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the decision, got '{}'",
                    a.file, a.approval
                ));
            }
            check_allow_sql_glob(&a.file)?;
            Self::validate_waiver(
                "[[allow_sql]]",
                &a.file,
                &a.reason,
                &a.owner,
                &a.expires,
                today,
            )?;
        }
        for i in &self.ignore {
            Self::validate_waiver(
                "[[ignore]]",
                &i.file,
                &i.reason,
                &i.owner,
                &i.expires,
                today,
            )?;
            if !crate::RULES.iter().any(|(rule, _)| *rule == i.rule) {
                return Err(format!("[[ignore]] names the unknown rule '{}'", i.rule));
            }
            if i.rule == crate::rules::WAIVER_EXPIRED {
                return Err("[[ignore]] cannot waive the rule waiver-expired".into());
            }
        }
        let mut seen_sql_files = BTreeSet::new();
        for a in &self.sql_file_allow {
            check_sql_file_path(&a.file)?;
            if !seen_sql_files.insert(a.file.as_str()) {
                return Err(format!("[[sql_file_allow]] {} is listed twice", a.file));
            }
            if !approval_is_reference(&a.approval) {
                return Err(format!(
                    "[[sql_file_allow]] {}: `approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the owner decision, got '{}'",
                    a.file, a.approval
                ));
            }
            if a.reason.trim().chars().count() < MIN_REASON_CHARS {
                return Err(format!(
                    "[[sql_file_allow]] {}: `reason` needs at least {MIN_REASON_CHARS} characters",
                    a.file
                ));
            }
            if a.owner.trim().is_empty() {
                return Err(format!(
                    "[[sql_file_allow]] {}: `owner` is required",
                    a.file
                ));
            }
        }
        for g in &self.settings.sql_migration_globs {
            check_migration_glob(g)?;
        }
        // S-RAW-0b
        if self.settings.no_sql_waivers {
            if let Some(a) = self.allow_sql.first() {
                return Err(format!(
                    "[[allow_sql]] {}: settings.no_sql_waivers is on (the plan: the list is empty and stays empty); no waiver of raw SQL is accepted",
                    a.file
                ));
            }
            if let Some(i) = self
                .ignore
                .iter()
                .find(|i| crate::NO_WAIVER_RULES.contains(&i.rule.as_str()))
            {
                return Err(format!(
                    "[[ignore]] {} {}: settings.no_sql_waivers is on and '{}' is a rule of the no-raw-SQL program, which no waiver may silence",
                    i.rule, i.file, i.rule
                ));
            }
        }
        for (what, globs) in [
            ("sql_binding_globs", &self.settings.sql_binding_globs),
            ("process_spawn_globs", &self.settings.process_spawn_globs),
            ("ffi_extern_globs", &self.settings.ffi_extern_globs),
        ] {
            for g in globs {
                // a concrete file of a directory is always allowed (`.../src/tx.rs`); a wildcard must stay narrow
                if g.contains(['*', '?'])
                    || g.split('/').count() < 2
                    || g.split('/').any(str::is_empty)
                {
                    check_waiver_glob(&format!("settings.{what}"), g)?;
                }
            }
        }
        // S-RAW-0d: the library is a list of concrete files, each of which the binding list already names
        let mut seen_library = BTreeSet::new();
        for f in &self.settings.sql_library_files {
            let bad = |why: &str| Err(format!("settings.sql_library_files '{f}': {why}"));
            if f.contains(['*', '?', '\\'])
                || f.starts_with('/')
                || !f.ends_with(".rs")
                || f.split('/').any(|p| p.is_empty() || p == "." || p == "..")
                || f.split('/').count() < 2
            {
                return bad("a concrete relative path of a `.rs` file (no glob, no `..`)");
            }
            if !seen_library.insert(f.as_str()) {
                return bad("listed twice");
            }
            if !self.settings.sql_binding_globs.iter().any(|g| g == f) {
                return bad(
                    "not named (the same exact path) by settings.sql_binding_globs: a library file is a binding module first",
                );
            }
        }
        for t in &self.settings.sql_operator_tokens {
            // S-RAW-0d: `::jsonb` is the one cast token (the text-to-jsonb conversion of the typed library); an operator is otherwise
            // symbol characters only
            if t == "::jsonb" {
                continue;
            }
            let ok = !t.is_empty() && t.chars().all(|c| "~!?#@<>|&-+*/%=^".contains(c));
            if !ok {
                return Err(format!(
                    "settings.sql_operator_tokens '{t}': an operator is one or more of the characters ~ ! ? # @ < > | & - + * / % = ^, no letter, no space"
                ));
            }
        }
        for n in self
            .settings
            .db_crate_names
            .iter()
            .chain(&self.settings.db_crate_name_parts)
        {
            if n.trim().is_empty() || n != n.trim() {
                return Err(
                    "settings.db_crate_names / db_crate_name_parts: an empty or padded name".into(),
                );
            }
        }
        let mut seen_manifests = BTreeSet::new();
        for a in &self.db_crate_allow {
            let bad = |why: &str| Err(format!("[[db_crate_allow]] {}: {why}", a.manifest));
            if !a.manifest.ends_with("Cargo.toml")
                || a.manifest.contains(['*', '?', '\\'])
                || a.manifest.starts_with('/')
                || a.manifest
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return bad("`manifest` is a concrete relative path ending in Cargo.toml");
            }
            if !seen_manifests.insert(a.manifest.as_str()) {
                return bad("listed twice (one entry per manifest)");
            }
            if a.crates.is_empty()
                || a.crates
                    .iter()
                    .any(|c| c.trim().is_empty() || c != c.trim())
            {
                return bad("`crates` is a non-empty list of crate names");
            }
            if !approval_is_reference(&a.approval) {
                return bad(
                    "`approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the decision",
                );
            }
            if a.reason.trim().chars().count() < MIN_REASON_CHARS {
                return bad("`reason` needs at least 20 characters");
            }
            if a.owner.trim().is_empty() {
                return bad("`owner` is required");
            }
        }
        let mut seen_members = BTreeSet::new();
        for a in &self.db_graph_allow {
            let bad = |why: &str| {
                Err(format!(
                    "[[db_graph_allow]] {} / {}: {why}",
                    a.manifest,
                    a.members.join(",")
                ))
            };
            if !self.settings.db_graph_manifests.contains(&a.manifest) {
                return bad("`manifest` is not in settings.db_graph_manifests");
            }
            if a.members.is_empty()
                || a.members
                    .iter()
                    .any(|m| m.trim().is_empty() || m != m.trim())
            {
                return bad("`members` is a non-empty list of package names");
            }
            for m in &a.members {
                if !seen_members.insert((a.manifest.as_str(), m.as_str())) {
                    return bad("a member is listed in two entries (one entry per member)");
                }
            }
            if a.packages.is_empty()
                || a.packages
                    .iter()
                    .any(|c| c.trim().is_empty() || c != c.trim())
            {
                return bad("`packages` is a non-empty list of package names");
            }
            if !approval_is_reference(&a.approval) {
                return bad(
                    "`approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the decision",
                );
            }
            if a.reason.trim().chars().count() < MIN_REASON_CHARS {
                return bad("`reason` needs at least 20 characters");
            }
            if a.owner.trim().is_empty() {
                return bad("`owner` is required");
            }
        }
        let mut seen_dependents = BTreeSet::new();
        for a in &self.db_dependents_allow {
            let bad = |why: &str| Err(format!("[[db_dependents_allow]] {}: {why}", a.manifest));
            if !self.settings.db_graph_manifests.contains(&a.manifest) {
                return bad("`manifest` is not in settings.db_graph_manifests");
            }
            if !seen_dependents.insert(a.manifest.as_str()) {
                return bad("listed twice (one entry per manifest)");
            }
            if a.packages.is_empty()
                || a.packages
                    .iter()
                    .any(|c| c.trim().is_empty() || c != c.trim())
            {
                return bad("`packages` is a non-empty list of package names");
            }
            if !approval_is_reference(&a.approval) {
                return bad(
                    "`approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the decision",
                );
            }
            if a.reason.trim().chars().count() < MIN_REASON_CHARS {
                return bad("`reason` needs at least 20 characters");
            }
            if a.owner.trim().is_empty() {
                return bad("`owner` is required");
            }
        }
        let mut seen_inert = BTreeSet::new();
        for e in &self.inert_connection_impl {
            let bad = |why: &str| {
                Err(format!(
                    "[[inert_connection_impl]] {} {}: {why}",
                    e.file, e.type_name
                ))
            };
            if e.file.trim().is_empty()
                || e.file != e.file.trim()
                || e.file.contains(['*', '?', '\\'])
                || e.file.starts_with('/')
                || e.file.split('/').any(|p| p.is_empty() || p == "." || p == "..")
                || !e.file.ends_with(".rs")
            {
                return bad(
                    "`file` is one concrete relative `.rs` path with `/` separators, no wildcard, no `..`",
                );
            }
            if e.type_name.trim().is_empty()
                || !e
                    .type_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return bad("`type` is the plain name of the `Self` type");
            }
            if !seen_inert.insert((e.file.as_str(), e.type_name.as_str())) {
                return bad("listed twice");
            }
            if !e.tokens.trim_start().starts_with("impl ") || e.tokens != e.tokens.trim() {
                return bad("`tokens` is the flattened `impl` item, starting with `impl `");
            }
            if !approval_is_reference(&e.approval) {
                return bad(
                    "`approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the decision",
                );
            }
            if e.reason.trim().chars().count() < MIN_REASON_CHARS {
                return bad("`reason` needs at least 20 characters");
            }
            if e.owner.trim().is_empty() {
                return bad("`owner` is required");
            }
        }
        let mut seen_dirs = BTreeSet::new();
        for r in &self.rust_out_of_scope {
            let bad = |why: &str| Err(format!("[[rust_out_of_scope]] {}: {why}", r.dir));
            if r.dir.trim().is_empty()
                || r.dir != r.dir.trim()
                || r.dir.contains(['*', '?', '\\'])
                || r.dir.starts_with('/')
                || r.dir.ends_with('/')
                || r.dir
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return bad(
                    "`dir` is a directory path relative to the root, no wildcard, no `..`, no trailing `/`",
                );
            }
            if !seen_dirs.insert(r.dir.as_str()) {
                return bad("listed twice");
            }
            if !approval_is_reference(&r.approval) {
                return bad(
                    "`approval` must be a work item key (VEZHA-<number>) or an http(s) URL that carries the decision",
                );
            }
            if r.reason.trim().chars().count() < MIN_REASON_CHARS {
                return bad("`reason` needs at least 20 characters");
            }
            if r.owner.trim().is_empty() {
                return bad("`owner` is required");
            }
        }
        for d in &self.settings.sql_file_skip_dirs {
            let bad = d.trim().is_empty()
                || d != d.trim()
                || d.contains(['*', '?', '\\'])
                // a leading or trailing `/` is an empty segment too
                || d.split('/').any(|p| p.is_empty() || p == "." || p == "..");
            if bad {
                return Err(format!(
                    "settings.sql_file_skip_dirs '{d}': a directory path relative to the root, no wildcard, no `..`, no trailing `/`"
                ));
            }
        }
        for t in &self.test_glob {
            if t.reason.trim().chars().count() < MIN_REASON_CHARS {
                return Err(format!(
                    "[[test_glob]] {}: `reason` needs at least {MIN_REASON_CHARS} characters",
                    t.glob
                ));
            }
            if t.glob.trim_end_matches("/**").len() < 8 {
                return Err(format!("[[test_glob]] {} is too broad", t.glob));
            }
        }
        for rule in &self.settings.informational_rules {
            if !crate::RULES.iter().any(|(r, _)| r == rule) {
                return Err(format!(
                    "settings.informational_rules names the unknown rule '{rule}'"
                ));
            }
        }
        // The edge list must be acyclic (rulebook 201.1).
        let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for e in &self.edge {
            graph
                .entry(e.from.as_str())
                .or_default()
                .push(e.to.as_str());
        }
        for start in graph.keys() {
            let mut stack = vec![*start];
            let mut seen = BTreeSet::new();
            while let Some(node) = stack.pop() {
                for next in graph.get(node).into_iter().flatten() {
                    if next == start {
                        return Err(format!(
                            "the [[edge]] list has a cycle through layer '{start}'"
                        ));
                    }
                    if seen.insert(*next) {
                        stack.push(next);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(
            parse_date("2026-11-25"),
            Some(days_from_civil(2026, 11, 25))
        );
        assert_eq!(
            parse_date("2024-02-29").map(civil_from_days),
            Some((2024, 2, 29))
        );
        assert!(parse_date("2025-02-29").is_none());
        assert!(parse_date("2026-13-01").is_none());
        assert!(parse_date("2026-1-01").is_none());
        assert!(parse_date("20260101").is_none());
        assert!(parse_date("2026-01-0a").is_none());
    }

    #[test]
    fn approvals_are_references() {
        for ok in [
            "VEZHA-29",
            " VEZHA-4 ",
            "https://leasevibe.dev/t/VEZHA-29",
            "http://x.example/y",
        ] {
            assert!(approval_is_reference(ok), "{ok}");
        }
        for bad in [
            "",
            "n/a",
            "owner approved",
            "VEZHA-",
            "VEZHA-x",
            "vezha-29",
            "VEZHA-29 owner decision",
            "owner approval, VEZHA-29",
            "https://",
            "https://a b",
            "ftp://example.org/x",
        ] {
            assert!(!approval_is_reference(bad), "{bad}");
        }
    }

    #[test]
    fn allow_sql_globs() {
        for ok in [
            "rust-backend/crates/vezha-adapter-postgres/src/maintenance.rs",
            "rust-backend/crates/vezha-adapter-postgres/src/*_ddl.rs",
            "rust-backend/crates/vezha-adapter-postgres/**/maintenance.rs",
        ] {
            assert!(check_allow_sql_glob(ok).is_ok(), "{ok}");
        }
        for bad in [
            "rust-backend/crates/**/maintenance.rs",
            "rust-backend/crates/**/main.rs",
            "rust-backend/crates/vezha-backend/src/main.rs",
            "rust-backend/crates/vezha-backend/src/lib.rs",
            "rust-backend/crates/vezha-backend/src/db/mod.rs",
        ] {
            assert!(check_allow_sql_glob(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sql_file_paths_are_concrete() {
        for ok in [
            "scripts/ops/detect.sql",
            "a/b/c.PSQL",
            "scripts/audit/x.ddl",
        ] {
            assert!(check_sql_file_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "x.sql",
            "scripts/*.sql",
            "scripts/ops/?.sql",
            "scripts/ops/",
            "/scripts/ops/a.sql",
            "scripts/../ops/a.sql",
            "scripts\\ops\\a.sql",
            "scripts/ops/a.rs",
            "scripts//a.sql",
            " scripts/a.sql",
        ] {
            assert!(check_sql_file_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn migration_globs_are_a_directory() {
        assert!(
            check_migration_glob("rust-backend/crates/vezha-adapter-postgres/migrations/**")
                .is_ok()
        );
        assert!(check_migration_glob("crates/core-adapter/migrations/**").is_ok());
        for bad in [
            "**",
            "migrations/**",
            "crates/migrations/**",
            "crates/*/migrations/**",
            "crates/core-adapter/migrations",
            "crates/core-adapter/migrations/*.sql",
            "crates/core-adapter/**/migrations/**",
            "crates/core-adapter/../x/**",
            "",
        ] {
            assert!(check_migration_glob(bad).is_err(), "{bad}");
        }
    }

    /// S-RAW-0b: the new settings and tables are validated; the waiver switch refuses what the plan says stays empty.
    #[test]
    fn s_raw0b_settings_and_tables_are_validated() {
        let today = parse_date("2026-06-01").expect("a date");
        let parse = |extra_settings: &str, tables: &str| {
            Config::parse(
                &format!(
                    "[settings]\nsize_limit_lines = 100\nworkspace_manifests = [\"Cargo.toml\"]\n{extra_settings}\n{tables}\n"
                ),
                today,
            )
        };
        let allow_sql = "[[allow_sql]]\nfile = \"crates/a/src/maintenance.rs\"\nreason = \"VACUUM has no ORM form at all\"\napproval = \"VEZHA-29\"\nowner = \"o\"\nexpires = \"2026-08-01\"\n";
        let ignore = |rule: &str| {
            format!(
                "[[ignore]]\nfile = \"crates/a/src/legacy.rs\"\nrule = \"{rule}\"\nreason = \"a documented false positive here\"\nowner = \"o\"\nexpires = \"2026-08-01\"\n"
            )
        };
        assert!(parse("", allow_sql).is_ok());
        assert!(parse("no_sql_waivers = false", allow_sql).is_ok());
        let err = parse("no_sql_waivers = true", allow_sql).unwrap_err();
        assert!(err.contains("no_sql_waivers is on"), "{err}");
        for rule in [
            "raw-sql-in-adapter",
            "diesel-raw-escape",
            "sql-file-outside-migrations",
            "embed-migrations-outside-adapter",
            "unknown-db-sink",
            "unreachable-rust-file",
            "db-dependency-not-allowed",
        ] {
            assert!(
                parse("no_sql_waivers = true", &ignore(rule)).is_err(),
                "{rule}"
            );
            assert!(
                parse("", &ignore(rule)).is_ok(),
                "{rule}: without the switch an [[ignore]] is a plain waiver"
            );
        }
        assert!(parse("no_sql_waivers = true", &ignore("infra-literal-url")).is_ok());

        // the lists of modules and operators
        assert!(
            parse(
                "sql_binding_globs = [\"crates/a/src/tx.rs\", \"crates/a/src/functions.rs\"]",
                ""
            )
            .is_ok()
        );
        assert!(parse("sql_binding_globs = [\"crates/*\"]", "").is_err());
        assert!(parse("process_spawn_globs = [\"**\"]", "").is_err());
        assert!(
            parse(
                "sql_operator_tokens = [\"~\", \"!~*\", \"#>>\", \"||\"]",
                ""
            )
            .is_ok()
        );
        for bad in [
            "\"LIKE\"",
            "\" ~ \"",
            "\"\"",
            "\"a~\"",
            "\"::text\"",
            "\"::jsonb \"",
        ] {
            assert!(
                parse(&format!("sql_operator_tokens = [{bad}]"), "").is_err(),
                "{bad}"
            );
        }
        // S-RAW-0d: `::jsonb` is the one cast token
        assert!(parse("sql_operator_tokens = [\"~\", \"::jsonb\"]", "").is_ok());

        // S-RAW-0d: the library is a list of concrete `.rs` files that the binding list names
        let library = |binding: &str, lib: &str| {
            parse(
                &format!("sql_binding_globs = [{binding}]\nsql_library_files = [{lib}]"),
                "",
            )
        };
        assert!(
            library(
                "\"crates/a/src/functions.rs\", \"crates/a/src/tx.rs\"",
                "\"crates/a/src/functions.rs\""
            )
            .is_ok()
        );
        for lib in [
            "\"crates/a/src/other.rs\"",
            "\"crates/a/src/*.rs\"",
            "\"crates/a/src/functions.rs\", \"crates/a/src/functions.rs\"",
            "\"/crates/a/src/functions.rs\"",
            "\"crates/a/src/../src/functions.rs\"",
            "\"crates/a/src/functions.txt\"",
            "\"functions.rs\"",
            "\"\"",
        ] {
            assert!(
                library("\"crates/a/src/functions.rs\"", lib).is_err(),
                "{lib}"
            );
        }
        // a glob is refused even when the binding list names the very same glob (the library is a list of files)
        assert!(
            library("\"crates/a/src/fun*.rs\"", "\"crates/a/src/fun*.rs\"").is_err(),
            "a glob in the library list"
        );
        assert!(
            library("\"crates/a/src/fun*.rs\"", "\"crates/a/src/functions.rs\"").is_err(),
            "a file that only a glob of the binding list matches is not named by it"
        );

        // [[db_crate_allow]]
        let allow = |manifest: &str, crates: &str, approval: &str| {
            format!(
                "[[db_crate_allow]]\nmanifest = \"{manifest}\"\ncrates = {crates}\nreason = \"the one driver of this crate\"\napproval = \"{approval}\"\nowner = \"o\"\n"
            )
        };
        assert!(
            parse(
                "",
                &allow("crates/a/Cargo.toml", "[\"diesel\"]", "VEZHA-29")
            )
            .is_ok()
        );
        for (manifest, crates, approval) in [
            ("crates/a/src/lib.rs", "[\"diesel\"]", "VEZHA-29"),
            ("crates/*/Cargo.toml", "[\"diesel\"]", "VEZHA-29"),
            ("../Cargo.toml", "[\"diesel\"]", "VEZHA-29"),
            ("crates/a/Cargo.toml", "[]", "VEZHA-29"),
            ("crates/a/Cargo.toml", "[\"diesel\"]", "the owner said so"),
        ] {
            assert!(
                parse("", &allow(manifest, crates, approval)).is_err(),
                "{manifest} {crates} {approval}"
            );
        }
        let twice = format!(
            "{}{}",
            allow("crates/a/Cargo.toml", "[\"diesel\"]", "VEZHA-29"),
            allow("crates/a/Cargo.toml", "[\"rusqlite\"]", "VEZHA-29")
        );
        assert!(parse("", &twice).is_err());

        // [[rust_out_of_scope]]
        let scope = |dir: &str| {
            format!(
                "[[rust_out_of_scope]]\ndir = \"{dir}\"\nreason = \"a separate Cargo workspace\"\napproval = \"VEZHA-29\"\nowner = \"o\"\n"
            )
        };
        assert!(parse("", &scope("agent")).is_ok());
        assert!(parse("", &scope("tools/arch-check")).is_ok());
        for bad in ["agent/*", "/agent", "agent/", "../agent", ""] {
            assert!(parse("", &scope(bad)).is_err(), "{bad}");
        }

        // [[inert_connection_impl]] (S-RAW-0f)
        let inert = |file: &str, type_name: &str, tokens: &str, approval: &str| {
            format!(
                "[[inert_connection_impl]]\nfile = \"{file}\"\ntype = \"{type_name}\"\ntokens = \"{tokens}\"\nreason = \"keeps the text of a script, runs nothing\"\napproval = \"{approval}\"\nowner = \"o\"\n"
            )
        };
        let tokens = "impl diesel : : connection : : SimpleConnection for Recorder { }";
        assert!(parse("", &inert("crates/a/src/migrator.rs", "Recorder", tokens, "VEZHA-29")).is_ok());
        for (file, type_name, tokens, approval) in [
            ("crates/a/src/*.rs", "Recorder", tokens, "VEZHA-29"),
            ("/crates/a/src/m.rs", "Recorder", tokens, "VEZHA-29"),
            ("crates/a/../m.rs", "Recorder", tokens, "VEZHA-29"),
            ("crates/a/src/m.sql", "Recorder", tokens, "VEZHA-29"),
            ("crates/a/src/m.rs", "", tokens, "VEZHA-29"),
            ("crates/a/src/m.rs", "a::Recorder", tokens, "VEZHA-29"),
            ("crates/a/src/m.rs", "Recorder", "", "VEZHA-29"),
            ("crates/a/src/m.rs", "Recorder", "fn x ( )", "VEZHA-29"),
            ("crates/a/src/m.rs", "Recorder", " impl x", "VEZHA-29"),
            ("crates/a/src/m.rs", "Recorder", tokens, "the owner said so"),
        ] {
            assert!(
                parse("", &inert(file, type_name, tokens, approval)).is_err(),
                "{file} {type_name} {tokens} {approval}"
            );
        }
        let twice = format!(
            "{}{}",
            inert("crates/a/src/m.rs", "Recorder", tokens, "VEZHA-29"),
            inert("crates/a/src/m.rs", "Recorder", tokens, "VEZHA-29")
        );
        assert!(parse("", &twice).is_err());
    }

    #[test]
    fn narrow_globs() {
        for ok in [
            "rust-backend/crates/x/src/legacy.rs",
            "rust-backend/crates/x/src/*_helper.rs",
            "rust-backend/crates/**/legacy.rs",
            "rust-backend/src/**/legacy.rs",
        ] {
            assert!(check_waiver_glob("w", ok).is_ok(), "{ok}");
        }
        for bad in [
            "**",
            "rust-backend/**",
            "*.rs",
            "a.rs",
            "src/*.rs",
            "**/legacy.rs",
            "rust-backend/**/*.rs",
            "rust-backend/crates/*/src/a.rs",
            "rust-backend/a/**/b/**/c.rs",
            "rust-backend/**/b/c.rs",
            "rust-backend//a.rs",
            "",
        ] {
            assert!(check_waiver_glob("w", bad).is_err(), "{bad}");
        }
    }
}
