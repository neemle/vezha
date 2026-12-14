//! S-RAW-0, rule `sql-file-outside-migrations`: SQL kept in a file is SQL outside the one place the ground rule allows
//! ("no direct database mutation outside migrations"): the migrations directory of the Postgres adapter
//! (`settings.sql_migration_globs`) and, by EXACT path, the operator scripts of `[[sql_file_allow]]` (decision D6 of the
//! raw-SQL removal plan: scripts run by hand with `psql`, never by the application).
//!
//! Two detections share the rule:
//!   * a file: every `*.sql` / `*.psql` (also `.pgsql`, `.plpgsql`, `.ddl`) file of the tree that is neither under a
//!     migrations glob nor listed. The walk is of the working tree, not of the git index, so an untracked file in a
//!     developer checkout is found as early as a tracked one in CI; `.git`, `target`, `node_modules`, a nested git
//!     checkout and the configured `sql_file_skip_dirs` are not entered;
//!   * `include_str!` / `include_bytes!` of such a file in production Rust code (the visitor calls [`resolve_include`] and
//!     [`in_migrations`]): the finding sits on the `.rs` file.

use crate::config::Config;
use crate::{Finding, glob, rules};
use std::collections::BTreeSet;

/// Extensions that make a file a SQL file (compared lower-cased). S-RAW-0b (QA finding 8): `.dml`, `.sqlx`, `.sqlt` and the
/// Oracle PL/SQL file kinds were not on the list.
pub const SQL_EXTENSIONS: &[&str] = &[
    "sql", "psql", "pgsql", "plpgsql", "ddl", "dml", "sqlx", "sqlt", "pls", "pks", "pkb", "plsql",
];

/// Is this file name a SQL file? Every dot-separated component after the stem is tried, so that a template or a copy
/// (`x.sql.txt`, `x.sql.j2`, `x.sql.bak`) is a SQL file too; a Rust file (`x.sql.rs`) is Rust and is read as Rust.
pub fn has_sql_ext(name: &str) -> bool {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut parts = file.split('.');
    let _stem = parts.next();
    let exts: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
    if exts.last().is_some_and(|e| e == "rs") {
        return false;
    }
    exts.iter().any(|e| SQL_EXTENSIONS.contains(&e.as_str()))
}

/// Does the LAST component of a name say SQL (`migrations/seed.sql`)? The test for a string literal: a literal such as
/// `db.sqlx.example.com` is a host name, not a file.
pub fn ends_with_sql_ext(name: &str) -> bool {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    file.rsplit_once('.')
        .is_some_and(|(_, ext)| SQL_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Does a repository-relative path lie under one of the migrations globs?
pub fn in_migrations(globs: &[String], rel: &str) -> bool {
    globs.iter().any(|g| glob::matches(g, rel))
}

/// Lexical normalisation of a `/` path; `None` when it climbs above its start (`..` with nothing left to pop).
fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// The repository-relative path an `include_str!("<literal>")` in `file_rel` names. The literal is relative to the
/// including file; with `manifest_dir` (the argument mentions `env!("CARGO_MANIFEST_DIR")`, the usual
/// `concat!(env!(..), "/migrations/x.sql")`) it is relative to the crate directory instead and its leading `/` is the
/// join. `None`: it cannot be resolved (an absolute path, or one that leaves the repository), which the caller treats as
/// outside the migrations.
pub fn resolve_include(
    file_rel: &str,
    crate_dir: &str,
    literal: &str,
    manifest_dir: bool,
) -> Option<String> {
    let literal = literal.replace('\\', "/");
    let base = if manifest_dir {
        crate_dir.to_string()
    } else {
        if literal.starts_with('/') {
            return None;
        }
        file_rel
            .rsplit_once('/')
            .map_or(String::new(), |(dir, _)| dir.to_string())
    };
    let joined = if base.is_empty() {
        literal
    } else {
        format!("{base}/{}", literal.trim_start_matches('/'))
    };
    normalize(&joined)
}

/// The findings of the file half of the rule. `universe` is the list of every file of the repository (`files::list`: the walk of
/// the tree united with `git ls-files`; `target` and `node_modules` are skipped only where they are build output, dot-directories
/// are entered). A `[[sql_file_allow]]` entry that names no file of the tree stops the run (exit 2): a dead allowance would let a
/// file of that name come back unnoticed, so the list is kept equal to reality.
pub fn scan(config: &Config, universe: &[String]) -> Vec<Finding> {
    let files: Vec<String> = universe
        .iter()
        .filter(|f| has_sql_ext(f))
        .cloned()
        .collect();
    let found: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    for allow in &config.sql_file_allow {
        if !found.contains(allow.file.as_str()) {
            crate::die(&format!(
                "[[sql_file_allow]] {} names no SQL file of the tree: remove the entry (an allowance for a file that is gone would admit it again unseen)",
                allow.file
            ));
        }
    }
    let allowed: BTreeSet<&str> = config
        .sql_file_allow
        .iter()
        .map(|a| a.file.as_str())
        .collect();
    files
        .iter()
        .filter(|f| {
            !allowed.contains(f.as_str()) && !in_migrations(&config.settings.sql_migration_globs, f)
        })
        .map(|f| Finding {
            rule: rules::SQL_FILE_OUTSIDE_MIGRATIONS,
            file: f.clone(),
            line: 0,
            message: "SQL file outside the migrations directory (the only place SQL may live; operator scripts need a [[sql_file_allow]] entry)".into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_extensions() {
        for yes in [
            "a.sql",
            "x/y/Z.SQL",
            "a.psql",
            "a.pgsql",
            "a.plpgsql",
            "a.ddl",
            ".sql",
            "a.b.sql",
            "c\\d.sql",
            // S-RAW-0b (QA finding 8): other extensions, and a SQL extension that is not the last component
            "a.dml",
            "a.sqlx",
            "a.sqlt",
            "a.pls",
            "x.sql.txt",
            "x.sql.j2",
            "x.SQL.bak",
            "dir/x.psql.template",
        ] {
            assert!(has_sql_ext(yes), "{yes}");
        }
        for no in [
            "a.rs",
            "sql",
            "a.sql.rs",
            "a.sqlite",
            "a.txt",
            "x.sql/y",
            "",
            "sql.txt",
            "mysql.txt",
        ] {
            assert!(!has_sql_ext(no), "{no}");
        }
        // a string literal is judged by its last component only (a host name is not a file)
        assert!(ends_with_sql_ext("migrations/seed.sql"));
        assert!(ends_with_sql_ext("migrations/SEED.SQL"));
        assert!(!ends_with_sql_ext("db.sqlx.example.com"));
        assert!(!ends_with_sql_ext("x.sql.txt"));
    }

    #[test]
    fn includes_resolve_against_the_including_file_or_the_crate() {
        let r =
            |lit: &str, env: bool| resolve_include("crates/a/src/db/lib.rs", "crates/a", lit, env);
        assert_eq!(r("q.sql", false).as_deref(), Some("crates/a/src/db/q.sql"));
        assert_eq!(
            r("../../migrations/1/up.sql", false).as_deref(),
            Some("crates/a/migrations/1/up.sql")
        );
        assert_eq!(
            r("/migrations/1/up.sql", true).as_deref(),
            Some("crates/a/migrations/1/up.sql")
        );
        assert_eq!(r("/etc/q.sql", false), None);
        assert_eq!(r("../../../../../../q.sql", false), None);
        let g = vec!["crates/a/migrations/**".to_string()];
        assert!(in_migrations(&g, "crates/a/migrations/1/up.sql"));
        assert!(!in_migrations(&g, "crates/a/sql/1.sql"));
        assert!(!in_migrations(&g, "crates/b/migrations/1.sql"));
    }
}
