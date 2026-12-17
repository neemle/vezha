//! Test support of the adapter: the disposable Postgres (`VEZHA_TEST_DATABASE_URL`, the variable of the backend's own
//! database tier: see rust-backend/TESTING.md, section 2) and the fault-injecting endpoint (`fault.rs`).
#![allow(dead_code, unused_imports)]
pub mod accounts_db;
pub mod admin_read_db;
pub mod audit_db;
pub mod channels_db;
pub mod fault;
pub mod favorites_db;
pub mod licences_db;
pub mod mcp_db;
pub mod migrator_db;
pub mod netfault;
pub mod personal_db;
pub mod policy_db;
pub mod qa_hole;
pub mod qa_s9b;
pub mod sraw7_db;

use std::time::Duration;

use diesel::sql_types::{Double, Integer, Text};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::{PgConfig, PgPool};

diesel::define_sql_function! { fn pg_backend_pid() -> Integer; }
diesel::define_sql_function! { fn pg_sleep(secs: Double) -> Text; }
diesel::define_sql_function! { fn current_setting(name: Text) -> Text; }

/// The reason of every `#[ignore]` of a test that needs the server.
pub const NEEDS_DATABASE: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

/// The admin URL of the disposable server. A host that is not this machine needs `VEZHA_TEST_DATABASE_ALLOW_REMOTE=1`
/// (the backend's harness has the same rule): a test run must never be pointed at a database that holds data by
/// accident. The pool, gate and error tests create no database and no table outside their session (temporary tables only);
/// the repository tests (PG1, `favorites_db`) create a database of their own, `vezha_pg1_<uuid>`, with the baseline schema,
/// and drop it when they are done.
pub fn database_url() -> String {
    let url = std::env::var("VEZHA_TEST_DATABASE_URL").expect(
        "VEZHA_TEST_DATABASE_URL (the disposable Postgres, rust-backend/TESTING.md section 2)",
    );
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split('/').next())
        .and_then(|authority| authority.rsplit('@').next())
        .map(|hostport| hostport.rsplit_once(':').map_or(hostport, |(h, _)| h))
        .unwrap_or("");
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    assert!(
        local || std::env::var("VEZHA_TEST_DATABASE_ALLOW_REMOTE").as_deref() == Ok("1"),
        "the test database host is not local: set VEZHA_TEST_DATABASE_ALLOW_REMOTE=1 if it is disposable"
    );
    url
}

/// The code of a script of the one-open migration as its statements run when no open key is held twice (VEZHA-208
/// E-INC-7, F-QA6-2): the `--` comment lines gone, every `\if :the_keys_collide` block (the retry passes) skipped and
/// the `\else` of the last one taken, a line `\gset` turned into the `;` that ends the statement before it. A script
/// with no backslash line comes back as its code. Any other backslash line is refused: a new meta-command has to be
/// understood here before a test splits the script at its `;`.
pub fn psql_script_code(script: &str) -> String {
    let mut code = String::new();
    // one entry per open `\if`: (is this branch taken, is the enclosing code taken, what the condition read)
    let mut open: Vec<(bool, bool, bool)> = Vec::new();
    for line in script.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("--") {
            continue;
        }
        let active = open.last().is_none_or(|&(taken, _, _)| taken);
        if let Some(condition) = trimmed.strip_prefix("\\if ") {
            // E-INC-8: `true` is the gate of the first lines (an older psql stops there) and `:the_columns_are_missing` guards the
            // three `ALTER TABLE`s: both are TAKEN here (they are statements the script runs on a table that lacks the columns);
            // the retry passes (`:the_keys_collide`) are not
            let read = match condition.trim() {
                "true" | ":the_columns_are_missing" => true,
                ":the_keys_collide" => false,
                other => panic!("an `\\if` this helper does not know: {other}"),
            };
            open.push((active && read, active, read));
        } else if trimmed == "\\else" {
            let (_, enclosing, read) = open.pop().expect("an `\\else` with no `\\if`");
            open.push((enclosing && !read, enclosing, read));
        } else if trimmed == "\\endif" {
            open.pop().expect("an `\\endif` with no `\\if`");
        } else if !active || trimmed.starts_with("\\echo ") || trimmed == "\\set ON_ERROR_STOP on" {
            continue;
        } else if trimmed == "\\gset" {
            code.push_str(";\n");
        } else if trimmed.starts_with('\\') {
            panic!("a meta-command this helper does not know: {trimmed}");
        } else {
            code.push_str(line);
            code.push('\n');
        }
    }
    assert!(open.is_empty(), "an `\\if` that is never closed");
    code
}

/// A configuration against `url` with short, test-sized bounds.
pub fn config(url: &str, max_size: usize) -> PgConfig {
    let mut c = PgConfig::new(url, max_size).expect("a usable connection string");
    c.acquire_timeout = Duration::from_secs(3);
    c.connect_timeout = Duration::from_secs(3);
    c.unauthenticated_timeout = Duration::from_secs(3);
    c.recycle_timeout = Duration::from_secs(1);
    c.reconnect_backoff = Duration::ZERO;
    c
}

pub async fn pid(conn: &mut AsyncPgConnection) -> i32 {
    diesel::select(pg_backend_pid())
        .get_result::<i32>(conn)
        .await
        .expect("pg_backend_pid")
}
