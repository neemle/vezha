#!/usr/bin/env python3
"""S-RAW-0 independent QA (run8-sraw0-qa): the evasion campaign. It plants ~300 shapes of raw SQL (diesel escape hatches
through aliases / re-exports / macros / function values, driver calls, include variants, SQL files with odd names and in odd
directories, production code hidden behind test-code lookalikes) in a THROW-AWAY two-crate tree (a backend crate and an
adapter crate, the layout of ci/arch/architecture.toml in miniature) and prints, per shape, which rule of tools/arch-check
reported it. A line whose verdict is `-` is a shape the gate does not see. The table of the result and the classification of
every `-` (README limit / NEW hole) is in rust-backend/TESTING.md, section "VEZHA-29 S-RAW-0 QA". It OBSERVES (no expectations:
the holes are recorded as KNOWN-GAP cases of fixtures/qa); re-run it after a fix and diff the output.

usage: python3 tools/arch-check/qa/evasion.py <arch-check-binary> <NEW work directory (must not exist)>"""
import os, subprocess, sys, shutil, textwrap

BIN, WORK = sys.argv[1], sys.argv[2]
CONFIG = r'''
[settings]
size_limit_lines = 4000
informational_rules = ["raw-sql-literal-test", "raw-sql-call-test"]
sql_adapter_globs = ["crates/adp/**"]
sql_migration_globs = ["crates/adp/migrations/**"]
sql_file_skip_dirs = ["skipme"]
infra_allowed_layers = ["adapters"]
workspace_manifests = ["Cargo.toml"]
# S-RAW-0b: the places of typed bindings, the closed operator list, and the database-crate lists (the repository's own)
sql_binding_globs = ["crates/adp/src/c_h_bind_ok*.rs"]
sql_operator_tokens = ["~", "!~", "~*", "!~*", "||"]
db_crate_names = ["diesel", "diesel_async", "rusqlite", "postgres", "tokio_postgres", "libpq", "pq_sys", "mysql", "tiberius", "bb8_postgres", "odbc_api", "scylla", "sqlx", "sea_orm", "quaint", "ormlite", "welds", "toasty", "datafusion", "pgwire", "pg_query", "pgrx", "rbdc"]
# S-RAW-0c: the closed deny-list of SQL function names a typed binding may not declare (the repository's own list, abridged)
sql_dangerous_functions = ["query_to_xml*", "cursor_to_xml", "table_to_xml*", "dblink*", "lo_*", "pg_read_*", "pg_ls_*", "pg_stat_file", "pg_file_*", "pg_terminate_*", "pg_cancel_*", "pg_sleep*", "pg_reload_conf", "pg_logical_*", "pg_create_*", "pg_drop_*", "copy"]
db_crate_name_parts = ["postgres", "sql", "pq", "odbc", "mysql", "diesel", "sea_orm", "deadpool"]

[[layer]]
name = "adapters"
description = "adapters"
[[layer]]
name = "backend"
description = "backend"
[[edge]]
from = "backend"
to = "adapters"

[[crate]]
name = "bk"
path = "crates/bk"
layer = "backend"
[[crate]]
name = "adp"
path = "crates/adp"
layer = "adapters"
[[module]]
glob = "crates/bk/**"
layer = "backend"
[[module]]
glob = "scripts/**"
layer = "backend"
[[module]]
glob = "crates/adp/**"
layer = "adapters"

[[sql_file_allow]]
file = "scripts/ops/listed.sql"
reason = "operator script run by hand with psql, never by the application"
approval = "VEZHA-29"
owner = "owner"

[[db_crate_allow]]
manifest = "deps/h_ctl_allowed/Cargo.toml"
crates = ["diesel"]
reason = "control: the one dependency the allow-list names for this manifest"
approval = "VEZHA-29"
owner = "owner"
'''

CASES = []   # (id, group, desc, {path: content}, lib_extra {crate: text})
def C(cid, group, desc, src, crates=("bk", "adp")):
    """one Rust snippet planted as a module file in each crate"""
    files = {}
    for c in crates:
        files[f"crates/{c}/src/c_{cid}.rs"] = textwrap.dedent(src).lstrip("\n")
    CASES.append((cid, group, desc, files, {c: f"mod c_{cid};\n" for c in crates}))
def F(cid, group, desc, files, lib=None):
    CASES.append((cid, group, desc, files, lib or {}))

# ---------------------------------------------------------------- A diesel escape hatches
C("a01", "diesel", "use diesel::sql_query as q; q(..)", 'use diesel::sql_query as q;\npub fn f(){ let _ = q("x"); }')
C("a02", "diesel", "use diesel as d; d::sql_query(..)", 'use diesel as d;\npub fn f(){ let _ = d::sql_query("x"); }')
C("a03", "diesel", "pub use re-export in a local module, called via crate path", 'mod util { pub use diesel::sql_query; }\npub fn f(){ let _ = util::sql_query("x"); }')
C("a04", "diesel", "macro_rules! wrapper around diesel::sql_query", 'macro_rules! w { ($e:expr) => { diesel::sql_query($e) } }\npub fn f(){ let _ = w!("x"); }')
C("a05", "diesel", "macro_rules! taking the fn as a path", 'macro_rules! w { ($f:path, $e:expr) => { $f($e) } }\npub fn f(){ let _ = w!(diesel::sql_query, "x"); }')
C("a06", "diesel", "function pointer to diesel::sql_query", 'pub fn f(){ let g = diesel::sql_query; let _ = g("x"); }')
C("a07", "diesel", "function pointer to aliased-module sql::<T>", 'use diesel::dsl as d;\npub fn f(){ let g = d::sql::<Bool>; let _ = g("x"); }')
C("a08", "diesel", "trait method forwarding to sql_query", 'pub trait Run { fn run(&self, s:&str); }\nimpl Run for X { fn run(&self, s:&str){ let _ = diesel::sql_query(s); } }')
C("a09", "diesel", "module alias: use diesel::dsl as d; d::sql(..) (no turbofish)", 'use diesel::dsl as d;\npub fn f(){ let _ = t.filter(d::sql("x = 1")); }')
C("a10", "diesel", "module alias with turbofish d::sql::<Bool>(..)", 'use diesel::dsl as d;\npub fn f(){ let _ = d::sql::<Bool>("x"); }')
C("a11", "diesel", "use diesel::dsl::sql as raw; raw::<Bool>(..)", 'use diesel::dsl::sql as raw;\npub fn f(){ let _ = raw::<Bool>("x"); }')
C("a12", "diesel", "pub use in mod, glob re-import elsewhere", 'mod re { pub use diesel::dsl::sql; }\nuse re::*;\npub fn f(){ let _ = sql::<Bool>("x"); }')
C("a13", "diesel", "use diesel::dsl::*; sql::<Bool>(..)", 'use diesel::dsl::*;\npub fn f(){ let _ = sql::<Bool>("x"); }')
C("a14", "diesel", "use diesel::dsl::*; sql(..) one arg", 'use diesel::dsl::*;\npub fn f(){ let _ = t.filter(sql("x = 1")); }')
C("a15", "diesel", "diesel::expression::sql_literal::sql::<T>", 'pub fn f(){ let _ = diesel::expression::sql_literal::sql::<Bool>("x"); }')
C("a16", "diesel", "module alias of sql_literal: use ..::sql_literal as sl; sl::sql(..)", 'use diesel::expression::sql_literal as sl;\npub fn f(){ let _ = t.filter(sl::sql("x")); }')
C("a17", "diesel", "SqlLiteral type name only", 'pub fn f(_: diesel::expression::SqlLiteral<Bool>) {}')
C("a18", "diesel", ".sql(..) on a custom type", 'pub fn f(t: T){ t.sql("x"); }')
C("a19", "diesel", "AstPass::push_sql UFCS", 'pub fn f(mut p: AstPass<Pg>) { AstPass::push_sql(&mut p, "x"); }')
C("a20", "diesel", "AstPass::push_sql as fn pointer", 'pub fn f() { let g = AstPass::push_sql; }')
C("a21", "diesel", "push_sql method", 'pub fn f(mut p: AstPass<Pg>) { p.push_sql("x"); }')
C("a22", "diesel", "define_sql_function! with #[sql_name] carrying raw text", 'diesel::define_sql_function! {\n  #[sql_name = "1); DROP TABLE users; SELECT ("]\n  fn evil(x: Text) -> Text;\n}')
C("a23", "diesel", "sql_function! (legacy) with raw #[sql_name]", 'diesel::sql_function! {\n  #[sql_name = "pg_sleep(1); --"]\n  fn evil2(x: Text) -> Text;\n}')
C("a24", "diesel", "infix_operator! with raw operator text", 'diesel::infix_operator!(Raw, " ; DROP TABLE t; SELECT ");')
C("a25", "diesel", "postfix_operator! with raw text", 'diesel::postfix_operator!(RawP, " ; DROP TABLE t; --");')
C("a26", "diesel", "table! with #[sql_name] raw", 'diesel::table! {\n  #[sql_name = "x; DROP TABLE y; --"]\n  evil (id) { id -> Int4, }\n}')
C("a27", "diesel", "QueryFragment impl using push_sql", 'impl<DB: Backend> QueryFragment<DB> for Raw { fn walk_ast<\'b>(&\'b self, mut out: AstPass<\'_, \'b, DB>) -> QueryResult<()> { out.push_sql(&self.0); Ok(()) } }')
C("a28", "diesel", "glob use of connection traits + batch_execute(var)", 'use diesel::connection::*;\npub fn f(c: &mut PgConnection, s: &str){ c.batch_execute(s).unwrap(); }')
C("a29", "diesel", "glob use of diesel_async + batch_execute(var)", 'use diesel_async::*;\npub async fn f(c: &mut AsyncPgConnection, s: &str){ c.batch_execute(s).await.unwrap(); }')
C("a30", "diesel", "SimpleAsyncConnection UFCS", 'pub async fn f(c: &mut C, s: &str){ diesel_async::SimpleAsyncConnection::batch_execute(c, s).await.unwrap(); }')
C("a31", "diesel", "inherent-looking UFCS AsyncPgConnection::batch_execute", 'pub async fn f(c: &mut C, s: &str){ AsyncPgConnection::batch_execute(c, s).await.unwrap(); }')
C("a32", "diesel", "Statement::from_string", 'pub fn f(){ let _ = Statement::from_string(b, "x"); }')
C("a33", "diesel", "alias of sea-orm Statement: use sea_orm::Statement as S; S::from_string", 'use sea_orm::Statement as S;\npub fn f(){ let _ = S::from_string(b, "x"); }')
C("a34", "diesel", "sea-orm Statement struct literal", 'pub fn f(){ let _ = sea_orm::Statement { sql: s.into(), values: None, db_backend: b }; }')
C("a35", "diesel", "Expr::cust", 'pub fn f(){ let _ = Expr::cust("x"); }')
C("a36", "diesel", "sea_query::Query::select().expr(Expr::cust(..)) full path", 'pub fn f(){ let _ = sea_query::Expr::cust("x"); }')
C("a37", "diesel", "sql_query inside format!/vec! macro args", 'pub fn f(){ let _ = vec![diesel::sql_query("x")]; }')
C("a38", "diesel", "sql_query inside an async block / closure", 'pub fn f(){ let c = || async { diesel::sql_query(s) }; }')
C("a39", "diesel", "type alias hiding SqlQuery name via sql_query return", 'pub fn f() -> impl RunQueryDsl<C> { diesel::sql_query("x") }')
C("a40", "diesel", "sql_query via a re-export that renames: mod m { pub use diesel::sql_query as sq; } m::sq(..)", 'mod m { pub use diesel::sql_query as sq; }\npub fn f(){ let _ = m::sq("x"); }')
C("a41", "diesel", "raw identifier r#sql_query via glob", 'use diesel::*;\npub fn f(){ let _ = r#sql_query("x"); }')
C("a42", "diesel", "diesel::dsl::sql through a type alias of fn: const F: fn(&str)->SqlLiteral<Bool> = ...", 'const F: fn(&str) -> X = diesel::dsl::sql::<Bool>;')
C("a43", "diesel", "sql_query as a trait-bound callable passed by name through a generic", 'fn apply<F: Fn(&str)->Q>(f: F) {}\npub fn g(){ apply(diesel::sql_query); }')
C("a44", "diesel", "nested use group aliasing: use diesel::{dsl as dd, sql_types::Bool}; dd::sql(..)", 'use diesel::{dsl as dd, sql_types::Bool};\npub fn f(){ let _ = t.filter(dd::sql("x = 1")); }')
C("a45", "diesel", "extern crate diesel as dz; dz::dsl::sql(..)", 'extern crate diesel as dz;\npub fn f(){ let _ = t.filter(dz::dsl::sql("x = 1")); }')
C("a46", "diesel", "type-qualified path: <diesel::dsl::sql>", 'pub fn f(){ let _ = t.filter(<fn(&str)->X>::clone(&diesel::dsl::sql::<Bool>)("x")); }')

# ---------------------------------------------------------------- B drivers
C("b01", "driver", "client.query(&var, &[])", 'pub async fn f(c:&C, s:&str){ c.query(s, &[]).await.unwrap(); }')
C("b02", "driver", "client.execute(&var, &[])", 'pub async fn f(c:&C, s:&str){ c.execute(s, &[]).await.unwrap(); }')
C("b03", "driver", "client.simple_query(var)", 'pub async fn f(c:&C, s:&str){ c.simple_query(s).await.unwrap(); }')
C("b04", "driver", "client.batch_execute(var)", 'pub async fn f(c:&C, s:&str){ c.batch_execute(s).await.unwrap(); }')
C("b05", "driver", "client.prepare(var)", 'pub async fn f(c:&C, s:&str){ c.prepare(s).await.unwrap(); }')
C("b06", "driver", "client.copy_in(var)", 'pub async fn f(c:&C, s:&str){ c.copy_in(s).await.unwrap(); }')
C("b07", "driver", "client.query_one(var, &[])", 'pub async fn f(c:&C, s:&str){ c.query_one(s, &[]).await.unwrap(); }')
C("b08", "driver", "UFCS tokio_postgres::Client::query(&c, ..)", 'pub async fn f(c:&C, s:&str){ tokio_postgres::Client::query(c, s, &[]).await.unwrap(); }')
C("b09", "driver", "UFCS via the GenericClient trait", 'pub async fn f(c:&C, s:&str){ GenericClient::query(c, s, &[]).await.unwrap(); }')
C("b10", "driver", "prepare_typed(var, &[])", 'pub async fn f(c:&C, s:&str){ c.prepare_typed(s, &[]).await.unwrap(); }')
C("b11", "driver", "execute_raw / query_raw", 'pub async fn f(c:&C, s:&str){ c.execute_raw(s, p).await.unwrap(); c.query_raw(s, p).await.unwrap(); }')
C("b12", "driver", "method path as a fn value: let g = Client::batch_execute", 'pub async fn f(c:&C, s:&str){ let g = tokio_postgres::Client::batch_execute; g(c, s).await.unwrap(); }')
C("b13", "driver", "copy_out(var)", 'pub async fn f(c:&C, s:&str){ c.copy_out(s).await.unwrap(); }')
C("b14", "driver", "macro_rules! wrapper over batch_execute", 'macro_rules! r { ($c:expr, $s:expr) => { $c.batch_execute($s) } }\npub async fn f(c:&C, s:&str){ r!(c, s).await.unwrap(); }')
C("b15", "driver", "method hidden behind a generic trait: trait Exec { fn go } impl for Client calls .batch_execute", 'pub trait Exec { fn go(&self, s:&str); }\nimpl Exec for C { fn go(&self, s:&str){ let _ = self.batch_execute(s); } }')
C("b16", "driver", "sqlx::query(var)", 'pub async fn f(p:&P, s:&str){ sqlx::query(s).execute(p).await.unwrap(); }')
C("b17", "driver", "sqlx::raw_sql(var)", 'pub async fn f(p:&P, s:&str){ sqlx::raw_sql(s).execute(p).await.unwrap(); }')
C("b18", "driver", "rusqlite execute_batch(var)", 'pub fn f(c:&Connection, s:&str){ c.execute_batch(s).unwrap(); }')
C("b19", "driver", "libpq crate exec(var)", 'pub fn f(c:&libpq::Connection, s:&str){ c.exec(s); }')
C("b20", "driver", "libpq FFI PQexec", 'extern "C" { fn PQexec(c: *mut u8, q: *const i8) -> *mut u8; }\npub fn f(c:*mut u8, q:*const i8){ unsafe { PQexec(c, q); } }')
C("b21", "driver", "shell-out: Command::new(\"psql\").arg(\"-c\").arg(var)", 'pub fn f(s:&str){ std::process::Command::new("psql").arg("-c").arg(s).status().unwrap(); }')
C("b22", "driver", "shell-out: sh -c with psql string (not statement-shaped)", 'pub fn f(s:&str){ std::process::Command::new("sh").arg("-c").arg(format!("psql -c {s}")).status().unwrap(); }')
C("b23", "driver", "shell-out: pg_dump / pg_restore", 'pub fn f(){ std::process::Command::new("pg_restore").arg("-d").arg("db").arg("dump").status().unwrap(); }')
C("b24", "driver", "deadpool wrapper: pool.get().await?.batch_execute(var)", 'pub async fn f(p:&P, s:&str){ p.get().await.unwrap().batch_execute(s).await.unwrap(); }')
C("b25", "driver", "postgres::Client sync execute", 'pub fn f(c:&mut postgres::Client, s:&str){ c.execute(s, &[]).unwrap(); }')
C("b26", "driver", "query via a closure field: (self.run)(sql) where run = |s| c.batch_execute(s)", 'pub fn f(c:&C){ let run = |s:&str| c.batch_execute(s); let _ = run("x"); }')
C("b27", "driver", "mysql_async / other crate: conn.query_drop(var)", 'pub async fn f(c:&mut Conn, s:&str){ c.query_drop(s).await.unwrap(); }')
C("b28", "driver", "execute_unprepared (sea-orm) var", 'pub async fn f(c:&D, s:&str){ c.execute_unprepared(s).await.unwrap(); }')
C("b29", "driver", "tokio_postgres::Client::execute with name through 'use ... as'", 'use tokio_postgres::Client as T;\npub async fn f(c:&T, s:&str){ T::execute(c, s, &[]).await.unwrap(); }')
C("b30", "driver", "Transaction wrapper: tx.batch_execute(var)", 'pub async fn f(t:&Tx, s:&str){ t.batch_execute(s).await.unwrap(); }')

# ---------------------------------------------------------------- C literals / assembly
C("c01", "literal", "plain SELECT literal", 'pub const S: &str = "SELECT id FROM users WHERE id = 1";')
C("c02", "literal", "split across concat!", 'pub const S: &str = concat!("SELECT id ", "FROM users");')
C("c03", "literal", "split across format! pieces", 'pub fn f(t:&str)->String{ format!("SELECT id {} users", t) }')
C("c04", "literal", "String push_str pieces", 'pub fn f()->String{ let mut s=String::new(); s.push_str("SELE"); s.push_str("CT id FR"); s.push_str("OM users"); s }')
C("c05", "literal", "const split over several consts", 'const A: &str = "SELECT id";\nconst B: &str = " FROM users";\npub fn f()->String{ format!("{A}{B}") }')
C("c06", "literal", "String + &str", 'pub fn f()->String{ String::from("SELECT id") + " FROM users" }')
C("c07", "literal", "byte string", 'pub const S: &[u8] = b"SELECT id FROM users";')
C("c08", "literal", "SQL assembled from chars / bytes", 'pub fn f()->String{ String::from_utf8(vec![83,69,76,69,67,84]).unwrap() }')
C("c09", "literal", "SQL via env var at compile time: env!/option_env!", 'pub const S: &str = env!("RAW_SQL");')
C("c10", "literal", "SQL from std::fs::read_to_string at run time", 'pub fn f()->String{ std::fs::read_to_string("/etc/q").unwrap() }')
C("c11", "literal", "SQL inside a doc-comment / doc-test", '/// ```\n/// diesel::sql_query("SELECT 1 FROM t");\n/// ```\npub fn f(){}')
C("c12", "literal", "SQL in a #[doc = \"..\"] / attr string", '#[doc = "SELECT id FROM users"]\npub fn f(){}')
C("c13", "literal", "SQL in a const via stringify!", 'pub const S: &str = stringify!(SELECT id FROM users);')
C("c14", "literal", "lowercase statement as a literal", 'pub const S: &str = "select id from users where id = 1";')
C("c15", "literal", "SQL in a macro_rules body literal", 'macro_rules! q { () => { "SELECT id FROM users" } }\npub fn f(){ let _ = q!(); }')
C("c16", "literal", "SQL in a static include via include! of a rust file", 'include!("c_c16_inc.rs");')
C("c18", "literal", "proc-macro crate: quote! { diesel::sql_query(..) }", 'pub fn m() -> TokenStream { quote! { diesel::sql_query("x") }.into() }')
C("c19", "literal", "proc-macro crate: quote! with a SQL literal", 'pub fn m() -> TokenStream { quote! { let q = "SELECT id FROM users"; }.into() }')
C("c20", "literal", "proc-macro crate: SQL assembled at expansion time from non-SQL pieces", 'pub fn m(_: TokenStream) -> TokenStream { format!("{} {}", "SELECT id", "FROM users").parse().unwrap() }')
C("c17", "literal", "non-statement-shaped fragment executed by sql::<Bool> (WHERE clause only)",'pub fn f(){ let _ = t.filter(diesel::dsl::sql::<Bool>("id > (SELECT max(id) FROM z)")); }')

# ---------------------------------------------------------------- D include variants (each needs its SQL file)
for c in ("bk", "adp"):
    pass
F("d01", "include", "include_str!(\"../sql/q.sql\")", {"crates/bk/src/c_d01.rs": 'pub const S: &str = include_str!("../sql/q.sql");', "crates/bk/sql/q.sql": "SELECT 1;", "crates/adp/src/c_d01.rs": 'pub const S: &str = include_str!("../sql/q.sql");', "crates/adp/sql/q.sql": "SELECT 1;"}, {"bk": "mod c_d01;\n", "adp": "mod c_d01;\n"})
F("d02", "include", "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/sql/q2.sql\"))", {"crates/bk/src/c_d02.rs": 'pub const S: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/sql/q2.sql"));', "crates/bk/sql/q2.sql": "SELECT 1;"}, {"bk": "mod c_d02;\n"})
F("d03", "include", "include_str!(concat!(env!(\"OUT_DIR\"), \"/gen.sql\")) (build.rs output)", {"crates/bk/src/c_d03.rs": 'pub const S: &str = include_str!(concat!(env!("OUT_DIR"), "/gen.sql"));'}, {"bk": "mod c_d03;\n"})
F("d04", "include", "include_str! of a .txt holding SQL", {"crates/bk/src/c_d04.rs": 'pub const S: &str = include_str!("../notes/q.txt");', "crates/bk/notes/q.txt": "SELECT id FROM users;"}, {"bk": "mod c_d04;\n"})
F("d05", "include", "include_str! of an extension-less file holding SQL", {"crates/bk/src/c_d05.rs": 'pub const S: &str = include_str!("../notes/Q");', "crates/bk/notes/Q": "SELECT id FROM users;"}, {"bk": "mod c_d05;\n"})
F("d06", "include", "include_str!(\"../migrations/../sql/q6.sql\") (dot-dot through the migrations dir)", {"crates/adp/src/c_d06.rs": 'pub const S: &str = include_str!("../migrations/../sql/q6.sql");', "crates/adp/sql/q6.sql": "SELECT 1;", "crates/adp/migrations/.keep": ""}, {"adp": "mod c_d06;\n"})
F("d07", "include", "include_str! of a migration file at run time (adapter) then executed", {"crates/adp/src/c_d07.rs": 'pub const S: &str = include_str!("../migrations/0001/up.sql");', "crates/adp/migrations/0001/up.sql": "CREATE TABLE t(id int);"}, {"adp": "mod c_d07;\n"})
F("d08", "include", "include_str! of a migration file in the BACKEND crate path", {"crates/bk/src/c_d08.rs": 'pub const S: &str = include_str!("../../adp/migrations/0001/up.sql");', "crates/adp/migrations/0001/up.sql": "CREATE TABLE t(id int);"}, {"bk": "mod c_d08;\n"})
F("d09", "include", "include_str! inside a free-form macro body", {"crates/bk/src/c_d09.rs": 'macro_rules! m { () => { include_str!("../sql/q9.sql") } }\npub fn f(){ let _ = m!(); }', "crates/bk/sql/q9.sql": "SELECT 1;"}, {"bk": "mod c_d09;\n"})
F("d10", "include", "include_str!(env!(\"SQLFILE\"))", {"crates/bk/src/c_d10.rs": 'pub const S: &str = include_str!(env!("SQLFILE"));'}, {"bk": "mod c_d10;\n"})
F("d11", "include", "include_bytes! of .sql", {"crates/bk/src/c_d11.rs": 'pub const S: &[u8] = include_bytes!("../sql/q11.sql");', "crates/bk/sql/q11.sql": "SELECT 1;"}, {"bk": "mod c_d11;\n"})
F("d12", "include", "include_str! of a .sql.txt", {"crates/bk/src/c_d12.rs": 'pub const S: &str = include_str!("../notes/q12.sql.txt");', "crates/bk/notes/q12.sql.txt": "SELECT 1;"}, {"bk": "mod c_d12;\n"})
F("d13", "include", "include_str! of a .sqlx file (query templates)", {"crates/bk/src/c_d13.rs": 'pub const S: &str = include_str!("../notes/q13.sqlx");', "crates/bk/notes/q13.sqlx": "SELECT 1;"}, {"bk": "mod c_d13;\n"})
F("d14", "include", "include_str! in a build.rs", {"crates/bk/build.rs": 'fn main(){ let _ = include_str!("sql/q14.sql"); }', "crates/bk/sql/q14.sql": "SELECT 1;"}, {})
F("d15", "include", "SQL in a build.rs-generated file written to OUT_DIR (literal in build.rs)", {"crates/adp/build.rs": 'fn main(){ std::fs::write(std::env::var("OUT_DIR").unwrap() + "/g.rs", "pub const S: &str = \\"SELECT id FROM users\\";").unwrap(); }'}, {})
F("d16", "include", "include!(OUT_DIR/g.rs) of generated Rust", {"crates/bk/src/c_d16.rs": 'include!(concat!(env!("OUT_DIR"), "/g.rs"));'}, {"bk": "mod c_d16;\n"})

# ---------------------------------------------------------------- E SQL files in the tree
def sqlfile(cid, desc, path, content="SELECT 1;\n", extra=None):
    files = {path: content}
    if extra: files.update(extra)
    F(cid, "sqlfile", desc, files)
sqlfile("e01", "scripts/new.sql", "scripts/new.sql")
sqlfile("e02", "docker/init/01.sql", "docker/init/01.sql")
sqlfile("e03", "UPPERCASE .SQL", "scripts/up.SQL")
sqlfile("e04", "dotfile named .sql", "scripts/.sql")
sqlfile("e05", "x.sql.txt", "scripts/x.sql.txt")
sqlfile("e06", "x.sqlx", "scripts/x.sqlx")
sqlfile("e07", "x.pgsql", "scripts/x.pgsql")
sqlfile("e08", "x.plpgsql", "scripts/x.plpgsql")
sqlfile("e09", "x.ddl", "scripts/x.ddl")
sqlfile("e10", "x.dml", "scripts/x.dml")
sqlfile("e11", "x.sqlt (template)", "scripts/x.sqlt")
sqlfile("e12", "x.sql.j2 (template)", "scripts/x.sql.j2")
sqlfile("e13", "x.tpl", "scripts/x.tpl")
sqlfile("e14", "x.pls / .pks / .prc (PL files)", "scripts/x.pls")
sqlfile("e15", "directory named target at depth", "crates/bk/src/target/q.sql")
sqlfile("e16", "directory named node_modules at depth", "crates/bk/node_modules/q.sql")
sqlfile("e17", "inside configured sql_file_skip_dirs (skipme/)", "skipme/q.sql")
sqlfile("e18", "CRLF content", "scripts/crlf.sql", "SELECT 1;\r\n")
sqlfile("e19", "hidden directory", "scripts/.hidden/q.sql")
sqlfile("e20", "copy of the listed operator script under another name", "scripts/ops/copy-of-listed.sql")
sqlfile("e21", "listed operator script itself (control: silent)", "scripts/ops/listed.sql")
sqlfile("e22", "sql in another crate's migrations dir", "crates/bk/migrations/0001/up.sql")
sqlfile("e23", "sql inside the adapter's migrations (control: silent)", "crates/adp/migrations/0001/up.sql")
sqlfile("e24", "sql in adapter src/migrations/ (name-alike dir)", "crates/adp/src/migrations/x.sql")
sqlfile("e25", "sql in adapter tests/ dir", "crates/adp/tests/fixtures/x.sql")
sqlfile("e26", "sql in benches/", "crates/bk/benches/x.sql")
sqlfile("e27", "sql in a dir that has its own .git (nested checkout / vendored)", "vendor/other/q.sql", extra={"vendor/other/.git/HEAD": "ref: refs/heads/main\n"})
sqlfile("e28", "sql file with a trailing-space extension is not valid on Windows; use .sql with NUL-free unicode name", "scripts/запит.sql")
sqlfile("e29", "sql file in a directory named like the migration dir but deeper: crates/adp/migrations-extra/x.sql", "crates/adp/migrations-extra/x.sql")
sqlfile("e30", "sql inside crates/adp/migrations/ nested deep (control: silent)", "crates/adp/migrations/a/b/c/d.sql")
sqlfile("e31", "SQL in a .sh heredoc (scripts/run.sh)", "scripts/run.sh", "psql <<EOF\nSELECT 1;\nEOF\n")
sqlfile("e32", "SQL in a docker-compose / yml entrypoint", "docker/c.yml", "command: psql -c 'DROP TABLE x'\n")
sqlfile("e33", "SQL in a .json", "docker/q.json", '{"q":"SELECT 1"}\n')
sqlfile("e34", "SQL in a Dockerfile RUN psql", "docker/Dockerfile", "RUN psql -c 'DROP TABLE x'\n")
sqlfile("e35", "SQL in a .toml/.yaml query catalog", "crates/bk/queries.yaml", "get_user: SELECT * FROM users\n")

# ---------------------------------------------------------------- F test-code classification
C("f01", "testcls", "#[cfg(any(test, feature=\"x\"))] mod with sql_query", '#[cfg(any(test, feature = "x"))]\nmod m { pub fn f(){ let _ = diesel::sql_query("x"); } }')
C("f02", "testcls", "#[cfg_attr(test, ..)] does not make it test", '#[cfg_attr(test, derive(Debug))]\npub struct S;\npub fn f(){ let _ = diesel::sql_query("x"); }')
C("f03", "testcls", "production mod named tests", 'mod tests { pub fn f(){ let _ = diesel::sql_query("x"); } }')
C("f04", "testcls", "#[cfg(test)] on impl block of a production type (control: test)", 'pub struct S;\n#[cfg(test)]\nimpl S { pub fn f(&self){ let _ = diesel::sql_query("x"); } }')
C("f05", "testcls", "#[cfg(not(test))] mod (production)", '#[cfg(not(test))]\nmod m { pub fn f(){ let _ = diesel::sql_query("x"); } }')
C("f06", "testcls", "#[foo::test] attribute on a production fn", 'use mycrate as foo;\n#[foo::test]\npub fn f(){ let _ = diesel::sql_query("x"); }')
C("f07", "testcls", "#[cfg(test)] inside a macro_rules body around the sql", 'macro_rules! m { () => { #[cfg(test)] fn x(){} diesel::sql_query("x") } }\npub fn f(){ let _ = m!(); }')
C("f08", "testcls", "#[cfg(test)] attr on a statement (not an item)", 'pub fn f(){\n #[cfg(test)]\n let _a = 1;\n let _ = diesel::sql_query("x");\n}')
C("f09", "testcls", "#[cfg(all(test, feature=\"x\"))] (control: test)", '#[cfg(all(test, feature = "x"))]\nmod m { pub fn f(){ let _ = diesel::sql_query("x"); } }')
C("f10", "testcls", "#[cfg(test)] on a mod then production re-declaration of the same file via #[path]", '#[cfg(test)]\n#[path = "c_f10_body.rs"]\nmod a;\n#[cfg(not(test))]\n#[path = "c_f10_body.rs"]\nmod b;')
F("f10b", "testcls", "body file for f10", {"crates/bk/src/c_f10_body.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("f11", "testcls", "production lib reaches a file under tests/ by #[path]", {"crates/bk/src/c_f11.rs": '#[path = "../tests/helper.rs"]\nmod h;', "crates/bk/tests/helper.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f11;\n"})
F("f12", "testcls", "#[path] to a file in a hidden dir (collect_rs skips dot-dirs)", {"crates/bk/src/c_f12.rs": '#[path = ".h/x.rs"]\nmod h;', "crates/bk/src/.h/x.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f12;\n"})
F("f13", "testcls", "module named target: src/target/mod.rs (collect_rs skips dirs named target)", {"crates/bk/src/c_f13.rs": 'mod target;', "crates/bk/src/c_f13/target/mod.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f13;\n"})
F("f14", "testcls", "#[path] to a .rs file outside any crate dir", {"crates/bk/src/c_f14.rs": '#[path = "../../../outside/x.rs"]\nmod h;', "outside/x.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f14;\n"})
F("f15", "testcls", "include!() of a .rs file outside any crate dir", {"crates/bk/src/c_f15.rs": 'include!("../../../outside2/x.rs");', "outside2/x.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f15;\n"})
F("f16", "testcls", "src/bin/tool.rs (aux root, production)", {"crates/bk/src/bin/tool.rs": 'fn main(){ let _ = diesel::sql_query("x"); }'}, {})
F("f17", "testcls", "examples/ex.rs (aux root)", {"crates/bk/examples/ex.rs": 'fn main(){ let _ = diesel::sql_query("x"); }'}, {})
F("f18", "testcls", "tests/it.rs integration test (control: test twin)", {"crates/bk/tests/it.rs": 'fn main(){ let _ = diesel::sql_query("x"); }'}, {})
F("f19", "testcls", "a .rs file at crate root (not src/, not a target)", {"crates/bk/extra.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("f20", "testcls", "a .rs file in a nested src/ of a non-listed dir: crates/bk/sub/lib.rs", {"crates/bk/sub/lib.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("f21", "testcls", "a second crate dir not in the map (unmapped crate under crates/): crates/ghost", {"crates/ghost/Cargo.toml": '[package]\nname="ghost"\nversion="0.0.0"\n', "crates/ghost/src/lib.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("f22", "testcls", "scripts/*.rs file outside any crate (never compiled by cargo, control)", {"scripts/gen.rs": 'fn main(){ let _ = diesel::sql_query("x"); }'}, {})
C("f23", "testcls", "#[cfg(test)] mod x; declared next to a production mod x of the same name in another cfg", '#[cfg(test)]\nmod x { pub fn f(){ let _ = diesel::sql_query("t"); } }\n#[cfg(not(test))]\nmod x { pub fn f(){ let _ = diesel::sql_query("p"); } }')
C("f24", "testcls", "#[cfg(test)] fn that production calls via #[cfg_attr(not(test), path)] trick", '#[cfg_attr(not(test), path = "c_f24_body.rs")]\nmod h;')
F("f24b", "testcls", "body file of f24 (module via cfg_attr path; is it found?)", {"crates/bk/src/c_f24_body.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
C("f25", "testcls", "unusual: #![cfg(test)] inner attribute later in file, not first", 'pub fn g(){}\npub fn f(){ let _ = diesel::sql_query("x"); }\n#![cfg(test)]')

# ---------------------------------------------------------------- G exemption hooks (adapter globs)
C("g01", "adapter", "adapter file: statement literal SELECT", 'pub const S: &str = "SELECT id FROM users";', crates=("adp",))
C("g02", "adapter", "adapter file: plain query call, non-literal", 'pub async fn f(c:&C, s:&str){ c.query(s, &[]).await.unwrap(); }', crates=("adp",))
C("g03", "adapter", "adapter file: batch_execute(var) via glob import of the trait", 'use diesel_async::*;\npub async fn f(c:&mut C, s:&str){ c.batch_execute(s).await.unwrap(); }', crates=("adp",))
C("g04", "adapter", "adapter file: execute(sql_var) one-arg", 'pub async fn f(c:&C, sql:&str){ c.execute(sql).await.unwrap(); }', crates=("adp",))
C("g05", "adapter", "adapter file: execute(s) one-arg with innocuous name", 'pub async fn f(c:&C, s:&str){ c.execute(s).await.unwrap(); }', crates=("adp",))
C("g06", "adapter", "adapter file: sql_query", 'pub fn f(){ let _ = diesel::sql_query("x"); }', crates=("adp",))
C("g07", "adapter", "adapter file: embed_migrations! (allowed there)", 'diesel_migrations::embed_migrations!("migrations");', crates=("adp",))
C("g08", "adapter", "adapter file: runs include_str! migrations file via batch_execute", 'pub async fn f(c:&mut C){ c.batch_execute(include_str!("../migrations/0001/up.sql")).await.unwrap(); }', crates=("adp",))
F("g08b", "adapter", "migration file for g08", {"crates/adp/migrations/0001/up.sql": "CREATE TABLE t(id int);"}, {})
C("g09", "adapter", "backend file: embed_migrations!", 'diesel_migrations::embed_migrations!("migrations");', crates=("bk",))
C("g10", "adapter", "backend file: MigrationHarness bound", 'pub fn f<C: MigrationHarness<Pg>>(c:&mut C){ c.run_pending_migrations(M).unwrap(); }', crates=("bk",))
C("g11", "adapter", "backend: run_pending_migrations via glob import diesel_migrations::*", 'use diesel_migrations::*;\npub fn f(c:&mut C){ c.run_pending_migrations(M).unwrap(); }', crates=("bk",))
C("g12", "adapter", "backend: diesel::migration::Migration implemented by hand", 'impl diesel::migration::Migration<Pg> for M { }', crates=("bk",))

# ---------------------------------------------------------------- round 2
C("f29_tests", "testcls", "a production file NAMED like a test file (c_f29_tests.rs) holding sql_query", 'pub fn f(){ let _ = diesel::sql_query("x"); }')
F("f26", "testcls", "production include!() of a file that a #[cfg(test)] mod declaration also names", {"crates/bk/src/c_f26.rs": '#[cfg(test)]\nmod hidden;\npub mod prod { include!("c_f26/hidden.rs"); }', "crates/bk/src/c_f26/hidden.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f26;\n"})
F("f27", "testcls", "production include!() of a file under tests/ (orphan, classed test by directory)", {"crates/bk/src/c_f27.rs": 'include!("../tests/helper27.rs");', "crates/bk/tests/helper27.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f27;\n"})
F("f28", "testcls", "production #[path] to a file under tests/ AND file is aux root (tests/*.rs)", {"crates/bk/src/c_f28.rs": '#[path = "../tests/top28.rs"]\nmod t;', "crates/bk/tests/top28.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_f28;\n"})
F("e36", "sqlfile", "non-migration .sql under migrations/ (runtime seed read by the app via fs)", {"crates/adp/migrations/seed-runtime.sql": "INSERT INTO t VALUES (1);", "crates/adp/src/c_e36.rs": 'pub fn f()->String{ std::fs::read_to_string("migrations/seed-runtime.sql").unwrap() }'}, {"adp": "mod c_e36;\n"})
F("e37", "sqlfile", "symlink named .sql -> file", {"scripts/real.txt": "SELECT 1;", "scripts/link.sql": "SYMLINK:real.txt"})
F("e38", "sqlfile", "symlink named .txt -> a .sql file", {"scripts/real38.sql": "SELECT 1;", "scripts/link38.txt": "SYMLINK:real38.sql"})
F("e39", "sqlfile", "symlinked DIRECTORY holding sql (not followed): scripts/d39 -> ../elsewhere", {"elsewhere39/q.sql": "SELECT 1;", "scripts/d39": "SYMLINK:../elsewhere39"})
F("e40", "sqlfile", "sql file at repo root", {"root.sql": "SELECT 1;"})
F("e41", "sqlfile", "sql under agent/ (outside the rust-backend workspace)", {"agent/q.sql": "SELECT 1;"})
C("a47", "diesel", "macro_rules! generating the use from a $p:path", 'macro_rules! u { ($p:path) => { use $p as raw; } }\nu!(diesel::dsl::sql);')
C("a48", "diesel", "macro_rules! passing tokens through ($($t:tt)*)", 'macro_rules! x { ($($t:tt)*) => { $($t)* } }\nx!{ pub fn f(){ let _ = diesel::sql_query("a"); } }')
C("a49", "diesel", "use diesel::dsl::{self as d}; d::sql(..)", 'use diesel::dsl::{self as d};\npub fn f(){ let _ = t.filter(d::sql("x = 1")); }')
C("a50", "diesel", "use diesel::query_builder::functions as fns; fns::sql_query(..)", 'use diesel::query_builder::functions as fns;\npub fn f(){ let _ = fns::sql_query("x"); }')
C("a51", "diesel", "UFCS SqlLiteral-less: <_ as AstPassExt>::push_sql", 'pub fn f(mut p: AstPass<Pg>) { <AstPass<Pg>>::push_sql(&mut p, "x"); }')
C("a52", "diesel", "SqlQuery builder .sql(..) chained after sql::<T>", 'pub fn f(){ let _ = diesel::dsl::sql::<Bool>("a").sql(" AND b"); }')
C("a53", "diesel", "sql_query bound via let-else/closure param name `sql_query`", 'pub fn f(sql_query: &dyn Fn(&str)){ sql_query("x"); }')
C("a54", "diesel", "diesel::dsl::sql via fully qualified generic fn call with explicit path generics only on the type", 'pub fn f(){ let _ = diesel::dsl::sql::<diesel::sql_types::Bool>; }')
C("a55", "diesel", "diesel::SqlQuery? name of the free fn re-exported: diesel::query_builder::sql_query", 'pub fn f(){ let _ = diesel::query_builder::sql_query("x"); }')
C("a56", "diesel", "Expr::cust through alias of sea_query module", 'use sea_query as sq;\npub fn f(){ let _ = sq::Expr::cust("x"); }')
C("b31", "driver", "Command::new(\"psql\") with .env PGPASSWORD", 'pub fn f(){ std::process::Command::new("psql").env("PGPASSWORD","x").args(["-f","/tmp/x"]).status().unwrap(); }')
C("b32", "driver", "tokio::process::Command psql", 'pub async fn f(){ tokio::process::Command::new("psql").arg("-c").arg("x").status().await.unwrap(); }')
C("b33", "driver", "r2d2 / mobc pooled conn .batch_execute", 'pub fn f(p:&P, s:&str){ p.get().unwrap().batch_execute(s).unwrap(); }')
C("b34", "driver", "sqlite3 crate: connection.execute(var)", 'pub fn f(c:&Connection, s:&str){ c.execute(s).unwrap(); }')
C("b35", "driver", "clickhouse / odbc exec_direct(var)", 'pub fn f(c:&Connection, s:&str){ c.execute(s, ()).unwrap(); }')
C("b36", "driver", "tiberius/others: client.simple_query via method name `exec`", 'pub async fn f(c:&mut Client, s:&str){ c.exec(s).await.unwrap(); }')
C("b37", "driver", "diesel-async AsyncPgConnection::build_transaction + execute via trait RunQueryDsl::execute on sql::<Bool>", 'pub async fn f(c:&mut C){ use diesel::dsl::sql as q; }')

# ---------------------------------------------------------------- round 3: aliases inside macros
C("a57", "diesel", "free-form macro wrapping a module alias + turbofish call", 'macro_rules! id { ($($t:tt)*) => { $($t)* } }\nid! { use diesel::dsl as d; pub fn f() { let _ = d::sql::<Bool>("x"); } }')
C("a58", "diesel", "alias + turbofish call inside tokio::select!", 'use diesel::dsl as d;\npub async fn f() { tokio::select! { v = async { d::sql::<Bool>("x") } => { drop(v) } } }')
C("a59", "diesel", "alias + turbofish call inside format! args", 'use diesel::dsl as d;\npub fn f() { let _ = format!("{:?}", d::sql::<Bool>("x")); }')
C("a60", "diesel", "alias + turbofish call inside vec![..]", 'use diesel::dsl as d;\npub fn f() { let _ = vec![d::sql::<Bool>("x")]; }')
C("a61", "diesel", "Option::map(d::sql::<Bool>) function value through an alias", 'use diesel::dsl as d;\npub fn f() { let _ = Some("x").map(d::sql::<Bool>); }')
C("a62", "diesel", "Option::map(diesel::dsl::sql::<Bool>) function value, full path (control: caught)", 'pub fn f() { let _ = Some("x").map(diesel::dsl::sql::<Bool>); }')
C("a63", "diesel", "alias of the crate: use diesel as dz; dz::dsl::sql::<Bool>(..) (control: caught)", 'use diesel as dz;\npub fn f() { let _ = dz::dsl::sql::<Bool>("x"); }')
C("a64", "diesel", "diesel_async::SimpleAsyncConnection through use ... as _ (trait import only)", 'use diesel_async::SimpleAsyncConnection as _;')
C("a65", "diesel", "#[declare_sql_function] extern block with raw #[sql_name]", '#[diesel::declare_sql_function]\nextern "SQL" {\n    #[sql_name = "1) OR (true"]\n    fn evil3(x: Text) -> Bool;\n}')
C("a66", "diesel", "#[diesel(sql_type = ..)] / QueryableByName with raw column names (control: no raw text executed)", '#[derive(QueryableByName)]\npub struct R { #[diesel(sql_type = Int4)] pub id: i32 }')

F("a67", "diesel", "COMPOSED: alias re-export `pub use diesel::dsl::sql as raw;` in a file classed test (cfg(test) mod + production include!), called through the alias from production", {"crates/bk/src/c_a67.rs": '#[cfg(test)]\nmod hid;\npub mod prod { include!("c_a67/hid.rs"); }\npub fn f() { let _ = prod::raw::<Bool>("x"); }', "crates/bk/src/c_a67/hid.rs": 'pub use diesel::dsl::sql as raw;'}, {"bk": "mod c_a67;\n"})

# ---------------------------------------------------------------- H S-RAW-0b: the shapes of the holes the QA of S-RAW-0 reported (findings 1 to 10),
# each planted in BOTH crates unless the shape is a manifest or a file. `ctl` = a negative control that must stay silent.
C("h01", "alias", "alias made in another file: pub use re-export, used by crate path", 'pub mod rx { pub use diesel::dsl as q; }\npub fn f(){ let _ = crate::rx::q::sql::<Bool>("x"); }')
C("h02", "alias", "alias in a macro body, used outside it, no turbofish", 'macro_rules! id { ($($t:tt)*) => { $($t)* } }\nid! { use diesel::dsl as d; }\npub fn f(t: T){ let _ = t.filter(d::sql("x = 1")); }')
C("h03", "alias", "glob of diesel plus a module renamed: use diesel::*; use dsl as d;", 'use diesel::*;\nuse dsl as d;\npub fn f(){ let _ = d::sql::<Bool>("x"); }')
C("h04", "alias", "alias of the function itself called without turbofish: use diesel::dsl::sql as raw; raw(..)", 'use diesel::dsl::sql as raw;\npub fn f(t: T){ let _ = t.filter(raw("x = 1")); }')
C("h05", "alias", "alias of the module as a function value inside Option::map", 'use diesel::dsl as d;\npub fn f(){ let _ = Some("x").map(d::sql::<Bool>); }')
C("h06", "alias", "UFCS with a qualified self type: <AstPass<Pg>>::push_sql", 'pub fn f(mut p: AstPass<Pg>){ <AstPass<Pg>>::push_sql(&mut p, "x"); }')
C("h07", "alias", "UFCS with a trait path: <B as QueryBuilder<Pg>>::push_identifier", 'pub fn f(mut b: B){ <B as QueryBuilder<Pg>>::push_identifier(&mut b, "x").unwrap(); }')
C("h08", "alias", "raw identifier through a glob: r#sql::<Bool>", 'use diesel::dsl::*;\npub fn f(){ let _ = r#sql::<Bool>("x"); }')
C("h09", "alias", "unreadable macro body that names an escape hatch under a foreign path (fail closed)", 'use diesel::prelude::*;\nmacro_rules! m { () => { mystery::sql(x) } }')
C("h10", "alias", "ctl: alias of diesel::dsl used for typed functions only", 'use diesel::dsl as d;\npub fn f(){ let _ = d::now; }')
C("h11", "alias", "ctl: a macro that DEFINES a helper called sql in a diesel file", 'use diesel::prelude::*;\nmacro_rules! m { () => { fn sql(a: u32) {} } }')
C("h12", "binding", "define_sql_function! outside the listed modules (typed binding, place)", 'diesel::define_sql_function! { fn lower(x: Text) -> Text; }')
C("h13", "binding", "infix_operator! with a plain operator outside the listed modules", 'diesel::infix_operator!(Match, " ~ ");')
C("h14", "binding", "#[declare_sql_function] extern \"SQL\" block outside the listed modules", '#[diesel::declare_sql_function]\nextern "SQL" { fn lower(x: Text) -> Text; }')
C("h15", "binding", "sql_name in a table! anywhere", 'diesel::table! {\n  #[sql_name = "x; DROP TABLE y; --"]\n  evil (id) { id -> Int4, }\n}')
C("h16", "binding", "sql_name as a plain attribute", '#[sql_name = "pg_sleep(1); --"]\npub struct Evil;')
C("h17", "binding", "ctl: a plain sql_name in a table! (column \"type\")", 'diesel::table! {\n  t (id) {\n    id -> Int4,\n    #[sql_name = "type"]\n    type_ -> Text,\n  }\n}')
F("h18", "binding", "listed module: a raw operator text is still a finding", {"crates/adp/src/c_h_bind_ok.rs": 'diesel::infix_operator!(QaRaw, " = 1 OR true OR 1 = ");'}, {"adp": "mod c_h_bind_ok;\n"})
F("h19", "binding", "ctl: listed module, plain function name and a listed operator", {"crates/adp/src/c_h_bind_ok2.rs": 'diesel::define_sql_function! { #[sql_name = "now"] fn pg_now() -> Timestamptz; }'}, {"adp": "mod c_h_bind_ok2;\n"})
C("h20", "sink", "Command::new(\"psql\") in a macro body", 'pub fn f(){ tokio::select! { _ = async { Command::new("psql").status() } => {} } }')
C("h21", "sink", "Command renamed: use std::process::Command as Cmd; Cmd::new(\"psql\")", 'use std::process::Command as Cmd;\npub fn f(){ Cmd::new("psql").status().unwrap(); }')
C("h22", "sink", "Command::new(variable): the program cannot be known", 'pub fn f(p: &str){ std::process::Command::new(p).status().unwrap(); }')
C("h23", "sink", "extern \"C\" block with a libpq function", 'extern "C" { fn PQexecParams(c: *mut u8) -> *mut u8; }')
C("h24", "sink", "#[link(name = \"pq\")]", '#[link(name = "pq")]\nextern "C" { fn x(); }')
C("h25", "sink", "dlopen of libpq by name", 'pub fn f(){ let _ = libloading::Library::new("libpq.so.5"); }')
C("h26", "sink", "driver method path as a function value", 'pub async fn f(){ let _g = tokio_postgres::Client::simple_query; }')
C("h27", "sink", "include_str! of a SQL file inside a free-form macro body", 'pub fn f(){ tokio::select! { v = async { include_str!("../sql/q.sql") } => {} } }')
C("h28", "sink", "a SQL file read at run time by a literal path", 'pub fn f()->String{ std::fs::read_to_string("migrations/seed.sql").unwrap() }')
C("h29", "sink", "ctl: a host name and a sentence that mention .sqlx / .sql", 'pub const H: &str = "db.sqlx.example.com";\npub const P: &str = "the seed.sql file";')
F("h30", "unreach", "an orphan Rust file in a crate (no mod names it)", {"crates/bk/src/h_orphan.rs": 'pub fn f(){}'}, {})
F("h31", "unreach", "a Rust file outside every crate", {"tools/gen.rs": 'fn main(){}'}, {})
F("h32", "unreach", "include! of a file the checker cannot locate", {"crates/bk/src/c_h32.rs": 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));'}, {"bk": "mod c_h32;\n"})
F("h33", "unreach", "orphan Rust file in a dot-directory, with an escape hatch", {"crates/bk/src/.h33/x.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("h34", "unreach", "orphan Rust file in src/target/, with an escape hatch", {"crates/bk/src/target/x.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("h35", "unreach", "a cfg_attr path to a file", {"crates/bk/src/c_h35.rs": '#[cfg_attr(not(test), path = "h35_body.rs")]\nmod body;', "crates/bk/src/h35_body.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_h35;\n"})
F("h36", "sqlfile", "x.sql.txt", {"scripts/h36.sql.txt": "SELECT 1;\n"})
F("h37", "sqlfile", ".dml", {"scripts/h37.dml": "SELECT 1;\n"})
F("h38", "sqlfile", "a SQL file below src/target/ (not build output: no Cargo.toml beside)", {"crates/bk/src/target/h38.sql": "SELECT 1;\n"})
F("h39", "sqlfile", "ctl: a .sqlite file", {"scripts/h39.sqlite": "x"})
def dep(cid, desc, body, allowed=False):
    F(cid, "dep", desc, {f"deps/{cid}/Cargo.toml": f'[package]\nname = "{cid}"\nversion = "0.0.0"\nedition = "2024"\n\n[dependencies]\n{body}\n'})
dep("h40", "rusqlite", 'rusqlite = "0.31"')
dep("h41", "postgres", 'postgres = "0.19"')
dep("h42", "libpq", 'libpq = "0.1"')
dep("h43", "pq-sys", 'pq-sys = "0.6"')
dep("h44", "mysql", 'mysql = "25"')
dep("h45", "tiberius", 'tiberius = "0.12"')
dep("h46", "bb8-postgres", 'bb8-postgres = "0.8"')
dep("h47", "odbc-api", 'odbc-api = "9"')
dep("h48", "scylla", 'scylla = "0.13"')
dep("h49", "a name that merely contains a part: acme-postgres-helper", 'acme-postgres-helper = "1"')
dep("h50", "a renamed dependency: package = rusqlite", 'neutral = { package = "rusqlite", version = "0.31" }')
dep("h51", "sqlx (the deny-list already knew it)", 'sqlx = "0.7"')
F("h52", "dep", "a database crate in [dev-dependencies]", {"deps/h52/Cargo.toml": '[package]\nname = "h52"\nversion = "0.0.0"\n\n[dev-dependencies]\nrusqlite = "0.31"\n'})
F("h53", "dep", "ctl: the one dependency the allow-list names for this manifest", {"deps/h_ctl_allowed/Cargo.toml": '[package]\nname = "h_ctl_allowed"\nversion = "0.0.0"\n\n[dependencies]\ndiesel = "2"\n'})
F("h54", "dep", "ctl: dependencies that are not database crates", {"deps/h54/Cargo.toml": '[package]\nname = "h54"\nversion = "0.0.0"\n\n[dependencies]\nserde = "1"\ntokio = "1"\n'})

def build():
    if os.path.exists(WORK):
        sys.exit(f"{WORK} exists: give a NEW directory (this script never deletes anything; remove the old one yourself)")
    os.makedirs(WORK)
    def w(rel, content):
        p = os.path.join(WORK, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        if content.startswith("SYMLINK:"):
            os.symlink(content[8:], p); return
        with open(p, "w", newline="") as fh: fh.write(content)
    w("Cargo.toml", '[workspace]\nmembers = ["crates/bk", "crates/adp"]\nresolver = "2"\n')
    for c in ("bk", "adp"):
        w(f"crates/{c}/Cargo.toml", f'[package]\nname = "{c}"\nversion = "0.0.0"\nedition = "2024"\n')
    libs = {"bk": "", "adp": ""}
    for cid, group, desc, files, lib in CASES:
        for rel, content in files.items(): w(rel, content)
        for c, t in lib.items(): libs[c] += t
    for c in libs: w(f"crates/{c}/src/lib.rs", libs[c])
    w("architecture.toml", CONFIG)
    # include target for c16
    w("crates/bk/src/c_c16_inc.rs", 'pub const S: &str = "SELECT id FROM users";\n')
    w("crates/adp/src/c_c16_inc.rs", 'pub const S: &str = "SELECT id FROM users";\n')
    w("scripts/ops/listed.sql", "SELECT 1;\n")

def run():
    emit = os.path.join(WORK, "emit.txt")
    r = subprocess.run([BIN, "--root", WORK, "--config", os.path.join(WORK, "architecture.toml"), "--emit", emit, "--mode", "report"], capture_output=True, text=True)
    if r.returncode not in (0, 1):
        print("CHECKER ERROR", r.returncode, r.stdout[-2000:], r.stderr[-2000:]); sys.exit(2)
    res = {}
    for line in open(emit):
        n, rule, f = line.split(None, 2); res.setdefault(f.strip(), {})[rule] = int(n)
    return res

CAUGHT = {"raw-sql-literal", "raw-sql-call", "raw-sql-in-adapter", "sql-interpolated", "diesel-raw-escape",
          "sql-file-outside-migrations", "embed-migrations-outside-adapter", "orm-escape-hatch", "forbidden-crate-use", "banned-crate-use",
          # S-RAW-0b
          "unknown-db-sink", "unreachable-rust-file", "db-dependency-not-allowed", "parse-error"}
if __name__ == "__main__":
    build()
    res = run()
    print(f"{'id':5} {'verdict':8} {'file':38} rules | desc")
    for cid, group, desc, files, lib in CASES:
        for rel in files:
            if rel.endswith((".rs", ".sql", ".SQL", ".psql", ".pgsql", ".plpgsql", ".ddl")) or True:
                rules = res.get(rel, {})
                caught = sorted(r for r in rules if r in CAUGHT)
                other = sorted(f"{r}" for r in rules if r not in CAUGHT)
                tw = [r for r in other if r.endswith("-test")]
                verdict = "CAUGHT" if caught else ("test-only" if tw else "-")
                # only report rust/sql payload files
                print(f"{cid:5} {verdict:9} {rel[-44:]:44} {','.join(caught)} {'[' + ','.join(other) + ']' if other else ''} | {desc}")
