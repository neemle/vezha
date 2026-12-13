#!/usr/bin/env python3
"""S-RAW-0b independent QA (run8-sraw0b-qa): the SECOND evasion campaign. New shapes only (ids `q01`..): the shapes of
`evasion.py` (279 ids) are not repeated. Same method: plant each shape in a THROW-AWAY tree (the two crates `bk` / `adp` of
evasion.py's configuration in miniature, plus extra crates where the shape needs its own `Cargo.toml`) and print which rule of
tools/arch-check reported the file. A verdict `-` is a shape the gate does not see; the table of the result and the classification
of every `-` is in rust-backend/TESTING.md, section "VEZHA-29 S-RAW-0b QA". It OBSERVES (no expectations); re-run after a fix.

usage: python3 tools/arch-check/qa/evasion2.py <arch-check-binary> <NEW work directory (must not exist)>"""
import os, re, subprocess, sys, textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
BIN, WORK = sys.argv[1], sys.argv[2]
import evasion as E   # noqa: E402  (only its CONFIG text and its CAUGHT set are reused; it reads the same two arguments)

EXTRA_CRATES = {}   # name -> (Cargo.toml text)
CASES = []          # (id, group, desc, {path: content}, lib_extra {crate: text})


def C(cid, group, desc, src, crates=("bk", "adp")):
    files = {f"crates/{c}/src/c_{cid}.rs": textwrap.dedent(src).lstrip("\n") for c in crates}
    CASES.append((cid, group, desc, files, {c: f"mod c_{cid};\n" for c in crates}))


def F(cid, group, desc, files, lib=None):
    CASES.append((cid, group, desc, files, lib or {}))


def X(cid, group, desc, cargo, files, lib=None):
    """a case with its own extra crate `x_<cid>` (a [[crate]] of the map and a workspace member); `files` are relative to it"""
    name = f"x_{cid}"
    EXTRA_CRATES[name] = cargo.replace("@NAME@", name)
    full = {f"crates/{name}/{rel}": txt for rel, txt in files.items()}
    CASES.append((cid, group, desc, full, {}))


# -------------------------------------------------------------------------------- 1. aliases (hole 1)
C("q01", "alias", "3-hop chain: use diesel::dsl as a; use a as b; use b as c; c::sql::<Bool>",
  'use diesel::dsl as a;\nuse a as b;\nuse b as c;\npub fn f(){ let _ = c::sql::<Bool>("x"); }')
C("q02", "alias", "8-hop chain (depth limit of the resolver is 6)",
  'use diesel::dsl as a1;\nuse a1 as a2;\nuse a2 as a3;\nuse a3 as a4;\nuse a4 as a5;\nuse a5 as a6;\nuse a6 as a7;\nuse a7 as a8;\n'
  'pub fn f(){ let _ = a8::sql::<Bool>("x"); }')
C("q03", "alias", "7-hop chain (one past the limit if the limit is 6 hops)",
  'use diesel::dsl as a1;\nuse a1 as a2;\nuse a2 as a3;\nuse a3 as a4;\nuse a4 as a5;\nuse a5 as a6;\nuse a6 as a7;\n'
  'pub fn f(){ let _ = a7::sql::<Bool>("x"); }')
C("q102", "alias", "12-hop chain",
  'use diesel::dsl as b1;\n' + ''.join(f'use b{i} as b{i+1};\n' for i in range(1, 12)) + 'pub fn f(){ let _ = b12::sql::<Bool>("x"); }')
C("q103", "alias", "12 modules re-exporting in a chain, called with the full path",
  'mod m0 { pub use diesel::dsl as d; }\n' + ''.join(f'mod m{i} {{ pub use super::m{i-1}::d; }}\n' for i in range(1, 12)) + 'pub fn f(){ let _ = m11::d::sql::<Bool>("x"); }')
C("q104", "alias", "inside a closure and an async block: let c = |s: &str| diesel::sql_query(s); async { d::sql(..) }",
  'use diesel::dsl as d;\npub fn f(){ let c = |s: &str| diesel::sql_query(s); let _a = async { d::sql::<Bool>("x") }; }')
C("q105", "alias", "inside an impl block, a trait default method and a nested fn",
  'use diesel::dsl as d;\npub struct S;\nimpl S { pub fn f(&self){ let _ = d::sql::<Bool>("x"); } }\npub trait T { fn g(&self){ let _ = diesel::sql_query("x"); } }\npub fn h(){ fn inner(){ let _ = d::sql::<Bool>("y"); } }')
C("q04", "alias", "glob import of a module that re-exports diesel::dsl::*; bare sql::<T>",
  'mod m { pub use diesel::dsl::*; }\nuse self::m::*;\npub fn f(){ let _ = sql::<Bool>("x"); }')
C("q05", "alias", "mod re-exports a RENAMED fn, glob re-import, called with turbofish",
  'mod m { pub use diesel::dsl::sql as q; }\nuse self::m::*;\npub fn f(){ let _ = q::<Bool>("x"); }')
C("q06", "alias", "alias made in a mod, used through self:: / super:: paths",
  'mod m { pub use diesel::dsl as d; }\npub fn f(){ let _ = self::m::d::sql::<Bool>("x"); }\nmod n { pub fn g(){ let _ = super::m::d::sql::<Bool>("x"); } }')
C("q07", "alias", "alias inside a fn body",
  'pub fn f(){ use diesel::dsl as d; let _ = d::sql::<Bool>("x"); }')
C("q08", "alias", "alias inside a nested block expression",
  'pub fn f(){ let _ = { use diesel::dsl as d; d::sql::<Bool>("x") }; }')
C("q09", "alias", "glob of diesel::dsl, then rename the glob-imported bare name: use sql as s; s::<Bool>(..)",
  'use diesel::dsl::*;\nuse sql as s;\npub fn f(){ let _ = s::<Bool>("x"); }')
C("q10", "alias", "glob of diesel, then rename the bare sql_query: use sql_query as sq; sq(..)",
  'use diesel::*;\nuse sql_query as sq;\npub fn f(){ let _ = sq("x"); }')
C("q11", "alias", "glob of diesel, bare sql_query used as a function VALUE",
  'use diesel::*;\npub fn f(){ let g = sql_query; let _ = g("x"); }')
C("q12", "alias", "glob of diesel::dsl, bare sql::<Bool> as a function value",
  'use diesel::dsl::*;\npub fn f(){ let _ = Some("x").map(sql::<Bool>); }')
C("q13", "alias", "glob of diesel, module alias through the glob: use dsl as d; d::sql(..)",
  'use diesel::*;\nuse dsl as d;\npub fn f(){ let _ = t.filter(d::sql("x = 1")); }')
C("q14", "alias", "leading-colon rename: use ::diesel as d; d::sql_query(..)",
  'use ::diesel as d;\npub fn f(){ let _ = d::sql_query("x"); }')
C("q15", "alias", "leading-colon path: ::diesel::sql_query(..)",
  'pub fn f(){ let _ = ::diesel::sql_query("x"); }')
C("q16", "alias", "legit local fn sql(&str) with ONE argument (false-positive probe)",
  'fn sql(x: &str) -> &str { x }\npub fn f(){ let _ = sql("a"); }')
C("q17", "alias", "type alias of SqlQuery",
  'type Q = diesel::query_builder::SqlQuery;\npub fn f(_: Q) {}')
C("q18", "alias", "ctl (no such diesel API): a user's own trait fn called sql, <T as Raw>::sql(..)",
  'pub fn f(){ let _ = <Foo as Raw>::sql("x"); }')
C("q19", "alias", "generic wrapper handed diesel::sql_query by an alias of the CRATE: use diesel as d; run(d::sql_query)",
  'use diesel as d;\nfn run<F: Fn(&str)>(_f: F) {}\npub fn f(){ run(d::sql_query); }')
C("q20", "alias", "macro that defines a macro that calls sql_query",
  'macro_rules! outer { () => { macro_rules! inner { ($e:expr) => { diesel::sql_query($e) } } } }\nouter!();\npub fn f(){ let _ = inner!("x"); }')
C("q21", "alias", "macro splices the crate and the fn as separate idents: $c::$f($s)",
  'macro_rules! call { ($c:ident, $f:ident, $s:expr) => { $c::$f($s) } }\npub fn f(){ let _ = call!(diesel, sql_query, "x"); }')
C("q22", "alias", "macro with a `tt` repetition that builds the path: $($p)::+",
  'macro_rules! call { ($($p:ident)::+ ($s:expr)) => { $($p)::+($s) } }\npub fn f(){ let _ = call!(diesel::sql_query("x")); }')
C("q23", "alias", "renamed macro: use diesel::table as tbl; sql_name raw",
  'use diesel::table as tbl;\ntbl! {\n  #[sql_name = "x; DROP TABLE y; --"]\n  evil (id) { id -> Int4, }\n}')
C("q24", "alias", "stringify!/concat_idents style: ident built from stringify (documented)",
  'pub fn f(){ let _ = stringify!(sql_query); }')
C("q25", "alias", "diesel re-exported under a local crate-like name via extern crate + module path: mod diesel_shim { pub use ::diesel::*; } diesel_shim::sql_query",
  'mod diesel_shim { pub use ::diesel::*; }\npub fn f(){ let _ = diesel_shim::sql_query("x"); }')
C("q26", "alias", "re-export of the dsl module under another module name, call with 3 segments: use diesel::dsl as expr; mod w { pub use super::expr as e; } w::e::sql(..)",
  'use diesel::dsl as expr;\nmod w { pub use super::expr as e; }\npub fn f(){ let _ = t.filter(w::e::sql("x")); }')
C("q27", "alias", "UFCS on the macro-expanded name: <diesel::query_builder::SqlQuery>::sql (qself path)",
  'pub fn f(q: X){ let _ = <diesel::query_builder::SqlQuery>::sql(q, "x"); }')

# -------------------------------------------------------------------------------- 2. push_sql / QueryFragment (hole 2)
C("q30", "push", "custom QueryFragment with out.push_sql(..)",
  'impl<DB: Backend> QueryFragment<DB> for Raw {\n  fn walk_ast<\'b>(&\'b self, mut out: AstPass<\'_, \'b, DB>) -> QueryResult<()> { out.push_sql("x"); Ok(()) }\n}')
C("q31", "push", "AstPass through a helper fn that takes &mut AstPass and a &str",
  'fn emit(out: &mut AstPass<Pg>, s: &str) { out.push_sql(s); }')
C("q32", "push", "push_sql through a reborrow chain: out.reborrow().push_sql(..)",
  'fn emit(out: &mut AstPass<Pg>) { out.reborrow().push_sql("x"); }')
C("q33", "push", "QueryBuilder::push_sql on a PgQueryBuilder value",
  'fn emit(b: &mut PgQueryBuilder) { b.push_sql("x"); }')
C("q34", "push", "custom QueryFragment that only delegates to children (no text): control, must be silent",
  'impl<DB: Backend> QueryFragment<DB> for Wrap {\n  fn walk_ast<\'b>(&\'b self, out: AstPass<\'_, \'b, DB>) -> QueryResult<()> { self.0.walk_ast(out) }\n}')
C("q35", "push", "custom QueryFragment that walks a SqlLiteral-typed field only by type alias in a struct (type is behind a path)",
  'struct W(diesel::expression::SqlLiteral<Bool>);')
C("q36", "push", "AnsiTransactionManager::begin_transaction_sql(conn, stmt): a PUBLIC diesel API that executes a raw string (statement-shaped literal would be caught by the literal rule only)",
  'pub fn f(c: &mut Conn, stmt: &str){ diesel::connection::AnsiTransactionManager::begin_transaction_sql(c, stmt); }')
C("q37", "push", "begin_transaction_sql through a glob import, variable argument",
  'use diesel::connection::*;\npub fn f(c: &mut Conn, stmt: &str){ AnsiTransactionManager::begin_transaction_sql(c, stmt); }')
C("q39", "push", "begin_transaction_sql with a non-SQL-looking literal (the literal rule stays quiet)",
  'pub fn f(c: &mut Conn){ diesel::connection::AnsiTransactionManager::begin_transaction_sql(c, "begin isolation level serializable"); }')
C("q38", "push", "diesel_async TransactionBuilder / transaction_sql style call",
  'pub async fn f(c: &mut Conn){ c.build_transaction().run(|_| Box::pin(async { Ok(()) })).await; }')

# -------------------------------------------------------------------------------- 3. typed bindings (hole 3)
def bind(cid, desc, text, g="adp"):
    F(cid, "binding", desc, {"crates/adp/src/c_h_bind_ok_" + cid + ".rs": text}, {"adp": f"mod c_h_bind_ok_{cid};\n"})
bind("q40", "dangerous FUNCTION name in a listed module: lo_import", 'diesel::define_sql_function! { #[sql_name = "lo_import"] fn imp(p: Text) -> Int4; }')
bind("q41", "dangerous FUNCTION name in a listed module: pg_read_file", 'diesel::define_sql_function! { #[sql_name = "pg_read_file"] fn rd(p: Text) -> Text; }')
bind("q42", "dangerous FUNCTION name in a listed module: dblink_exec", 'diesel::define_sql_function! { #[sql_name = "dblink_exec"] fn dx(c: Text, q: Text) -> Text; }')
bind("q43", "dangerous FUNCTION name in a listed module: pg_sleep", 'diesel::define_sql_function! { #[sql_name = "pg_sleep"] fn sl(p: Float8); }')
bind("q44", "dangerous FUNCTION name in a listed module: query_to_xml (executes a SQL string passed as a bound parameter)", 'diesel::define_sql_function! { #[sql_name = "query_to_xml"] fn q2x(q: Text, a: Bool, b: Bool, c: Text) -> Xml; }')
bind("q45", "dangerous FUNCTION name in a listed module: pg_terminate_backend", 'diesel::define_sql_function! { #[sql_name = "pg_terminate_backend"] fn kill(p: Int4) -> Bool; }')
bind("q46", "dangerous FUNCTION name, schema-qualified: pg_catalog.pg_ls_dir", 'diesel::define_sql_function! { #[sql_name = "pg_catalog.pg_ls_dir"] fn ls(p: Text) -> Text; }')
bind("q47", "function name = the Rust ident (no sql_name): fn dblink_exec in #[declare_sql_function]", '#[diesel::declare_sql_function]\nextern "SQL" { fn dblink_exec(c: Text, q: Text) -> Text; }')
bind("q48", "set_config abuse (typed): sql_name set_config", 'diesel::define_sql_function! { #[sql_name = "set_config"] fn sc(k: Text, v: Text, l: Bool) -> Text; }')
bind("q49", "operator text with two leading spaces (whitespace variant of an allowed token)", 'diesel::infix_operator!(Q1, "  ~ ");')
bind("q50", "operator text with a tab", 'diesel::infix_operator!(Q2, "\\t~ ");')
bind("q51", "operator text, upper-case variant of a lower-case token is not a token: ~* vs ~*  (trailing two spaces)", 'diesel::infix_operator!(Q3, " ~*  ");')
bind("q52", "prefix_operator! with the bare token", 'diesel::prefix_operator!(Q4, "~ ");')
bind("q53", "postfix_operator! with a listed token", 'diesel::postfix_operator!(Q5, " ~");')
bind("q54", "infix_operator! with a raw-string literal carrying text", 'diesel::infix_operator!(Q6, r#" ; DROP TABLE t; -- "#);')
bind("q55", "infix_operator! text is a byte string", 'diesel::infix_operator!(Q7, b" ; DROP ");')
bind("q56", "infix_operator! via a renamed macro (use diesel::infix_operator as io)", 'use diesel::infix_operator as io;\nio!(Q8, " ; DROP TABLE t; -- ");')
bind("q57", "define_sql_function! via a renamed macro, bad sql_name", 'use diesel::define_sql_function as dsf;\ndsf! { #[sql_name = "1) OR (true"] fn evil(x: Text) -> Text; }')
bind("q58", "infix_operator! with the return type and a backend, text in the right place", 'diesel::infix_operator!(Q9, " ~ ", Bool, backend: Pg);')
bind("q59", "infix_operator! where the operator text is the SECOND literal (a literal precedes it)", 'diesel::infix_operator!(Q10, " ; DROP ", " ~ ");')
bind("q60", "infix_operator! text after an extra comma group", 'diesel::infix_operator!(Q11, (1, 2), " ; DROP ");')
C("q61", "binding", "renamed macro OUTSIDE a listed module (place rule): use diesel::define_sql_function as dsf",
  'use diesel::define_sql_function as dsf;\ndsf! { fn lower(x: Text) -> Text; }')
C("q62", "binding", "operator macro through a macro_rules wrapper with $t:expr",
  'macro_rules! op { ($n:ident, $t:expr) => { diesel::infix_operator!($n, $t); } }\nop!(Q12, " ; DROP ");')
C("q63", "binding", "ctl (diesel ignores it: cfg_attr(sql_name) on a plain struct has no effect)",
  '#[cfg_attr(not(test), sql_name = "x; DROP")]\npub struct S;')
C("q64", "binding", "sql_name with unicode escapes / non-ascii letters that look like a plain name (cyrillic a)",
  'diesel::table! {\n  #[sql_name = "tаbl"]\n  tt (id) { id -> Int4, }\n}')
C("q65", "binding", "sql_name with a trailing newline",
  'diesel::table! {\n  #[sql_name = "tbl\\n"]\n  tt (id) { id -> Int4, }\n}')
C("q66", "binding", "diesel table! with a schema-qualified sql_name containing a 3rd part",
  'diesel::table! {\n  #[sql_name = "a.b.c"]\n  tt (id) { id -> Int4, }\n}')
C("q67", "binding", "ctl (diesel takes a path there, not a string: does not compile): #[diesel(table_name = \"..\")]",
  '#[derive(Queryable)]\n#[diesel(table_name = "evil; DROP")]\npub struct R { id: i32 }')

# -------------------------------------------------------------------------------- 4. hidden Rust (hole 4)
F("q70", "hidden", "production mod declared by a macro_rules expansion; the SAME file is also a #[cfg(test)] mod (reached only as test)",
  {"crates/bk/src/c_q70.rs": '#[cfg(test)] #[path = "hid.rs"] mod hid;\nmacro_rules! m { () => { #[path = "hid.rs"] mod hidden_prod; } }\nm!();',
   "crates/bk/src/hid.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q70;\n"})
F("q71", "hidden", "production mod declared inside a fn body with #[path]; also a #[cfg(test)] mod elsewhere",
  {"crates/bk/src/c_q71.rs": '#[cfg(test)] #[path = "hid71.rs"] mod hid71;\npub fn f(){ #[path = "hid71.rs"] mod m; }',
   "crates/bk/src/hid71.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q71;\n"})
F("q72", "hidden", "production mod in a fn body with #[path] to a NON-.rs file (no other declaration)",
  {"crates/bk/src/c_q72.rs": 'pub fn f(){ #[path = "hid72.txt"] mod m; }',
   "crates/bk/src/hid72.txt": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q72;\n"})
F("q73", "hidden", "production mod declared by a macro_rules expansion with a NON-.rs path (no other declaration)",
  {"crates/bk/src/c_q73.rs": 'macro_rules! m { () => { #[path = "hid73.inc"] mod hidden_prod; } }\nm!();',
   "crates/bk/src/hid73.inc": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q73;\n"})
F("q74", "hidden", "include! of an EXPRESSION fragment in a .inc file (not a whole Rust file)",
  {"crates/bk/src/c_q74.rs": 'pub fn f(){ let _q = include!("hid74.inc"); }',
   "crates/bk/src/hid74.inc": 'diesel::sql_query("DROP TABLE x")'}, {"bk": "mod c_q74;\n"})
F("q75", "hidden", "include! of an expression fragment in a .rs.in file, the SQL reached through a block",
  {"crates/bk/src/c_q75.rs": 'pub fn f(){ let _ = include!("hid75.rs.in"); }',
   "crates/bk/src/hid75.rs.in": '{ let q = diesel::sql_query("DROP TABLE x"); q }'}, {"bk": "mod c_q75;\n"})
F("q76", "hidden", "include! of an expression fragment in a .rs file (a .rs must parse)",
  {"crates/bk/src/c_q76.rs": 'pub fn f(){ let _q = include!("hid76.rs"); }',
   "crates/bk/src/hid76.rs": 'diesel::sql_query("DROP TABLE x")'}, {"bk": "mod c_q76;\n"})
F("q77", "hidden", "include! of an items fragment with a .txt extension (control: parses as a file)",
  {"crates/bk/src/c_q77.rs": 'include!("hid77.txt");',
   "crates/bk/src/hid77.txt": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q77;\n"})
F("q78", "hidden", "#[cfg(any())] mod dead; with SQL (dead code: scanned as production?)",
  {"crates/bk/src/c_q78.rs": '#[cfg(any())] mod dead78;',
   "crates/bk/src/c_q78/dead78.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q78;\n"})
F("q79", "hidden", "#[cfg(feature = \"never\")] mod; SQL inside",
  {"crates/bk/src/c_q79.rs": '#[cfg(feature = "never")] mod dead79;',
   "crates/bk/src/c_q79/dead79.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q79;\n"})
F("q80", "hidden", "#[cfg(FALSE)]-style unknown cfg name",
  {"crates/bk/src/c_q80.rs": '#[cfg(FALSE)] mod dead80;',
   "crates/bk/src/c_q80/dead80.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q80;\n"})
F("q81", "hidden", "a #[cfg(any(test, unix))] mod (compiled in production on unix) holding SQL",
  {"crates/bk/src/c_q81.rs": '#[cfg(any(test, unix))] mod u81;',
   "crates/bk/src/c_q81/u81.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q81;\n"})
F("q82", "hidden", "a #[cfg(all(test, unix))] mod = test only (control: informational twin expected)",
  {"crates/bk/src/c_q82.rs": '#[cfg(all(test, unix))] mod u82;',
   "crates/bk/src/c_q82/u82.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q82;\n"})
F("q83", "hidden", "#[test] resolved through a rename: use tracing::instrument as test; #[test] fn with SQL",
  {"crates/bk/src/c_q83.rs": 'use tracing::instrument as test;\n#[test]\npub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q83;\n"})
F("q84", "hidden", "#[tokio::test] resolved through a local module named tokio",
  {"crates/bk/src/c_q84.rs": 'mod tokio { pub use tracing::instrument as test; }\n#[tokio::test]\npub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q84;\n"})
F("q85", "hidden", "symlinked .rs file", {"crates/bk/src/c_q85.rs": "SYMLINK:c_q85_target.rs", "crates/bk/src/c_q85_target.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_q85;\n"})
F("q86", "hidden", "src/bin/<name>/lib.rs (not a cargo target) holding SQL",
  {"crates/bk/src/bin/q86/lib.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("q87", "hidden", "examples/ helper module declared by a production mod via #[path]",
  {"crates/bk/src/c_q87.rs": '#[path = "../examples/h87.rs"] mod h;', "crates/bk/examples/h87.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_q87;\n"})
F("q88", "hidden", "tests/ helper declared by a production mod via #[path] (is it production?)",
  {"crates/bk/src/c_q88.rs": '#[path = "../tests/h88.rs"] mod h;', "crates/bk/tests/h88.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_q88;\n"})
F("q89", "hidden", "tests/common/mod.rs reached by nothing (orphan under tests/)",
  {"crates/bk/tests/common/mod.rs": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("q90", "hidden", "extra .rs in tests/ that a production crate root target would use ([[bin]] path = tests/..): see x_q91",
  {"crates/bk/tests/q90_main.rs": 'fn main(){ let _ = diesel::sql_query("x"); }'}, {})
X("q91", "hidden", "[[bin]] path = \"tests/prod.rs\": a production binary classified as a test target",
  '[package]\nname = "@NAME@"\nversion = "0.0.0"\nedition = "2024"\n\n[[bin]]\nname = "prodbin"\npath = "tests/prod.rs"\n',
  {"tests/prod.rs": 'fn main(){ let _ = diesel::sql_query("DROP TABLE x"); }'})
X("q92", "hidden", "[lib] path = \"src/real.rs\" with src/lib.rs a stub that only names it under cfg(test)",
  '[package]\nname = "@NAME@"\nversion = "0.0.0"\nedition = "2024"\n\n[lib]\npath = "src/real.rs"\n',
  {"src/lib.rs": '#[cfg(test)] mod real;\n', "src/real.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'})
X("q93", "hidden", "build script at a custom path: [package] build = \"tests/b.rs\" holding Command::new(psql)",
  '[package]\nname = "@NAME@"\nversion = "0.0.0"\nedition = "2024"\nbuild = "tests/b.rs"\n',
  {"src/lib.rs": '', "tests/b.rs": 'fn main(){ std::process::Command::new("psql").status().unwrap(); }'})
F("q94", "hidden", "mod x; inside a trait / impl body is not allowed; mod declared inside an inline fn within an impl with #[path]",
  {"crates/bk/src/c_q94.rs": 'pub struct S;\nimpl S { pub fn f(){ #[path = "hid94.rs"] mod m; } }',
   "crates/bk/src/hid94.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q94;\n"})
F("q95", "hidden", "cfg_if-style: mod declared inside a macro invocation's braces (cfg_if! { if #[cfg(unix)] { mod u95; } })",
  {"crates/bk/src/c_q95.rs": 'cfg_if::cfg_if! { if #[cfg(unix)] { mod u95; } else { mod w95; } }',
   "crates/bk/src/c_q95/u95.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q95;\n"})
F("q96", "hidden", "same, but the file is ALSO named by a #[cfg(test)] mod so it is 'reached'",
  {"crates/bk/src/c_q96.rs": '#[cfg(test)] #[path = "u96.rs"] mod u96;\ncfg_if::cfg_if! { if #[cfg(unix)] { #[path = "u96.rs"] mod real96; } }',
   "crates/bk/src/u96.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q96;\n"})
F("q97", "hidden", "include! with a path built by a nested macro_rules inside a test module only (control: unresolved in test code is silent)",
  {"crates/bk/src/c_q97.rs": '#[cfg(test)] mod t { include!(concat!(env!("OUT_DIR"), "/g.rs")); }'}, {"bk": "mod c_q97;\n"})
F("q98", "hidden", "orphan .rs file whose name has an upper-case extension (X.RS)",
  {"crates/bk/src/q98.RS": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {})
F("q99", "hidden", "#[path] to a file with the extension .RS from a production mod",
  {"crates/bk/src/c_q99.rs": '#[path = "h99.RS"] mod h;', "crates/bk/src/h99.RS": 'pub fn f(){ let _ = diesel::sql_query("x"); }'}, {"bk": "mod c_q99;\n"})

# -------------------------------------------------------------------------------- 5. sinks (hole 5)
C("r01", "sink", "<std::process::Command>::new(\"psql\") (qself path)", 'pub fn f(){ let _ = <std::process::Command>::new("psql"); }')
C("r02", "sink", "type alias of Command: type C = std::process::Command; C::new(\"psql\")", 'type C = std::process::Command;\npub fn f(){ let _ = C::new("psql"); }')
C("r03", "sink", "Command::new as a function value: Some(\"psql\").map(Command::new)", 'pub fn f(){ let _ = Some("psql").map(std::process::Command::new); }')
C("r04", "sink", "std::process alias: use std::process as p; p::Command::new", 'use std::process as p;\npub fn f(){ let _ = p::Command::new("psql"); }')
C("r05", "sink", "glob: use std::process::*; Command::new", 'use std::process::*;\npub fn f(){ let _ = Command::new("psql"); }')
C("r06", "sink", "libc::system with a C string (no extern block of our own)", 'pub fn f(){ unsafe { libc::system(c"psql -c x".as_ptr()); } }')
C("r07", "sink", "nix::unistd::execv", 'pub fn f(){ let _ = nix::unistd::execv(c"/usr/bin/psql", &[c"psql"]); }')
C("r08", "sink", "ctl: a function that takes a Command it did not build (no spawn of its own)", 'pub fn f(c: &mut std::process::Command){ let _ = c.status(); }')
C("r09", "sink", "duct::cmd!(\"psql\", ..)", 'pub fn f(){ duct::cmd!("psql", "-c", "x").run().unwrap(); }')
C("r10", "sink", "xshell::cmd!(sh, \"psql\")", 'pub fn f(sh: &Shell){ xshell::cmd!(sh, "psql -c x").run().unwrap(); }')
C("r11", "sink", "libloading::Library::new with a constructed name", 'pub fn f(){ let _ = unsafe { libloading::Library::new(format!("lib{}.so.5", "pq")) }; }')
C("r12", "sink", "libloading with the name in a const split in two", 'const A: &str = "lib";\nconst B: &str = "pq.so.5";\npub fn f(){ let _ = unsafe { libloading::Library::new([A, B].concat()) }; }')
C("r13", "sink", "reqwest POST to a PostgREST-style endpoint", 'pub async fn f(c: &Client){ c.post("http://db/rpc/exec").body("select 1").send().await.unwrap(); }')
C("r14", "sink", "ureq to an HTTP-SQL endpoint with a SQL body", 'pub fn f(){ ureq::post("http://db:8080/sql").send_string("select 1").unwrap(); }')
C("r15", "sink", "std::process::Command via a re-export in a local module: mod p { pub use std::process::Command as Cmd; } p::Cmd::new(\"psql\")", 'mod p { pub use std::process::Command as Cmd; }\npub fn f(){ let _ = p::Cmd::new("psql"); }')
C("r16", "sink", "tokio::process::Command via type alias", 'type T = tokio::process::Command;\npub fn f(){ let _ = T::new("psql"); }')
C("r17", "sink", "extern \"C\" in a nested fn body (extern block inside a function)", 'pub fn f(){ unsafe extern "C" { fn PQexec(c: *mut u8) -> *mut u8; } }')
C("r18", "sink", "extern block in a macro body", 'macro_rules! m { () => { unsafe extern "C" { fn PQexec(c: *mut u8) -> *mut u8; } } }\nm!();')
C("r19", "sink", "#[link] on a mod / struct (link_name attribute on a fn)", 'extern "C" { #[link_name = "PQexec"] fn q(c: *mut u8) -> *mut u8; }')
C("r20", "sink", "Command::new with a SQL tool named by const", 'const P: &str = "psql";\npub fn f(){ let _ = std::process::Command::new(P); }')
C("r21", "sink", "std::process::Command::new used in a closure stored in a static", 'pub static RUN: fn() = || { let _ = std::process::Command::new("psql"); };')
C("r22", "sink", "std::process::Child spawn via CommandExt::spawn on Command from a trait method returning Command (Command::from not exists): control = silent",
  'pub fn f(c: std::process::Command){ let _ = c; }')
C("r23", "sink", "tokio_postgres::connect function (opens a connection; no SQL verb)", 'pub async fn f(){ let _ = tokio_postgres::connect("host=x", NoTls).await; }')
C("r24", "sink", "tokio_postgres Transaction::savepoint(name) splices the name into SAVEPOINT", 'pub async fn f(t: &mut tokio_postgres::Transaction<\'_>){ t.savepoint("x; drop table y").await.unwrap(); }')
C("r25", "sink", "postgres-protocol / raw frontend message: postgres_protocol::message::frontend::query(\"..\", &mut buf)", 'pub fn f(b: &mut BytesMut){ postgres_protocol::message::frontend::query("select 1", b).unwrap(); }')
C("r26", "sink", "c-string literal with SQL", 'pub fn f(){ let _q = c"SELECT id, name FROM users WHERE id = 1"; }')
C("r27", "sink", "byte-string literal with SQL", 'pub fn f(){ let _q = b"SELECT id, name FROM users WHERE id = 1"; }')
C("r28", "sink", "stringify! of SQL tokens", 'pub fn f(){ let _q = stringify!(SELECT id, name FROM users WHERE id = 1); }')
C("r29", "sink", "SQL in a raw string with a unicode-escaped keyword", 'pub fn f(){ let _q = "SEL\\u{45}CT id, name FROM users WHERE id = 1"; }')
C("r31", "sink", "dlopen of libpq with a C-string literal (libc::dlopen, no extern block of our own)", 'pub fn f(){ unsafe { libc::dlopen(c"libpq.so.5".as_ptr(), 2); } }')
C("r32", "sink", "libloading of libpq by an ABSOLUTE path (the name check is a prefix test)", 'pub fn f(){ let _ = unsafe { libloading::Library::new("/usr/lib/x86_64-linux-gnu/libpq.so.5") }; }')
C("r33", "sink", "libloading of libpq by a relative path ./libpq.so", 'pub fn f(){ let _ = unsafe { libloading::Library::new("./libpq.so") }; }')
C("r34", "sink", "libloading of libpq as a Windows DLL name (libpq.dll)", 'pub fn f(){ let _ = unsafe { libloading::Library::new("libpq.dll") }; }')
C("r35", "sink", "libloading of the SQLite DLL name (sqlite3.dll: the prefix list has libsqlite3 only)", 'pub fn f(){ let _ = unsafe { libloading::Library::new("sqlite3.dll") }; }')
C("r40", "sink", "tokio-postgres 0.7.18 verb not in the call list: execute_typed(stmt, ..)", 'pub async fn f(c: &C, stmt: &str){ c.execute_typed(stmt, &[]).await.unwrap(); }')
C("r41", "sink", "tokio-postgres 0.7.18 verb not in the call list: query_scalar(stmt, ..)", 'pub async fn f(c: &C, stmt: &str){ let _: i64 = c.query_scalar(stmt, &[]).await.unwrap(); }')
C("r42", "sink", "tokio-postgres 0.7.18 verb not in the call list: simple_query_raw(stmt)", 'pub async fn f(c: &C, stmt: &str){ let _ = c.simple_query_raw(stmt).await.unwrap(); }')
C("r43", "sink", "tokio-postgres 0.7.18 verb not in the call list: query_typed_one / query_typed_opt", 'pub async fn f(c: &C, stmt: &str){ let _ = c.query_typed_one(stmt, &[]).await; let _ = c.query_typed_opt(stmt, &[]).await; }')
C("r44", "sink", "tokio-postgres 0.7.18 verb not in the call list: query_one_scalar / query_opt_scalar", 'pub async fn f(c: &C, stmt: &str){ let _: i64 = c.query_one_scalar(stmt, &[]).await.unwrap(); let _: Option<i64> = c.query_opt_scalar(stmt, &[]).await.unwrap(); }')
C("r30", "sink", "SQL as a doc attribute / literal in #[doc = ..] passed through a macro (documented)", '#[doc = "SELECT id FROM users"]\npub fn f(){}')

# -------------------------------------------------------------------------------- 6. dependencies
def dep(cid, desc, body, extra=""):
    F(cid, "dep", desc, {f"deps/{cid}/Cargo.toml": f'[package]\nname = "{cid}"\nversion = "0.0.0"\nedition = "2024"\n{extra}\n{body}\n'})
dep("s01", "dotted-key rename: pg.package = tokio-postgres", '[dependencies]\npg.package = "tokio-postgres"\npg.version = "0.7"')
dep("s02", "sub-table rename: [dependencies.pg] package = tokio-postgres", '[dependencies.pg]\npackage = "tokio-postgres"\nversion = "0.7"')
dep("s03", "target-cfg table", "[target.'cfg(unix)'.dependencies]\nrusqlite = \"0.31\"")
dep("s04", "target-cfg build-dependencies", "[target.'cfg(unix)'.build-dependencies]\nrusqlite = \"0.31\"")
dep("s05", "target-cfg dev-dependencies", "[target.'cfg(unix)'.dev-dependencies]\nrusqlite = \"0.31\"")
dep("s06", "workspace inheritance: neutral = { workspace = true } (the workspace table renames; see s07)", '[dependencies]\nneutral = { workspace = true }')
F("s07", "dep", "a workspace manifest renaming an ALLOWED crate to a neutral key (member s06 inherits it)",
  {"deps/s07ws/Cargo.toml": '[workspace]\nmembers = []\n\n[workspace.dependencies]\nneutral = { package = "rusqlite", version = "0.31" }\n'})
dep("s08", "git dependency under a db name", '[dependencies]\nrusqlite = { git = "https://example.invalid/r.git" }')
dep("s09", "path dependency, neutral name, vendored driver", '[dependencies]\nvendored = { path = "../vendored-pg" }')
dep("s10", "quaint (a SQL engine crate whose name has none of the parts)", '[dependencies]\nquaint = "0.2"')
dep("s11", "ormlite", '[dependencies]\normlite = "0.20"')
dep("s12", "welds", '[dependencies]\nwelds = "0.4"')
dep("s13", "toasty", '[dependencies]\ntoasty = "0.1"')
dep("s14", "datafusion (a SQL engine)", '[dependencies]\ndatafusion = "40"')
dep("s15", "pgwire / pgrx", '[dependencies]\npgwire = "0.25"\npgrx = "0.12"')
dep("s16", "rbdc / rbdc-pg", '[dependencies]\nrbdc = "4"\nrbdc-pg = "4"')
dep("s17", "pg_query / libpg_query", '[dependencies]\npg_query = "6"')
F("s18", "dep", "[dependencies] as a top-level inline table (before [package])", {"deps/s18/Cargo.toml": 'dependencies = { rusqlite = "0.31" }\n\n[package]\nname = "s18"\nversion = "0.0.0"\n'})
F("s36", "dep", "a workspace manifest whose [workspace.dependencies] entry renames an ALLOWED crate (see the allow entry of deps/s36ws); member s06 inherits a name that the workspace gives a neutral key",
  {"deps/s36ws/Cargo.toml": '[workspace]\nmembers = []\n\n[workspace.dependencies]\nneutral = { package = "rusqlite", version = "0.31" }\n'})
F("q100", "hidden", "build.rs writes a .rs with SQL into OUT_DIR and the crate include!s it (the include is unresolved: a finding)",
  {"crates/bk/build.rs": 'fn main(){ let out = std::env::var("OUT_DIR").unwrap(); std::fs::write(format!("{out}/gen.rs"), "pub fn f(){ let _ = diesel::sql_query(\\"x\\"); }").unwrap(); }',
   "crates/bk/src/c_q100.rs": 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));'}, {"bk": "mod c_q100;\n"})
F("q101", "hidden", "a hidden #[path] mod (fn body) into agent/ (rust_out_of_scope: exempt from unreachable-rust-file as well)",
  {"crates/bk/src/c_q101.rs": 'pub fn f(){ #[path = "../../../agent/src/x101.rs"] mod m; }', "agent/src/x101.rs": 'pub fn f(){ let _ = diesel::sql_query("DROP TABLE x"); }'}, {"bk": "mod c_q101;\n"})
dep("s19", "[replace]/[patch] pointing a neutral crate at a database driver (not a dependency entry)", '[dependencies]\nserde = "1"\n\n[patch.crates-io]\nserde = { git = "https://example.invalid/serde-with-sqlite.git" }')
dep("s20", "dependency key with a different case: Rusqlite", '[dependencies]\nRusqlite = { package = "rusqlite", version = "0.31" }')
dep("s21", "libc as a direct dependency (the spawn / system() channel without Command)", '[dependencies]\nlibc = "0.2"')
dep("s22", "nix as a direct dependency", '[dependencies]\nnix = "0.29"')
dep("s23", "libloading as a direct dependency", '[dependencies]\nlibloading = "0.8"')
dep("s24", "duct / xshell as direct dependencies", '[dependencies]\nduct = "0.13"\nxshell = "0.2"')
dep("s25", "reqwest to a SQL-over-HTTP service as a direct dependency (documented)", '[dependencies]\nreqwest = "0.12"')
dep("s26", "[dependencies] under [workspace] of a member-less root manifest in a nested dir, name in `[dependencies.\"quoted\"]`", '[dependencies."sqlx"]\nversion = "0.7"')
dep("s27", "[features] enabling a dependency that is optional and database named via `dep:` syntax (optional dep is a dep)", '[dependencies]\nrusqlite = { version = "0.31", optional = true }\n\n[features]\ndb = ["dep:rusqlite"]')
dep("s28", "a manifest named Cargo.toml with a BOM / CRLF", '[dependencies]\r\nrusqlite = "0.31"\r\n')
F("s29", "dep", "a manifest in a nested directory that is a git checkout (has its own .git): invisible to the walk", {"deps/s29/.git": "gitdir: x", "deps/s29/Cargo.toml": '[package]\nname = "s29"\nversion = "0.0.0"\n\n[dependencies]\nrusqlite = "0.31"\n'})
F("s30", "dep", "Cargo.toml in node_modules (beside a package.json: skipped)", {"deps/s30/package.json": "{}", "deps/s30/node_modules/x/Cargo.toml": '[package]\nname = "s30"\nversion = "0.0.0"\n\n[dependencies]\nrusqlite = "0.31"\n'})
F("s31", "dep", "Cargo.toml under a target/ directory beside a Cargo.toml (cargo output dir: skipped, but a crate's real manifest in target/ via path dep?)", {"deps/s31/Cargo.toml": '[package]\nname = "s31"\nversion = "0.0.0"\n', "deps/s31/target/x/Cargo.toml": '[package]\nname = "s31x"\nversion = "0.0.0"\n\n[dependencies]\nrusqlite = "0.31"\n'})
F("s32", "dep", "a manifest whose file name is lower-case cargo.toml", {"deps/s32/cargo.toml": '[package]\nname = "s32"\nversion = "0.0.0"\n\n[dependencies]\nrusqlite = "0.31"\n'})
F("s33", "dep", ".cargo/config.toml with a [patch] / [source] replacement", {"deps/s33/.cargo/config.toml": '[patch.crates-io]\nserde = { git = "https://example.invalid/x.git" }\n'})
F("s34", "dep", "a Cargo.lock naming a driver nobody declared (transitive; lock not read)", {"deps/s34/Cargo.lock": 'version = 4\n\n[[package]]\nname = "rusqlite"\nversion = "0.31.0"\n'})
F("s35", "dep", "pyproject / package.json driver (non-Rust ecosystems are out of scope)", {"deps/s35/package.json": '{"dependencies": {"pg": "8"}}'})


# -------------------------------------------------------------------------------- the runner
def build():
    if os.path.exists(WORK):
        sys.exit(f"{WORK} exists: give a NEW directory (this script never deletes anything)")
    os.makedirs(WORK)

    def w(rel, content):
        p = os.path.join(WORK, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if content.startswith("SYMLINK:"):
            os.symlink(content[8:], p)
            return
        with open(p, "w", newline="") as fh:
            fh.write(content)
    members = ["crates/bk", "crates/adp"] + [f"crates/{n}" for n in EXTRA_CRATES]
    w("Cargo.toml", "[workspace]\nmembers = [" + ", ".join(f'"{m}"' for m in members) + ']\nresolver = "2"\n')
    for c in ("bk", "adp"):
        w(f"crates/{c}/Cargo.toml", f'[package]\nname = "{c}"\nversion = "0.0.0"\nedition = "2024"\n')
    for n, text in EXTRA_CRATES.items():
        w(f"crates/{n}/Cargo.toml", text)
    libs = {"bk": "", "adp": ""}
    for cid, group, desc, files, lib in CASES:
        for rel, content in files.items():
            w(rel, content)
        for c, t in lib.items():
            libs[c] = libs.get(c, "") + t
    for c in libs:
        w(f"crates/{c}/src/lib.rs", libs[c])
    config = E.CONFIG + (
        '\n[[db_crate_allow]]\nmanifest = "deps/s36ws/Cargo.toml"\ncrates = ["rusqlite"]\n'
        'reason = "control: the workspace manifest legitimately lists the crate (as the real workspace lists tokio-postgres)"\n'
        'approval = "VEZHA-29"\nowner = "owner"\n'
        '\n[[rust_out_of_scope]]\ndir = "agent"\nreason = "the host agent: a separate Cargo workspace, as in the real map"\napproval = "VEZHA-29"\nowner = "owner"\n')
    for n in EXTRA_CRATES:
        config += f'\n[[crate]]\nname = "{n}"\npath = "crates/{n}"\nlayer = "backend"\n[[module]]\nglob = "crates/{n}/**"\nlayer = "backend"\n'
    w("architecture.toml", config)
    w("scripts/ops/listed.sql", "SELECT 1;\n")
    w("deps/h_ctl_allowed/Cargo.toml", '[package]\nname = "h_ctl_allowed"\nversion = "0.0.0"\n\n[dependencies]\ndiesel = "2"\n')
    w("crates/bk/src/c_c16_inc.rs", 'pub const S: &str = "SELECT id FROM users";\n')


def run():
    emit = os.path.join(WORK, "emit.txt")
    r = subprocess.run([BIN, "--root", WORK, "--config", os.path.join(WORK, "architecture.toml"), "--emit", emit, "--mode", "report"],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1):
        print("CHECKER ERROR", r.returncode, r.stdout[-2000:], r.stderr[-2000:])
        sys.exit(2)
    res = {}
    for line in open(emit):
        n, rule, f = line.split(None, 2)
        res.setdefault(f.strip(), {})[rule] = int(n)
    # --emit holds the COUNTED rules only; the informational twins (a finding in code the gate reads as TEST code) are in the verbose report
    v = subprocess.run([BIN, "--root", WORK, "--config", os.path.join(WORK, "architecture.toml"), "--mode", "report", "--verbose"],
                       capture_output=True, text=True)
    rule = None
    for line in v.stdout.splitlines():
        head = re.match(r"^([a-z-]+): top \d+ of \d+ file", line)
        if head:
            rule = head.group(1)
            continue
        row = re.match(r"^\s+(\d+)\s+(\S+)$", line)
        if row and rule and rule.endswith("-test"):
            res.setdefault(row.group(2), {})[rule] = int(row.group(1))
        elif not line.startswith(" "):
            rule = None
    return res


if __name__ == "__main__":
    build()
    res = run()
    print(f"{'id':5} {'verdict':9} {'file':44} rules | desc")
    for cid, group, desc, files, lib in CASES:
        for rel in files:
            rules = res.get(rel, {})
            caught = sorted(r for r in rules if r in E.CAUGHT)
            other = sorted(r for r in rules if r not in E.CAUGHT)
            tw = [r for r in other if r.endswith("-test")]
            verdict = "CAUGHT" if caught else ("test-only" if tw else "-")
            print(f"{cid:5} {verdict:9} {rel[-44:]:44} {','.join(caught)} {'[' + ','.join(other) + ']' if other else ''} | {desc}")
    # files the checker reported that no case planted (the unreachable / orphan reports of hidden files)
    planted = {rel for _, _, _, files, _ in CASES for rel in files}
    print("--- findings on files no case lists (cross-effects):")
    for f, rules in sorted(res.items()):
        if f not in planted and not f.endswith(("lib.rs", "Cargo.toml")):
            print(f"   {f}: {rules}")
