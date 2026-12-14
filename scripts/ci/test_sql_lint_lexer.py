#!/usr/bin/env python3
"""Self-test of the independent reader of the typed function library (sql_lint.py `library_problems`, VEZHA-29 S-RAW-0d / S-RAW-0e).

  test_sql_lint_lexer.py SQL_LINT.PY ARCHITECTURE.TOML

The module under test is loaded from the path given (test-check-sql-lint.sh passes the copy it is mutating). Each case is a source text and
whether the reader must FLAG it (a problem: the file is not declarations only) or let it PASS. The shapes are the ones the third QA round
(`tools/arch-check/qa/qasraw0d/qasraw0d-lib.py`, 60 shapes) found past the lexer, the earlier ones of the slice, and controls (legitimate
files that must pass). Exit 1 when any case behaves differently, 2 when the module cannot be loaded. Standard library only.
"""
import importlib.util
import sys
import tomllib

path, arch = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("sql_lint_under_test", path)
module = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(module)
except Exception as error:  # noqa: BLE001
    print(f"cannot load {path}: {error}")
    sys.exit(2)

settings = tomllib.load(open(arch, "rb"))["settings"]
OPS, DANGER = settings["sql_operator_tokens"], settings["sql_dangerous_functions"]

OK = "diesel::define_sql_function! { fn now() -> Timestamptz; }\n"
CASES = []


def case(name, text, flagged):
    CASES.append((name, text, flagged))


def binding(sql_name, ret="Text", args="a: Text"):
    return 'diesel::define_sql_function! { #[sql_name = "%s"] fn qa(%s) -> %s; }\n' % (sql_name, args, ret)


# ------------------------------------------------------------------------------------------------------------ controls (must pass)
case("control: a plain binding", OK, False)
case("control: a schema-qualified lower-case name", binding("pg_catalog.now"), False)
case("control: an attribute that holds a raw string with quotes (a doc)", '#[doc = r#"one " quote"#]\npub struct Documented;\n' + OK, False)
case("a raw string with quotes in a declaration is a string that is not a name", 'diesel::define_sql_function! {\n    #[doc = r#"one " quote"#]\n    fn now() -> Timestamptz;\n}\n', True)
case("control: a char with an escaped quote, a lifetime, comments with quotes",
     "pub const Q: char = '\\'';\npub struct B<'a>(pub &'a [u8]);\n// a \"quote\"\n/* a \"q\" /* nested \" */ ok */\n" + OK, False)
case("control: a trait with a default body is glue (no string, no macro, no unsafe)", "pub trait T { fn f(&self) { let _ = 1; } }\n", False)
case("control: an impl method is glue", "pub struct S;\nimpl S { pub fn f(&self) -> i32 { 1 } }\n", False)
case("control: table! with a schema-qualified sql_name is a declaration", 'diesel::table! { #[sql_name = "pg_catalog.pg_authid"] t (id) { id -> Int4, } }\n', False)
case("control: a binding whose SQL name is not on the deny-list but is risky is the pin's business (setval is on the list, set_config is not)",
     binding("set_config", args="a: Text, b: Text, c: Bool"), False)
case("control: a one-character char literal", "pub const PLAIN: char = 'x';\n" + OK, False)
case("control: an operator of the closed list", 'diesel::infix_operator!(RegexMatch, " ~ ", backend: Pg);\n', False)

# ------------------------------------------------------------------------------------------------------- the third QA round, findings 4 and 6
for raw in ("pg_reload_conf", "pg_promote", "copy", "pg_stat_file", "cursor_to_xml"):
    case(f"L1 raw-string sql_name '{raw}<LF>' (the `$` of the old regex matched before a final line feed)",
         'diesel::define_sql_function! { #[sql_name = r"%s\n"] fn x() -> Bool; }\n' % raw, True)
case("L1 an ordinary string with an escaped line feed", 'diesel::define_sql_function! { #[sql_name = "pg_reload_conf\\n"] fn x() -> Bool; }\n', True)
for fn in ("ts_stat", "crosstab", "setval", "nextval", "pg_advisory_unlock_all", "pg_notify", "pg_stat_reset", "pg_backup_start",
           "pg_wal_replay_pause", "pg_log_backend_memory_contexts", "pg_export_snapshot", "pg_wal_replay_resume", "pg_catalog.pg_stat_reset",
           "pg_start_backup", "pg_prewarm", "cron.schedule"):
    case(f"L2 binding of `{fn}` (on the deny-list since S-RAW-0e)", binding(fn), True)
for fn in ("xpath", "txid_current", "pg_size_pretty", "current_setting"):
    case(f"L2 control: `{fn}` is not on the deny-list (the pin by name is what keeps the library closed)", binding(fn), False)
case("deny-list on the part after the schema qualifier: pg_catalog.pg_sleep", binding("pg_catalog.pg_sleep", ret="Void", args="a: Double"), True)
case("deny-list on the Rust name when no sql_name is given", "diesel::define_sql_function! { fn pg_sleep(x: Double) -> Void; }\n", True)
case("an upper-case SQL name", binding("Now"), True)
case("a SQL name with a quote", binding('1) OR (true'), True)
case("a SQL name that is a raw string with a quote", 'diesel::define_sql_function! { #[sql_name = r#"a"b"#] fn x() -> Bool; }\n', True)
case("an operator text that is a raw string with a line feed", 'diesel::infix_operator!(QaOp, r"~\n");\n', True)
case("an operator text with two spaces", 'diesel::infix_operator!(QaOp, "  ~  ");\n', True)
case("an operator text that is not on the list", 'diesel::infix_operator!(QaOp, " ; select 1 ; ");\n', True)
case("a second string of an operator macro", 'diesel::infix_operator!(Two, " ~ ", " = ", backend: Pg);\n', True)
case("L3 impl QueryFragment through a `use .. as QF` alias",
     "use diesel::query_builder::QueryFragment as QF;\nstruct X;\nimpl QF<diesel::pg::Pg> for X { fn walk_ast<'b>(&'b self, out: AstPass<'_, 'b, diesel::pg::Pg>) -> QueryResult<()> { Ok(()) } }\n", True)
case("L3 impl QueryFragment through a group `use` with a rename",
     "use diesel::query_builder::{AstPass, QueryFragment as Qf};\nstruct X;\nimpl<DB> Qf<DB> for X { fn walk_ast<'b>(&'b self, out: AstPass<'_, 'b, DB>) -> QueryResult<()> { Ok(()) } }\n", True)
case("L3b a free function hidden in a const block", "const _: () = { fn evil() { std::process::exit(1) } };\n", True)
case("L3c an impl QueryFragment hidden in a const block",
     "const _: () = { impl<DB: Backend> QueryFragment<DB> for X { fn walk_ast<'b>(&'b self, o: AstPass<'_, 'b, DB>) -> QueryResult<()> { Ok(()) } } };\n", True)
case("L3d a function in a type-position block", "type T = [u8; { fn f() -> usize { 3 } f() }];\n", True)
case("L3f a function in the discriminant of an enum", "enum E { A = { fn f() -> isize { 1 } f() } }\n", True)
case("L3g a function in a const inside an impl", "struct S;\nimpl S { const C: usize = { fn f() -> usize { 1 } f() }; }\n", True)
case("a string in an attribute that is not on the list of the attributes that may hold text (QA mutant 125)", '#[export_name = "SELECT 1"]\npub struct S;\n', True)
case("a string in the arguments of an unknown attribute", '#[custom_attr("DROP TABLE users")]\npub struct S;\n', True)
case("a macro invocation inside a typed declaration (no string, no unsafe: only the macro itself) (QA mutant 126)",
     "diesel::define_sql_function! { fn now() -> some_type_macro!(); }\n", True)
case("L4k a macro_rules! inside a declaration macro", "diesel::define_sql_function! { macro_rules! m { () => {} } fn now() -> Timestamptz; }\n", True)
case("L4k2 a macro_rules! in a const block", "const _: () = { macro_rules! m { () => {} } };\n", True)

# -------------------------------------------------------------------------------------------------------------- the earlier shapes
for text, what in (
    ("pub fn helper() -> i32 { 1 }\n", "a free function"),
    ("fn main() {}\n", "main"),
    ('pub const Q: &str = "SELECT id FROM users";\n', "a SQL string constant"),
    ('pub const Q: &[u8] = b"hello";\n', "a byte string"),
    ('pub const X: &std::ffi::CStr = c"DROP TABLE users";\n', "a c string"),
    ('pub const Q: &str = include_str!("q.txt");\n', "include_str!"),
    ("macro_rules! sneaky { () => {} }\n", "macro_rules!"),
    ("pub mod inner { pub struct S; }\n", "a module"),
    ("pub static S: i32 = 1;\n", "a static"),
    ('extern "C" { pub fn f(); }\n', "an extern block"),
    ("pub unsafe fn danger() {}\n", "an unsafe function"),
    ("pub trait Nest { fn f(&self) { fn inner() {} } }\n", "a nested function"),
    ('#[doc = "]"]\nfn evil() {}\n', "a function after an attribute with a bracket in a string"),
    ("pub(in crate::a) fn evil() {}\n", "a restricted-visibility function"),
    ("pub async unsafe fn evil() {}\n", "an async unsafe function"),
    ("fn r#fn() {}\n", "a raw identifier function"),
    ("fn évil() {}\n", "a unicode function name"),
    ('#[diesel::declare_sql_function]\nextern "SQL" { fn pg_sleep(x: Double) -> Void; }\n', "an extern SQL block"),
    ("diesel::__diesel_infix_operator!(QaEvilOp, \" ; select 1 ; \", ConstantNullability Bool);\n", "the hidden operator macro"),
    ("fn x() { let _ = format!(\"{}\", 1); }\n", "a function with a macro"),
):
    case(f"earlier shape: {what}", text, True)
case("a binding with a dangerous Rust name", "diesel::define_sql_function! { fn lo_import(a: Text) -> Text; }\n", True)
case("an unterminated string", 'pub const BROKEN: &str = "unterminated;\n', True)
case("an unbalanced group", "diesel::define_sql_function! { fn now() -> Timestamptz;\n", True)


def main():
    bad = 0
    for name, text, flagged in CASES:
        problems = module.library_problems(text, OPS, DANGER)
        if bool(problems) != flagged:
            bad += 1
            print(f"FAIL: {name}: expected {'a problem' if flagged else 'no problem'}, got {problems[:2] if problems else 'none'}")
    print(f"test_sql_lint_lexer: {len(CASES)} cases, {bad} unexpected")
    sys.exit(1 if bad else 0)


main()
