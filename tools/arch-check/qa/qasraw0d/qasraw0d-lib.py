import sys, tomllib
sys.path.insert(0, "/w/scripts/ci")
import sql_lint as S

cfg = tomllib.load(open("/w/ci/arch/architecture.toml", "rb"))["settings"]
OPS, DANGER = cfg["sql_operator_tokens"], cfg["sql_dangerous_functions"]
base_ok = "diesel::define_sql_function! { fn now() -> Timestamptz; }\n"


def check(name, text, expect_flag=True):
    probs = S.library_problems(text, OPS, DANGER)
    status = "flagged" if probs else "PASSES"
    mark = "" if (bool(probs) == expect_flag) else "   <-- UNEXPECTED"
    print(f"{status:8} {name}{mark}")
    if probs and "-v" in sys.argv:
        print("         ", probs[0][:140])


check("control: plain legit binding", base_ok, expect_flag=False)
check("control: pg_sleep binding", "diesel::define_sql_function! { fn pg_sleep(x: Double) -> Void; }\n")
check("control: sql_name pg_reload_conf", 'diesel::define_sql_function! { #[sql_name = "pg_reload_conf"] fn x() -> Bool; }\n')
# L1: raw string with a trailing newline: `$` of the SQL_NAME regex matches before a final \n, the deny-list compares the whole name
check("L1 raw-string sql_name 'pg_reload_conf<LF>' (exact deny entry)", 'diesel::define_sql_function! { #[sql_name = r"pg_reload_conf\n"] fn x() -> Bool; }\n'.replace("\\n", "\n"))
check("L1b raw-string sql_name 'pg_promote<LF>'", 'diesel::define_sql_function! { #[sql_name = r"pg_promote\n"] fn x() -> Bool; }\n'.replace("\\n", "\n"))
check("L1c raw-string sql_name 'copy<LF>'", 'diesel::define_sql_function! { #[sql_name = r"copy\n"] fn x(a: Text) -> Bool; }\n'.replace("\\n", "\n"))
check("L1d raw-string sql_name 'pg_stat_file<LF>'", 'diesel::define_sql_function! { #[sql_name = r"pg_stat_file\n"] fn x(a: Text) -> Text; }\n'.replace("\\n", "\n"))
check("L1e raw-string sql_name 'cursor_to_xml<LF>' (runs SQL given as a value)", 'diesel::define_sql_function! { #[sql_name = r"cursor_to_xml\n"] fn x(a: Text) -> Text; }\n'.replace("\\n", "\n"))
# L2: functions that run SQL given as a VALUE or reach the server, not on the deny-list
for fn in ["ts_stat", "crosstab", "setval", "nextval", "pg_advisory_unlock_all", "pg_notify", "set_config", "pg_stat_reset", "pg_backup_start",
           "pg_wal_replay_pause", "pg_log_backend_memory_contexts", "pg_export_snapshot", "pg_wal_replay_resume", "xpath", "cron.schedule",
           "pg_catalog.pg_stat_reset", "pg_start_backup", "txid_current", "pg_size_pretty", "current_setting", "pg_prewarm"]:
    nm = fn
    check(f"L2 binding of `{fn}`", 'diesel::define_sql_function! { #[sql_name = "%s"] fn qa(a: Text) -> Text; }\n' % nm,
          expect_flag=fn in ("none",))
# L3: impl QueryFragment through an alias; const-block hidden fn
check("L3 impl QueryFragment via a `use .. as QF` alias",
      "use diesel::query_builder::QueryFragment as QF;\nstruct X;\nimpl QF<diesel::pg::Pg> for X { fn walk_ast<'b>(&'b self, out: AstPass<'_, 'b, diesel::pg::Pg>) -> QueryResult<()> { Ok(()) } }\n")
check("L3b free fn hidden in a const block", "const _: () = { fn evil() { std::process::exit(1) } };\n")
check("L3c impl QueryFragment hidden in a const block", "const _: () = { impl<DB: Backend> QueryFragment<DB> for X { fn walk_ast<'b>(&'b self, o: AstPass<'_, 'b, DB>) -> QueryResult<()> { Ok(()) } } };\n")
check("L3d fn in a type-position block", "type T = [u8; { fn f() -> usize { 3 } f() }];\n")
check("L3e trait with a default body", "trait T { fn f(&self) { let _ = 1; } }\n")
# L4: lexical forms
check("L4 raw string containing `fn evil(){}`", 'diesel::define_sql_function! { fn now() -> Timestamptz; }\n/* r#"x"# */\n')
check("L4b nested block comment hiding a string-looking text", "/* /* nested */ \"x\" */\ndiesel::define_sql_function! { fn now() -> Timestamptz; }\n")
check("L4c char literal quote then fn", "const Q: char = '\\'';\nfn evil() {}\n")
check("L4d lifetime then quote", "struct A<'a>(&'a str);\nfn evil() {}\n")
check("L4e byte string with SQL", 'const X: &[u8] = b"DROP TABLE users";\n')
check("L4f c-string with SQL", 'const X: &std::ffi::CStr = c"DROP TABLE users";\n')
check("L4g unicode identifier fn", "fn évil() {}\n")
check("L4h doc comment code fence with fn", "/// ```\n/// fn evil() {}\n/// ```\ndiesel::define_sql_function! { fn now() -> Timestamptz; }\n")
check("L4i cfg_attr body", '#[cfg_attr(all(), doc = "x")]\nfn evil() {}\n')
check("L4j `r#fn` raw ident function", "fn r#fn() {}\n")
check("L4k macro_rules inside declaration", "diesel::define_sql_function! { macro_rules! m { () => {} } fn now() -> Timestamptz; }\n")
check("L4l `#[sql_name]` with unicode escape", 'diesel::define_sql_function! { #[sql_name = "pg_\\u{73}leep"] fn x(a: Double) -> Void; }\n')
check("L4m sql_name via concat!", 'diesel::define_sql_function! { #[sql_name = concat!("pg_", "sleep")] fn x(a: Double) -> Void; }\n')
check("L4n sql_name in cfg_attr inside macro", 'diesel::define_sql_function! { #[cfg_attr(all(), sql_name = "pg_sleep")] fn x(a: Double) -> Void; }\n')
check("L4o operator macro with raw-string text", 'diesel::infix_operator!(QaOp, r" ; select 1 ; ");\n')
check("L4p operator token with newline", 'diesel::infix_operator!(QaOp, r"~\n");\n'.replace("\\n", "\n"))
check("L4q operator ' ~ ' twice-space", 'diesel::infix_operator!(QaOp, "  ~  ");\n')
check("L5 hidden macro `__diesel_infix_operator!` in the library", 'diesel::__diesel_infix_operator!(QaEvilOp, " ; select 1 ; ", ConstantNullability Bool);\n')
check("L5b `diesel::table!` with sql_name schema trick", 'diesel::table! { #[sql_name = "pg_catalog.pg_authid"] t (id) { id -> Int4, } }\n', expect_flag=False)
check("L6 declare_sql_function attribute", '#[diesel::declare_sql_function]\nextern "SQL" { fn pg_sleep(x: Double) -> Void; }\n')
check("L7 body fn after attribute with brackets in string", '#[doc = "]"]\nfn evil() {}\n')
check("L8 `pub(in crate::a) fn`", "pub(in crate::a) fn evil() {}\n")
check("L9 `async unsafe fn`", "pub async unsafe fn evil() {}\n")
check("L10 enum/struct with code in discriminant", "enum E { A = { fn f() -> isize { 1 } f() } }\n")
check("L11 impl block method calling a std process", "struct S; impl S { pub fn f() { std::process::exit(1) } }\n")
check("L12 extern crate / use of a macro-defining crate", "extern crate alloc;\n")
check("L13 where macro name is imported under a library name", "use qa_macros::define_sql_function;\ndefine_sql_function! { fn now() -> Timestamptz; }\n", expect_flag=False)
