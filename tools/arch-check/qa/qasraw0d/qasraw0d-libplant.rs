
// ===== QA R5 library plants (each case starts on a line marked CASE) =====
// CASE F1 raw-string name with trailing LF, exact deny entry pg_reload_conf
diesel::define_sql_function! {
    #[sql_name = r"pg_reload_conf
"]
    fn qa_f1() -> diesel::sql_types::Bool;
}
// CASE F2 impl QueryFragment through an alias
use diesel::query_builder::QueryFragment as QaQf;
pub struct QaF2;
impl QaQf<diesel::pg::Pg> for QaF2 {
    fn walk_ast<'b>(&'b self, _out: diesel::query_builder::AstPass<'_, 'b, diesel::pg::Pg>) -> diesel::QueryResult<()> {
        Ok(())
    }
}
// CASE F3 free function hidden in a const block
const _: () = {
    fn qa_f3() -> usize {
        3
    }
    let _ = qa_f3;
};
// CASE F4 enum discriminant block with a fn
pub enum QaF4 {
    A = { fn f() -> isize { 1 } f() },
}
// CASE F5 a macro_rules inside a declaration macro
diesel::define_sql_function! {
    macro_rules! qa_f5 { () => {}; }
    fn qa_f5_fn() -> diesel::sql_types::Bool;
}
// CASE F6 typed shell around raw SQL that the deny-list does not know
diesel::define_sql_function! {
    #[sql_name = "ts_stat"]
    fn qa_ts_stat(q: diesel::sql_types::Text) -> diesel::sql_types::Text;
}
// CASE F7 a method with a body that does anything but name a string or a macro
pub struct QaF7;
impl QaF7 {
    pub fn go() -> u32 {
        std::process::id()
    }
}
// CASE F8 function that mutates a sequence
diesel::define_sql_function! {
    #[sql_name = "setval"]
    fn qa_setval(s: diesel::sql_types::Text, v: diesel::sql_types::BigInt) -> diesel::sql_types::BigInt;
}
// CASE F9 the hidden diesel macro (not a LIBRARY macro, not on the list)
diesel::__diesel_infix_operator!(QaF9, " ; select 1 ; ", ConstantNullability diesel::sql_types::Bool);
