
// ===== QA R5b: typed shells around SQL-executing / state-changing functions that the closed deny-list does not name =====
diesel::define_sql_function! {
    /// ts_stat(sqlquery text): runs the text as a query inside the server
    #[sql_name = "ts_stat"]
    fn qa_ts_stat(q: diesel::sql_types::Text) -> diesel::sql_types::Text;
}
diesel::define_sql_function! {
    #[sql_name = "setval"]
    fn qa_setval(s: diesel::sql_types::Text, v: diesel::sql_types::BigInt) -> diesel::sql_types::BigInt;
}
diesel::define_sql_function! {
    #[sql_name = "pg_advisory_unlock_all"]
    fn qa_unlock_all() -> diesel::sql_types::Bool;
}
diesel::define_sql_function! {
    #[sql_name = "pg_notify"]
    fn qa_notify(c: diesel::sql_types::Text, p: diesel::sql_types::Text) -> diesel::sql_types::Bool;
}
