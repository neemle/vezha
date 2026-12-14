// EXPECT: none
// S-RAW-0 negative controls: the typed DSL, bind conversions and look-alike names are not escape hatches
pub fn typed(conn: &mut C) {
    let _ = users::table.filter(users::id.eq(1)).select(users::name);
    let _ = 1_i32.into_sql::<Integer>();
    let _ = a.to_sql();
}
pub fn sql(a: u32, b: u32) -> u32 { a + b }
pub fn calls() -> u32 {
    let sql_query = 1;
    let _ = x.sql(1, 2);
    sql(sql_query, 2)
}
diesel::define_sql_function! { fn lower(x: Text) -> Text; }
macro_rules! m { () => { fn sql(a: u32) {} } }
