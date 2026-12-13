// EXPECT: raw-sql-call=4
// execute_typed, query_scalar, simple_query_raw, query_typed_one (also query_typed_opt, query_one_scalar, query_opt_scalar)
pub async fn f(c: &Client, stmt: &str) {
    c.execute_typed(stmt, &[]).await.unwrap();
    let _: i64 = c.query_scalar(stmt, &[]).await.unwrap();
    let _ = c.simple_query_raw(stmt).await.unwrap();
    let _ = c.query_typed_one(stmt, &[]).await;
}
