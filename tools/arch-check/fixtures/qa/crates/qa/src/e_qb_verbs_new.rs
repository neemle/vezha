// EXPECT: raw-sql-call=4
// KNOWN-GAP: S-RAW-0b QA hole C2: verbs of tokio-postgres 0.7.18 (the version of Cargo.lock) that hand a string to the server and are not in `call_min_args`:
// execute_typed, query_scalar, simple_query_raw, query_typed_one (also query_typed_opt, query_one_scalar, query_opt_scalar)
pub async fn f(c: &Client, stmt: &str) {
    c.execute_typed(stmt, &[]).await.unwrap();
    let _: i64 = c.query_scalar(stmt, &[]).await.unwrap();
    let _ = c.simple_query_raw(stmt).await.unwrap();
    let _ = c.query_typed_one(stmt, &[]).await;
}
