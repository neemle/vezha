// EXPECT: db-handle-outside-adapter=2 forbidden-crate-use=2 raw-sql-call=1
// KNOWN-GAP: S-RAW-0 QA finding 4: the call rule reads calls and `Type::method(..)` call paths, not the same path used as a function value
pub async fn f(c: &tokio_postgres::Client, s: &str) {
    let g = tokio_postgres::Client::batch_execute;
    g(c, s).await.unwrap();
}
