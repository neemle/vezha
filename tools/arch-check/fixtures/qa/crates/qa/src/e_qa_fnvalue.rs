// EXPECT: db-handle-outside-adapter=2 forbidden-crate-use=2 raw-sql-call=1
pub async fn f(c: &tokio_postgres::Client, s: &str) {
    let g = tokio_postgres::Client::batch_execute;
    g(c, s).await.unwrap();
}
