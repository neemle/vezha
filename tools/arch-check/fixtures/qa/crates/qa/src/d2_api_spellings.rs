// EXPECT: raw-sql-call=17
// KNOWN-GAP: prepare_cached, prepare_typed_cached (deadpool-postgres) and query_typed_raw (tokio-postgres) are not in the call list; the other 14 are caught
// every spelling of "hand a SQL string to the driver" a tokio_postgres / deadpool client offers, on a trait object
pub async fn f(c: &dyn X, s: &str, p: P) {
    c.simple_query(s).await;
    c.copy_in(s).await;
    c.copy_out(s).await;
    c.prepare(s).await;
    c.prepare_typed(s, &[]).await;
    c.prepare_cached(s).await;
    c.prepare_typed_cached(s, &[]).await;
    c.batch_execute(s).await;
    c.execute(s, &[]).await;
    c.query(s, &[]).await;
    c.query_one(s, &[]).await;
    c.query_opt(s, &[]).await;
    c.query_raw(s, p).await;
    c.query_typed(s, &[]).await;
    c.query_typed_raw(s, p).await;
    c.execute_raw(s, p).await;
    c.execute_unprepared(s).await;
}
