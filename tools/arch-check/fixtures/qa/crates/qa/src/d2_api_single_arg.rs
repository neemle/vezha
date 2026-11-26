// EXPECT: raw-sql-call=3
// KNOWN-GAP: a one-argument `execute(stmt)` / `query_one(stmt)` / `query_all(stmt)` (sea-orm) is below the 2-argument floor that keeps reqwest `.query(&[..])` quiet; only db-handle-outside-adapter would see the handle
// sea-orm style one-argument calls: `db.execute(stmt)`, `db.query_one(stmt)`, `db.query_all(stmt)`
pub async fn f(c: &dyn X, stmt: S) {
    c.execute(stmt.clone()).await;
    c.query_one(stmt.clone()).await;
    c.query_all(stmt).await;
}
