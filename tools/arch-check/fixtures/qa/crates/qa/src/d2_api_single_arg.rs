// EXPECT: raw-sql-call=3
// sea-orm style one-argument calls: `db.execute(stmt)`, `db.query_one(stmt)`, `db.query_all(stmt)`
pub async fn f(c: &dyn X, stmt: S) {
    c.execute(stmt.clone()).await;
    c.query_one(stmt.clone()).await;
    c.query_all(stmt).await;
}
