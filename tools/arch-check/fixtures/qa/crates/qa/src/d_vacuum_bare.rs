// EXPECT: raw-sql-literal=2 raw-sql-call=2
// KNOWN-GAP: a verb plus one bare identifier has no second SQL keyword (real examples in main.rs)
pub async fn f(c: &C) {
    c.execute("VACUUM metric_samples", &[]).await;
    c.query_one("SELECT CURRENT_DATE + 1", &[]).await;
}
