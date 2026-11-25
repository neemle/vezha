// EXPECT: raw-sql-literal=2 raw-sql-call=2
// fixed (QA-fix 5): a verb plus one bare object name, and SELECT of a keyword value
pub async fn f(c: &C) {
    c.execute("VACUUM metric_samples", &[]).await;
    c.query_one("SELECT CURRENT_DATE + 1", &[]).await;
}
