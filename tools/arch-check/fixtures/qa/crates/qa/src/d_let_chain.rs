// EXPECT: raw-sql-literal=1 raw-sql-call=1
// edition 2024 let chains
pub fn f(c: &C) {
    if let Some(x) = a()
        && let Ok(y) = b(x)
        && y > 0
    {
        c.query("SELECT 1 FROM t", &[]);
    }
}
