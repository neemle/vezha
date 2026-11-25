// EXPECT: raw-sql-literal=1 raw-sql-call=1
#[cfg(not(test))]
pub fn prod(c: &C) {
    c.execute("DELETE FROM t", &[]);
}
