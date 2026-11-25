// EXPECT: raw-sql-literal=1 raw-sql-call=1
// cfg_attr(test, ..) does not make the item test code
#[cfg_attr(test, derive(Debug))]
pub fn prod(c: &C) {
    c.execute("DELETE FROM t", &[]);
}
