// EXPECT: raw-sql-literal=1 raw-sql-call=1
// KNOWN-GAP: cfg(any(test, feature = ..)) is compiled into a production build when the feature is on,
// but the checker treats any cfg that mentions `test` (without `not`) as test code
#[cfg(any(test, feature = "bench"))]
pub fn maybe_prod(c: &C) {
    c.query("SELECT 1 FROM t", &[]);
}
