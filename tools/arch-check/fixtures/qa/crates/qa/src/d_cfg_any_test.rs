// EXPECT: raw-sql-literal=1 raw-sql-call=1
// fixed (QA-fix 1): cfg(any(test, feature = ..)) is compiled into production builds, so it is production code
#[cfg(any(test, feature = "bench"))]
pub fn maybe_prod(c: &C) {
    c.query("SELECT 1 FROM t", &[]);
}
