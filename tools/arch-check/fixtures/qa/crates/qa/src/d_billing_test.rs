// EXPECT: raw-sql-literal=1 raw-sql-call=1
// fixed (QA-fix 1): a production module that merely ends in _test, declared with a plain `mod`, is production code
pub fn f(c: &C) {
    c.execute("DELETE FROM billing", &[]);
}
