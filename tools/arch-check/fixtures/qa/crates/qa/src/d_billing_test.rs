// EXPECT: raw-sql-literal=1 raw-sql-call=1
// KNOWN-GAP: a PRODUCTION module that merely ends in _test / _tests (declared with a plain `mod`) is exempt:
// the name test applies even when the module tree says the file is not under cfg(test)
pub fn f(c: &C) {
    c.execute("DELETE FROM billing", &[]);
}
