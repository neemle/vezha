// EXPECT: raw-sql-literal=1 sql-interpolated=1
// fixed (QA-fix 5): the literal fragments of a concat! are judged as one statement
pub fn f() -> &'static str { concat!("SELECT a, ", "b ", "FROM t") }
