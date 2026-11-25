// EXPECT: raw-sql-literal=1 sql-interpolated=1
pub fn f() -> &'static str { concat!("SELECT a FROM t ", "WHERE b = 1") }
