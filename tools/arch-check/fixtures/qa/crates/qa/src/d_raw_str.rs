// EXPECT: raw-sql-literal=2
pub fn f() -> (&'static str, &'static str) {
    (r#"SELECT a FROM "t" WHERE b = '1'"#, r"DELETE FROM t")
}
