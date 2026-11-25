// EXPECT: raw-sql-literal=1 raw-sql-call=1
pub mod a {
    pub mod b {
        pub fn f(c: &C) {
            c.execute("DELETE FROM t", &[]);
        }
    }
}
