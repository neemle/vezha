// EXPECT: raw-sql-literal=1
// KNOWN-GAP: SQL kept in a .sql file and pulled in with include_str! is invisible (documented residual, 202.10)
pub const Q: &str = include_str!("q.sql");
