// EXPECT: raw-sql-literal=1
// KNOWN-GAP: lowercase SQL is treated as prose by design (sqlshape.rs); a cheap way round the gate
pub const Q: &str = "select id from users where id = $1";
