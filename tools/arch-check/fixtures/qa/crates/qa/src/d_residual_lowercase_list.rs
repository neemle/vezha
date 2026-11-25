// EXPECT: raw-sql-literal=1
// KNOWN-GAP: residual: lowercase SQL with a multi-word select list and no operator, placeholder or clause keyword
// cannot be told from prose
pub const Q: &str = "select name, id from users";
