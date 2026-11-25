// EXPECT: raw-sql-literal=1
// fixed (QA-fix 5): byte-string literals are inspected
pub const Q: &[u8] = b"SELECT 1 FROM t";
