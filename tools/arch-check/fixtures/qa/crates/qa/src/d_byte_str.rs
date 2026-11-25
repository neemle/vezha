// EXPECT: raw-sql-literal=1
// KNOWN-GAP: byte-string literals (LitByteStr) are never inspected
pub const Q: &[u8] = b"SELECT 1 FROM t";
