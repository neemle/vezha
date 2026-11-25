// EXPECT: raw-sql-literal=1
// fixed (QA-fix 5): a leading SQL comment is skipped before the shape test
pub const Q: &str = "-- load\nSELECT id FROM users";
