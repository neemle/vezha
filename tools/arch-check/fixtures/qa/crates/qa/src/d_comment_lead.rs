// EXPECT: raw-sql-literal=1
// KNOWN-GAP: a leading SQL comment hides the verb from the shape test
pub const Q: &str = "-- load\nSELECT id FROM users";
