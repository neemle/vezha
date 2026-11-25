// EXPECT: raw-sql-literal=1
// KNOWN-GAP: residual (202.10): SQL whose verb is a runtime value is not SQL-shaped in the source
pub fn f(verb: &str) -> String { format!("{verb} a FROM t WHERE b = 1") }
