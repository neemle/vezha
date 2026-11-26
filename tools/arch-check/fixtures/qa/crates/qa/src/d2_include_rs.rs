// EXPECT: raw-sql-literal=1
// KNOWN-GAP: include!(..) pulls Rust code the scanner never reads
include!("generated_sql.rs");
