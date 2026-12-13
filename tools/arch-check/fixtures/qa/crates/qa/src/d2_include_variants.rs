// EXPECT: raw-sql-literal=4 sql-file-outside-migrations=4
// KNOWN-GAP: only the literal kinds ending .sql are SQL files (q.psql is missed)
// SQL files pulled in at compile time under other spellings
pub const A: &str = include_str!("../sql/q.sql");
pub const B: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/sql/q.sql"));
pub const C: &str = include_str!("../sql/q.psql");
pub const D: &[u8] = include_bytes!("../sql/q.SQL");
