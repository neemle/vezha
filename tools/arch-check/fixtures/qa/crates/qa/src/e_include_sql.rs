// EXPECT: sql-file-outside-migrations=3 raw-sql-literal=5
// KNOWN-GAP: the older literal rule only follows `.sql`, so `q.PSQL` is not a raw-sql-literal (the new rule sees it)
// S-RAW-0: include_str! / include_bytes! of a SQL file is a finding unless the path RESOLVES into the migrations
// directory (settings.sql_migration_globs = crates/qa/migrations/**): relative to this file, or to the crate with
// env!("CARGO_MANIFEST_DIR")
pub const OUT: &str = include_str!("q.sql");
pub const IN_REL: &str = include_str!("../migrations/0001.sql");
pub const IN_ENV: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/0001.sql"));
pub const OUT_ENV: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/sql/q.sql"));
pub const OUT_PSQL: &[u8] = include_bytes!("../sql/q.PSQL");
pub const NOT_SQL: &str = include_str!("notes.txt");
