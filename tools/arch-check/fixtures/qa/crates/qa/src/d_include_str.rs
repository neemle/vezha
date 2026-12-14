// EXPECT: raw-sql-literal=1 sql-file-outside-migrations=1
// fixed (QA-fix 5): include_str! of a .sql file is SQL in this file
pub const Q: &str = include_str!("q.sql");
