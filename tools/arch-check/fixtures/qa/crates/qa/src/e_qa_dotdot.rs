// EXPECT: raw-sql-literal=1 sql-file-outside-migrations=1
// S-RAW-0 QA control: an include that climbs out of the migrations directory again (`migrations/../sql/..`) resolves OUTSIDE it
pub const S: &str = include_str!("../migrations/../sql/stray.sql");
