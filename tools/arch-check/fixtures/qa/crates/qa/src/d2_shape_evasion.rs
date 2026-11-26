// EXPECT: raw-sql-literal=8
pub const ALL: &[&str] = &[
    "Select id From users Where id = $1",
    "Insert Into users (a) Values ($1)",
    "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
    "TRUNCATE sessions",
    "ANALYZE users",
    "VACUUM users",
    "LISTEN events",
    "REFRESH MATERIALIZED VIEW m",
];
