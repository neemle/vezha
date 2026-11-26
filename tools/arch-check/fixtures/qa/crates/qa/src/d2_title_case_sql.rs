// EXPECT: raw-sql-literal=6
// Title-case, mixed-case and the plain one-name utility statements of the QA-fix; prose in the same shapes stays out
pub const SQL: &[&str] = &[
    "Select id From users Where id = $1",
    "Update users Set a = $1",
    "sElEcT id fRoM users wHeRe id = $1",
    "TRUNCATE sessions",
    "Merge Into t Using s On t.id = s.id When Matched Then Delete",
    "comment on table t is 'x'",
];
pub const PROSE: &[&str] = &[
    "Select a server from the list",
    "Select id from users",
    "Merge into main",
    "Comment on this change",
    "ANALYZE failed",
    "LISTEN port",
    "analyze users",
    "Set session timeout to 30 minutes",
];
