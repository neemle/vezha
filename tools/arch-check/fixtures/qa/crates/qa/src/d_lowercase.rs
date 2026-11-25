// EXPECT: raw-sql-literal=1
// fixed (QA-fix 5): lowercase SQL with a structural pair and a SQL signal is recognised (prose stays quiet)
pub const Q: &str = "select id from users where id = $1";
