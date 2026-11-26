// EXPECT: raw-sql-literal=1
// a SQL literal that lives in the BODY of a macro_rules! definition
macro_rules! q {
    () => {
        "SELECT id, name FROM users WHERE id = $1"
    };
}
pub fn f() -> &'static str {
    q!()
}
