// EXPECT: raw-sql-literal=6
// KNOWN-GAP: run-time assembly from fragments that are not SQL one by one (push_str, join, concat() on an array, stringify!) is invisible; only the first fragment that is SQL-shaped alone (SELECT * ) is seen; residual of 202.10
// SQL assembled at run time from fragments that are not SQL one by one (6 statements)
pub fn f() -> Vec<String> {
    let mut a = String::from("SEL");
    a.push_str("ECT * FROM t");
    let b = ["SELECT", "id", "FROM", "t"].join(" ");
    let c = format!("{}{}", "SELECT * ", "FROM t");
    let d = "SELECT ".to_string() + "id " + "FROM t";
    let e = ["SELECT a", "FROM t"].concat();
    let g = stringify!(SELECT a FROM t).to_string();
    vec![a, b, c, d, e, g]
}
