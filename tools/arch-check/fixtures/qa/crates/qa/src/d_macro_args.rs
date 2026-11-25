// EXPECT: raw-sql-literal=3
// SQL inside macro arguments: an expression list, a custom macro with a block body and a nested macro
pub fn f(c: &C) {
    let v = vec!["SELECT 1 FROM t", "x"];
    my_macro! { q => "UPDATE t SET a = 1" }
    println!("{}", "DELETE FROM t");
    let _ = (c, v);
}
