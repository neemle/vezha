// EXPECT: none
// prose, comments, doc attributes and a non-database `.query(..)` / `.execute(..)` must stay quiet
/// SELECT id FROM users WHERE x = 1
pub fn f(c: &C, req: &R) {
    // c.query("SELECT 1 FROM t", &[]);
    let _ = "select a server from the list";
    let _ = "UPDATE failed";
    let _ = req.query(&[("a", "b")]);
    let _ = req.execute(plan);
    c.expect("insert a server");
}
