// EXPECT: raw-sql-call=4
// the QA-fix spellings reached through a macro body (the token scanner, not a syn visit): the path form, a
// one-argument execute whose argument is a statement, prepare_cached, query_typed_raw
pub async fn f(c: &C, s: &str, stmt: S, p: P) {
    select! {
        _ = Client::execute(c, s, &[]) => {}
        _ = c.execute(stmt.clone()) => {}
        _ = c.prepare_cached(s) => {}
        _ = c.query_typed_raw(s, p) => {}
    }
}
