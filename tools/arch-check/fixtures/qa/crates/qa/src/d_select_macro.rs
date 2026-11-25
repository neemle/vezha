// EXPECT: forbidden-crate-use=2 db-handle-outside-adapter=1
// fixed (QA-fix 2): paths inside a macro body that is not a comma list of expressions are found by the token scanner
pub async fn f(p: &P) {
    tokio::select! {
        r = sqlx::query("x").fetch_one(p) => { drop(r); }
        _ = done() => {}
    }
}
