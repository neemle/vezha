// Paths inside a macro body that is not a comma list of expressions (QA finding 2): the token scanner counts them.
pub async fn f(p: &P) {
    tokio::select! {
        r = sqlx::query("x").fetch_one(p) => { drop(r); }
        _ = done() => {}
    }
}
