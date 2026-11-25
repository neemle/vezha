// EXPECT: forbidden-crate-use=2 db-handle-outside-adapter=1
// KNOWN-GAP: paths inside a macro whose body is not a comma list of expressions (tokio::select!) are not walked;
// only the macro path itself (tokio::select) is seen, the sqlx path in its branch is not
pub async fn f(p: &P) {
    tokio::select! {
        r = sqlx::query("x").fetch_one(p) => { drop(r); }
        _ = done() => {}
    }
}
