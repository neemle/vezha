// EXPECT: layer-edge=1 forbidden-crate-use=2 db-handle-outside-adapter=1
// fully-qualified paths with no `use` at all
pub fn f() {
    crate::ad_thing::run();
    let _ = tokio_postgres::connect("x", NoTls);
    let _ = sqlx::query("x");
}
