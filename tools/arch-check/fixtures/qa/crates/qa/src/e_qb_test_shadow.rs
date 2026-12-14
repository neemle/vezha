// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA hole D1: `#[test]` is judged by its spelling; a `use` that binds the name `test` to another attribute macro (here tracing::instrument) leaves the function in the production build
use tracing::instrument as test;

#[test]
pub fn f() {
    let _ = diesel::sql_query("DROP TABLE x");
}
