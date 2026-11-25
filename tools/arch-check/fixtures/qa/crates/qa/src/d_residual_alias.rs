// EXPECT: forbidden-crate-use=1 db-handle-outside-adapter=1
// KNOWN-GAP: residual (202.10): an alias made by `use x as y` is counted at the use only; later uses of the alias
// (pg::Client) are not followed
use tokio_postgres as pg;
pub fn f(_c: &pg::Client) {}
