// EXPECT: forbidden-crate-use=1
// KNOWN-GAP: `extern crate sqlx as db;` renames a forbidden crate for the whole file; `db::..` is not resolved
extern crate sqlx as db;
pub fn f() { let _ = db::query("x"); }
