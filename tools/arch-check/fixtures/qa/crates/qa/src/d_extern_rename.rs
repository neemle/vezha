// EXPECT: forbidden-crate-use=1
// fixed (QA-fix 5): extern crate sqlx as db; is counted like a use of the crate (the alias is not followed)
extern crate sqlx as db;
pub fn f() { let _ = db::query("x"); }
