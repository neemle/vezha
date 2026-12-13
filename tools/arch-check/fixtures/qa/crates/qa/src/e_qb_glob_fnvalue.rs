// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA hole A1: the bare `sql_query` of a glob import used as a function VALUE (not called) is a single-segment path: not judged
use diesel::*;

pub fn f() {
    let g = sql_query;
    let _ = g("x");
}
