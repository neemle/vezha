// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA hole A1: `use diesel::dsl::*;` then `use sql as s;` and the call `s::<Bool>("x")` (a single-segment alias target again)
use diesel::dsl::*;
use sql as s;

pub fn f() {
    let _ = s::<Bool>("x");
}
