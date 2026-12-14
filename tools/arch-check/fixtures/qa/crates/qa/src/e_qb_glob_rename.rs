// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA (run8-sraw0b-qa) hole A1: a glob import brings `sql_query` into scope without a path, `use sql_query as sq;` renames the
// bare name and the alias table keeps a single-segment target that `escape_path` (two segments at least) never accepts, so `sq("x")` is not a finding
use diesel::*;
use sql_query as sq;

pub fn f() {
    let _ = sq("x");
}
