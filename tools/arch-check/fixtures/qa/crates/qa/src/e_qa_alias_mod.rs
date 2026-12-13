// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 1: a MODULE alias (`use diesel::dsl as d;`) hides the module path and `d::sql("..")` without a turbofish is neither a `dsl::sql` path nor a bare name; the call compiles (the SQL type is inferred) and is not found
use diesel::dsl as d;

pub fn f() {
    let _ = t.filter(d::sql("x = 1"));
}
