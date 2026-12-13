// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 1: the same module alias taken as a function value (no call: the call-site check never runs)
use diesel::dsl as d;

pub fn f() {
    let g = d::sql::<Bool>;
    let _ = g("x = 1");
}
