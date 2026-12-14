// EXPECT: diesel-raw-escape=1
use diesel::dsl as d;

pub fn f() {
    let g = d::sql::<Bool>;
    let _ = g("x = 1");
}
