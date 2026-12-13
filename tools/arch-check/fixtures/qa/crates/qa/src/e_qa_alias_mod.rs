// EXPECT: diesel-raw-escape=1
use diesel::dsl as d;

pub fn f() {
    let _ = t.filter(d::sql("x = 1"));
}
