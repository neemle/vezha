// EXPECT: diesel-raw-escape=1
use diesel::expression::sql_literal as sl;

pub fn f() {
    let _ = t.filter(sl::sql("x = 1"));
}
