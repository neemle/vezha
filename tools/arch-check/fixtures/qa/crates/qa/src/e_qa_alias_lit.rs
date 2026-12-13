// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 1: an alias of the sql_literal module (`sl::sql("..")`)
use diesel::expression::sql_literal as sl;

pub fn f() {
    let _ = t.filter(sl::sql("x = 1"));
}
