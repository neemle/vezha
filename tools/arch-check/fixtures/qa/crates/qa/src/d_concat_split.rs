// EXPECT: raw-sql-literal=1 sql-interpolated=1
// KNOWN-GAP: concat! fragments are judged one literal at a time; the first one has no second SQL keyword
// (real example in main.rs: concat!("SELECT sla.id, ... ", macro!(), ", l.level FROM ..."))
pub fn f() -> &'static str { concat!("SELECT a, ", "b ", "FROM t") }
