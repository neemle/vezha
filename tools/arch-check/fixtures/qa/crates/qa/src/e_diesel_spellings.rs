// EXPECT: diesel-raw-escape=14 orm-escape-hatch=1
// S-RAW-0: every spelling of a diesel / diesel-async raw-string escape hatch is one finding (an import is a finding
// too, an alias is not followed: the `use` of the aliased name is the finding)
use diesel::sql_query;
use diesel::dsl::{count, sql as raw};

pub fn f1() { let _ = sql_query("x"); }
pub fn f2() { let _ = diesel::sql_query("x"); }
pub fn f3() { let _ = diesel::dsl::sql::<Bool>("x"); }
pub fn f4() { let _ = dsl::sql::<Bool>("x"); }
pub fn f5() { let _ = sql::<Bool>("x"); }
pub fn f6(l: L) { let _ = l.sql("x"); }
pub fn f7(p: &mut P) { p.push_sql("x"); }
pub fn f8(_: SqlLiteral<Bool>) {}
pub fn f9(_: diesel::query_builder::SqlQuery) {}
pub fn f10(_: &mut dyn diesel::connection::SimpleConnection) {}
pub fn f11() { let _ = Statement::from_string(b, "x"); }
pub fn f12() { let _ = alias::sql::<Bool>("x"); }
