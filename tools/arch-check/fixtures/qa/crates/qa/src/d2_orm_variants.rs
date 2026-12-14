// EXPECT: orm-escape-hatch=5 diesel-raw-escape=5 forbidden-crate-use=1
// KNOWN-GAP: from_raw_sql(..) and SimpleExpr::cust are not escape hatches for the checker (only Statement::from_*, Expr/Func::cust*, sea_query::*)
// ORM escape hatches under other spellings
pub fn f() {
    let _a = sea_orm::Statement::from_sql_and_values(b, s, v);
    let _b = Entity::find().from_raw_sql(stmt);
    let _c = SimpleExpr::cust("a = 1");
    let _d = Expr::cust_with_values("a = ?", [1]);
    let _e = sea_query::Expr::cust("1");
}
