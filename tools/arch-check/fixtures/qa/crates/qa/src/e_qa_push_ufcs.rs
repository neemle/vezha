// EXPECT: diesel-raw-escape=1
pub fn f(mut pass: AstPass<Pg>) {
    AstPass::push_sql(&mut pass, "x");
}
