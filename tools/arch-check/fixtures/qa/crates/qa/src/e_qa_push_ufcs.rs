// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 2: `AstPass::push_sql(&mut pass, "..")` (the method in path form) is not the `.push_sql(..)` method call the rule reads
pub fn f(mut pass: AstPass<Pg>) {
    AstPass::push_sql(&mut pass, "x");
}
