// Declared by no module, matches the [[test_glob]] but holds a plain function: not test-only, so production
// (and in no [[module]] glob: unmapped-file).
pub fn helper() {}

#[test]
fn t() {}
