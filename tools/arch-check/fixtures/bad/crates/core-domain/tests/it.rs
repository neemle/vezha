// The crate-level tests/ directory: integration tests are test code (informational only).
#[test]
fn it() {
    c.query("SELECT 6 FROM t", &[]);
}
