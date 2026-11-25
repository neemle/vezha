// A PRODUCTION module that happens to be called *_test, declared with a plain `mod`: it is not test code
// (QA finding 1: a name proves nothing), so its SQL counts.
pub fn purge(c: &C) {
    c.execute("DELETE FROM billing", &[]);
}
