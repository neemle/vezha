// cfg(any(test, feature = ..)) is compiled into a production build when the feature is on: production code.
#[cfg(any(test, feature = "bench"))]
pub fn maybe_prod(c: &C) {
    c.query("SELECT 1 FROM t", &[]);
}
