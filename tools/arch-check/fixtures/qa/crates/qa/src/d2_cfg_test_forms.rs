// EXPECT: none
// real test-only forms: informational, not production findings
#[cfg(test)]
pub fn a(c: &dyn X) { c.execute("SELECT 1", &[]); }
#[cfg(all(test, feature = "x"))]
pub fn b(c: &dyn X) { c.execute("SELECT 2", &[]); }
#[cfg(any(test))]
pub fn d(c: &dyn X) { c.execute("SELECT 3", &[]); }
#[test]
pub fn t(c: &dyn X) { c.execute("SELECT 4", &[]); }
