// EXPECT: raw-sql-literal=3 raw-sql-call=3
// cfg names that merely CONTAIN "test" are production code
#[cfg(feature = "test")]
pub fn a(c: &dyn X) { c.execute("SELECT 1", &[]); }
#[cfg(testing)]
pub fn b(c: &dyn X) { c.execute("SELECT 2", &[]); }
#[cfg(any(test, feature = "x"))]
pub fn d(c: &dyn X) { c.execute("SELECT 3", &[]); }
