// EXPECT: raw-sql-literal=2
// SQL held in a const and a static (the call sites hand the const around)
const A: &str = "SELECT 1 FROM t";
static B: &str = "DELETE FROM t WHERE id = $1";
pub fn f() -> (&'static str, &'static str) { (A, B) }
