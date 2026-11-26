// EXPECT: raw-sql-literal=1 raw-sql-call=1
// SQL inside a trait's default method and an impl of a generic type, an async closure, a static initialiser
pub trait Repo {
    fn all(&self, c: &dyn X) -> i32 {
        let _ = c.query("SELECT id FROM t", &[]);
        0
    }
}
