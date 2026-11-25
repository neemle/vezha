// EXPECT: raw-sql-literal=1 sql-interpolated=1 raw-sql-call=1
// SQL assembled by format! over several continued lines
pub fn q(c: &C, table: &str) {
    let s = format!("SELECT a, b \
         FROM {table} \
         WHERE x = 1");
    c.query(&s, &[]);
}
