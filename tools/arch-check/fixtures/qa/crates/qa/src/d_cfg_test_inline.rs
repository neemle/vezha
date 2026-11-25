// EXPECT: raw-sql-literal=1 raw-sql-call=1
// production SQL counts, the SQL inside the #[cfg(test)] module is informational only
pub fn prod(c: &C) {
    c.execute("DELETE FROM prod_t", &[]);
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        c.execute("DELETE FROM test_t", &[]);
    }
}
