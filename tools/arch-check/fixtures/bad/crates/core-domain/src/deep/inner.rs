pub fn nested(c: &C) {
    c.execute("DELETE FROM nested_t", &[]);
}
