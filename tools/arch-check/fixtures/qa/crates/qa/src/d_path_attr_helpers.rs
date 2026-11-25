// EXPECT: none
// KNOWN-GAP: #[path] on a module of a non-mod.rs file is relative to the file's own directory (src/), not to src/d_path_attr/;
// the tree walk looks in the wrong place, so this file (test code, reached only through #[cfg(test)] #[path]) is taken for
// production and its SQL counts as a finding
pub fn helper(c: &C) {
    c.execute("DELETE FROM helper_t", &[]);
}
