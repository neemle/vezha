// EXPECT: none
// fixed (QA-fix 6): #[path] on a module of a non-mod.rs file is relative to the directory of the file itself, so this
// test helper (reached only through #[cfg(test)] #[path]) is test code
pub fn helper(c: &C) {
    c.execute("DELETE FROM helper_t", &[]);
}
