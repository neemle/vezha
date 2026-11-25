// EXPECT: none
// the helper below is declared with a #[path] relative to THIS file's directory (src/)
#[cfg(test)]
#[path = "d_path_attr_helpers.rs"]
mod helpers;
pub fn f() {}
