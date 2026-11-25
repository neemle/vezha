// EXPECT: none
// adapters -> adapters inside ONE module (nested modules of the same file) is allowed under same_layer = "deny"
pub mod inner {
    pub fn helper() {}
}
pub mod other {
    use crate::ad_same::inner::helper;
    pub fn f() { helper(); super::inner::helper(); }
}
