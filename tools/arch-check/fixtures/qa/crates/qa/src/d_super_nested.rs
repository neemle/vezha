// EXPECT: layer-edge=1
pub mod inner {
    use super::super::ad_thing::Thing;
    pub fn f(_t: Thing) {}
}
