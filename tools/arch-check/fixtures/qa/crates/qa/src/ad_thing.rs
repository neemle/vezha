// EXPECT: none
// the adapter-layer target of the layer-edge cases (allowed: adapters -> domain only; nothing here reaches back)
pub struct Thing;
pub fn run() {}
pub fn name() -> &'static str { "x" }
