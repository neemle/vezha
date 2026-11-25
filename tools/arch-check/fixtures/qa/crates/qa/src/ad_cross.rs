// EXPECT: layer-edge=1
// adapters -> adapters between two different modules: denied by same_layer = "deny" (QA-fix 3)
use crate::ad_thing::Thing;
pub fn f(_t: Thing) {}
