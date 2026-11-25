// adapters -> adapters between two different modules: denied by same_layer = "deny" (QA finding 3).
use crate::store::get;

pub fn get2() -> u32 {
    get()
}
