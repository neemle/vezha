// adapters -> backend: one layer-edge finding; `super::rules` is adapters -> domain, allowed.
use super::rules::check;
use crate::web::Handler;

pub fn get() -> u32 {
    let _ = check();
    let _ = Handler;
    1
}
