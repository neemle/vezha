// domain -> adapters and domain -> backend: two layer-edge findings.
use crate::store::get;

pub fn check() -> u32 {
    crate::web::handle();
    get()
}
