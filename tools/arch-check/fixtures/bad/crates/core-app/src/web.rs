// backend -> adapters is the composition root: allowed.
pub struct Handler;

pub fn handle() {
    let _ = crate::store::get();
}
