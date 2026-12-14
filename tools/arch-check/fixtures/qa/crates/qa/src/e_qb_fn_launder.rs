// EXPECT: none
// Host of e_qb_fn_hid.rs (S-RAW-0b QA hole D2): the same laundering with a `#[path]` mod declared inside a FUNCTION BODY (not an item of the file).
#[cfg(test)]
#[path = "e_qb_fn_hid.rs"]
mod hid;

pub fn load() {
    #[path = "e_qb_fn_hid.rs"]
    mod hid_prod;
}
