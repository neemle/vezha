// EXPECT: none
// Host of e_qb_mac_hid.rs (S-RAW-0b QA hole D2): the file is named by a `#[cfg(test)]` mod (so the walk reaches it as TEST code) and, in production, by a `mod`
// that a macro_rules! expansion declares (a `mod` inside a macro body is not part of the tree): the payload is production Rust read as informational.
#[cfg(test)]
#[path = "e_qb_mac_hid.rs"]
mod hid;

macro_rules! prod_mod {
    () => {
        #[path = "e_qb_mac_hid.rs"]
        mod hid_prod;
    };
}
prod_mod!();
