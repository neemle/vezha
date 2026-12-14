// EXPECT: none
// Host of e_qb_hid_payload.txt (S-RAW-0b QA hole D3, the payload is judged in test-arch-gate-qa.sh): a production module in a file that is not named *.rs, loaded by a
// `#[path]` mod inside a function body: not in the tree, not a *.rs file (so not `unreachable-rust-file`), never read.
pub fn load() {
    #[path = "e_qb_hid_payload.txt"]
    mod hid;
}
