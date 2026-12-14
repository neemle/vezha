// EXPECT: none
// Host of e_qb_incl_expr.inc (S-RAW-0b QA hole D4, the payload is judged in test-arch-gate-qa.sh): `include!` of an EXPRESSION fragment is valid Rust; the fragment is
// not a whole Rust file, so the loader drops it silently (an `.inc` that does not parse is not reported).
pub fn f() {
    let _query = include!("e_qb_incl_expr.inc");
}
