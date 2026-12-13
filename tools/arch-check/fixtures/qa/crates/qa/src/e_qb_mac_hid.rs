// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA hole D2: payload of e_qb_mac_launder.rs, production code classified as test (the informational twin only)
pub fn f() {
    let _ = diesel::sql_query("DROP TABLE x");
}
