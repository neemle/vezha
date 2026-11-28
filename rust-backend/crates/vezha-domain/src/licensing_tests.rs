//! VEZHA-34 D4: the licence rules that need no I/O (`licensing`): the levels the admin API takes (the resolver's own table,
//! `licence_resolver_tests.rs`, pins the parser; this pins the validator on top of it) and the decision of the Total gate over
//! the facts the backend loads.

use super::licensing::*;

#[test]
fn the_admin_api_takes_exactly_total_level360_level720_and_free() {
    for (level, valid) in [
        ("Total", true),
        ("Level360", true),
        ("Level720", true),
        ("Free", true),
        // the bare spellings are known levels the API does not take
        ("360", false),
        ("720", false),
        ("total", false),
        ("TOTAL", false),
        ("level360", false),
        ("Level 360", false),
        ("Level3600", false),
        ("Level0", false),
        ("free", false),
        ("Free ", false),
        (" Total", false),
        ("Total\n", false),
        ("Total\0", false),
        ("Bogus", false),
        ("", false),
        ("Tota\u{fc}", false),
        ("Level\u{ff13}60", false),
    ] {
        assert_eq!(is_valid_license_level(level), valid, "{level:?}");
    }
}

#[test]
fn the_total_gate_opens_for_total_and_for_nothing_else() {
    let level = |text: Option<&str>| LicenceLookup::Level(text.map(str::to_string));
    assert_eq!(decide_total_gate(level(Some("Total"))), Ok(()));
    // no active licence is the Free level
    assert_eq!(
        decide_total_gate(level(None)),
        Err(TotalGateRefusal::TotalRequired)
    );
    // every other text is not Total: the gate compares exactly, in the one spelling the resolver tells
    for other in [
        "360", "720", "Free", "Level360", "Level720", "total", "TOTAL", "Total ", " Total", "",
        "Totaal", "Total\0",
    ] {
        assert_eq!(
            decide_total_gate(level(Some(other))),
            Err(TotalGateRefusal::TotalRequired),
            "{other:?}"
        );
    }
}

#[test]
fn a_lookup_that_failed_is_not_free() {
    // VEZHA-214: the outage contract answers 503, never the 403 that tells a licensed user the licence is missing
    assert_eq!(
        decide_total_gate(LicenceLookup::Unavailable),
        Err(TotalGateRefusal::LevelUnavailable)
    );
    assert_ne!(
        decide_total_gate(LicenceLookup::Unavailable),
        decide_total_gate(LicenceLookup::Level(None))
    );
}
