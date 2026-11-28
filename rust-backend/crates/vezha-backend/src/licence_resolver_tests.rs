//! The one test of the pure licence resolver (VEZHA-162) that needs the backend: it compares the resolver's parser with the
//! HTTP validator `crate::is_valid_license_level`. The other tests of the resolver moved with it into the domain crate
//! (VEZHA-34 D1: crates/vezha-domain/src/licence_resolver_tests.rs, the same module name, so no test path changed).

#[test]
fn the_one_parser_is_exact_and_the_admin_api_set_is_unchanged() {
    use crate::licence_resolver::parse_level_text;
    // the set `create_license` and `update_user_license` have always accepted: exactly these
    let admin_api: Vec<&str> = [
        "360",
        "720",
        "Total",
        "Level360",
        "Level720",
        "Free",
        "total",
        "TOTAL",
        "level360",
        "Level 360",
        "Level3600",
        " Total",
        "Total ",
        "Bogus",
        "",
        "Level0",
        "Level1",
        "Free ",
        "free",
    ]
    .into_iter()
    .filter(|t| parse_level_text(t).is_some_and(|l| l.admin_api))
    .collect();
    assert_eq!(admin_api, ["Total", "Level360", "Level720", "Free"]);
    // the bare spellings are known levels the API does not take (a contract change to widen)
    for bare in ["360", "720"] {
        let parsed = parse_level_text(bare).expect("known");
        assert!(!parsed.admin_api && parsed.entitlement.is_some(), "{bare}");
    }
    // and the HTTP validator is that parser, not a second list
    for text in [
        "360", "720", "Total", "Level360", "Level720", "Free", "Bogus", "", "total",
    ] {
        assert_eq!(
            crate::is_valid_license_level(text),
            parse_level_text(text).is_some_and(|l| l.admin_api),
            "{text:?}"
        );
    }
}
