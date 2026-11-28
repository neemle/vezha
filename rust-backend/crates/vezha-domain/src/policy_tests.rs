//! The pure policy rules (VEZHA-34 D2): the same tables as the database tests of
//! `grpc_ingress_tests/policy_characterization_tests.rs` (written against the unsplit functions of
//! `grpc_modes` before the split), expressed as facts and decisions, so that a change to a rule fails here without a
//! database. The case names follow the ingress world's servers (`s_total`, `s_two`, ...).

use crate::datetime::test_support::ymd;
use crate::datetime::{self, Day};
use crate::licence_resolver::{Assignment, Level};
use crate::policy::{
    GeoDecision, GeoLookup, GeoPlace, GeoRule, GeoRuleSet, GeoUndecided, IgnoreReason, IngestMode,
    IpMismatchPolicy, LicenceFacts, LicenceOfServer, PolicyFacts, decide_geo,
    decide_ip_mismatch_policy, decide_licence, decide_policy, matches_geo,
};

/// The database's today of every case.
fn today() -> Day {
    ymd(2026, 6, 15)
}

/// `n` days from [`today`].
fn d(n: i64) -> Day {
    datetime::plus_days(today(), n)
}

/// A Total licence started 30 days ago, ending in 30 days, assigned 30 days ago (the `OK` licence of the ingress
/// world).
fn ok() -> Assignment {
    Assignment {
        level: "Total".to_string(),
        start_date: d(-30),
        end_date: d(30),
        is_active: true,
        paused: false,
        deleted: false,
        activates_at: d(-30),
        deactivated: false,
    }
}

fn facts_of(assignments: Vec<Assignment>) -> Option<LicenceFacts> {
    Some(LicenceFacts {
        judged_on: today(),
        assignments,
    })
}

// -- the licence ---------------------------------------------------------------------------------

#[test]
fn the_licence_of_every_shape_the_ingress_world_seeds() {
    // (server of the ingress world, its assignments, the winner's level and last day, the nearest end, unknown
    // levels, the metric's days)
    struct Case {
        name: &'static str,
        assignments: Vec<Assignment>,
        winner: Option<(Level, i64)>,
        nearest: Option<i64>,
        unknown: usize,
        days: f64,
    }
    fn case(
        name: &'static str,
        assignments: Vec<Assignment>,
        winner: Option<(Level, i64)>,
        nearest: Option<i64>,
        unknown: usize,
        days: f64,
    ) -> Case {
        Case {
            name,
            assignments,
            winner,
            nearest,
            unknown,
            days,
        }
    }
    let cases: Vec<Case> = vec![
        case(
            "s_total",
            vec![ok()],
            Some((Level::Total, 30)),
            Some(30),
            0,
            30.0,
        ),
        case(
            "s_360",
            vec![Assignment {
                level: "360".into(),
                ..ok()
            }],
            Some((Level::L360, 30)),
            Some(30),
            0,
            30.0,
        ),
        case(
            "s_720",
            vec![Assignment {
                level: "720".into(),
                ..ok()
            }],
            Some((Level::L720, 30)),
            Some(30),
            0,
            30.0,
        ),
        case(
            "s_bogus: a level nobody knows licenses nothing and is counted",
            vec![Assignment {
                level: "Bogus".into(),
                ..ok()
            }],
            None,
            None,
            1,
            -1.0,
        ),
        case("s_nolic: no assignment", vec![], None, None, 0, -1.0),
        case(
            "s_expired",
            vec![Assignment {
                start_date: d(-60),
                end_date: d(-1),
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_ends_today: the last day counts",
            vec![Assignment {
                end_date: d(0),
                ..ok()
            }],
            Some((Level::Total, 0)),
            Some(0),
            0,
            0.0,
        ),
        case(
            "s_not_started",
            vec![Assignment {
                start_date: d(1),
                end_date: d(30),
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_inactive",
            vec![Assignment {
                is_active: false,
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_lic_deleted",
            vec![Assignment {
                deleted: true,
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_lic_paused",
            vec![Assignment {
                paused: true,
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_assign_deactivated",
            vec![Assignment {
                deactivated: true,
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_assign_future",
            vec![Assignment {
                activates_at: d(5),
                ..ok()
            }],
            None,
            None,
            0,
            -1.0,
        ),
        case(
            "s_two: the higher level wins",
            vec![
                Assignment {
                    level: "360".into(),
                    activates_at: d(-10),
                    ..ok()
                },
                Assignment {
                    activates_at: d(-100),
                    ..ok()
                },
            ],
            Some((Level::Total, 30)),
            Some(30),
            0,
            30.0,
        ),
        case(
            "s_two_expired_newer: the expired newer one does not count",
            vec![
                Assignment {
                    level: "720".into(),
                    start_date: d(-60),
                    end_date: d(-1),
                    activates_at: d(-10),
                    ..ok()
                },
                Assignment {
                    activates_at: d(-100),
                    ..ok()
                },
            ],
            Some((Level::Total, 30)),
            Some(30),
            0,
            30.0,
        ),
        case(
            "two licences: the metric counts the NEAREST end, the winner is the higher level",
            vec![
                Assignment {
                    end_date: d(90),
                    ..ok()
                },
                Assignment {
                    level: "360".into(),
                    end_date: d(10),
                    ..ok()
                },
            ],
            Some((Level::Total, 90)),
            Some(10),
            0,
            10.0,
        ),
    ];
    for Case {
        name,
        assignments,
        winner,
        nearest,
        unknown,
        days,
    } in cases
    {
        let held = decide_licence(facts_of(assignments).as_ref());
        assert_eq!(
            held.judged_on,
            Some(today()),
            "{name}: judged on the database's today"
        );
        assert_eq!(
            held.licence
                .map(|l| (l.level, datetime::days_between(l.expires_on, today()))),
            winner,
            "{name}: the winner"
        );
        assert_eq!(
            held.nearest_end.map(|e| datetime::days_between(e, today())),
            nearest,
            "{name}: the nearest end"
        );
        assert_eq!(held.unknown_levels, unknown, "{name}: unknown levels");
        assert_eq!(held.days_for_metric(), days, "{name}: the metric");
    }
}

#[test]
fn a_server_with_no_facts_holds_nothing_and_the_metric_is_minus_one() {
    let held = decide_licence(None);
    assert_eq!(held.judged_on, None);
    assert!(held.licence.is_none() && held.nearest_end.is_none());
    assert_eq!(held.unknown_levels, 0);
    assert_eq!(held.days_for_metric(), -1.0);
    assert_eq!(LicenceOfServer::none().days_for_metric(), -1.0);
}

#[test]
fn the_licence_is_judged_by_the_date_in_the_facts_not_by_any_other() {
    // the same assignment, the database one day before and one day after its last day
    let assignment = Assignment {
        end_date: d(0),
        ..ok()
    };
    let before = LicenceFacts {
        judged_on: d(-1),
        assignments: vec![assignment.clone()],
    };
    let on = LicenceFacts {
        judged_on: d(0),
        assignments: vec![assignment.clone()],
    };
    let after = LicenceFacts {
        judged_on: d(1),
        assignments: vec![assignment],
    };
    assert_eq!(decide_licence(Some(&before)).days_for_metric(), 1.0);
    assert_eq!(decide_licence(Some(&on)).days_for_metric(), 0.0);
    let past = decide_licence(Some(&after));
    assert!(
        past.licence.is_none(),
        "one day past the last day nothing licenses"
    );
    assert_eq!(past.days_for_metric(), -1.0);
}

// -- the geo check -------------------------------------------------------------------------------

fn rule(level: &str, code: &str) -> GeoRule {
    GeoRule {
        level: level.into(),
        code: code.into(),
    }
}

fn place(continent: &str, country: &str, subdivision: &str, city: &str) -> GeoPlace {
    let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
    GeoPlace {
        continent: some(continent),
        country: some(country),
        subdivision: some(subdivision),
        city: some(city),
    }
}

/// The records of the test GeoIP database of the ingress tests.
fn ru() -> GeoPlace {
    place("EU", "RU", "MOW", "Moscow")
}
fn de() -> GeoPlace {
    place("EU", "DE", "BY", "Munich")
}
fn us() -> GeoPlace {
    place("NA", "US", "CA", "San Francisco")
}
fn kp() -> GeoPlace {
    place("AS", "KP", "", "Pyongyang")
}
fn fr() -> GeoPlace {
    place("EU", "FR", "IDF", "Paris")
}

#[test]
fn the_geo_rules_of_the_ingress_world_decide_as_the_database_tests_record() {
    // the rules of `World::seed_geo_rules`: the owner's own blocks, then the global ones the ingress enforces
    let global = [
        rule("Country", "RU"),
        rule("Country", "CN"),
        rule("Planet", "MARS"),
    ];
    let owner_geo = [
        rule("Country", "US"),
        rule("Subdivision", "BY"),
        rule("City", "Paris"),
    ];
    let owner_geo2 = [rule("Continent", "AS"), rule("Country", "de")];
    let with =
        |own: &[GeoRule]| -> Vec<GeoRule> { own.iter().chain(global.iter()).cloned().collect() };
    let rules_for = |own: &[GeoRule], place: GeoPlace| GeoRuleSet::Rules {
        rules: with(own),
        lookup: GeoLookup::Found(place),
    };
    let cases: Vec<(&str, GeoRuleSet, GeoDecision)> = vec![
        (
            "global RU (Ingress)",
            rules_for(&[], ru()),
            GeoDecision::Blocked,
        ),
        (
            "global CN (Total)",
            rules_for(&[], place("AS", "CN", "BJ", "Beijing")),
            GeoDecision::Blocked,
        ),
        (
            "global KP (Business) is not in the set",
            rules_for(&[], kp()),
            GeoDecision::Allowed,
        ),
        ("DE: no rule", rules_for(&[], de()), GeoDecision::Allowed),
        ("FR: no rule", rules_for(&[], fr()), GeoDecision::Allowed),
        (
            "owner block Country US",
            rules_for(&owner_geo, us()),
            GeoDecision::Blocked,
        ),
        (
            "owner block Subdivision BY (DE / BY)",
            rules_for(&owner_geo, de()),
            GeoDecision::Blocked,
        ),
        (
            "owner block City Paris (FR)",
            rules_for(&owner_geo, fr()),
            GeoDecision::Blocked,
        ),
        (
            "owner with blocks, KP: none applies",
            rules_for(&owner_geo, kp()),
            GeoDecision::Allowed,
        ),
        (
            "owner block Continent AS (KP)",
            rules_for(&owner_geo2, kp()),
            GeoDecision::Blocked,
        ),
        (
            "owner block `de` is never `DE`",
            rules_for(&owner_geo2, de()),
            GeoDecision::Allowed,
        ),
        (
            "a rule of an unknown level matches nothing",
            GeoRuleSet::Rules {
                rules: vec![rule("Planet", "MARS")],
                lookup: GeoLookup::Found(place("EU", "MARS", "MARS", "MARS")),
            },
            GeoDecision::Allowed,
        ),
        (
            "an unreadable block table",
            GeoRuleSet::Unreadable,
            GeoDecision::Undecided(GeoUndecided::RulesUnreadable),
        ),
        (
            "no rule: nothing is blocked",
            GeoRuleSet::NoRules,
            GeoDecision::Allowed,
        ),
    ];
    for (name, set, want) in cases {
        assert_eq!(decide_geo(&set), want, "{name}");
    }
}

#[test]
fn every_way_a_lookup_can_fail_is_its_own_undecided_cause_and_nothing_is_blocked() {
    let rules = vec![rule("Country", "RU")];
    for (lookup, cause) in [
        (GeoLookup::NoDatabase, GeoUndecided::NoDatabase),
        (GeoLookup::NoAddress, GeoUndecided::NoAddress),
        (
            GeoLookup::Ipv6AgainstIpv4Database,
            GeoUndecided::Ipv6AgainstIpv4Database,
        ),
        (GeoLookup::LookupFailed, GeoUndecided::LookupFailed),
        (GeoLookup::NotFound, GeoUndecided::AddressNotFound),
    ] {
        let set = GeoRuleSet::Rules {
            rules: rules.clone(),
            lookup,
        };
        assert_eq!(decide_geo(&set), GeoDecision::Undecided(cause), "{cause:?}");
    }
}

#[test]
fn a_geo_rule_is_matched_exactly_as_typed_at_its_own_level() {
    let munich = de();
    for (level, code, want) in [
        ("Continent", "EU", true),
        ("Continent", "eu", false),
        ("Continent", "DE", false),
        ("Country", "DE", true),
        ("Country", "de", false),
        ("Country", "EU", false),
        ("Subdivision", "BY", true),
        ("Subdivision", "by", false),
        ("Subdivision", "DE", false),
        ("City", "Munich", true),
        ("City", "munich", false),
        ("City", "Munich ", false),
        ("City", "BY", false),
        ("continent", "EU", false),
        ("Planet", "EU", false),
        ("", "", false),
    ] {
        assert_eq!(matches_geo(level, code, &munich), want, "{level} {code}");
    }
}

#[test]
fn a_place_the_database_knows_only_in_part_matches_only_what_it_has() {
    // a record with no subdivision and no city (the KP record of the test database)
    let partial = kp();
    assert!(
        !matches_geo("Subdivision", "", &partial),
        "no subdivision is not the empty code"
    );
    assert!(!matches_geo("Subdivision", "BJ", &partial));
    assert!(!matches_geo("City", "Beijing", &partial));
    assert!(matches_geo("Country", "KP", &partial));
    assert!(
        !matches_geo("Country", "KP", &GeoPlace::default()),
        "an empty record matches nothing"
    );
    // only the FIRST subdivision is read by the backend; the place carries one
    assert!(matches_geo("Subdivision", "MOW", &ru()));
}

#[test]
fn the_causes_a_live_stream_survives_are_the_transient_ones() {
    assert!(GeoUndecided::RulesUnreadable.is_transient());
    assert!(GeoUndecided::LookupFailed.is_transient());
    for permanent in [
        GeoUndecided::NoDatabase,
        GeoUndecided::NoAddress,
        GeoUndecided::AddressNotFound,
        GeoUndecided::Ipv6AgainstIpv4Database,
    ] {
        assert!(!permanent.is_transient(), "{permanent:?}");
    }
}

#[test]
fn every_cause_has_its_own_log_word() {
    let words: Vec<&str> = [
        GeoUndecided::RulesUnreadable,
        GeoUndecided::NoDatabase,
        GeoUndecided::NoAddress,
        GeoUndecided::AddressNotFound,
        GeoUndecided::Ipv6AgainstIpv4Database,
        GeoUndecided::LookupFailed,
    ]
    .iter()
    .map(|c| c.as_str())
    .collect();
    assert_eq!(
        words,
        [
            "block-tables-unreadable",
            "no-geoip-database",
            "no-client-address",
            "address-not-found",
            "ipv6-against-ipv4-database",
            "lookup-failed",
        ]
    );
}

// -- the owner's IP mismatch policy ----------------------------------------------------------------

#[test]
fn the_owners_ip_mismatch_policy_is_allow_unless_it_says_reject_or_ignore() {
    for (stored, want) in [
        (Some("Reject"), IpMismatchPolicy::Reject),
        (Some("Ignore"), IpMismatchPolicy::Ignore),
        (Some("Allow"), IpMismatchPolicy::Allow),
        (Some("reject"), IpMismatchPolicy::Allow),
        (Some("Bogus"), IpMismatchPolicy::Allow),
        (Some(""), IpMismatchPolicy::Allow),
        (None, IpMismatchPolicy::Allow),
    ] {
        assert_eq!(decide_ip_mismatch_policy(stored), want, "{stored:?}");
    }
}

// -- the policy ------------------------------------------------------------------------------------

/// An ordinary server: licensed, not paused, no geo rule, no mismatch, the owner's policy Allow.
fn base() -> PolicyFacts {
    PolicyFacts {
        platform_paused: false,
        stored_ingest_mode: "Active".to_string(),
        licence: facts_of(vec![ok()]),
        geo: GeoRuleSet::NoRules,
        ip_mismatch: false,
        ip_mismatch_policy: Some("Allow".to_string()),
    }
}

fn blocked_geo() -> GeoRuleSet {
    GeoRuleSet::Rules {
        rules: vec![rule("Country", "RU")],
        lookup: GeoLookup::Found(ru()),
    }
}

#[test]
fn the_policy_of_the_ingress_world_servers() {
    use IgnoreReason::*;
    let no_licence = || PolicyFacts {
        licence: None,
        ..base()
    };
    struct PolicyCase {
        name: &'static str,
        facts: PolicyFacts,
        mode: IngestMode,
        reasons: Vec<IgnoreReason>,
        level: Option<Level>,
    }
    fn pcase(
        name: &'static str,
        facts: PolicyFacts,
        mode: IngestMode,
        reasons: Vec<IgnoreReason>,
        level: Option<Level>,
    ) -> PolicyCase {
        PolicyCase {
            name,
            facts,
            mode,
            reasons,
            level,
        }
    }
    let cases: Vec<PolicyCase> = vec![
        pcase(
            "an ordinary server",
            base(),
            IngestMode::Active,
            vec![],
            Some(Level::Total),
        ),
        pcase(
            "a level nobody knows",
            PolicyFacts {
                licence: facts_of(vec![Assignment {
                    level: "Bogus".into(),
                    ..ok()
                }]),
                ..base()
            },
            IngestMode::Ignore,
            vec![LicenseExpired],
            None,
        ),
        pcase(
            "no licence at all",
            no_licence(),
            IngestMode::Ignore,
            vec![LicenseExpired],
            None,
        ),
        pcase(
            "an expired licence",
            PolicyFacts {
                licence: facts_of(vec![Assignment {
                    end_date: d(-1),
                    ..ok()
                }]),
                ..base()
            },
            IngestMode::Ignore,
            vec![LicenseExpired],
            None,
        ),
        pcase(
            "paused by the platform",
            PolicyFacts {
                platform_paused: true,
                ..base()
            },
            IngestMode::Ignore,
            vec![PlatformPaused],
            Some(Level::Total),
        ),
        pcase(
            "the server row says Ignore: the mode, no reason",
            PolicyFacts {
                stored_ingest_mode: "Ignore".into(),
                ..base()
            },
            IngestMode::Ignore,
            vec![],
            Some(Level::Total),
        ),
        pcase(
            "only the exact text `Ignore` ignores",
            PolicyFacts {
                stored_ingest_mode: "ignore".into(),
                ..base()
            },
            IngestMode::Active,
            vec![],
            Some(Level::Total),
        ),
        pcase(
            "paused and unlicensed: both reasons, licence first",
            PolicyFacts {
                platform_paused: true,
                ..no_licence()
            },
            IngestMode::Ignore,
            vec![LicenseExpired, PlatformPaused],
            None,
        ),
        pcase(
            "an owner who may not run agents: the licence is not read",
            no_licence(),
            IngestMode::Ignore,
            vec![LicenseExpired],
            None,
        ),
        pcase(
            "a geo block",
            PolicyFacts {
                geo: blocked_geo(),
                ..base()
            },
            IngestMode::Ignore,
            vec![GeoBlocked],
            Some(Level::Total),
        ),
        pcase(
            "unlicensed and blocked: licence first",
            PolicyFacts {
                geo: blocked_geo(),
                ..no_licence()
            },
            IngestMode::Ignore,
            vec![LicenseExpired, GeoBlocked],
            None,
        ),
        pcase(
            "paused and blocked",
            PolicyFacts {
                platform_paused: true,
                geo: blocked_geo(),
                ..base()
            },
            IngestMode::Ignore,
            vec![PlatformPaused, GeoBlocked],
            Some(Level::Total),
        ),
        pcase(
            "an address mismatch",
            PolicyFacts {
                ip_mismatch: true,
                ..base()
            },
            IngestMode::Ignore,
            vec![IpMismatch],
            Some(Level::Total),
        ),
        pcase(
            "blocked and a mismatch: the block first",
            PolicyFacts {
                geo: blocked_geo(),
                ip_mismatch: true,
                ..base()
            },
            IngestMode::Ignore,
            vec![GeoBlocked, IpMismatch],
            Some(Level::Total),
        ),
        pcase(
            "every reason, in order",
            PolicyFacts {
                platform_paused: true,
                geo: blocked_geo(),
                ip_mismatch: true,
                ..no_licence()
            },
            IngestMode::Ignore,
            vec![LicenseExpired, PlatformPaused, GeoBlocked, IpMismatch],
            None,
        ),
    ];
    for PolicyCase {
        name,
        facts,
        mode,
        reasons,
        level,
    } in cases
    {
        let decision = decide_policy(&facts);
        assert_eq!(decision.ingest_mode, mode, "{name}: mode");
        assert_eq!(decision.ignore_reasons, reasons, "{name}: reasons");
        assert_eq!(decision.licence.map(|l| l.level), level, "{name}: licence");
    }
}

#[test]
fn an_undecided_geo_check_changes_nothing_and_is_reported() {
    for cause in [
        GeoUndecided::RulesUnreadable,
        GeoUndecided::NoDatabase,
        GeoUndecided::NoAddress,
        GeoUndecided::AddressNotFound,
        GeoUndecided::Ipv6AgainstIpv4Database,
        GeoUndecided::LookupFailed,
    ] {
        let mut facts = base();
        facts.geo = match cause {
            GeoUndecided::RulesUnreadable => GeoRuleSet::Unreadable,
            GeoUndecided::NoDatabase => GeoRuleSet::Rules {
                rules: vec![rule("Country", "RU")],
                lookup: GeoLookup::NoDatabase,
            },
            GeoUndecided::NoAddress => GeoRuleSet::Rules {
                rules: vec![rule("Country", "RU")],
                lookup: GeoLookup::NoAddress,
            },
            GeoUndecided::AddressNotFound => GeoRuleSet::Rules {
                rules: vec![rule("Country", "RU")],
                lookup: GeoLookup::NotFound,
            },
            GeoUndecided::Ipv6AgainstIpv4Database => GeoRuleSet::Rules {
                rules: vec![rule("Country", "RU")],
                lookup: GeoLookup::Ipv6AgainstIpv4Database,
            },
            GeoUndecided::LookupFailed => GeoRuleSet::Rules {
                rules: vec![rule("Country", "RU")],
                lookup: GeoLookup::LookupFailed,
            },
        };
        let decision = decide_policy(&facts);
        assert_eq!(decision.geo, GeoDecision::Undecided(cause));
        assert_eq!(
            decision.ingest_mode,
            IngestMode::Active,
            "{cause:?}: the policy is complete"
        );
        assert!(decision.ignore_reasons.is_empty(), "{cause:?}");
        assert!(
            decision.licence.is_some(),
            "{cause:?}: the licence is judged either way"
        );
    }
    // ... and the rest of the policy stands beside an undecided check
    let facts = PolicyFacts {
        geo: GeoRuleSet::Unreadable,
        licence: None,
        ..base()
    };
    let decision = decide_policy(&facts);
    assert_eq!(decision.ignore_reasons, vec![IgnoreReason::LicenseExpired]);
    assert_eq!(
        decision.geo,
        GeoDecision::Undecided(GeoUndecided::RulesUnreadable)
    );
}

#[test]
fn the_policy_carries_the_owners_ip_policy_and_the_unknown_levels_it_found() {
    for (stored, want) in [
        (Some("Reject"), IpMismatchPolicy::Reject),
        (Some("Ignore"), IpMismatchPolicy::Ignore),
        (None, IpMismatchPolicy::Allow),
    ] {
        let facts = PolicyFacts {
            ip_mismatch_policy: stored.map(str::to_string),
            ..base()
        };
        assert_eq!(decide_policy(&facts).ip_mismatch_policy, want, "{stored:?}");
    }
    let facts = PolicyFacts {
        licence: facts_of(vec![
            Assignment {
                level: "Bogus".into(),
                ..ok()
            },
            Assignment {
                level: "Other".into(),
                ..ok()
            },
            Assignment {
                level: "Bogus".into(),
                end_date: d(-1),
                ..ok()
            },
        ]),
        ..base()
    };
    let decision = decide_policy(&facts);
    assert_eq!(
        decision.unknown_licence_levels, 2,
        "only the unknown levels that are in force are counted"
    );
    assert!(decision.licence.is_none());
}

#[test]
fn the_agent_is_told_the_winners_last_day_and_the_metric_counts_to_the_nearest() {
    // Total ends in 90 days, a 360 in 10: the Welcome and the refresh carry the winner (Total, +90 days),
    // the licence-days metric counts to the nearest last day (10), as before VEZHA-162
    let facts = PolicyFacts {
        licence: facts_of(vec![
            Assignment {
                end_date: d(90),
                ..ok()
            },
            Assignment {
                level: "360".into(),
                end_date: d(10),
                ..ok()
            },
        ]),
        ..base()
    };
    let decision = decide_policy(&facts);
    let told = decision.licence.expect("a licence is held");
    assert_eq!(told.level, Level::Total);
    assert_eq!(told.expires_on, d(90), "the winner's own last day");
    let held = decide_licence(facts.licence.as_ref());
    assert_eq!(held.nearest_end, Some(d(10)));
    assert_eq!(held.days_for_metric(), 10.0);
    assert_eq!(
        held.licence, decision.licence,
        "one judgement for both answers"
    );
}
