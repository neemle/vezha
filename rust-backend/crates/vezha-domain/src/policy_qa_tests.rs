//! VEZHA-34 D2 QA: tests written by the reviewer, not the author of the slice. Two of them compare the new pure
//! rules with the OLD ones as they were in `grpc_modes.rs` at `b5f4347b` (copied below as ORACLES, with the types
//! of the old code replaced by plain values): `matches_geo` for random rule x place pairs, and the composition
//! `decide_policy` for every combination of its inputs. The others pin branches the author's tables do not reach
//! (precedence between levels, empty and Unicode codes, spellings of a licence level, calendar arithmetic of the
//! metric, the order of the reasons).

use crate::datetime::test_support::ymd;
use crate::datetime::{self, Day};
use crate::licence_resolver::{Assignment, Level, resolve_effective_licence};
use crate::policy::{
    GeoDecision, GeoLookup, GeoPlace, GeoRule, GeoRuleSet, GeoUndecided, IgnoreReason, IngestMode,
    IpMismatchPolicy, LicenceFacts, PolicyFacts, decide_geo, decide_licence, decide_policy,
    matches_geo,
};

// -- the oracles: the old code, transcribed ------------------------------------------------------

/// What the old `matches_geo` read of a `maxminddb::geoip2::City`: the codes as borrowed options, the subdivisions
/// as a list of which only the first counts.
struct OldCity {
    continent: Option<String>,
    country: Option<String>,
    subdivisions: Vec<Option<String>>,
    city: Option<String>,
}

/// `fn matches_geo(level, code, city)` of `grpc_modes.rs` at `b5f4347b`, body unchanged (`map_or(false, ..)`).
#[allow(clippy::unnecessary_map_or)]
fn old_matches_geo(level: &str, code: &str, city: &OldCity) -> bool {
    match level {
        "Continent" => city.continent.as_deref().map_or(false, |c| c == code),
        "Country" => city.country.as_deref().map_or(false, |c| c == code),
        "Subdivision" => city
            .subdivisions
            .first()
            .and_then(|s| s.as_deref())
            .map_or(false, |c| c == code),
        "City" => city.city.as_deref().map_or(false, |c| c == code),
        _ => false,
    }
}

/// What the loader (`lookup_geo_place`) makes of the old city: the first subdivision only.
fn place_of(city: &OldCity) -> GeoPlace {
    GeoPlace {
        continent: city.continent.clone(),
        country: city.country.clone(),
        subdivision: city.subdivisions.first().and_then(|s| s.clone()),
        city: city.city.clone(),
    }
}

/// A small deterministic generator (xorshift64*): no dependency, the same sequence on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, pool: &'a [&'a str]) -> &'a str {
        pool[self.below(pool.len())]
    }
    fn maybe(&mut self, pool: &[&str]) -> Option<String> {
        // one in four is absent, as a record that has no such field
        if self.below(4) == 0 {
            None
        } else {
            Some(self.pick(pool).to_string())
        }
    }
}

/// Codes and names with the traps of an exact comparison: case, padding, composed against decomposed letters,
/// look-alikes, the empty text.
const CODES: &[&str] = &[
    "",
    "EU",
    "eu",
    "AS",
    "DE",
    "de",
    "De",
    "RU",
    "KP",
    "BY",
    "MOW",
    "BJ",
    " DE",
    "DE ",
    "D",
    "??",
    "Munich",
    "munich",
    "M\u{fc}nchen",
    "Mu\u{308}nchen",
    "Z\u{fc}rich",
    "\u{6771}\u{4eac}",
    "\u{130}stanbul",
    "istanbul",
    "stra\u{df}e",
    "STRASSE",
    "\u{ff24}\u{ff25}",
    "DE\u{200b}",
    "Paris",
];

const LEVELS: &[&str] = &[
    "Continent",
    "Country",
    "Subdivision",
    "City",
    "continent",
    "COUNTRY",
    "Region",
    "Country ",
    "",
    "Planet",
];

fn random_city(rng: &mut Rng) -> OldCity {
    let subdivisions = (0..rng.below(4)).map(|_| rng.maybe(CODES)).collect();
    OldCity {
        continent: rng.maybe(CODES),
        country: rng.maybe(CODES),
        subdivisions,
        city: rng.maybe(CODES),
    }
}

#[test]
fn qa_matches_geo_equals_the_old_implementation_for_random_rule_and_place_pairs() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut matched = 0usize;
    for _ in 0..200_000 {
        let city = random_city(&mut rng);
        let place = place_of(&city);
        let level = rng.pick(LEVELS);
        // half of the rules are built from the place itself so that matches are not rare
        let code = match (rng.below(2), level) {
            (0, "Continent") => city.continent.clone().unwrap_or_default(),
            (0, "Country") => city.country.clone().unwrap_or_default(),
            (0, "Subdivision") => city
                .subdivisions
                .first()
                .cloned()
                .flatten()
                .unwrap_or_default(),
            (0, "City") => city.city.clone().unwrap_or_default(),
            _ => rng.pick(CODES).to_string(),
        };
        let old = old_matches_geo(level, &code, &city);
        assert_eq!(
            matches_geo(level, &code, &place),
            old,
            "level {level:?} code {code:?} place {place:?}"
        );
        matched += old as usize;
    }
    // the generator must exercise both answers a lot, or the comparison proves little
    assert!(matched > 10_000, "only {matched} matching pairs");
}

#[test]
fn qa_decide_geo_equals_the_old_any_over_the_rules_for_random_rule_sets() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut blocked = 0usize;
    for _ in 0..50_000 {
        let city = random_city(&mut rng);
        let rules: Vec<GeoRule> = (0..1 + rng.below(5))
            .map(|_| {
                let level = rng.pick(LEVELS);
                let code = match (rng.below(2), level) {
                    (0, "Country") => city.country.clone().unwrap_or_default(),
                    (0, "City") => city.city.clone().unwrap_or_default(),
                    _ => rng.pick(CODES).to_string(),
                };
                GeoRule {
                    level: level.to_string(),
                    code,
                }
            })
            .collect();
        // the old body: `rules.iter().any(|(level, code)| matches_geo(level, code, &city))`
        let old_blocked = rules
            .iter()
            .any(|r| old_matches_geo(&r.level, &r.code, &city));
        let got = decide_geo(&GeoRuleSet::Rules {
            rules,
            lookup: GeoLookup::Found(place_of(&city)),
        });
        assert_eq!(
            got,
            if old_blocked {
                GeoDecision::Blocked
            } else {
                GeoDecision::Allowed
            }
        );
        blocked += old_blocked as usize;
    }
    assert!(blocked > 2_000, "only {blocked} blocked sets");
}

// -- the composition, against the old body of `resolve_server_policy` ------------------------------

/// What the old body of `resolve_server_policy` computed from the same inputs, in the old representation: the
/// numbers `1` / `2`, the reasons as numbers, the licence as `(level number, expiry)`, `0` for none.
#[derive(Debug, PartialEq)]
struct OldPolicy {
    mode: i32,
    reasons: Vec<i32>,
    eff_license: i32,
    expires_on: Option<Day>,
    ip_policy: i32,
    geo_undecided: Option<GeoUndecided>,
}

/// The old `decide_geo` after the rules were read: the checks in the order of the old code (rules unreadable, no
/// rules, no database, no address, IPv6 against IPv4, failed lookup, not found, the rules). The rule vector of a
/// `Rules` is never empty here: the old code answered `Ok(false)` for an empty one before it looked at the
/// database, and the loader keeps that choice (`NoRules`).
fn old_decide_geo(set: &GeoRuleSet) -> Result<bool, GeoUndecided> {
    match set {
        GeoRuleSet::Unreadable => Err(GeoUndecided::RulesUnreadable),
        GeoRuleSet::NoRules => Ok(false),
        GeoRuleSet::Rules { rules, lookup } => {
            assert!(!rules.is_empty());
            match lookup {
                GeoLookup::NoDatabase => Err(GeoUndecided::NoDatabase),
                GeoLookup::NoAddress => Err(GeoUndecided::NoAddress),
                GeoLookup::Ipv6AgainstIpv4Database => Err(GeoUndecided::Ipv6AgainstIpv4Database),
                GeoLookup::LookupFailed => Err(GeoUndecided::LookupFailed),
                GeoLookup::NotFound => Err(GeoUndecided::AddressNotFound),
                GeoLookup::Found(place) => {
                    let city = OldCity {
                        continent: place.continent.clone(),
                        country: place.country.clone(),
                        subdivisions: vec![place.subdivision.clone()],
                        city: place.city.clone(),
                    };
                    Ok(rules
                        .iter()
                        .any(|r| old_matches_geo(&r.level, &r.code, &city)))
                }
            }
        }
    }
}

/// The old body: the licence, the pause, the server row's own `Ignore`, the geo check, the address mismatch, the
/// owner's policy text (`1` / `2` / `3`, anything else `3`).
fn old_policy(facts: &PolicyFacts) -> OldPolicy {
    let (eff_license, expires_on) = match &facts.licence {
        Some(l) => match resolve_effective_licence(&l.assignments, l.judged_on) {
            Some(held) => (held.level.proto(), Some(held.expires_on)),
            None => (0, None),
        },
        None => (0, None),
    };
    let mut mode = 1i32;
    let mut reasons: Vec<i32> = Vec::new();
    if eff_license == 0 {
        mode = 2;
        reasons.push(1);
    }
    if facts.platform_paused {
        mode = 2;
        reasons.push(2);
    }
    if facts.stored_ingest_mode == "Ignore" && mode == 1 {
        mode = 2;
    }
    let mut geo_undecided = None;
    match old_decide_geo(&facts.geo) {
        Ok(true) => {
            mode = 2;
            reasons.push(3);
        }
        Ok(false) => {}
        Err(cause) => geo_undecided = Some(cause),
    }
    if facts.ip_mismatch {
        mode = 2;
        reasons.push(4);
    }
    let ip_policy = match facts.ip_mismatch_policy.as_deref() {
        None => 3,
        Some("Reject") => 1,
        Some("Ignore") => 2,
        Some("Allow") => 3,
        Some(_) => 3,
    };
    OldPolicy {
        mode,
        reasons,
        eff_license,
        expires_on,
        ip_policy,
        geo_undecided,
    }
}

fn today() -> Day {
    ymd(2026, 6, 15)
}

fn assignment(level: &str, start: i64, end: i64) -> Assignment {
    Assignment {
        level: level.to_string(),
        start_date: datetime::plus_days(today(), start),
        end_date: datetime::plus_days(today(), end),
        is_active: true,
        paused: false,
        deleted: false,
        activates_at: datetime::plus_days(today(), start),
        deactivated: false,
    }
}

fn licence_of(assignments: Vec<Assignment>) -> Option<LicenceFacts> {
    Some(LicenceFacts {
        judged_on: today(),
        assignments,
    })
}

fn de_rule() -> Vec<GeoRule> {
    vec![GeoRule {
        level: "Country".into(),
        code: "DE".into(),
    }]
}

fn the_place(country: &str) -> GeoPlace {
    GeoPlace {
        continent: Some("EU".into()),
        country: Some(country.into()),
        subdivision: None,
        city: None,
    }
}

#[test]
fn qa_decide_policy_equals_the_old_body_of_resolve_server_policy_for_every_combination() {
    use crate::policy::GeoLookup as L;
    let licences: Vec<(&str, Option<LicenceFacts>)> = vec![
        ("not read / no assignment", None),
        ("an empty list", licence_of(vec![])),
        ("expired", licence_of(vec![assignment("Total", -60, -1)])),
        ("unknown level", licence_of(vec![assignment("Gold", -5, 5)])),
        ("Free", licence_of(vec![assignment("Free", -5, 5)])),
        ("360", licence_of(vec![assignment("360", -5, 5)])),
        ("720", licence_of(vec![assignment("Level720", -5, 9)])),
        (
            "Total wins",
            licence_of(vec![assignment("360", -5, 90), assignment("Total", -5, 3)]),
        ),
    ];
    let geos: Vec<(&str, GeoRuleSet)> = vec![
        ("no rules", GeoRuleSet::NoRules),
        ("unreadable", GeoRuleSet::Unreadable),
        (
            "blocked",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::Found(the_place("DE")),
            },
        ),
        (
            "allowed",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::Found(the_place("FR")),
            },
        ),
        (
            "no database",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::NoDatabase,
            },
        ),
        (
            "no address",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::NoAddress,
            },
        ),
        (
            "ipv6 against ipv4",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::Ipv6AgainstIpv4Database,
            },
        ),
        (
            "lookup failed",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::LookupFailed,
            },
        ),
        (
            "not found",
            GeoRuleSet::Rules {
                rules: de_rule(),
                lookup: L::NotFound,
            },
        ),
    ];
    let stored = [
        "Active", "Ignore", "", "ignore", "IGNORE", " Ignore", "Paused",
    ];
    let ip_texts: [Option<&str>; 8] = [
        None,
        Some("Reject"),
        Some("Ignore"),
        Some("Allow"),
        Some("reject"),
        Some(""),
        Some("Reject "),
        Some("Bogus"),
    ];
    let mut cases = 0usize;
    let mut modes = [0usize; 3];
    for (lname, licence) in &licences {
        for paused in [false, true] {
            for stored_mode in stored {
                for (gname, geo) in &geos {
                    for mismatch in [false, true] {
                        for ip_text in ip_texts {
                            let facts = PolicyFacts {
                                platform_paused: paused,
                                stored_ingest_mode: stored_mode.to_string(),
                                licence: licence.clone(),
                                geo: geo.clone(),
                                ip_mismatch: mismatch,
                                ip_mismatch_policy: ip_text.map(str::to_string),
                            };
                            let old = old_policy(&facts);
                            let new = decide_policy(&facts);
                            let new_old_shape = OldPolicy {
                                mode: match new.ingest_mode {
                                    IngestMode::Active => 1,
                                    IngestMode::Ignore => 2,
                                },
                                reasons: new
                                    .ignore_reasons
                                    .iter()
                                    .map(|r| match r {
                                        IgnoreReason::LicenseExpired => 1,
                                        IgnoreReason::PlatformPaused => 2,
                                        IgnoreReason::GeoBlocked => 3,
                                        IgnoreReason::IpMismatch => 4,
                                    })
                                    .collect(),
                                eff_license: new.licence.map_or(0, |l| l.level.proto()),
                                expires_on: new.licence.map(|l| l.expires_on),
                                ip_policy: match new.ip_mismatch_policy {
                                    IpMismatchPolicy::Reject => 1,
                                    IpMismatchPolicy::Ignore => 2,
                                    IpMismatchPolicy::Allow => 3,
                                },
                                geo_undecided: match new.geo {
                                    GeoDecision::Undecided(cause) => Some(cause),
                                    _ => None,
                                },
                            };
                            assert_eq!(
                                new_old_shape, old,
                                "licence {lname}, paused {paused}, stored {stored_mode:?}, geo {gname}, mismatch {mismatch}, ip text {ip_text:?}"
                            );
                            modes[old.mode as usize] += 1;
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 8 * 2 * 7 * 9 * 2 * 8);
    assert!(modes[1] > 500 && modes[2] > 500, "{modes:?}");
}

// -- branches the author's tables do not reach ------------------------------------------------------

fn found(rules: Vec<GeoRule>, place: GeoPlace) -> GeoRuleSet {
    GeoRuleSet::Rules {
        rules,
        lookup: GeoLookup::Found(place),
    }
}

fn rule(level: &str, code: &str) -> GeoRule {
    GeoRule {
        level: level.into(),
        code: code.into(),
    }
}

#[test]
fn qa_geo_levels_are_ored_with_no_precedence_and_the_order_of_the_rules_is_irrelevant() {
    let munich = GeoPlace {
        continent: Some("EU".into()),
        country: Some("DE".into()),
        subdivision: Some("BY".into()),
        city: Some("Munich".into()),
    };
    // a more specific rule that does not match never shadows a broader one that does, and the other way round
    let rules = [
        rule("City", "Berlin"),
        rule("Subdivision", "BE"),
        rule("Country", "FR"),
        rule("Continent", "EU"),
    ];
    for start in 0..rules.len() {
        let mut rotated: Vec<GeoRule> = rules[start..].to_vec();
        rotated.extend_from_slice(&rules[..start]);
        assert_eq!(
            decide_geo(&found(rotated.clone(), munich.clone())),
            GeoDecision::Blocked,
            "{rotated:?}"
        );
    }
    // the same four, none matching
    let nothing = [
        rule("City", "Berlin"),
        rule("Subdivision", "BE"),
        rule("Country", "FR"),
        rule("Continent", "AS"),
    ];
    assert_eq!(
        decide_geo(&found(nothing.to_vec(), munich.clone())),
        GeoDecision::Allowed
    );
    // duplicates and rules of an unknown level in between change nothing
    let mixed = vec![
        rule("Planet", "EU"),
        rule("Country", "FR"),
        rule("Country", "FR"),
        rule("City", "Munich"),
        rule("", ""),
    ];
    assert_eq!(
        decide_geo(&found(mixed, munich.clone())),
        GeoDecision::Blocked
    );
    // a rule of an unknown level alone, even with the code of every field, never blocks
    let unknown_only = vec![
        rule("Planet", "DE"),
        rule("country", "DE"),
        rule("Region", "BY"),
        rule("Continent ", "EU"),
    ];
    assert_eq!(
        decide_geo(&found(unknown_only, munich)),
        GeoDecision::Allowed
    );
}

#[test]
fn qa_geo_codes_are_compared_byte_for_byte_and_an_absent_field_is_not_the_empty_code() {
    let zurich = GeoPlace {
        continent: Some("EU".into()),
        country: Some("CH".into()),
        subdivision: Some("ZH".into()),
        city: Some("Z\u{fc}rich".into()),
    };
    // composed (U+00FC) against decomposed (u + U+0308): the same letter to the eye, not to the comparison
    assert!(matches_geo("City", "Z\u{fc}rich", &zurich));
    assert!(!matches_geo("City", "Zu\u{308}rich", &zurich));
    assert!(!matches_geo("City", "ZURICH", &zurich));
    assert!(!matches_geo("City", "z\u{fc}rich", &zurich), "lower-case z");
    assert!(!matches_geo("City", "Z\u{fc}rich\u{200b}", &zurich));
    assert!(
        !matches_geo("Country", "\u{ff23}\u{ff28}", &zurich),
        "fullwidth CH"
    );
    assert!(!matches_geo("Country", "CH ", &zurich));
    assert!(!matches_geo("Country", " CH", &zurich));
    // an absent field matches no code, the empty one included; a PRESENT empty field matches the empty code
    // (the old `map_or(false, |c| c == code)`: `Some("") == ""`)
    let empty_present = GeoPlace {
        continent: Some(String::new()),
        country: Some(String::new()),
        subdivision: Some(String::new()),
        city: Some(String::new()),
    };
    for level in ["Continent", "Country", "Subdivision", "City"] {
        assert!(
            !matches_geo(level, "", &GeoPlace::default()),
            "{level}: absent"
        );
        assert!(
            matches_geo(level, "", &empty_present),
            "{level}: present and empty"
        );
        assert!(!matches_geo(level, "XX", &empty_present), "{level}");
    }
}

#[test]
fn qa_the_metric_counts_calendar_days_across_month_year_and_leap_ends() {
    // (the database's today, the licence's last day, days left); one licence that started long ago
    let cases = [
        (ymd(2024, 2, 28), ymd(2024, 3, 1), 2.0, "past a leap day"),
        (
            ymd(2023, 2, 28),
            ymd(2023, 3, 1),
            1.0,
            "February of a common year",
        ),
        (
            ymd(2024, 2, 29),
            ymd(2024, 2, 29),
            0.0,
            "the leap day itself, last day",
        ),
        (ymd(2023, 12, 31), ymd(2024, 1, 1), 1.0, "past the New Year"),
        (
            ymd(2024, 12, 31),
            ymd(2025, 12, 31),
            365.0,
            "one common year",
        ),
        (ymd(2023, 12, 31), ymd(2024, 12, 31), 366.0, "one leap year"),
        (
            ymd(2026, 1, 31),
            ymd(2026, 2, 28),
            28.0,
            "January 31st to the end of February",
        ),
        (
            ymd(2026, 3, 31),
            ymd(2026, 4, 30),
            30.0,
            "month ends of different lengths",
        ),
        (
            ymd(2100, 2, 28),
            ymd(2100, 3, 1),
            1.0,
            "2100 is not a leap year",
        ),
        (
            ymd(2000, 2, 28),
            ymd(2000, 3, 1),
            2.0,
            "2000 is a leap year",
        ),
    ];
    for (judged_on, end, days, why) in cases {
        let facts = LicenceFacts {
            judged_on,
            assignments: vec![Assignment {
                level: "Total".into(),
                start_date: ymd(1999, 1, 1),
                end_date: end,
                is_active: true,
                paused: false,
                deleted: false,
                activates_at: ymd(1999, 1, 1),
                deactivated: false,
            }],
        };
        let held = decide_licence(Some(&facts));
        assert_eq!(held.days_for_metric(), days, "{why}");
        assert_eq!(held.licence.map(|l| l.expires_on), Some(end), "{why}");
        assert_eq!(held.judged_on, Some(judged_on), "{why}");
    }
    // the day after the last day: nothing licenses and the metric is -1 (not -0, not 0)
    let over = LicenceFacts {
        judged_on: ymd(2024, 3, 1),
        assignments: vec![Assignment {
            level: "Total".into(),
            start_date: ymd(1999, 1, 1),
            end_date: ymd(2024, 2, 29),
            is_active: true,
            paused: false,
            deleted: false,
            activates_at: ymd(1999, 1, 1),
            deactivated: false,
        }],
    };
    let held = decide_licence(Some(&over));
    assert!(held.licence.is_none());
    assert_eq!(held.days_for_metric(), -1.0);
    assert!(held.days_for_metric().is_sign_negative());
}

#[test]
fn qa_the_level_spellings_and_thresholds_of_a_licence() {
    // (the stored text, the level it licenses, counted as unknown)
    let cases: [(&str, Option<Level>, usize); 14] = [
        ("360", Some(Level::L360), 0),
        ("Level360", Some(Level::L360), 0),
        ("720", Some(Level::L720), 0),
        ("Level720", Some(Level::L720), 0),
        ("Total", Some(Level::Total), 0),
        ("Free", None, 0),
        ("total", None, 1),
        ("TOTAL", None, 1),
        (" Total", None, 1),
        ("Total ", None, 1),
        ("360 ", None, 1),
        ("level360", None, 1),
        ("", None, 1),
        ("Level 720", None, 1),
    ];
    for (text, level, unknown) in cases {
        let held = decide_licence(licence_of(vec![assignment(text, -1, 1)]).as_ref());
        assert_eq!(held.licence.map(|l| l.level), level, "{text:?}");
        assert_eq!(held.unknown_levels, unknown, "{text:?}");
        assert_eq!(
            held.days_for_metric(),
            if level.is_some() { 1.0 } else { -1.0 },
            "{text:?}: only a licence that licenses counts"
        );
        assert_eq!(held.nearest_end.is_some(), level.is_some(), "{text:?}");
    }
    // the highest level wins in every order, whatever the last days; two of one level: the one that ends last
    let three = [
        assignment("360", -9, 50),
        assignment("720", -9, 20),
        assignment("Total", -9, 5),
    ];
    for perm in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let list: Vec<Assignment> = perm.iter().map(|i| three[*i].clone()).collect();
        let held = decide_licence(licence_of(list).as_ref());
        let winner = held.licence.expect("a licence");
        assert_eq!(winner.level, Level::Total, "{perm:?}");
        assert_eq!(
            winner.expires_on,
            datetime::plus_days(today(), 5),
            "{perm:?}"
        );
        assert_eq!(
            held.days_for_metric(),
            5.0,
            "{perm:?}: the nearest end counts"
        );
    }
    let tie = decide_licence(
        licence_of(vec![
            assignment("720", -9, 10),
            assignment("Level720", -9, 40),
        ])
        .as_ref(),
    );
    assert_eq!(
        tie.licence.map(|l| l.expires_on),
        Some(datetime::plus_days(today(), 40)),
        "two licences of one level: the one that ends last (the two spellings are one level)"
    );
    assert_eq!(tie.days_for_metric(), 10.0);
}

#[test]
fn qa_a_licence_that_starts_today_counts_from_its_first_day_and_one_that_starts_tomorrow_does_not()
{
    let starts_today = decide_licence(licence_of(vec![assignment("720", 0, 10)]).as_ref());
    assert_eq!(starts_today.licence.map(|l| l.level), Some(Level::L720));
    assert_eq!(starts_today.days_for_metric(), 10.0);
    let starts_tomorrow = decide_licence(licence_of(vec![assignment("720", 1, 10)]).as_ref());
    assert!(starts_tomorrow.licence.is_none());
    assert_eq!(starts_tomorrow.days_for_metric(), -1.0);
    assert_eq!(starts_tomorrow.unknown_levels, 0);
}

#[test]
fn qa_every_subset_of_the_four_reasons_comes_out_in_the_order_the_agent_has_always_seen() {
    for bits in 0u8..16 {
        let no_licence = bits & 1 != 0;
        let paused = bits & 2 != 0;
        let geo = bits & 4 != 0;
        let mismatch = bits & 8 != 0;
        let facts = PolicyFacts {
            platform_paused: paused,
            stored_ingest_mode: "Active".into(),
            licence: if no_licence {
                None
            } else {
                licence_of(vec![assignment("Total", -1, 1)])
            },
            geo: if geo {
                found(de_rule(), the_place("DE"))
            } else {
                GeoRuleSet::NoRules
            },
            ip_mismatch: mismatch,
            ip_mismatch_policy: None,
        };
        let mut want = Vec::new();
        if no_licence {
            want.push(IgnoreReason::LicenseExpired);
        }
        if paused {
            want.push(IgnoreReason::PlatformPaused);
        }
        if geo {
            want.push(IgnoreReason::GeoBlocked);
        }
        if mismatch {
            want.push(IgnoreReason::IpMismatch);
        }
        let got = decide_policy(&facts);
        assert_eq!(got.ignore_reasons, want, "{bits:04b}");
        assert_eq!(
            got.ingest_mode,
            if want.is_empty() {
                IngestMode::Active
            } else {
                IngestMode::Ignore
            },
            "{bits:04b}"
        );
    }
}

#[test]
fn qa_the_server_rows_own_ignore_adds_no_reason_and_is_exact_text() {
    for (stored, mode) in [
        ("Ignore", IngestMode::Ignore),
        ("Active", IngestMode::Active),
        ("ignore", IngestMode::Active),
        ("Ignore ", IngestMode::Active),
        ("", IngestMode::Active),
    ] {
        let facts = PolicyFacts {
            platform_paused: false,
            stored_ingest_mode: stored.to_string(),
            licence: licence_of(vec![assignment("Total", -1, 1)]),
            geo: GeoRuleSet::NoRules,
            ip_mismatch: false,
            ip_mismatch_policy: None,
        };
        let got = decide_policy(&facts);
        assert_eq!(got.ingest_mode, mode, "{stored:?}");
        assert!(got.ignore_reasons.is_empty(), "{stored:?}: no reason");
        assert!(
            got.licence.is_some(),
            "{stored:?}: the licence is still told"
        );
    }
}
