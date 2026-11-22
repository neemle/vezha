//! The pure licence resolver (VEZHA-162): the state table, the level order, the ties, the
//! boundaries of every date, an unknown level, the injected clock and the independence of the
//! input order. The handshake tests that go through a real database and the gRPC stream are in
//! `grpc_ingress_tests.rs` (`licence_resolution_*`).

use crate::datetime::test_support::ymd;
use crate::datetime::{self, Day};
use crate::licence_resolver::{
    Assignment, EffectiveLicence, Level, first_in_force, resolve_effective_licence,
    unknown_level_count,
};

/// The date the cases are judged by.
fn now() -> Day {
    ymd(2026, 6, 15)
}

/// `n` days from [`now`].
fn d(n: i64) -> Day {
    datetime::plus_days(now(), n)
}

/// A valid Total licence started 30 days ago, ending in 30 days, assigned 30 days ago.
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

fn with_level(level: &str) -> Assignment {
    Assignment {
        level: level.to_string(),
        ..ok()
    }
}

fn won(level: Level, expires_in: i64) -> Option<EffectiveLicence> {
    Some(EffectiveLicence {
        level,
        expires_on: d(expires_in),
    })
}

fn resolve(assignments: &[Assignment]) -> Option<EffectiveLicence> {
    resolve_effective_licence(assignments, now())
}

#[test]
fn no_assignments_is_no_licence() {
    assert_eq!(resolve(&[]), None);
}

#[test]
fn a_valid_assignment_licenses_at_its_level_with_its_own_expiry() {
    for (text, level) in [
        ("360", Level::L360),
        ("720", Level::L720),
        ("Total", Level::Total),
    ] {
        assert_eq!(resolve(&[with_level(text)]), won(level, 30), "{text}");
    }
}

#[test]
fn the_state_table_one_assignment_at_a_time() {
    // (label, the assignment, does it licence?)
    let table: Vec<(&str, Assignment, bool)> = vec![
        ("valid", ok(), true),
        (
            "licence paused by an admin (paused_at set, is_active still true)",
            Assignment {
                paused: true,
                ..ok()
            },
            false,
        ),
        (
            "licence cancelled (is_active cleared)",
            Assignment {
                is_active: false,
                ..ok()
            },
            false,
        ),
        (
            "licence soft-deleted",
            Assignment {
                deleted: true,
                ..ok()
            },
            false,
        ),
        (
            "assignment deactivated",
            Assignment {
                deactivated: true,
                ..ok()
            },
            false,
        ),
        (
            "assignment activates in the future",
            Assignment {
                activates_at: d(5),
                ..ok()
            },
            false,
        ),
        (
            "assignment activates tomorrow",
            Assignment {
                activates_at: d(1),
                ..ok()
            },
            false,
        ),
        (
            "assignment activates today",
            Assignment {
                activates_at: d(0),
                ..ok()
            },
            true,
        ),
        (
            "assignment activated yesterday",
            Assignment {
                activates_at: d(-1),
                ..ok()
            },
            true,
        ),
        (
            "licence starts tomorrow",
            Assignment {
                start_date: d(1),
                ..ok()
            },
            false,
        ),
        (
            "licence starts today",
            Assignment {
                start_date: d(0),
                ..ok()
            },
            true,
        ),
        (
            "licence ended yesterday",
            Assignment {
                end_date: d(-1),
                ..ok()
            },
            false,
        ),
        (
            "licence ends today (no grace day, no cut-off hour)",
            Assignment {
                end_date: d(0),
                ..ok()
            },
            true,
        ),
        (
            "licence ends tomorrow",
            Assignment {
                end_date: d(1),
                ..ok()
            },
            true,
        ),
        (
            "paused AND expired AND not yet active",
            Assignment {
                paused: true,
                end_date: d(-1),
                activates_at: d(3),
                ..ok()
            },
            false,
        ),
    ];
    for (label, assignment, licenses) in table {
        let end = assignment.end_date;
        let expected = licenses.then_some(EffectiveLicence {
            level: Level::Total,
            expires_on: end,
        });
        assert_eq!(resolve(&[assignment]), expected, "{label}");
    }
}

#[test]
fn the_activation_boundary_is_exactly_the_day_of_activates_at() {
    let a = Assignment {
        activates_at: d(0),
        ..ok()
    };
    assert_eq!(
        resolve_effective_licence(std::slice::from_ref(&a), d(-1)),
        None,
        "the day before"
    );
    assert!(
        resolve_effective_licence(std::slice::from_ref(&a), d(0)).is_some(),
        "the day itself"
    );
    assert!(
        resolve_effective_licence(&[a], d(1)).is_some(),
        "the day after"
    );
}

#[test]
fn the_expiry_boundary_is_the_last_valid_day() {
    let a = Assignment {
        end_date: d(10),
        ..ok()
    };
    assert!(
        resolve_effective_licence(std::slice::from_ref(&a), d(9)).is_some(),
        "the day before"
    );
    assert!(
        resolve_effective_licence(std::slice::from_ref(&a), d(10)).is_some(),
        "the last day"
    );
    assert_eq!(
        resolve_effective_licence(&[a], d(11)),
        None,
        "the day after"
    );
}

#[test]
fn the_start_boundary_is_the_first_valid_day() {
    let a = Assignment {
        start_date: d(0),
        ..ok()
    };
    assert_eq!(
        resolve_effective_licence(std::slice::from_ref(&a), d(-1)),
        None
    );
    assert!(resolve_effective_licence(&[a], d(0)).is_some());
}

#[test]
fn the_clock_is_the_argument_the_same_assignments_change_with_it() {
    // one licence that activates in 5 days and ends in 20: nothing before, licensed inside,
    // nothing after; no other clock is read
    let a = Assignment {
        activates_at: d(5),
        start_date: d(-30),
        end_date: d(20),
        ..ok()
    };
    for (on, licensed) in [
        (-100, false),
        (0, false),
        (4, false),
        (5, true),
        (20, true),
        (21, false),
        (400, false),
    ] {
        assert_eq!(
            resolve_effective_licence(std::slice::from_ref(&a), d(on)).is_some(),
            licensed,
            "judged on day {on}"
        );
    }
}

#[test]
fn the_highest_level_wins_not_the_newest_assignment() {
    // Total assigned long ago, a 360 assigned yesterday: Total, with Total's own expiry
    let total = Assignment {
        activates_at: d(-100),
        end_date: d(10),
        ..with_level("Total")
    };
    let newer_360 = Assignment {
        activates_at: d(-1),
        end_date: d(90),
        ..with_level("360")
    };
    assert_eq!(
        resolve(&[total.clone(), newer_360.clone()]),
        won(Level::Total, 10)
    );
    assert_eq!(
        resolve(&[newer_360, total]),
        won(Level::Total, 10),
        "the order of the input"
    );
}

#[test]
fn the_level_order_is_360_then_720_then_total() {
    assert!(Level::L360 < Level::L720 && Level::L720 < Level::Total);
    assert_eq!(
        (
            Level::L360.proto(),
            Level::L720.proto(),
            Level::Total.proto()
        ),
        (1, 2, 3),
        "the numbers of the proto's LicenseLevel"
    );
    let a360 = Assignment {
        end_date: d(300),
        ..with_level("360")
    };
    let a720 = Assignment {
        end_date: d(200),
        ..with_level("720")
    };
    let total = Assignment {
        end_date: d(100),
        ..with_level("Total")
    };
    for pair in [
        (&a360, &a720, Level::L720, 200),
        (&a360, &total, Level::Total, 100),
        (&a720, &total, Level::Total, 100),
    ] {
        let (x, y, level, ends) = pair;
        assert_eq!(resolve(&[x.clone(), y.clone()]), won(level, ends));
        assert_eq!(resolve(&[y.clone(), x.clone()]), won(level, ends));
    }
    assert_eq!(resolve(&[a360, a720, total]), won(Level::Total, 100));
}

#[test]
fn of_two_of_the_same_level_the_latest_expiry_wins_whatever_the_activation_order() {
    let early_end = Assignment {
        activates_at: d(-1),
        end_date: d(10),
        ..with_level("720")
    };
    let late_end = Assignment {
        activates_at: d(-90),
        end_date: d(40),
        ..with_level("720")
    };
    assert_eq!(
        resolve(&[early_end.clone(), late_end.clone()]),
        won(Level::L720, 40)
    );
    assert_eq!(resolve(&[late_end, early_end]), won(Level::L720, 40));
}

#[test]
fn identical_level_and_expiry_is_one_answer() {
    let x = Assignment {
        activates_at: d(-3),
        ..ok()
    };
    let y = Assignment {
        activates_at: d(-9),
        ..ok()
    };
    assert_eq!(resolve(&[x, y]), won(Level::Total, 30));
}

#[test]
fn an_assignment_that_does_not_licence_never_wins_over_one_that_does() {
    let best_but_paused = Assignment {
        paused: true,
        ..with_level("Total")
    };
    let best_but_future = Assignment {
        activates_at: d(7),
        ..with_level("Total")
    };
    let best_but_expired = Assignment {
        end_date: d(-1),
        ..with_level("Total")
    };
    let best_but_cancelled = Assignment {
        is_active: false,
        ..with_level("Total")
    };
    let best_but_deleted = Assignment {
        deleted: true,
        ..with_level("Total")
    };
    let best_but_deactivated = Assignment {
        deactivated: true,
        ..with_level("Total")
    };
    let lower = Assignment {
        end_date: d(12),
        ..with_level("360")
    };
    for best in [
        best_but_paused,
        best_but_future,
        best_but_expired,
        best_but_cancelled,
        best_but_deleted,
        best_but_deactivated,
    ] {
        assert_eq!(
            resolve(&[best.clone(), lower.clone()]),
            won(Level::L360, 12)
        );
        assert_eq!(resolve(&[lower.clone(), best]), won(Level::L360, 12));
    }
}

#[test]
fn an_unknown_level_licenses_nothing_and_lends_no_expiry() {
    for text in [
        "Bogus",
        "",
        " ",
        "total",
        "TOTAL",
        "level360",
        "Level 360",
        "free",
        "360 ",
        " 720",
        "3600",
        "-1",
        "Total\0",
        "\u{1F512}",
    ] {
        let a = with_level(text);
        assert_eq!(resolve(std::slice::from_ref(&a)), None, "level {text:?}");
        assert_eq!(unknown_level_count(&[a], now()), 1, "level {text:?}");
    }
}

#[test]
fn an_unknown_level_beside_a_known_one_is_left_out() {
    // the unknown row ends much later: its expiry must not reach the answer
    let bogus = Assignment {
        end_date: d(400),
        activates_at: d(-1),
        ..with_level("Bogus")
    };
    let known = Assignment {
        end_date: d(5),
        ..with_level("360")
    };
    assert_eq!(
        resolve(&[bogus.clone(), known.clone()]),
        won(Level::L360, 5)
    );
    assert_eq!(resolve(&[known, bogus]), won(Level::L360, 5));
}

#[test]
fn only_an_assignment_that_would_licence_counts_as_an_unknown_level() {
    let paused_bogus = Assignment {
        paused: true,
        ..with_level("Bogus")
    };
    let expired_bogus = Assignment {
        end_date: d(-1),
        ..with_level("Bogus")
    };
    let future_bogus = Assignment {
        activates_at: d(1),
        ..with_level("Bogus")
    };
    assert_eq!(
        unknown_level_count(&[paused_bogus, expired_bogus, future_bogus], now()),
        0
    );
    assert_eq!(
        unknown_level_count(&[ok(), with_level("Bogus"), with_level("Nope")], now()),
        2
    );
}

#[test]
fn the_result_does_not_depend_on_the_order_of_the_input() {
    let rows = vec![
        Assignment {
            paused: true,
            ..with_level("Total")
        },
        Assignment {
            activates_at: d(9),
            ..with_level("Total")
        },
        Assignment {
            activates_at: d(-80),
            end_date: d(25),
            ..with_level("720")
        },
        Assignment {
            activates_at: d(-2),
            end_date: d(60),
            ..with_level("720")
        },
        Assignment {
            activates_at: d(-1),
            end_date: d(90),
            ..with_level("360")
        },
        with_level("Bogus"),
        Assignment {
            end_date: d(-3),
            ..with_level("Total")
        },
    ];
    let expected = won(Level::L720, 60);
    assert_eq!(resolve(&rows), expected);
    // every rotation and the reverse of each
    for shift in 0..rows.len() {
        let mut rotated = rows.clone();
        rotated.rotate_left(shift);
        assert_eq!(resolve(&rotated), expected, "rotated by {shift}");
        rotated.reverse();
        assert_eq!(resolve(&rotated), expected, "rotated by {shift}, reversed");
    }
}

#[test]
fn the_reported_expiry_is_the_winners_not_the_furthest_or_the_nearest() {
    let near_total = Assignment {
        end_date: d(2),
        ..with_level("Total")
    };
    let far_360 = Assignment {
        end_date: d(300),
        ..with_level("360")
    };
    let mid_720 = Assignment {
        end_date: d(50),
        ..with_level("720")
    };
    assert_eq!(
        resolve(&[far_360, mid_720, near_total]),
        won(Level::Total, 2)
    );
}

// ---------------------------------------------------------------------------
// QA (VEZHA-162): the two spellings of a level, `Free`, one parser for both sides
// ---------------------------------------------------------------------------

#[test]
fn the_api_spellings_level360_and_level720_are_the_levels_360_and_720() {
    // `create_license` validates and stores `Level360` / `Level720`; the server-issue route and
    // the UI store `360` / `720`. Both spellings are one level: an admin who created a
    // `Level720` licence meant the 720 level.
    for (text, level) in [
        ("Level360", Level::L360),
        ("Level720", Level::L720),
        ("360", Level::L360),
        ("720", Level::L720),
    ] {
        assert_eq!(Level::parse(text), Some(level), "{text}");
        assert_eq!(resolve(&[with_level(text)]), won(level, 30), "{text}");
    }
    assert_eq!(Level::L360.canonical(), "360");
    assert_eq!(Level::L720.canonical(), "720");
    assert_eq!(Level::Total.canonical(), "Total");
}

#[test]
fn the_two_spellings_of_one_level_rank_and_tie_alike() {
    // Level720 beats a newer 360; the 720 that ends last wins whichever spelling it has
    let level720 = Assignment {
        end_date: d(10),
        activates_at: d(-60),
        ..with_level("Level720")
    };
    let newer_360 = Assignment {
        end_date: d(90),
        activates_at: d(-1),
        ..with_level("360")
    };
    assert_eq!(
        resolve(&[level720.clone(), newer_360]),
        won(Level::L720, 10)
    );
    let bare_720 = Assignment {
        end_date: d(25),
        ..with_level("720")
    };
    assert_eq!(
        resolve(&[level720.clone(), bare_720.clone()]),
        won(Level::L720, 25)
    );
    assert_eq!(resolve(&[bare_720, level720]), won(Level::L720, 25));
    // Total still beats Level720
    assert_eq!(
        resolve(&[with_level("Level720"), with_level("Total")]),
        won(Level::Total, 30)
    );
}

#[test]
fn an_aliased_level_obeys_every_other_rule_too() {
    for text in ["Level360", "Level720"] {
        for (what, a) in [
            (
                "paused",
                Assignment {
                    paused: true,
                    ..with_level(text)
                },
            ),
            (
                "expired",
                Assignment {
                    end_date: d(-1),
                    ..with_level(text)
                },
            ),
            (
                "not yet active",
                Assignment {
                    activates_at: d(1),
                    ..with_level(text)
                },
            ),
            (
                "deactivated",
                Assignment {
                    deactivated: true,
                    ..with_level(text)
                },
            ),
        ] {
            assert_eq!(resolve(&[a]), None, "{what} {text}");
        }
    }
}

#[test]
fn free_is_a_known_level_that_entitles_to_nothing_and_is_not_warned_about() {
    let free = with_level("Free");
    assert_eq!(Level::parse("Free"), None);
    assert_eq!(resolve(std::slice::from_ref(&free)), None);
    assert_eq!(unknown_level_count(std::slice::from_ref(&free), now()), 0);
    // beside a real licence it neither wins nor lends its (later) expiry
    let far_free = Assignment {
        end_date: d(500),
        ..free
    };
    assert_eq!(
        resolve(&[far_free, with_level("360")]),
        won(Level::L360, 30)
    );
}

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

#[test]
fn the_nearest_expiry_counts_only_licences_that_licence_the_server() {
    use crate::licence_resolver::nearest_expiry;
    let ends = |n: i64, a: Assignment| Assignment {
        end_date: d(n),
        ..a
    };
    // a lower level that ends sooner still counts for the metric (as before the ticket) ...
    assert_eq!(
        nearest_expiry(
            &[ends(40, with_level("Total")), ends(5, with_level("360"))],
            now()
        ),
        Some(d(5))
    );
    // ... but not a paused, not-yet-active, expired, deactivated, deleted, cancelled, unknown or
    // Free one
    let not_counted = [
        Assignment {
            paused: true,
            ..ends(1, ok())
        },
        Assignment {
            activates_at: d(1),
            ..ends(2, ok())
        },
        Assignment {
            start_date: d(-9),
            ..ends(-1, ok())
        },
        Assignment {
            deactivated: true,
            ..ends(3, ok())
        },
        Assignment {
            deleted: true,
            ..ends(4, ok())
        },
        Assignment {
            is_active: false,
            ..ends(5, ok())
        },
        ends(6, with_level("Bogus")),
        ends(7, with_level("Free")),
    ];
    assert_eq!(nearest_expiry(&not_counted, now()), None);
    let mut all = not_counted.to_vec();
    all.push(ends(20, with_level("Level720")));
    assert_eq!(nearest_expiry(&all, now()), Some(d(20)));
    all.reverse();
    assert_eq!(nearest_expiry(&all, now()), Some(d(20)));
    assert_eq!(nearest_expiry(&[ends(0, ok())], now()), Some(d(0)));
}

// ---------------------------------------------------------------------------
// The licence LIST (VEZHA-100): the platform-admin server list asks `first_in_force`, built on
// the predicate of the entitlement check
// ---------------------------------------------------------------------------

/// What each way of "not in force" does to an otherwise valid assignment.
fn not_in_force() -> Vec<(&'static str, Assignment)> {
    vec![
        (
            "assignment starts in the future",
            Assignment {
                activates_at: d(1),
                ..ok()
            },
        ),
        (
            "assignment starts in 2099",
            Assignment {
                activates_at: ymd(2099, 1, 1),
                ..ok()
            },
        ),
        (
            "licence starts in the future",
            Assignment {
                start_date: d(1),
                ..ok()
            },
        ),
        (
            "licence ended yesterday",
            Assignment {
                end_date: d(-1),
                ..ok()
            },
        ),
        (
            "paused",
            Assignment {
                paused: true,
                ..ok()
            },
        ),
        (
            "deleted",
            Assignment {
                deleted: true,
                ..ok()
            },
        ),
        (
            "cancelled (is_active cleared)",
            Assignment {
                is_active: false,
                ..ok()
            },
        ),
        (
            "assignment deactivated",
            Assignment {
                deactivated: true,
                ..ok()
            },
        ),
    ]
}

#[test]
fn the_list_and_the_entitlement_check_agree_on_every_way_of_not_being_in_force() {
    for (label, a) in not_in_force() {
        assert_eq!(
            first_in_force(std::slice::from_ref(&a), now()),
            None,
            "{label}"
        );
        assert_eq!(
            resolve(std::slice::from_ref(&a)),
            None,
            "{label}: the check"
        );
    }
    let valid = ok();
    assert_eq!(first_in_force(std::slice::from_ref(&valid), now()), Some(0));
    assert!(resolve(std::slice::from_ref(&valid)).is_some());
}

#[test]
fn the_list_takes_the_first_assignment_in_force_in_the_order_it_is_given() {
    let future = Assignment {
        activates_at: ymd(2099, 1, 1),
        level: "Level360".to_string(),
        ..ok()
    };
    let started = ok();
    let older = Assignment {
        activates_at: d(-90),
        ..ok()
    };
    // newest activation first, as the list loads them: the future one is skipped
    assert_eq!(
        first_in_force(&[future.clone(), started.clone(), older.clone()], now()),
        Some(1)
    );
    // of two in force the first (the newest) wins, not the higher level
    let lower_newer = Assignment {
        level: "Level360".to_string(),
        ..ok()
    };
    assert_eq!(
        first_in_force(&[lower_newer, started.clone()], now()),
        Some(0)
    );
    assert_eq!(first_in_force(&[future], now()), None);
    assert_eq!(first_in_force(&[], now()), None);
}

#[test]
fn the_list_boundary_at_the_start_day_is_the_one_of_the_entitlement_check() {
    let a = Assignment {
        activates_at: d(0),
        ..ok()
    };
    for (day, expected) in [(d(-1), false), (d(0), true), (d(1), true)] {
        assert_eq!(
            first_in_force(std::slice::from_ref(&a), day).is_some(),
            expected,
            "judged on day {day:?}"
        );
        assert_eq!(
            resolve_effective_licence(std::slice::from_ref(&a), day).is_some(),
            expected,
            "the check, judged on day {day:?}"
        );
    }
}

#[test]
fn the_list_shows_a_level_the_check_would_not_entitle_as_it_always_did() {
    // owner note (TESTING.md): Free and an unknown text that are in force are listed as active
    // (as before VEZHA-100) although the handshake licenses nothing for them
    for level in ["Free", "Gold"] {
        let a = with_level(level);
        assert_eq!(
            first_in_force(std::slice::from_ref(&a), now()),
            Some(0),
            "{level}"
        );
        assert_eq!(resolve(std::slice::from_ref(&a)), None, "{level}");
    }
}
