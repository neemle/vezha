//! VEZHA-29 S-RAW-9 QA: the held-licence decision (`listed_licences`, which moved from the backend's `listed_licences_of_servers` into this
//! crate) over the WHOLE grid of its boundaries, against a model written here from the words of the rule and nothing else: a licence is held
//! by the first assignment (newest activation first) that is active, not paused, not deleted, not deactivated, whose licence has started and
//! has not ended on the database's today and whose assignment has activated; the days left are the end date minus that today. The
//! developer's test covers one server of each kind; this one covers every combination of the three dates around today (two days either
//! side, the three boundaries included) with the four flags, and a second database date, so a `<` turned into a `<=` or a today computed
//! from another date is caught.

use std::collections::HashMap;

use uuid::Uuid;
use vezha_domain::datetime::Day;

use crate::platform_admin_read::{ListedAssignment, ListedAssignments, listed_licences};
use crate::testing::{day_after, day_of};

fn base_day() -> Day {
    day_of(vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"))
}

#[derive(Clone, Copy)]
struct Spec {
    start: i64,
    end: i64,
    activates: i64,
    is_active: bool,
    paused: bool,
    deleted: bool,
    deactivated: bool,
}

fn row(server: Uuid, licence: Uuid, level: &str, spec: Spec, today: Day) -> ListedAssignment {
    ListedAssignment {
        server_id: server,
        license_id: licence,
        level: level.to_string(),
        start_date: day_after(today, spec.start),
        end_date: day_after(today, spec.end),
        is_active: spec.is_active,
        paused: spec.paused,
        deleted: spec.deleted,
        activates_at: day_after(today, spec.activates),
        deactivated: spec.deactivated,
    }
}

/// The rule, from its words.
fn in_force(spec: Spec) -> bool {
    spec.is_active
        && !spec.paused
        && !spec.deleted
        && !spec.deactivated
        && spec.start <= 0
        && spec.end >= 0
        && spec.activates <= 0
}

#[test]
fn one_assignment_is_held_exactly_when_the_rule_says_over_every_boundary_combination() {
    let today = base_day();
    let offsets = [-2_i64, -1, 0, 1, 2];
    for db_shift in [0_i64, 1, -1] {
        // the database's today is `today + db_shift`; the dates of the specs are relative to it
        let db_today = day_after(today, db_shift);
        let mut rows = Vec::new();
        let mut specs: HashMap<Uuid, Spec> = HashMap::new();
        let mut n: u128 = 1;
        for &start in &offsets {
            for &end in &offsets {
                for &activates in &offsets {
                    for flags in 0..16u8 {
                        let spec = Spec {
                            start,
                            end,
                            activates,
                            is_active: flags & 1 == 0,
                            paused: flags & 2 != 0,
                            deleted: flags & 4 != 0,
                            deactivated: flags & 8 != 0,
                        };
                        let server = Uuid::from_u128(n);
                        let licence = Uuid::from_u128(n + 1_000_000);
                        n += 1;
                        rows.push(row(server, licence, "Level360", spec, db_today));
                        specs.insert(server, spec);
                    }
                }
            }
        }
        let held = listed_licences(&ListedAssignments {
            db_date: Some(db_today),
            rows,
        });
        let mut held_count = 0;
        for (server, spec) in &specs {
            match (in_force(*spec), held.get(server)) {
                (true, Some(licence)) => {
                    held_count += 1;
                    assert_eq!(
                        licence.days_remaining,
                        spec.end,
                        "days left = end minus the database's today (shift {db_shift}, spec {:?})",
                        (spec.start, spec.end, spec.activates)
                    );
                    assert_eq!(
                        licence.license_id,
                        Uuid::from_u128(server.as_u128() + 1_000_000)
                    );
                }
                (false, None) => {}
                (want, got) => panic!(
                    "shift {db_shift}: start {} end {} activates {} active {} paused {} deleted {} deactivated {}: the rule says held={want}, the function says {got:?}",
                    spec.start,
                    spec.end,
                    spec.activates,
                    spec.is_active,
                    spec.paused,
                    spec.deleted,
                    spec.deactivated
                ),
            }
        }
        // start <= today (3 of 5 offsets) x end >= today (3) x activated (3) x no flag (1 of 16)
        assert_eq!(held_count, 27, "the grid holds 27 licences");
        assert_eq!(held.len(), held_count);
    }
}

/// Newest activation first: the FIRST assignment in the given order that is in force wins, the ones before it (pending, ended, paused) are
/// skipped, the ones after it are never looked at; two that tie are taken in the order the statement gave them (assignment id).
#[test]
fn the_first_in_force_of_several_assignments_wins_and_ties_keep_the_order_given() {
    let today = base_day();
    let server = Uuid::from_u128(1);
    let fine = |start, end, activates| Spec {
        start,
        end,
        activates,
        is_active: true,
        paused: false,
        deleted: false,
        deactivated: false,
    };
    let (a, b, c, d) = (
        Uuid::from_u128(11),
        Uuid::from_u128(12),
        Uuid::from_u128(13),
        Uuid::from_u128(14),
    );
    let rows = vec![
        row(server, a, "Total", fine(1, 30, 1), today), // activates tomorrow: not held
        row(server, b, "Level720", fine(-30, -1, 0), today), // ended yesterday: not held
        row(server, c, "Level360", fine(-30, 0, 0), today), // last day today: HELD
        row(server, d, "Total", fine(-30, 90, -5), today), // older, longer: never looked at
    ];
    let got = listed_licences(&ListedAssignments {
        db_date: Some(today),
        rows,
    });
    assert_eq!(got[&server].license_id, c);
    assert_eq!(got[&server].days_remaining, 0);
    // two that tie: the order given decides (the statement orders them by assignment id)
    let rows = vec![
        row(server, c, "Level360", fine(-30, 5, 0), today),
        row(server, d, "Level720", fine(-30, 50, 0), today),
    ];
    let got = listed_licences(&ListedAssignments {
        db_date: Some(today),
        rows,
    });
    assert_eq!(got[&server].license_id, c, "the first of the tie is held");
    // the same rows in the other order: the other one
    let rows = vec![
        row(server, d, "Level720", fine(-30, 50, 0), today),
        row(server, c, "Level360", fine(-30, 5, 0), today),
    ];
    let got = listed_licences(&ListedAssignments {
        db_date: Some(today),
        rows,
    });
    assert_eq!(got[&server].license_id, d);
    assert_eq!(got[&server].days_remaining, 50);
}

/// The decision is made on the database's date, not on the date of the process: the same rows judged on two database dates differ exactly
/// at the boundaries.
#[test]
fn the_decision_follows_the_database_date_not_the_date_of_the_process() {
    let today = base_day();
    let server = Uuid::from_u128(1);
    let licence = Uuid::from_u128(2);
    let spec = Spec {
        start: -5,
        end: 0,
        activates: -1,
        is_active: true,
        paused: false,
        deleted: false,
        deactivated: false,
    };
    let rows = vec![row(server, licence, "Level360", spec, today)];
    let on = |shift: i64| {
        listed_licences(&ListedAssignments {
            db_date: Some(day_after(today, shift)),
            rows: rows.clone(),
        })
    };
    assert!(on(0).contains_key(&server), "the last day: held");
    assert!(!on(1).contains_key(&server), "the next day: ended");
    assert!(on(-1).contains_key(&server), "the day before: held");
    assert_eq!(on(-1)[&server].days_remaining, 1);
    assert!(!on(-6).contains_key(&server), "before the start: not held");
}
