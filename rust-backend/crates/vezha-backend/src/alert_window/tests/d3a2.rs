//! VEZHA-34 D3a2: what stays with the evaluator's runner of the window part that moved. The characterization of the pure part
//! (commit `7e3ce9f6`, green on the old code) moved into the crate with the code, `vezha-domain/src/alerting_window_tests.rs`;
//! this file keeps the constants of the runner (the NATS subject and the beat interval, which stayed) and the one decision the
//! runner still has a method for (`IdleSweeper::due`, now a call of the domain's `idle_sweep_due`), pinned over the same table
//! the old code was characterized with.
//!
//! A child module of the window tests.

use super::*;

#[test]
fn d3a2_the_presence_subject_and_beat_interval_of_the_runner_are_unchanged() {
    // (O1b: the runner no longer spells the subject; the registry builds the same string the runner published on before)
    assert_eq!(
        vezha_application::Subjects::presence().as_str(),
        PRESENCE_SUBJECT
    );
    assert_eq!(PRESENCE_SUBJECT, "vezha.alert-evaluator.presence");
    assert_eq!(PRESENCE_INTERVAL, Duration::from_secs(10));
}

#[test]
fn d3a2_the_idle_sweeper_asks_the_domain_for_the_same_saturating_minute_as_before() {
    // (last sweep, now, due): the table of the characterization of the old `IdleSweeper::due`
    let table: &[(i64, i64, bool)] = &[
        (0, 0, false),
        (0, 59_999, false),
        (0, 60_000, true),
        (0, 60_001, true),
        (-100, 59_899, false),
        (-100, 59_900, true),
        (1_000, 61_000, true),
        (1_000, 60_999, false),
        (100, 50, false),
        (0, i64::MAX, true),
        (i64::MIN, 0, true),
        (i64::MAX, i64::MIN, false),
    ];
    for (last, now, due) in table {
        assert_eq!(
            IdleSweeper::due(*last, *now),
            *due,
            "last {last}, now {now}"
        );
    }
}
