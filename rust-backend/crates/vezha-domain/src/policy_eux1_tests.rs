//! VEZHA-208 E-UX1: what the HTTP side says about a server that is online but not ingesting
//! (`ingest_block`) is the decision of the agent's policy (`decide_policy`), not a second opinion.

use crate::datetime::test_support::ymd;
use crate::licence_resolver::Assignment;
use crate::policy::{
    GeoRuleSet, IngestBlock, IngestMode, LicenceFacts, PolicyFacts, decide_licence, decide_policy,
    ingest_block,
};

fn today() -> crate::datetime::Day {
    ymd(2026, 6, 15)
}

fn live_assignment() -> Assignment {
    Assignment {
        level: "Total".to_string(),
        start_date: ymd(2026, 5, 1),
        end_date: ymd(2026, 7, 1),
        is_active: true,
        paused: false,
        deleted: false,
        activates_at: ymd(2026, 5, 1),
        deactivated: false,
    }
}

fn facts(licensed: bool, paused: bool, stored: &str) -> PolicyFacts {
    PolicyFacts {
        platform_paused: paused,
        stored_ingest_mode: stored.to_string(),
        licence: licensed.then(|| LicenceFacts {
            judged_on: today(),
            assignments: vec![live_assignment()],
        }),
        geo: GeoRuleSet::NoRules,
        ip_mismatch: false,
        ip_mismatch_policy: Some("Allow".to_string()),
    }
}

#[test]
fn the_three_facts_every_way() {
    use IngestBlock::*;
    // (holds licence, paused, stored mode, the block)
    let table: &[(Option<bool>, bool, &str, Option<IngestBlock>)] = &[
        (Some(true), false, "Active", None),
        (Some(false), false, "Active", Some(LicenceRequired)),
        (Some(true), true, "Active", Some(PlatformPaused)),
        (Some(true), false, "Ignore", Some(IgnoreMode)),
        // the licence is the first reason, then the pause, then the row's own Ignore
        (Some(false), true, "Active", Some(LicenceRequired)),
        (Some(false), false, "Ignore", Some(LicenceRequired)),
        (Some(true), true, "Ignore", Some(PlatformPaused)),
        (Some(false), true, "Ignore", Some(LicenceRequired)),
        // a licence lookup that failed claims no licence is missing (VEZHA-214) but is not drawn as
        // "ingesting" either (E-UX2, F-11): the page is told that it does not know, unless another
        // fact already decides
        (None, false, "Active", Some(LicenceUnknown)),
        (None, true, "Active", Some(PlatformPaused)),
        (None, false, "Ignore", Some(IgnoreMode)),
        // only the text `Ignore` ignores
        (Some(true), false, "ignore", None),
        (Some(true), false, "", None),
    ];
    for (licence, paused, stored, expected) in table {
        assert_eq!(
            ingest_block(Some(true), *licence, *paused, stored),
            *expected,
            "licence {licence:?}, paused {paused}, stored {stored:?}"
        );
    }
}

/// VEZHA-208 E-UX2 (F-6): an owner who may not run agents (blocked, deleted, paused: the hello of every
/// agent of the cluster is refused before any policy is asked) outranks every other fact; an owner that
/// could not be read claims nothing.
#[test]
fn an_owner_who_may_not_run_agents_outranks_every_other_fact() {
    for licence in [Some(true), Some(false), None] {
        for paused in [false, true] {
            for stored in ["Active", "Ignore"] {
                assert_eq!(
                    ingest_block(Some(false), licence, paused, stored),
                    Some(IngestBlock::OwnerBlocked),
                    "licence {licence:?}, paused {paused}, stored {stored:?}"
                );
                // an unreadable owner: the answer is the one of the other three facts
                assert_eq!(
                    ingest_block(None, licence, paused, stored),
                    ingest_block(Some(true), licence, paused, stored),
                    "licence {licence:?}, paused {paused}, stored {stored:?}"
                );
            }
        }
    }
}

#[test]
fn the_wire_spellings_are_pinned() {
    assert_eq!(IngestBlock::LicenceRequired.wire(), "licenceRequired");
    assert_eq!(IngestBlock::PlatformPaused.wire(), "platformPaused");
    assert_eq!(IngestBlock::IgnoreMode.wire(), "ignoreMode");
    assert_eq!(IngestBlock::OwnerBlocked.wire(), "ownerBlocked");
    assert_eq!(IngestBlock::LicenceUnknown.wire(), "licenceUnknown");
}

/// The drift guard: for every combination of the three facts (no geo rule, no address mismatch) the
/// agent's policy ignores the stream exactly when `ingest_block` names a reason, and the reason is the
/// one the policy lists first (or none, for the row's own Ignore).
#[test]
fn ingest_block_agrees_with_decide_policy_on_every_combination() {
    use crate::policy::IgnoreReason;
    for licensed in [false, true] {
        for paused in [false, true] {
            for stored in ["Active", "Ignore"] {
                let decision = decide_policy(&facts(licensed, paused, stored));
                let held = decide_licence(facts(licensed, paused, stored).licence.as_ref());
                let block = ingest_block(Some(true), Some(held.licence.is_some()), paused, stored);
                let case = format!("licensed {licensed}, paused {paused}, stored {stored}");
                assert_eq!(
                    decision.ingest_mode == IngestMode::Active,
                    block.is_none(),
                    "{case}: the policy and the HTTP answer disagree about ingesting"
                );
                let expected = match decision.ignore_reasons.first() {
                    Some(IgnoreReason::LicenseExpired) => Some(IngestBlock::LicenceRequired),
                    Some(IgnoreReason::PlatformPaused) => Some(IngestBlock::PlatformPaused),
                    Some(_) => unreachable!("geo and address reasons are not in these facts"),
                    None if decision.ingest_mode == IngestMode::Ignore => {
                        Some(IngestBlock::IgnoreMode)
                    }
                    None => None,
                };
                assert_eq!(block, expected, "{case}");
            }
        }
    }
}
