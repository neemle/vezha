//! VEZHA-208 E-UX1 (e2e finding 6): an agent that the server told to ignore its stream says WHY it sends
//! no telemetry, and says it once per change, not every 30-second refresh.
//!
//! Planted failures: return `None` for an Ignore mode; drop the licence sentence; log every refresh;
//! announce a stream that started ignored a second time at its first refresh; stay silent when the
//! reason changes.

use super::ingest_notice::{ingest_notice, policy_log, PolicyLog};
use super::proto::{IgnoreReason, IngestMode};

const LICENCE: i32 = IgnoreReason::LicenseExpired as i32;
const PAUSED: i32 = IgnoreReason::PlatformPaused as i32;
const GEO: i32 = IgnoreReason::GeoBlocked as i32;
const MISMATCH: i32 = IgnoreReason::IpMismatch as i32;

#[test]
fn an_active_stream_has_nothing_to_explain() {
    assert_eq!(ingest_notice(IngestMode::Active, &[]), None);
    // a mode that is Active decides, whatever reasons ride along
    assert_eq!(ingest_notice(IngestMode::Active, &[LICENCE]), None);
}

#[test]
fn a_missing_licence_is_named_with_what_the_agent_does_and_what_to_do() {
    let text = ingest_notice(IngestMode::Ignore, &[LICENCE]).expect("ignored");
    assert!(text.contains("IGNORE"), "{text}");
    assert!(text.contains("heartbeats only"), "{text}");
    assert!(text.contains("no active licence"), "{text}");
    assert!(text.contains("issued or assigned"), "{text}");
    assert!(text.contains("first server of a customer"), "{text}");
}

#[test]
fn every_reason_has_its_own_words() {
    let each: Vec<String> = [LICENCE, PAUSED, GEO, MISMATCH]
        .iter()
        .map(|r| ingest_notice(IngestMode::Ignore, &[*r]).expect("ignored"))
        .collect();
    for (i, a) in each.iter().enumerate() {
        for b in &each[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert!(each[1].contains("paused"));
    assert!(each[2].contains("geo rule"));
    assert!(each[3].contains("pinned"));
}

#[test]
fn several_reasons_are_all_named_once_in_the_order_listed() {
    let text = ingest_notice(IngestMode::Ignore, &[PAUSED, LICENCE, PAUSED]).expect("ignored");
    let paused = text.find("paused this server").expect("the pause");
    let licence = text.find("no active licence").expect("the licence");
    assert!(paused < licence, "{text}");
    assert_eq!(text.matches("paused this server").count(), 1, "{text}");
}

#[test]
fn an_ignored_stream_with_no_reason_is_the_servers_own_setting_and_an_unknown_reason_says_none_given(
) {
    let own = ingest_notice(IngestMode::Ignore, &[]).expect("ignored");
    assert!(own.contains("set to ignore telemetry"), "{own}");
    let unknown = ingest_notice(IngestMode::Ignore, &[0, 99]).expect("ignored");
    assert!(unknown.contains("no reason"), "{unknown}");
    // an unspecified mode fails closed like the sampling loop does: it is not Active
    assert!(ingest_notice(IngestMode::Unspecified, &[]).is_some());
}

#[test]
fn a_stream_that_started_ignored_is_not_announced_again_by_its_first_refresh() {
    // the Welcome logged it (and the loop remembers its sentence); the refresh says the same
    let welcome_said = ingest_notice(IngestMode::Ignore, &[LICENCE]).expect("ignored");
    assert_eq!(
        policy_log(
            IngestMode::Ignore,
            Some(&welcome_said),
            IngestMode::Ignore,
            &[LICENCE]
        ),
        PolicyLog::Silent
    );
}

#[test]
fn going_from_active_to_ignored_is_a_warning_and_staying_ignored_is_silent() {
    let PolicyLog::Ignored(first) =
        policy_log(IngestMode::Active, None, IngestMode::Ignore, &[LICENCE])
    else {
        panic!("a change to Ignore must be said");
    };
    // the refresh 30 s later: same mode, same reason: nothing
    assert_eq!(
        policy_log(
            IngestMode::Ignore,
            Some(&first),
            IngestMode::Ignore,
            &[LICENCE]
        ),
        PolicyLog::Silent
    );
}

#[test]
fn a_changed_reason_is_said_again() {
    let PolicyLog::Ignored(first) =
        policy_log(IngestMode::Active, None, IngestMode::Ignore, &[PAUSED])
    else {
        panic!("said");
    };
    match policy_log(
        IngestMode::Ignore,
        Some(&first),
        IngestMode::Ignore,
        &[LICENCE],
    ) {
        PolicyLog::Ignored(second) => assert_ne!(first, second),
        other => panic!("a new reason must be said, got {other:?}"),
    }
}

/// QA finding (VEZHA-208 E-UX1 QA, F-1), fixed in E-UX2: the Welcome's own sentence was logged but never
/// remembered, so the message loop judged a later change of the reasons of a stream that STARTED ignored
/// (a licence-less server that the platform then pauses) as "no notice before, same mode" and stayed
/// silent. The loop now starts with the Welcome's sentence (`stream_session`; the wiring is tested in
/// `stream/ingest_wiring_tests.rs`); this is the rule it relies on: after a Welcome that said "licence",
/// "licence AND pause" is a change and is said.
#[test]
fn a_changed_reason_of_a_stream_that_started_ignored_is_said_again() {
    let welcome_said = ingest_notice(IngestMode::Ignore, &[LICENCE]).expect("ignored");
    assert!(
        matches!(
            policy_log(
                IngestMode::Ignore,
                Some(&welcome_said),
                IngestMode::Ignore,
                &[LICENCE, PAUSED]
            ),
            PolicyLog::Ignored(_)
        ),
        "the server now says licence AND pause: that is a change after the Welcome and must be logged"
    );
}

/// An ignored agent that has logged nothing on this stream is told in words, whatever its mode was: an
/// unknown past is never read as "same as before".
#[test]
fn an_ignored_agent_that_has_said_nothing_yet_is_told() {
    assert!(matches!(
        policy_log(IngestMode::Ignore, None, IngestMode::Ignore, &[LICENCE]),
        PolicyLog::Ignored(_)
    ));
}

#[test]
fn coming_back_to_active_is_said_once_and_an_active_stream_stays_silent() {
    assert_eq!(
        policy_log(IngestMode::Ignore, Some("x"), IngestMode::Active, &[]),
        PolicyLog::SendingAgain
    );
    assert_eq!(
        policy_log(IngestMode::Ignore, None, IngestMode::Active, &[]),
        PolicyLog::SendingAgain
    );
    assert_eq!(
        policy_log(IngestMode::Active, None, IngestMode::Active, &[]),
        PolicyLog::Silent
    );
}
