//! The parts of the policy engine the store (VEZHA-208 S9b) leans on: the identity of a notice, which is persisted, and
//! the validation of a stored policy. The golden hashes were computed OUTSIDE the code, with
//! `printf '<text>' | sha256sum` (coreutils), from the text the module documents.
use super::fixtures_tests::*;
use super::*;

fn notice(kind: NoticeKind, keys: Vec<AlertKey>, target: Target, route: Option<u128>) -> Notice {
    Notice {
        kind,
        keys,
        severity: Severity::Warning,
        target,
        route: route.map(id),
        step: 0,
        opened_at: 100,
    }
}

#[test]
fn the_identity_of_a_notice_is_pinned() {
    let one = notice(NoticeKind::Alert, vec![key(10, "d")], ch(2), Some(1));
    assert_eq!(
        notice_identity(&one),
        "6156fb425a617a79a7f20ad825616653eec87478b7d0319b9bb453208a7d664e"
    );
    let mut critical = one.clone();
    critical.severity = Severity::Critical;
    assert_eq!(
        notice_identity(&critical),
        "4e6fe64fcd41d37c513c6b9f3a9f152cede9cbefd1fc15deb241ea87b487e0c1"
    );
    let mut digest = notice(
        NoticeKind::Digest,
        vec![key(10, "d"), key(11, "e")],
        Target::Role(Role::Admin),
        None,
    );
    digest.opened_at = 5;
    assert_eq!(
        notice_identity(&digest),
        "a140fee2c59075f1a911a6fc1fad0a62cd268cabdb580f82f09a60c8f208ead6"
    );
}

#[test]
fn every_field_of_a_notice_changes_its_identity() {
    let base = notice(NoticeKind::Alert, vec![key(10, "d")], ch(2), Some(1));
    let mut variants: Vec<Notice> = Vec::new();
    for change in 0..8 {
        let mut other = base.clone();
        match change {
            0 => other.kind = NoticeKind::Repeat,
            1 => other.opened_at += 1,
            2 => other.route = Some(id(2)),
            3 => other.target = ch(3),
            4 => other.step = 1,
            5 => other.keys = vec![key(10, "e")],
            6 => other.severity = Severity::Critical,
            _ => other.keys = vec![key(10, "d"), key(11, "d")],
        }
        variants.push(other);
    }
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(notice_identity(&base));
    for other in &variants {
        assert!(seen.insert(notice_identity(other)), "{other:?}");
    }
}

#[test]
fn the_severity_and_the_target_kind_are_part_of_the_identity() {
    let warning = notice(NoticeKind::Alert, vec![key(10, "d")], ch(2), Some(1));
    let mut critical = warning.clone();
    critical.severity = Severity::Critical;
    assert_ne!(notice_identity(&warning), notice_identity(&critical));
    let role = notice(
        NoticeKind::Alert,
        vec![key(10, "d")],
        Target::Selection(id(2)),
        Some(1),
    );
    assert_ne!(notice_identity(&warning), notice_identity(&role));
}

#[test]
fn the_words_of_kinds_roles_and_targets_are_fixed() {
    let kinds = [
        NoticeKind::Alert,
        NoticeKind::Escalation,
        NoticeKind::Repeat,
        NoticeKind::Clear,
        NoticeKind::Digest,
    ];
    let words: Vec<&str> = kinds.iter().map(|kind| kind_word(*kind)).collect();
    assert_eq!(words, ["alert", "escalation", "repeat", "clear", "digest"]);
    let roles = [Role::Owner, Role::Admin, Role::Manager, Role::Viewer];
    let words: Vec<&str> = roles.iter().map(|role| role_word(*role)).collect();
    assert_eq!(words, ["owner", "admin", "manager", "viewer"]);
    assert_eq!(severity_word(Severity::Warning), "warning");
    assert_eq!(severity_word(Severity::Critical), "critical");
    assert_eq!(
        target_text(&ch(2)),
        "channel:00000000-0000-0000-0000-000000000002"
    );
    assert_eq!(target_text(&Target::Role(Role::Manager)), "role:manager");
    assert_eq!(
        target_text(&Target::Selection(id(9))),
        "selection:00000000-0000-0000-0000-000000000009"
    );
}

fn good_policy() -> PolicySet {
    let mut r = route(1, vec![ch(1)]);
    r.steps = vec![step(60, vec![ch(2)])];
    r.repeat = Some(Repeat {
        every_secs: 60,
        max_repeats: 5,
    });
    r.grouping = Some(Grouping {
        group_by: vec!["team".to_string()],
        wait_secs: 30,
    });
    let mut policy = PolicySet::routed(vec![r]);
    let mut s = silence(7, 10, 20);
    s.recurrence = Some(Recurrence {
        utc_offset_secs: 3_600,
        windows: vec![weekly(6, 1_439, 10_080)],
    });
    policy.silences.push(s);
    policy.flap = Some(FlapConfig {
        window_secs: 600,
        max_transitions: 256,
    });
    policy
}

fn issues_after(change: impl FnOnce(&mut PolicySet)) -> Vec<PolicyIssue> {
    let mut policy = good_policy();
    change(&mut policy);
    validate_policy(&policy)
}

#[test]
fn a_sound_policy_has_no_issue_at_every_limit() {
    assert_eq!(validate_policy(&good_policy()), Vec::<PolicyIssue>::new());
    assert_eq!(
        validate_policy(&PolicySet::routed(Vec::new())),
        Vec::<PolicyIssue>::new()
    );
}

#[test]
fn a_stored_policy_is_a_routed_one() {
    let legacy = PolicySet::legacy_cooldown(60, ch(1));
    assert_eq!(validate_policy(&legacy), vec![PolicyIssue::NotRouted]);
}

#[test]
fn the_size_of_a_policy_is_bounded() {
    let many_routes = issues_after(|p| {
        p.routes = (0..=MAX_ROUTES as u128)
            .map(|n| route(n + 1, vec![ch(1)]))
            .collect();
    });
    assert_eq!(many_routes, vec![PolicyIssue::TooManyRoutes]);
    let many_silences = issues_after(|p| {
        p.silences = (0..=MAX_SILENCES as u128)
            .map(|n| silence(n + 1, 0, 10))
            .collect();
    });
    assert_eq!(many_silences, vec![PolicyIssue::TooManySilences]);
    let at_the_limit = issues_after(|p| {
        p.routes = (0..MAX_ROUTES as u128)
            .map(|n| route(n + 1, vec![ch(1)]))
            .collect();
    });
    assert!(at_the_limit.is_empty());
}

#[test]
fn duplicate_ids_are_named_once_per_extra_copy() {
    let routes = issues_after(|p| p.routes.push(route(1, vec![ch(5)])));
    assert_eq!(routes, vec![PolicyIssue::DuplicateRouteId(id(1))]);
    let silences = issues_after(|p| p.silences.push(silence(7, 0, 10)));
    assert_eq!(silences, vec![PolicyIssue::DuplicateSilenceId(id(7))]);
}

#[test]
fn a_route_that_notifies_nobody_is_refused_but_steps_alone_are_enough() {
    let nobody = issues_after(|p| {
        p.routes[0].recipients.clear();
        p.routes[0].steps.clear();
    });
    assert_eq!(nobody, vec![PolicyIssue::RouteNotifiesNobody(id(1))]);
    let steps_only = issues_after(|p| p.routes[0].recipients.clear());
    assert!(steps_only.is_empty());
}

#[test]
fn delays_waits_repeats_and_steps_are_bounded() {
    let day = MAX_DELAY_SECS;
    assert!(issues_after(|p| p.routes[0].steps[0].delay_secs = day).is_empty());
    assert_eq!(
        issues_after(|p| p.routes[0].steps[0].delay_secs = day + 1),
        vec![PolicyIssue::DelayTooLong(id(1))]
    );
    assert!(issues_after(|p| p.routes[0].grouping.as_mut().unwrap().wait_secs = day).is_empty());
    assert_eq!(
        issues_after(|p| p.routes[0].grouping.as_mut().unwrap().wait_secs = day + 1),
        vec![PolicyIssue::WaitTooLong(id(1))]
    );
    assert_eq!(
        issues_after(|p| p.routes[0].repeat.as_mut().unwrap().every_secs = 59),
        vec![PolicyIssue::RepeatTooFast(id(1))]
    );
    assert!(
        issues_after(|p| p.routes[0].repeat.as_mut().unwrap().max_repeats = MAX_REPEATS).is_empty()
    );
    assert_eq!(
        issues_after(|p| p.routes[0].repeat.as_mut().unwrap().max_repeats = MAX_REPEATS + 1),
        vec![PolicyIssue::RepeatCapTooHigh(id(1))]
    );
}

#[test]
fn the_number_of_steps_of_a_route_is_bounded_exactly() {
    let steps = |count: usize| {
        issues_after(|p| {
            p.routes[0].steps = (0..count).map(|_| step(1, vec![ch(2)])).collect();
        })
    };
    assert!(steps(MAX_STEPS).is_empty(), "the limit itself is allowed");
    assert_eq!(steps(MAX_STEPS + 1), vec![PolicyIssue::TooManySteps(id(1))]);
    assert!(steps(0).is_empty(), "recipients alone are enough");
}

#[test]
fn an_empty_label_name_is_refused_in_a_route_a_group_and_a_silence() {
    let matcher = LabelMatcher {
        name: String::new(),
        op: LabelOp::Present,
    };
    let scope = issues_after(|p| p.routes[0].scope.labels.push(matcher.clone()));
    assert_eq!(scope, vec![PolicyIssue::EmptyLabelName(id(1))]);
    let group = issues_after(|p| {
        p.routes[0]
            .grouping
            .as_mut()
            .unwrap()
            .group_by
            .push(String::new())
    });
    assert_eq!(group, vec![PolicyIssue::EmptyLabelName(id(1))]);
    let silence = issues_after(|p| p.silences[0].scope.labels.push(matcher.clone()));
    assert_eq!(silence, vec![PolicyIssue::EmptyLabelName(id(7))]);
}

#[test]
fn a_silence_must_end_after_it_starts() {
    assert_eq!(
        issues_after(|p| p.silences[0].end = p.silences[0].start),
        vec![PolicyIssue::SilenceEndsBeforeItStarts(id(7))]
    );
    assert_eq!(
        issues_after(|p| p.silences[0].end = p.silences[0].start - 1),
        vec![PolicyIssue::SilenceEndsBeforeItStarts(id(7))]
    );
}

#[test]
fn the_offset_and_the_windows_of_a_recurrence_are_bounded() {
    let offset = |secs: i32| {
        issues_after(|p| p.silences[0].recurrence.as_mut().unwrap().utc_offset_secs = secs)
    };
    assert!(offset(MAX_UTC_OFFSET_SECS).is_empty());
    assert!(offset(-MAX_UTC_OFFSET_SECS).is_empty());
    let too_large = vec![PolicyIssue::OffsetTooLarge(id(7))];
    assert_eq!(offset(MAX_UTC_OFFSET_SECS + 1), too_large);
    assert_eq!(offset(-MAX_UTC_OFFSET_SECS - 1), too_large);
    assert_eq!(offset(i32::MIN), too_large);
    let window = |w: WeeklyWindow| {
        issues_after(|p| p.silences[0].recurrence.as_mut().unwrap().windows = vec![w])
    };
    let bad = vec![PolicyIssue::BadWindow(id(7))];
    assert_eq!(window(weekly(7, 0, 10)), bad);
    assert_eq!(window(weekly(0, 1_440, 10)), bad);
    assert_eq!(window(weekly(0, 0, 0)), bad);
    assert_eq!(window(weekly(0, 0, MAX_WINDOW_MINUTES + 1)), bad);
    assert!(window(weekly(6, 1_439, MAX_WINDOW_MINUTES)).is_empty());
}

#[test]
fn the_flap_detector_cannot_ask_for_more_transitions_than_it_keeps() {
    let max = |n: u32| issues_after(|p| p.flap.as_mut().unwrap().max_transitions = n);
    assert!(max(MAX_HISTORY as u32).is_empty());
    assert_eq!(
        max(MAX_HISTORY as u32 + 1),
        vec![PolicyIssue::FlapMaxTooHigh]
    );
    assert!(max(0).is_empty(), "zero switches the detector off");
}

#[test]
fn every_issue_is_listed_and_in_a_fixed_order() {
    let all = issues_after(|p| {
        p.routes[0].recipients.clear();
        p.routes[0].steps.clear();
        p.routes.push(route(1, vec![ch(1)]));
        p.silences[0].end = 0;
        p.flap.as_mut().unwrap().max_transitions = 1_000;
    });
    assert_eq!(
        all,
        vec![
            PolicyIssue::RouteNotifiesNobody(id(1)),
            PolicyIssue::DuplicateRouteId(id(1)),
            PolicyIssue::SilenceEndsBeforeItStarts(id(7)),
            PolicyIssue::FlapMaxTooHigh,
        ]
    );
}

/// The limits are part of what a product refuses: pinned as literals, because a test that builds its input from the
/// constant cannot tell that the constant moved.
#[test]
fn the_limits_of_a_stored_policy_are_pinned_as_numbers() {
    assert_eq!(MAX_ROUTES, 300);
    assert_eq!(MAX_SILENCES, 1_000);
    assert_eq!(MAX_STEPS, 20);
    assert_eq!(MAX_REPEATS, 500);
    assert_eq!(MAX_DELAY_SECS, 86_400);
    assert_eq!(MAX_WINDOW_MINUTES, 10_080);
    assert_eq!(MAX_UTC_OFFSET_SECS, 64_800);
    assert_eq!(MAX_HISTORY, 256);
    assert_eq!(MAX_GROUP_KEY_VALUES_BYTES, 512);
}

fn grouped_sim() -> Sim {
    let mut route = route(1, vec![ch(1)]);
    route.grouping = Some(Grouping {
        group_by: vec!["team".to_string(), "host".to_string()],
        wait_secs: 60,
    });
    Sim::new(PolicySet::routed(vec![route]))
}

fn breach_with(sim: &mut Sim, now: Secs, rule: u128, labels: &[(&str, &str)]) {
    let event = Event::Breach(alert_with(&key(rule, "d"), Severity::Warning, labels));
    sim.at(now, event);
}

#[test]
fn a_group_key_stays_short_whatever_the_label_values_are() {
    let mut sim = grouped_sim();
    let long = format!("{}a", "v".repeat(4_095));
    breach_with(&mut sim, 0, 10, &[("team", &long), ("host", "h")]);
    breach_with(&mut sim, 1, 11, &[("team", &long), ("host", "h")]);
    assert_eq!(
        sim.state.groups.len(),
        1,
        "the same long values are the same group"
    );
    let name = sim.state.groups.keys().next().unwrap().clone();
    assert!(
        name.contains("|sha256:") && name.len() <= 36 + 8 + 64,
        "{name}"
    );
    let other = format!("{}b", "v".repeat(4_095));
    breach_with(&mut sim, 2, 12, &[("team", &other), ("host", "h")]);
    assert_eq!(
        sim.state.groups.len(),
        2,
        "another long value is another group"
    );
}

fn is_hashed_at(value_len: usize) -> bool {
    let value = "x".repeat(value_len);
    let mut sim = grouped_sim();
    breach_with(&mut sim, 0, 10, &[("team", &value), ("host", "h")]);
    sim.state.groups.keys().next().unwrap().contains("sha256:")
}

#[test]
fn a_short_group_key_is_spelled_out_as_before_and_the_limit_is_exact() {
    let mut sim = grouped_sim();
    breach_with(&mut sim, 0, 10, &[("team", "db"), ("host", "h1")]);
    let name = sim.state.groups.keys().next().unwrap().clone();
    assert_eq!(name, format!("{}|[Some(\"db\"), Some(\"h1\")]", id(1)));
    let fits = MAX_GROUP_KEY_VALUES_BYTES - "[Some(\"\"), Some(\"h\")]".len();
    assert!(
        !is_hashed_at(fits),
        "exactly at the limit it is still spelled out"
    );
    assert!(is_hashed_at(fits + 1), "one byte more and it is hashed");
}
