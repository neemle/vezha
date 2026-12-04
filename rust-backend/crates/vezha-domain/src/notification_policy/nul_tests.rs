//! A NUL character in the text of a policy (VEZHA-208 S9b-3, S9b-2 QA F-13). The stored policy is `jsonb`, it refuses
//! `\u0000`: before this slice such a policy passed the validation and the save answered an opaque database error.
//! Every text a user types into a route or a silence is checked, wherever the NUL stands.
use super::fixtures_tests::*;
use super::*;

fn matcher(name: &str, op: LabelOp) -> LabelMatcher {
    LabelMatcher {
        name: name.to_string(),
        op,
    }
}

fn scoped(labels: Vec<LabelMatcher>) -> Scope {
    Scope {
        labels,
        ..Scope::default()
    }
}

fn sound() -> PolicySet {
    let mut policy = PolicySet::routed(vec![route(1, vec![ch(1)])]);
    policy.silences.push(silence(7, 10, 20));
    policy
}

fn issues_after(change: impl FnOnce(&mut PolicySet)) -> Vec<PolicyIssue> {
    let mut policy = sound();
    change(&mut policy);
    validate_policy(&policy)
}

fn nul_in_route(id_of_route: u128) -> Vec<PolicyIssue> {
    vec![PolicyIssue::NulInText(id(id_of_route))]
}

#[test]
fn a_sound_policy_with_every_text_set_is_clean() {
    let issues = issues_after(|p| {
        p.routes[0].name = "pager \u{FFFD} \u{e9} \u{4e2d} \u{1F4A5} \u{1}".to_string();
        p.routes[0].scope = scoped(vec![matcher("team", LabelOp::Eq("a b".to_string()))]);
        p.silences[0].comment = "maintenance\nwindow".to_string();
    });
    assert_eq!(issues, Vec::<PolicyIssue>::new());
}

#[test]
fn a_nul_in_the_name_of_a_route_is_refused_whatever_its_place() {
    for name in ["\0", "\0a", "a\0", "a\0b", "pager\0\0"] {
        let issues = issues_after(|p| p.routes[0].name = name.to_string());
        assert_eq!(issues, nul_in_route(1), "{name:?}");
    }
}

#[test]
fn a_nul_in_the_comment_of_a_silence_is_refused_and_names_the_silence() {
    for comment in ["\0", "a\0b", "long text with a NUL at the very end\0"] {
        let issues = issues_after(|p| p.silences[0].comment = comment.to_string());
        assert_eq!(issues, nul_in_route(7), "{comment:?}");
    }
}

#[test]
fn a_nul_in_a_label_matcher_of_a_route_or_a_silence_is_refused() {
    let ops = [
        LabelOp::Eq("a\0".to_string()),
        LabelOp::Ne("\0".to_string()),
        LabelOp::OneOf(vec!["fine".to_string(), "b\0".to_string()]),
    ];
    for op in ops {
        let on_route = issues_after(|p| {
            p.routes[0].scope = scoped(vec![matcher("team", op.clone())]);
        });
        assert_eq!(on_route, nul_in_route(1), "{op:?} on a route");
        let on_silence = issues_after(|p| {
            p.silences[0].scope = scoped(vec![matcher("team", op.clone())]);
        });
        assert_eq!(on_silence, nul_in_route(7), "{op:?} on a silence");
    }
}

#[test]
fn a_nul_in_the_name_of_a_label_is_refused_for_every_operator() {
    let ops = [
        LabelOp::Eq("x".to_string()),
        LabelOp::OneOf(vec!["x".to_string()]),
        LabelOp::Present,
        LabelOp::Absent,
    ];
    for op in ops {
        let issues = issues_after(|p| {
            p.routes[0].scope = scoped(vec![matcher("te\0am", op.clone())]);
        });
        assert_eq!(issues, nul_in_route(1), "{op:?}");
    }
}

#[test]
fn a_nul_in_a_grouping_label_is_refused() {
    let issues = issues_after(|p| {
        p.routes[0].grouping = Some(Grouping {
            group_by: vec!["ok".to_string(), "te\0am".to_string()],
            wait_secs: 30,
        });
    });
    assert_eq!(issues, nul_in_route(1));
}

#[test]
fn the_operators_that_hold_no_text_cannot_hold_a_nul() {
    let issues = issues_after(|p| {
        p.routes[0].scope = scoped(vec![
            matcher("a", LabelOp::Present),
            matcher("b", LabelOp::Absent),
        ]);
    });
    assert_eq!(issues, Vec::<PolicyIssue>::new());
}

#[test]
fn one_route_with_several_nul_texts_is_named_once_and_the_other_issues_still_show() {
    let issues = issues_after(|p| {
        p.routes[0].name = "a\0".to_string();
        p.routes[0].scope = scoped(vec![matcher("\0", LabelOp::Eq("\0".to_string()))]);
        p.routes[0].recipients.clear();
        p.silences[0].end = p.silences[0].start;
        p.silences[0].comment = "\0".to_string();
    });
    assert_eq!(
        issues,
        vec![
            PolicyIssue::RouteNotifiesNobody(id(1)),
            PolicyIssue::NulInText(id(1)),
            PolicyIssue::SilenceEndsBeforeItStarts(id(7)),
            PolicyIssue::NulInText(id(7)),
        ],
        "every issue, in the fixed order: the route's, then the silence's"
    );
}

#[test]
fn two_routes_and_two_silences_are_each_named() {
    let issues = issues_after(|p| {
        let mut second = route(2, vec![ch(1)]);
        second.name = "x\0".to_string();
        p.routes.push(second);
        p.routes[0].name = "y\0".to_string();
        let mut other = silence(8, 10, 20);
        other.comment = "z\0".to_string();
        p.silences.push(other);
    });
    assert_eq!(
        issues,
        vec![
            PolicyIssue::NulInText(id(1)),
            PolicyIssue::NulInText(id(2)),
            PolicyIssue::NulInText(id(8)),
        ]
    );
}

#[test]
fn the_texts_of_a_policy_that_is_refused_for_a_nul_are_the_only_ones_checked() {
    let json = serde_json::to_string(&sound()).expect("a policy is json");
    assert!(!json.contains("\\u0000"), "the sound policy holds no NUL");
    let mut dirty = sound();
    dirty.silences[0].comment = "a\0b".to_string();
    let json = serde_json::to_string(&dirty).expect("a policy is json");
    assert!(
        json.contains("\\u0000"),
        "the dirty one spells it as jsonb refuses it"
    );
    assert_eq!(validate_policy(&dirty), nul_in_route(7));
}
