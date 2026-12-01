//! Routing: the label tests, the scope, the severity filter, the order of the routes and the stop rule.
use super::fixtures_tests::*;
use super::*;
use std::collections::BTreeMap;
use uuid::Uuid;

fn matcher(name: &str, op: LabelOp) -> LabelMatcher {
    LabelMatcher {
        name: name.to_string(),
        op,
    }
}

fn eq(value: &str) -> LabelOp {
    LabelOp::Eq(value.to_string())
}

#[test]
fn the_label_operators_over_a_present_and_an_absent_label() {
    let present = labels(&[("env", "prod")]);
    let absent = labels(&[("other", "x")]);
    let one_of = LabelOp::OneOf(vec!["prod".to_string(), "stage".to_string()]);
    let table: Vec<(LabelOp, bool, bool)> = vec![
        (eq("prod"), true, false),
        (eq("dev"), false, false),
        (LabelOp::Ne("prod".to_string()), false, true),
        (LabelOp::Ne("dev".to_string()), true, true),
        (one_of.clone(), true, false),
        (LabelOp::OneOf(vec!["dev".to_string()]), false, false),
        (LabelOp::OneOf(Vec::new()), false, false),
        (LabelOp::Present, true, false),
        (LabelOp::Absent, false, true),
    ];
    for (op, on_present, on_absent) in table {
        let m = matcher("env", op.clone());
        assert_eq!(m.matches(&present), on_present, "{op:?} present");
        assert_eq!(m.matches(&absent), on_absent, "{op:?} absent");
    }
}

#[test]
fn label_matching_is_exact_and_case_sensitive() {
    let l = labels(&[("Env", "Prod")]);
    assert!(!matcher("env", LabelOp::Present).matches(&l));
    assert!(!matcher("Env", eq("prod")).matches(&l));
    assert!(matcher("Env", eq("Prod")).matches(&l));
    assert!(!matcher("Env", eq("Prod ")).matches(&l));
}

#[test]
fn an_empty_scope_matches_everything_and_every_set_field_must_match() {
    let k = key(10, "d");
    let l = labels(&[("env", "prod")]);
    assert!(Scope::default().matches(&k, &l));
    let mut scope = Scope {
        cluster: Some(id(1)),
        server: Some(id(2)),
        rule: Some(id(10)),
        labels: vec![matcher("env", eq("prod"))],
    };
    assert!(scope.matches(&k, &l));
    for broken in 0..4 {
        let mut s = scope.clone();
        match broken {
            0 => s.cluster = Some(id(99)),
            1 => s.server = Some(id(99)),
            2 => s.rule = Some(id(99)),
            _ => s.labels.push(matcher("env", eq("dev"))),
        }
        assert!(!s.matches(&k, &l), "field {broken}");
    }
    scope.labels.clear();
    assert!(scope.matches(&k, &BTreeMap::new()));
}

#[test]
fn specificity_ranks_server_over_rule_over_cluster_over_labels() {
    let one = |f: fn(&mut Scope)| {
        let mut s = Scope::default();
        f(&mut s);
        s.specificity()
    };
    let server = one(|s| s.server = Some(id(1)));
    let rule = one(|s| s.rule = Some(id(1)));
    let cluster = one(|s| s.cluster = Some(id(1)));
    let labels = one(|s| {
        s.labels = (0..50)
            .map(|i| matcher(&format!("l{i}"), LabelOp::Present))
            .collect()
    });
    assert!(server > rule && rule > cluster && cluster > labels && labels > 0);
    assert_eq!(Scope::default().specificity(), 0);
    let two = one(|s| {
        s.labels = (0..2)
            .map(|i| matcher(&format!("l{i}"), LabelOp::Present))
            .collect()
    });
    assert_eq!(two, 2);
    let capped = one(|s| {
        s.labels = (0..20_000)
            .map(|i| matcher(&format!("l{i}"), LabelOp::Present))
            .collect()
    });
    assert_eq!(capped, 9_999);
    assert!(cluster > capped && rule > cluster + capped && server > rule + cluster + capped);
}

#[test]
fn a_route_matches_by_severity_and_enabled_flag() {
    let k = key(10, "d");
    let l = BTreeMap::new();
    let mut r = route(1, vec![ch(1)]);
    assert!(r.matches(&k, &l, Severity::Warning) && r.matches(&k, &l, Severity::Critical));
    r.levels = LevelSet::CRITICAL_ONLY;
    assert!(!r.matches(&k, &l, Severity::Warning) && r.matches(&k, &l, Severity::Critical));
    r.levels = LevelSet {
        warning: true,
        critical: false,
    };
    assert!(r.matches(&k, &l, Severity::Warning) && !r.matches(&k, &l, Severity::Critical));
    r.levels = LevelSet {
        warning: false,
        critical: false,
    };
    assert!(!r.matches(&k, &l, Severity::Warning) && !r.matches(&k, &l, Severity::Critical));
    r.levels = LevelSet::BOTH;
    r.enabled = false;
    assert!(!r.matches(&k, &l, Severity::Critical));
}

fn picked(routes: &[Route], severity: Severity) -> Vec<Uuid> {
    select_routes(routes, &key(10, "d"), &labels(&[("env", "prod")]), severity)
        .into_iter()
        .map(|r| r.id)
        .collect()
}

#[test]
fn the_lowest_priority_number_goes_first_whatever_the_specificity() {
    let mut broad = route(1, vec![ch(1)]);
    broad.priority = 1;
    let mut narrow = route(2, vec![ch(2)]);
    narrow.priority = 2;
    narrow.scope.server = Some(id(2));
    assert_eq!(
        picked(&[narrow.clone(), broad.clone()], Severity::Warning),
        vec![id(1)]
    );
    broad.priority = 3;
    assert_eq!(picked(&[broad, narrow], Severity::Warning), vec![id(2)]);
}

#[test]
fn equal_priority_goes_to_the_more_specific_route() {
    let general = route(5, vec![ch(1)]);
    let mut by_rule = route(6, vec![ch(2)]);
    by_rule.scope.rule = Some(id(10));
    let mut by_server = route(7, vec![ch(3)]);
    by_server.scope.server = Some(id(2));
    assert_eq!(
        picked(&[general.clone(), by_rule.clone()], Severity::Warning),
        vec![id(6)]
    );
    assert_eq!(
        picked(&[general, by_rule, by_server], Severity::Warning),
        vec![id(7)]
    );
}

#[test]
fn a_full_tie_goes_to_the_smaller_id_whatever_the_input_order() {
    let a = route(9, vec![ch(1)]);
    let b = route(3, vec![ch(2)]);
    let c = route(7, vec![ch(3)]);
    for order in [[&a, &b, &c], [&c, &b, &a], [&b, &a, &c], [&b, &c, &a]] {
        let routes: Vec<Route> = order.iter().map(|r| (*r).clone()).collect();
        assert_eq!(picked(&routes, Severity::Warning), vec![id(3)]);
    }
}

fn four_routes() -> [Route; 4] {
    let mut r1 = route(1, vec![ch(1)]);
    r1.continue_matching = true;
    r1.priority = 2;
    let mut r2 = route(2, vec![ch(2)]);
    r2.continue_matching = true;
    r2.scope.rule = Some(id(10));
    r2.priority = 2;
    let mut r3 = route(3, vec![ch(3)]);
    r3.priority = 1;
    r3.continue_matching = true;
    let mut r4 = route(4, vec![ch(4)]);
    r4.priority = 5;
    [r1, r2, r3, r4]
}

#[test]
fn every_permutation_of_the_routes_selects_the_same_list() {
    let all = four_routes();
    let expected = picked(&all, Severity::Critical);
    assert_eq!(expected, vec![id(3), id(2), id(1), id(4)]);
    let mut count = 0;
    for a in 0..4 {
        for b in (0..4).filter(|b| *b != a) {
            for c in (0..4).filter(|c| *c != a && *c != b) {
                let d = 6 - a - b - c;
                let routes = [
                    all[a].clone(),
                    all[b].clone(),
                    all[c].clone(),
                    all[d].clone(),
                ];
                assert_eq!(picked(&routes, Severity::Critical), expected);
                count += 1;
            }
        }
    }
    assert_eq!(count, 24);
}

#[test]
fn the_walk_goes_on_only_past_a_route_that_continues() {
    let mut first = route(1, vec![ch(1)]);
    first.priority = 1;
    let mut second = route(2, vec![ch(2)]);
    second.priority = 2;
    let mut third = route(3, vec![ch(3)]);
    third.priority = 3;
    assert_eq!(
        picked(
            &[first.clone(), second.clone(), third.clone()],
            Severity::Warning
        ),
        vec![id(1)]
    );
    first.continue_matching = true;
    assert_eq!(
        picked(
            &[first.clone(), second.clone(), third.clone()],
            Severity::Warning
        ),
        vec![id(1), id(2)]
    );
    second.continue_matching = true;
    assert_eq!(
        picked(&[first, second, third], Severity::Warning),
        vec![id(1), id(2), id(3)]
    );
}

#[test]
fn a_route_that_does_not_match_is_neither_taken_nor_stops_the_walk() {
    let mut a = route(1, vec![ch(1)]);
    a.continue_matching = true;
    let mut skipped = route(2, vec![ch(2)]);
    skipped.levels = LevelSet::CRITICAL_ONLY;
    skipped.priority = -1;
    skipped.continue_matching = false;
    let b = route(3, vec![ch(3)]);
    assert_eq!(
        picked(&[a.clone(), skipped.clone(), b.clone()], Severity::Warning),
        vec![id(1), id(3)]
    );
    assert_eq!(picked(&[a, skipped, b], Severity::Critical), vec![id(2)]);
}

#[test]
fn a_disabled_route_never_matches_and_no_route_gives_an_empty_list() {
    let mut r = route(1, vec![ch(1)]);
    r.enabled = false;
    assert!(picked(&[r], Severity::Critical).is_empty());
    assert!(picked(&[], Severity::Critical).is_empty());
    let mut other_cluster = route(2, vec![ch(2)]);
    other_cluster.scope.cluster = Some(id(99));
    assert!(picked(&[other_cluster], Severity::Critical).is_empty());
}

#[test]
fn routes_with_equal_ids_keep_the_order_they_were_given_in() {
    let first = route(4, vec![ch(1)]);
    let second = route(4, vec![ch(2)]);
    let forward = [first.clone(), second.clone()];
    let chosen = select_routes(&forward, &key(10, "d"), &BTreeMap::new(), Severity::Warning);
    assert_eq!(chosen[0].recipients, first.recipients);
    let backward = [second.clone(), first];
    let chosen = select_routes(
        &backward,
        &key(10, "d"),
        &BTreeMap::new(),
        Severity::Warning,
    );
    assert_eq!(chosen[0].recipients, second.recipients);
}

#[test]
fn the_label_selector_of_a_route_decides() {
    let mut prod = route(1, vec![ch(1)]);
    prod.scope.labels = vec![matcher("env", eq("prod"))];
    let mut dev = route(2, vec![ch(2)]);
    dev.scope.labels = vec![matcher("env", eq("dev"))];
    assert_eq!(
        picked(&[dev.clone(), prod.clone()], Severity::Warning),
        vec![id(1)]
    );
    let both = [dev, prod];
    let none = select_routes(
        &both,
        &key(10, "d"),
        &labels(&[("env", "qa")]),
        Severity::Warning,
    );
    assert!(none.is_empty());
}

#[test]
fn the_stage_targets_walk_recipients_then_steps_then_the_last_group() {
    let mut r = route(1, vec![ch(1)]);
    assert_eq!(r.stage_targets(0), &[ch(1)]);
    assert_eq!(r.stage_targets(1), &[ch(1)]);
    r.steps = vec![step(60, vec![ch(2)]), step(60, vec![ch(3), ch(4)])];
    assert_eq!(r.stage_targets(0), &[ch(1)]);
    assert_eq!(r.stage_targets(1), &[ch(2)]);
    assert_eq!(r.stage_targets(2), &[ch(3), ch(4)]);
    assert_eq!(r.stage_targets(3), &[ch(3), ch(4)]);
    assert_eq!(r.last_targets(), &[ch(3), ch(4)]);
}

#[test]
fn a_policy_set_round_trips_through_json() {
    let mut r = route(
        1,
        vec![ch(1), Target::Role(Role::Admin), Target::Selection(id(8))],
    );
    r.steps = vec![step(300, vec![Target::Role(Role::Owner)])];
    r.repeat = Some(Repeat {
        every_secs: 900,
        max_repeats: 3,
    });
    r.grouping = Some(Grouping {
        group_by: vec!["env".to_string()],
        wait_secs: 30,
    });
    r.scope.labels = vec![matcher("env", LabelOp::OneOf(vec!["a".to_string()]))];
    r.clear = ClearMode::Always;
    let mut policy = PolicySet::routed(vec![r]);
    policy.flap = Some(FlapConfig {
        window_secs: 600,
        max_transitions: 4,
    });
    let mut s = silence(1, 0, 100);
    s.recurrence = Some(Recurrence {
        utc_offset_secs: -18_000,
        windows: vec![weekly(0, 30, 60)],
    });
    policy.silences.push(s);
    let text = serde_json::to_string(&policy).unwrap();
    assert_eq!(serde_json::from_str::<PolicySet>(&text).unwrap(), policy);
}
