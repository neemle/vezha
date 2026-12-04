//! The contract suite of the notification policy store (VEZHA-208 S9b): `port_contract_notification_policy_repo(repo,
//! fixture)`, the checks every implementation must pass. It runs against the in-memory double in this crate's tests
//! and, unchanged, against the Postgres adapter on a disposable database (the adapter's `tests/policy_contract.rs`,
//! database tier). It is also run against deliberately FLAWED stores (`policy_repo_tests.rs`) to prove it goes red.
//!
//! The suite needs what the rows point at (a cluster: a foreign key) and a way to delete it: the [`PolicyFixture`].
//! The states it stores are made by the REAL engine from a rich policy (routes with steps, a repeat and a group, a
//! recurring silence, a flap detector), so what is stored is what the evaluator will store. This file holds the world
//! the scenarios share (`contract_policy_scenarios.rs` holds the scenarios).

use std::collections::BTreeMap;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::notification_policy::{
    Alert, AlertKey, EscalationStep, Event, FlapConfig, Grouping, LabelMatcher, LabelOp, Notice,
    NoticeKind, PolicySet, PolicyState, Recurrence, Repeat, Role, Route, Scope, Secs, Severity,
    Silence, Target, WeeklyWindow, alert_wakeup, evaluate_owned, group_wakeup, held_clear_wakeup,
};

use super::contract_policy_scenarios as scenarios;
use crate::policy_repo::{
    CommitOutcome, NotificationPolicyRepo, RowWrite, SliceRequest, StateChange, Writes,
};

/// The instant the suite starts at (2027-01-15).
pub const T0: Secs = 1_800_000_000;

/// What the suite needs of the world around the store.
#[async_trait]
pub trait PolicyFixture: Send + Sync {
    /// A cluster that exists, new on every call.
    async fn cluster(&self) -> Uuid;

    /// Deletes the cluster the way the application does: what hangs off it goes with it.
    async fn remove_cluster(&self, cluster: Uuid);
}

pub(super) fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub(super) fn key(cluster: Uuid, rule: u128, dim: &str) -> AlertKey {
    AlertKey {
        cluster,
        server: id(2),
        rule: id(rule),
        dim: dim.to_string(),
    }
}

/// A key of rule 9 with the dimension `dim` (any text: the dimension is agent-controlled).
pub(super) fn key_with_dim(cluster: Uuid, dim: &str) -> AlertKey {
    key(cluster, 9, dim)
}

pub(super) fn alert(key: &AlertKey, severity: Severity, labels: &[(&str, &str)]) -> Alert {
    Alert {
        key: key.clone(),
        severity,
        labels: labels
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        flapping: false,
    }
}

fn grouped_route() -> Route {
    let mut route = Route::new(id(1), vec![Target::Channel(id(11))]);
    route.steps = vec![EscalationStep {
        delay_secs: 120,
        targets: vec![Target::Role(Role::Admin), Target::Selection(id(12))],
    }];
    route.repeat = Some(Repeat {
        every_secs: 300,
        max_repeats: 3,
    });
    route.grouping = Some(Grouping {
        group_by: vec!["team".to_string()],
        wait_secs: 60,
    });
    route.scope = Scope {
        labels: vec![LabelMatcher {
            name: "env".to_string(),
            op: LabelOp::OneOf(vec!["prod".to_string(), "staging".to_string()]),
        }],
        ..Scope::default()
    };
    route
}

fn plain_route() -> Route {
    let mut route = Route::new(id(2), vec![Target::Channel(id(13))]);
    route.priority = 5;
    route.steps = vec![EscalationStep {
        delay_secs: 120,
        targets: vec![Target::Channel(id(14))],
    }];
    route
}

fn weekly_silence() -> Silence {
    Silence {
        id: id(7),
        creator: id(900),
        created_at: T0 - 10,
        comment: "maintenance \u{1F6E0} \"quoted\"".to_string(),
        scope: Scope::default(),
        start: T0 + 1_000_000,
        end: T0 + 2_000_000,
        recurrence: Some(Recurrence {
            utc_offset_secs: -18_000,
            windows: vec![WeeklyWindow {
                weekday: 6,
                start_minute: 1_380,
                duration_minutes: 120,
            }],
        }),
    }
}

/// A routed policy that uses every part of the model.
pub fn rich_policy() -> PolicySet {
    let mut policy = PolicySet::routed(vec![grouped_route(), plain_route()]);
    policy.silences = vec![weekly_silence()];
    policy.flap = Some(FlapConfig {
        window_secs: 600,
        max_transitions: 3,
    });
    policy
}

/// A silence of rule 40 that starts at `T0 + 30`: the one the cleared alert of [`rich_state`] meets.
fn rule_silence() -> Silence {
    Silence {
        id: id(8),
        creator: id(900),
        created_at: T0,
        comment: String::new(),
        scope: Scope {
            rule: Some(id(40)),
            ..Scope::default()
        },
        start: T0 + 30,
        end: T0 + 100_000,
        recurrence: None,
    }
}

/// The events of [`rich_state`]: a grouped alert, an alert that goes out, an alert that clears inside a silence.
fn rich_events(cluster: Uuid) -> Vec<(Secs, Event)> {
    let breach = |rule: u128, dim: &str, severity: Severity, labels: &[(&str, &str)]| {
        Event::Breach(alert(&key(cluster, rule, dim), severity, labels))
    };
    vec![
        (
            T0,
            breach(
                30,
                "a",
                Severity::Critical,
                &[("env", "prod"), ("team", "db")],
            ),
        ),
        (
            T0 + 1,
            breach(31, "b", Severity::Warning, &[("env", "dev")]),
        ),
        (
            T0 + 2,
            breach(40, "c", Severity::Warning, &[("env", "dev")]),
        ),
        (T0 + 40, Event::Clear(key(cluster, 40, "c"))),
    ]
}

/// The state the real engine reaches in `cluster`: a grouped alert waiting in its group, an alert that went out and
/// waits for its escalation, a cleared alert whose clear a silence holds, the flap histories of the three, and the
/// legacy incidents of a fourth.
pub fn rich_state(cluster: Uuid) -> (PolicySet, PolicyState) {
    let mut policy = rich_policy();
    policy.silences.push(rule_silence());
    let mut state = PolicyState::default();
    for (now, event) in rich_events(cluster) {
        state = evaluate_owned(&policy, state, &event, now).1;
    }
    let legacy = PolicySet::legacy_cooldown(300, Target::Selection(id(50)));
    let breach = Event::Breach(alert(&key(cluster, 60, "d"), Severity::Critical, &[]));
    state = evaluate_owned(&legacy, state, &breach, T0 + 5).1;
    (policy, state)
}

fn writes<T: Clone>(rows: &BTreeMap<String, T>, wake: impl Fn(&T) -> Option<Secs>) -> Writes<T> {
    Writes {
        upsert: rows
            .iter()
            .map(|(key, value)| RowWrite {
                key: key.clone(),
                value: value.clone(),
                wake_at: wake(value),
            })
            .collect(),
        delete: Vec::new(),
    }
}

/// Every row of `state` as a change against `expected_version`, each with the wake-up the engine reports for it.
pub fn change_of(policy: &PolicySet, state: &PolicyState, expected: i64, now: Secs) -> StateChange {
    let mut change = StateChange::empty(expected, now);
    change.alerts = writes(&state.alerts, |a| alert_wakeup(policy, state, a, now));
    change.groups = writes(&state.groups, group_wakeup);
    change.flaps = writes(&state.flaps, |_| None);
    change.legacy = writes(&state.legacy, |_| None);
    change.held_clears = writes(&state.held_clears, |h| held_clear_wakeup(policy, h, now));
    change
}

pub(super) fn all_keys(cluster: Uuid) -> Vec<AlertKey> {
    [(30, "a"), (31, "b"), (40, "c"), (60, "d")]
        .iter()
        .map(|(rule, dim)| key(cluster, *rule, dim))
        .collect()
}

pub(super) fn keys_request(now: Secs, keys: Vec<AlertKey>) -> SliceRequest {
    SliceRequest {
        now,
        keys,
        due: false,
        due_limit: 100,
        allow_full: false,
        policy: false,
    }
}

pub(super) fn policy_request(now: Secs) -> SliceRequest {
    SliceRequest {
        policy: true,
        ..keys_request(now, Vec::new())
    }
}

pub(super) fn due_request(now: Secs) -> SliceRequest {
    SliceRequest {
        due: true,
        ..keys_request(now, Vec::new())
    }
}

pub(super) fn full_request(now: Secs) -> SliceRequest {
    SliceRequest {
        allow_full: true,
        ..due_request(now)
    }
}

pub(super) async fn committed(
    repo: &dyn NotificationPolicyRepo,
    cluster: Uuid,
    change: StateChange,
) -> i64 {
    match repo.commit(cluster, change).await.expect("a commit") {
        CommitOutcome::Committed { version } => version,
        CommitOutcome::Conflict => panic!("an unexpected conflict"),
    }
}

/// An alert notice of the first rule of `cluster`.
pub(super) fn notice_for(cluster: Uuid) -> Notice {
    Notice {
        kind: NoticeKind::Alert,
        keys: vec![key(cluster, 30, "a")],
        severity: Severity::Critical,
        target: Target::Channel(id(11)),
        route: Some(id(1)),
        step: 0,
        opened_at: T0,
    }
}

/// The whole suite.
pub async fn port_contract_notification_policy_repo(
    repo: &dyn NotificationPolicyRepo,
    fixture: &dyn PolicyFixture,
) {
    scenarios::the_policy_is_versioned_and_round_trips(repo, fixture).await;
    scenarios::a_cluster_with_no_state_has_an_empty_slice(repo, fixture).await;
    scenarios::rows_round_trip_through_a_full_slice(repo, fixture).await;
    scenarios::a_slice_holds_what_an_event_needs(repo, fixture).await;
    scenarios::a_due_limit_leaves_rows_for_the_next_tick(repo, fixture).await;
    scenarios::a_conflict_writes_nothing_and_a_commit_is_one_unit(repo, fixture).await;
    scenarios::two_commits_at_one_version_have_one_winner(repo, fixture).await;
    scenarios::a_saved_policy_invalidates_a_slice_and_asks_for_a_full_tick(repo, fixture).await;
    scenarios::a_slice_carries_the_policy_of_its_version(repo, fixture).await;
    scenarios::a_full_tick_that_left_retention_work_comes_back_soon(repo, fixture).await;
    scenarios::a_failing_retention_backs_off_and_a_clean_pass_resets_it(repo, fixture).await;
    scenarios::the_outbox_is_written_with_the_state_and_marked_sent(repo, fixture).await;
    scenarios::the_decision_log_is_newest_first(repo, fixture).await;
    scenarios::clusters_wake_when_their_earliest_row_is_due(repo, fixture).await;
    scenarios::clusters_do_not_see_each_other_and_a_deleted_cluster_vanishes(repo, fixture).await;
    scenarios::retention_removes_old_log_and_sent_notices_only(repo, fixture).await;
    scenarios::a_prune_says_whether_it_took_a_full_batch_of_either_kind(repo, fixture).await;
    scenarios::extreme_times_and_hostile_text_survive(repo, fixture).await;
}
