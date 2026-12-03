//! The scenarios of the notification policy store contract (VEZHA-208 S9b), one function per rule of the port; the
//! world they share and the entry point are in `contract_policy_repo.rs`.

use uuid::Uuid;
use vezha_domain::notification_policy::{
    AlertState, Decision, Event, GroupState, NEVER, Notice, PolicySet, PolicyState, Recorded, Secs,
    Severity, alert_wakeup, evaluate_owned, notice_identity,
};

use super::contract_policy_repo::{
    PolicyFixture, T0, alert, all_keys, change_of, committed, due_request, full_request, id, key,
    key_with_dim, keys_request, notice_for, policy_request, rich_policy, rich_state,
};
use super::exec::join2;
use crate::policy_repo::{
    CommitOutcome, FULL_TICK_PERIOD_SECS, NewLogEntry, NewOutbox, NotificationPolicyRepo,
    RETENTION_RETRY_SECS, RowWrite, SaveOutcome, StateChange, StateSlice, StoredPolicy, Writes,
};
use crate::repo::RepoError;

const FAR: Secs = FULL_TICK_PERIOD_SECS * 3;

type Repo<'a> = &'a dyn NotificationPolicyRepo;
type Fixture<'a> = &'a dyn PolicyFixture;

fn names(slice: &StateSlice) -> Vec<String> {
    slice.alerts.keys().cloned().collect()
}

async fn slice_of(
    repo: Repo<'_>,
    cluster: Uuid,
    request: crate::policy_repo::SliceRequest,
) -> StateSlice {
    repo.load_slice(cluster, &request).await.expect("a slice")
}

pub(super) async fn the_policy_is_versioned_and_round_trips(repo: Repo<'_>, fixture: Fixture<'_>) {
    let cluster = fixture.cluster().await;
    let empty = repo.load_policy(cluster).await.expect("load");
    let expected = StoredPolicy {
        policy: PolicySet::routed(Vec::new()),
        version: 0,
    };
    assert_eq!(
        empty, expected,
        "a cluster that never saved a policy has the empty routed one at version 0"
    );
    let policy = rich_policy();
    let saved = repo
        .save_policy(cluster, &policy, 0, T0)
        .await
        .expect("save");
    assert_eq!(saved, SaveOutcome::Saved { version: 1 });
    let loaded = repo.load_policy(cluster).await.expect("load");
    assert_eq!(loaded.policy, policy, "every part of the policy survives");
    assert_eq!(loaded.version, 1);
    a_stale_save_is_an_answer_and_an_unknown_cluster_is_refused(repo, fixture, cluster, &policy)
        .await;
}

async fn a_stale_save_is_an_answer_and_an_unknown_cluster_is_refused(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
    cluster: Uuid,
    policy: &PolicySet,
) {
    let mut changed = policy.clone();
    changed.routes.pop();
    let stale = repo.save_policy(cluster, &changed, 0, T0).await;
    let answer = SaveOutcome::Stale { current: 1 };
    assert_eq!(
        stale.expect("save"),
        answer,
        "a save at a stale version is an answer"
    );
    assert_eq!(repo.load_policy(cluster).await.unwrap().policy, *policy);
    let again = repo.save_policy(cluster, &changed, 1, T0).await;
    assert_eq!(again.expect("save"), SaveOutcome::Saved { version: 2 });
    let other = fixture.cluster().await;
    assert_eq!(repo.load_policy(other).await.unwrap().version, 0);
    a_cluster_that_does_not_exist_is_refused(repo, policy).await;
}

async fn a_cluster_that_does_not_exist_is_refused(repo: Repo<'_>, policy: &PolicySet) {
    let unknown = repo.save_policy(id(0xdead_beef), policy, 0, T0).await;
    assert!(
        matches!(unknown, Err(RepoError::Reference { .. })),
        "a cluster that does not exist: {unknown:?}"
    );
}

pub(super) async fn a_cluster_with_no_state_has_an_empty_slice(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    let slice = slice_of(repo, cluster, full_request(T0)).await;
    assert_eq!(slice.version, 0);
    assert_eq!(slice.wakeup, None);
    assert!(!slice.full && !slice.more_due);
    assert_eq!(slice.state(), PolicyState::default());
    assert_eq!(repo.pending_outbox(cluster, 10).await.unwrap(), Vec::new());
    assert_eq!(repo.decision_log(cluster, 10).await.unwrap(), Vec::new());
}

pub(super) async fn rows_round_trip_through_a_full_slice(repo: Repo<'_>, fixture: Fixture<'_>) {
    let cluster = fixture.cluster().await;
    let (policy, state) = rich_state(cluster);
    assert!(!state.alerts.is_empty() && !state.groups.is_empty());
    assert!(!state.held_clears.is_empty() && !state.flaps.is_empty() && !state.legacy.is_empty());
    let version = committed(repo, cluster, change_of(&policy, &state, 0, T0 + 50)).await;
    assert_eq!(version, 1);
    let not_yet = slice_of(repo, cluster, full_request(T0 + 50)).await;
    assert!(!not_yet.full, "the first full tick is a day away");
    let slice = slice_of(repo, cluster, full_request(T0 + 50 + FULL_TICK_PERIOD_SECS)).await;
    assert!(slice.full);
    assert_eq!(slice.version, 1);
    assert_eq!(slice.state(), state, "the rows are the state, whole");
    wake_ups_are_stored_as_given(&slice, &policy, &state);
}

fn wake_ups_are_stored_as_given(slice: &StateSlice, policy: &PolicySet, state: &PolicyState) {
    let wakes: Vec<Option<Secs>> = slice.alerts.values().map(|row| row.wake_at).collect();
    let expected: Vec<Option<Secs>> = state
        .alerts
        .values()
        .map(|alert| alert_wakeup(policy, state, alert, T0 + 50))
        .collect();
    assert_eq!(wakes, expected, "the wake-ups are stored as given");
    assert!(wakes.iter().any(Option::is_some));
}

pub(super) async fn a_slice_holds_what_an_event_needs(repo: Repo<'_>, fixture: Fixture<'_>) {
    let cluster = fixture.cluster().await;
    let (policy, state) = rich_state(cluster);
    let now = T0 + 50;
    committed(repo, cluster, change_of(&policy, &state, 0, now)).await;
    let a = key(cluster, 30, "a");
    let by_key = slice_of(repo, cluster, keys_request(now, vec![a.clone()])).await;
    assert_eq!(
        names(&by_key),
        vec![a.dedupe_key()],
        "only the named alert when nothing is due"
    );
    assert_eq!(
        by_key.groups.len(),
        state.groups.len(),
        "every group comes with any slice"
    );
    assert!(
        by_key.flaps.contains_key(&a.dedupe_key()),
        "its flap history comes with it"
    );
    assert_eq!(by_key.flaps.len(), 1, "and no other");
    assert!(
        by_key.legacy.is_empty(),
        "the legacy rows of keys nobody named stay out"
    );
    rows_that_come_by_key(repo, cluster, &by_key).await;
    rows_that_are_due(repo, cluster, by_key.wakeup.expect("something waits")).await;
}

async fn rows_that_come_by_key(repo: Repo<'_>, cluster: Uuid, by_key: &StateSlice) {
    let legacy_key = key(cluster, 60, "d");
    let legacy = slice_of(
        repo,
        cluster,
        keys_request(T0 + 50, vec![legacy_key.clone()]),
    )
    .await;
    assert_eq!(
        legacy.legacy.keys().collect::<Vec<_>>(),
        vec![&legacy_key.dedupe_key()]
    );
    let cleared = key(cluster, 40, "c");
    let held = slice_of(repo, cluster, keys_request(T0 + 50, vec![cleared.clone()])).await;
    assert!(held.held_clears.contains_key(&cleared.dedupe_key()));
    assert_eq!(
        by_key.wakeup, held.wakeup,
        "the wake-up is the cluster's, whatever the slice"
    );
}

async fn rows_that_are_due(repo: Repo<'_>, cluster: Uuid, due_at: Secs) {
    let due = slice_of(repo, cluster, due_request(due_at)).await;
    assert!(
        !due.alerts.is_empty() || !due.groups.is_empty(),
        "what is due is loaded"
    );
    let before = slice_of(repo, cluster, due_request(due_at - 1)).await;
    assert!(before.alerts.is_empty(), "nothing is due a second early");
    assert!(before.held_clears.is_empty());
}

/// `count` alerts whose wake-ups run AGAINST the order of their keys (the first key wakes last), so a store that
/// returns the due rows in key order and not earliest first is caught.
async fn alerts_at_known_wake_ups(repo: Repo<'_>, cluster: Uuid, count: u128) {
    let policy = rich_policy();
    let mut state = PolicyState::default();
    for n in 0..count {
        let dim = format!("d{n}");
        let event = Event::Breach(alert(
            &key(cluster, 70 + n, &dim),
            Severity::Warning,
            &[("env", "dev")],
        ));
        state = evaluate_owned(&policy, state, &event, T0 + n as Secs).1;
    }
    let mut change = change_of(&policy, &state, 0, T0);
    let last = change.alerts.upsert.len() as Secs - 1;
    for (n, row) in change.alerts.upsert.iter_mut().enumerate() {
        row.wake_at = Some(T0 + 100 + last - n as Secs);
    }
    committed(repo, cluster, change).await;
}

pub(super) async fn a_due_limit_leaves_rows_for_the_next_tick(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    alerts_at_known_wake_ups(repo, cluster, 4).await;
    let mut request = due_request(T0 + 1_000);
    request.due_limit = 3;
    let slice = slice_of(repo, cluster, request.clone()).await;
    assert_eq!(slice.alerts.len(), 3);
    assert!(slice.more_due, "one is left");
    let wakes = slice.alerts.values().map(|row| row.wake_at);
    assert!(
        wakes
            .into_iter()
            .all(|wake| wake.is_some_and(|at| at < T0 + 103)),
        "the earliest come first"
    );
    request.due_limit = 4;
    let all = slice_of(repo, cluster, request).await;
    assert_eq!((all.alerts.len(), all.more_due), (4, false));
}

/// A change that writes the rows of the rich state, a notice and a log row.
fn change_with_everything(cluster: Uuid, expected: i64) -> StateChange {
    let (policy, state) = rich_state(cluster);
    let mut change = change_of(&policy, &state, expected, T0);
    let notice = notice_for(cluster);
    change.outbox = vec![NewOutbox {
        identity: notice_identity(&notice),
        notice,
    }];
    change.log = vec![log_entry(cluster, T0, "opened")];
    change
}

fn log_entry(cluster: Uuid, at: Secs, word: &str) -> NewLogEntry {
    NewLogEntry {
        at,
        word: word.to_string(),
        alert: key(cluster, 30, "a").dedupe_key(),
        decision: Decision::Record {
            key: key(cluster, 30, "a"),
            what: Recorded::Opened(Severity::Critical),
        },
    }
}

pub(super) async fn a_conflict_writes_nothing_and_a_commit_is_one_unit(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    let refused = repo
        .commit(cluster, change_with_everything(cluster, 5))
        .await;
    assert_eq!(
        refused.expect("a conflict is an answer"),
        CommitOutcome::Conflict
    );
    let slice = slice_of(repo, cluster, full_request(T0 + FAR)).await;
    assert_eq!(slice.version, 0, "the version did not move");
    assert_eq!(slice.state(), PolicyState::default(), "no row was written");
    assert_eq!(
        repo.pending_outbox(cluster, 10).await.unwrap(),
        Vec::new(),
        "no notice was written"
    );
    assert_eq!(
        repo.decision_log(cluster, 10).await.unwrap(),
        Vec::new(),
        "no decision was logged"
    );
    the_same_change_commits_once(repo, cluster).await;
}

async fn the_same_change_commits_once(repo: Repo<'_>, cluster: Uuid) {
    let version = committed(repo, cluster, change_with_everything(cluster, 0)).await;
    assert_eq!(version, 1);
    assert_eq!(repo.pending_outbox(cluster, 10).await.unwrap().len(), 1);
    assert_eq!(repo.decision_log(cluster, 10).await.unwrap().len(), 1);
    let again = repo
        .commit(cluster, change_with_everything(cluster, 0))
        .await
        .unwrap();
    assert_eq!(
        again,
        CommitOutcome::Conflict,
        "the same change cannot be applied twice"
    );
    let pending = repo.pending_outbox(cluster, 10).await.unwrap();
    assert_eq!(pending.len(), 1, "and its notice is not written twice");
    let unknown = repo
        .commit(id(0xdead_beef), StateChange::empty(0, T0))
        .await;
    assert!(
        matches!(unknown, Err(RepoError::Reference { .. })),
        "{unknown:?}"
    );
}

pub(super) async fn two_commits_at_one_version_have_one_winner(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    let (policy, state) = rich_state(cluster);
    let make = || change_of(&policy, &state, 0, T0);
    let (first, second) = join2(repo.commit(cluster, make()), repo.commit(cluster, make())).await;
    let outcomes = [first.expect("first"), second.expect("second")];
    let winners = outcomes
        .iter()
        .filter(|o| matches!(o, CommitOutcome::Committed { .. }))
        .count();
    assert_eq!(winners, 1, "{outcomes:?}");
    assert!(outcomes.contains(&CommitOutcome::Conflict));
    let slice = slice_of(repo, cluster, keys_request(T0, Vec::new())).await;
    assert_eq!(slice.version, 1);
}

pub(super) async fn a_saved_policy_invalidates_a_slice_and_asks_for_a_full_tick(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    let (policy, state) = rich_state(cluster);
    committed(repo, cluster, change_of(&policy, &state, 0, T0)).await;
    let read = slice_of(repo, cluster, keys_request(T0, Vec::new())).await;
    assert!(
        !repo.due_clusters(T0, 100).await.unwrap().contains(&cluster),
        "nothing is due yet"
    );
    let saved = repo
        .save_policy(cluster, &policy, 0, T0 + 10)
        .await
        .unwrap();
    assert_eq!(saved, SaveOutcome::Saved { version: 1 });
    a_decision_made_before_the_save_cannot_commit(repo, cluster, read.version).await;
    the_full_tick_moves_a_day_away(repo, cluster).await;
}

async fn a_decision_made_before_the_save_cannot_commit(repo: Repo<'_>, cluster: Uuid, read: i64) {
    let stale = repo
        .commit(cluster, StateChange::empty(read, T0 + 11))
        .await
        .unwrap();
    assert_eq!(
        stale,
        CommitOutcome::Conflict,
        "a decision made under the old policy cannot be committed"
    );
    let due = repo.due_clusters(T0 + 10, 100).await.unwrap();
    assert!(due.contains(&cluster), "the full tick is due at once");
}

async fn the_full_tick_moves_a_day_away(repo: Repo<'_>, cluster: Uuid) {
    let full = slice_of(repo, cluster, full_request(T0 + 10)).await;
    assert!(full.full);
    let mut done = StateChange::empty(full.version, T0 + 10);
    done.full_tick_done = true;
    committed(repo, cluster, done).await;
    let wakes = repo.due_clusters(T0 + 10, 100).await.unwrap();
    assert!(
        !wakes.contains(&cluster),
        "its earliest row is a minute away"
    );
    let next = slice_of(repo, cluster, full_request(T0 + 10 + FULL_TICK_PERIOD_SECS)).await;
    assert!(next.full, "the next full tick is a day later");
    let early = slice_of(repo, cluster, full_request(T0 + 9 + FULL_TICK_PERIOD_SECS)).await;
    assert!(!early.full, "and not a second before");
}

fn stored(policy: &PolicySet, version: i64) -> StoredPolicy {
    StoredPolicy {
        policy: policy.clone(),
        version,
    }
}

pub(super) async fn a_slice_carries_the_policy_of_its_version(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    let (first, second) = (rich_policy(), PolicySet::routed(Vec::new()));
    let bare = slice_of(repo, cluster, policy_request(T0)).await;
    assert_eq!(
        bare.policy,
        StoredPolicy::default(),
        "a cluster with no policy"
    );
    repo.save_policy(cluster, &first, 0, T0).await.unwrap();
    let read = slice_of(repo, cluster, policy_request(T0)).await;
    assert_eq!(
        read.policy,
        stored(&first, 1),
        "the policy saved, at its version"
    );
    the_policy_is_read_only_when_asked_for(repo, cluster, read.version).await;
    a_second_save_is_the_policy_of_the_next_slice(repo, cluster, &second, read.version).await;
}

async fn the_policy_is_read_only_when_asked_for(repo: Repo<'_>, cluster: Uuid, version: i64) {
    let unasked = slice_of(repo, cluster, keys_request(T0, Vec::new())).await;
    assert_eq!(
        unasked.policy,
        StoredPolicy::default(),
        "not asked for, not read"
    );
    assert_eq!(unasked.version, version, "the same version either way");
}

async fn a_second_save_is_the_policy_of_the_next_slice(
    repo: Repo<'_>,
    cluster: Uuid,
    second: &PolicySet,
    first_version: i64,
) {
    repo.save_policy(cluster, second, 1, T0 + 1).await.unwrap();
    let after = slice_of(repo, cluster, policy_request(T0 + 1)).await;
    assert_eq!(
        after.policy,
        stored(second, 2),
        "the next save is the next slice's"
    );
    assert!(
        after.version > first_version,
        "a save moves the version of the slice"
    );
    let late = repo
        .commit(cluster, StateChange::empty(first_version, T0 + 2))
        .await;
    assert_eq!(
        late.unwrap(),
        CommitOutcome::Conflict,
        "a decision made under the first policy cannot commit after the second was saved"
    );
    a_commit_of_state_leaves_the_policy_as_it_is(repo, cluster, second, after.version).await;
}

async fn a_commit_of_state_leaves_the_policy_as_it_is(
    repo: Repo<'_>,
    cluster: Uuid,
    policy: &PolicySet,
    version: i64,
) {
    let now = repo
        .commit(cluster, StateChange::empty(version, T0 + 2))
        .await;
    assert!(matches!(now.unwrap(), CommitOutcome::Committed { .. }));
    let kept = slice_of(repo, cluster, policy_request(T0 + 3)).await;
    assert_eq!(
        kept.policy,
        stored(policy, 2),
        "a commit of state leaves the policy as it is"
    );
}

pub(super) async fn a_full_tick_that_left_retention_work_comes_back_soon(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    repo.save_policy(cluster, &rich_policy(), 0, T0)
        .await
        .unwrap();
    let full = slice_of(repo, cluster, full_request(T0)).await;
    assert!(full.full);
    let mut unfinished = StateChange::empty(full.version, T0);
    unfinished.full_tick_done = true;
    unfinished.retention_unfinished = true;
    committed(repo, cluster, unfinished).await;
    let soon = T0 + RETENTION_RETRY_SECS;
    let early = repo.due_clusters(soon - 1, 100).await.unwrap();
    assert!(!early.contains(&cluster), "not before the retry delay");
    let due = repo.due_clusters(soon, 100).await.unwrap();
    assert!(
        due.contains(&cluster),
        "due when the retry delay has passed"
    );
    a_finished_pass_is_a_day_away(repo, cluster, soon).await;
}

async fn a_finished_pass_is_a_day_away(repo: Repo<'_>, cluster: Uuid, soon: Secs) {
    let again = slice_of(repo, cluster, full_request(soon)).await;
    assert!(again.full, "the retry is a full tick");
    let mut finished = StateChange::empty(again.version, soon);
    finished.full_tick_done = true;
    committed(repo, cluster, finished).await;
    let day = soon + FULL_TICK_PERIOD_SECS;
    assert!(slice_of(repo, cluster, full_request(day)).await.full);
    assert!(
        !slice_of(repo, cluster, full_request(day - 1)).await.full,
        "a finished pass is a day away"
    );
}

fn a_change_of_three_notices(cluster: Uuid) -> (StateChange, Vec<Notice>) {
    let mut change = StateChange::empty(0, T0);
    let mut notices = Vec::new();
    for step in 0..3 {
        let mut notice = notice_for(cluster);
        notice.step = step;
        let identity = notice_identity(&notice);
        change.outbox.push(NewOutbox {
            identity,
            notice: notice.clone(),
        });
        notices.push(notice);
    }
    (change, notices)
}

pub(super) async fn the_outbox_is_written_with_the_state_and_marked_sent(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    let (change, notices) = a_change_of_three_notices(cluster);
    committed(repo, cluster, change).await;
    let pending = repo.pending_outbox(cluster, 10).await.unwrap();
    assert_eq!(
        pending.iter().map(|e| e.notice.clone()).collect::<Vec<_>>(),
        notices,
        "in the order committed"
    );
    assert!(pending.windows(2).all(|pair| pair[0].id < pair[1].id));
    assert!(
        pending
            .iter()
            .all(|e| e.sent_at.is_none() && e.cluster == cluster && e.created_at == T0)
    );
    assert_eq!(pending[1].identity, notice_identity(&notices[1]));
    assert_eq!(
        repo.pending_outbox(cluster, 2).await.unwrap().len(),
        2,
        "the limit holds"
    );
    notices_are_marked_sent_in_their_own_cluster(repo, fixture, cluster, &pending).await;
}

async fn notices_are_marked_sent_in_their_own_cluster(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
    cluster: Uuid,
    pending: &[crate::policy_repo::OutboxEntry],
) {
    let other = fixture.cluster().await;
    let ids: Vec<i64> = pending.iter().map(|e| e.id).collect();
    let elsewhere = repo.mark_outbox_sent(other, &ids, T0 + 5).await.unwrap();
    assert_eq!(elsewhere, 0, "another cluster's notices are not ours");
    assert_eq!(repo.pending_outbox(cluster, 10).await.unwrap().len(), 3);
    let marked = repo
        .mark_outbox_sent(cluster, &[ids[0], ids[2], i64::MAX], T0 + 5)
        .await
        .unwrap();
    assert_eq!(marked, 2);
    let twice = repo
        .mark_outbox_sent(cluster, &[ids[0]], T0 + 6)
        .await
        .unwrap();
    assert_eq!(twice, 0, "marking twice counts once");
    let left = repo.pending_outbox(cluster, 10).await.unwrap();
    assert_eq!(left.iter().map(|e| e.id).collect::<Vec<_>>(), vec![ids[1]]);
}

pub(super) async fn the_decision_log_is_newest_first(repo: Repo<'_>, fixture: Fixture<'_>) {
    let cluster = fixture.cluster().await;
    let mut change = StateChange::empty(0, T0);
    for (n, word) in ["opened", "escalated", "resolved"].iter().enumerate() {
        change.log.push(log_entry(cluster, T0 + n as Secs, word));
    }
    committed(repo, cluster, change).await;
    let log = repo.decision_log(cluster, 10).await.unwrap();
    let words: Vec<&str> = log.iter().map(|entry| entry.word.as_str()).collect();
    assert_eq!(words, ["resolved", "escalated", "opened"]);
    assert_eq!(log[0].at, T0 + 2);
    assert_eq!(log[0].alert, key(cluster, 30, "a").dedupe_key());
    assert_eq!(repo.decision_log(cluster, 1).await.unwrap().len(), 1);
}

fn wake_row(rule: u128, wake: Option<Secs>, cluster: Uuid) -> RowWrite<AlertState> {
    let key = key(cluster, rule, "w");
    let value = AlertState::new(&alert(&key, Severity::Warning, &[]), T0);
    RowWrite {
        key: key.dedupe_key(),
        value,
        wake_at: wake,
    }
}

async fn three_clusters_that_wake_at(repo: Repo<'_>, fixture: Fixture<'_>) -> [Uuid; 3] {
    let clusters = [
        fixture.cluster().await,
        fixture.cluster().await,
        fixture.cluster().await,
    ];
    for (cluster, wake) in clusters.iter().zip([Some(T0 + 100), Some(T0 + 500), None]) {
        let mut change = StateChange::empty(0, T0);
        change.alerts.upsert.push(wake_row(1, wake, *cluster));
        change
            .alerts
            .upsert
            .push(wake_row(2, Some(T0 + 900), *cluster));
        committed(repo, *cluster, change).await;
    }
    clusters
}

pub(super) async fn clusters_wake_when_their_earliest_row_is_due(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let [soon, later, never] = three_clusters_that_wake_at(repo, fixture).await;
    let mine = |all: Vec<Uuid>| {
        all.into_iter()
            .filter(|c| [soon, later, never].contains(c))
            .collect::<Vec<_>>()
    };
    let due = |at: Secs| async move { mine(repo.due_clusters(at, 100).await.unwrap()) };
    assert_eq!(due(T0 + 99).await, Vec::<Uuid>::new());
    assert_eq!(due(T0 + 100).await, vec![soon]);
    assert_eq!(due(T0 + 500).await, vec![soon, later], "the earliest first");
    assert_eq!(
        due(T0 + 900).await.len(),
        3,
        "a second row due makes the cluster due"
    );
    assert_eq!(
        repo.due_clusters(T0 + 900, 1).await.unwrap().len(),
        1,
        "the limit holds"
    );
    the_wake_up_follows_the_rows(repo, soon).await;
    assert!(!due(T0 + 100).await.contains(&soon));
}

async fn the_wake_up_follows_the_rows(repo: Repo<'_>, cluster: Uuid) {
    let slice = slice_of(repo, cluster, keys_request(T0, Vec::new())).await;
    assert_eq!(slice.wakeup, Some(T0 + 100));
    let mut change = StateChange::empty(slice.version, T0);
    change.alerts.delete.push(wake_row(1, None, cluster).key);
    let version = committed(repo, cluster, change).await;
    let slice = slice_of(repo, cluster, keys_request(T0, Vec::new())).await;
    assert_eq!(
        slice.wakeup,
        Some(T0 + 900),
        "deleting the earliest row moves the cluster's wake-up"
    );
    let missing = Writes {
        upsert: Vec::new(),
        delete: vec!["not a row".to_string()],
    };
    let change = StateChange {
        alerts: missing,
        ..StateChange::empty(version, T0)
    };
    committed(repo, cluster, change).await;
}

pub(super) async fn clusters_do_not_see_each_other_and_a_deleted_cluster_vanishes(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let (one, two) = (fixture.cluster().await, fixture.cluster().await);
    let (policy, state) = rich_state(one);
    let mut change = change_of(&policy, &state, 0, T0);
    let notice = notice_for(one);
    change.outbox.push(NewOutbox {
        identity: notice_identity(&notice),
        notice,
    });
    committed(repo, one, change).await;
    let seen = slice_of(repo, two, full_request(T0 + FAR)).await;
    assert_eq!(seen.state(), PolicyState::default());
    let asked = slice_of(repo, two, keys_request(T0, all_keys(one))).await;
    assert_eq!(
        asked.state(),
        PolicyState::default(),
        "a key of another cluster finds nothing"
    );
    assert_eq!(repo.pending_outbox(two, 10).await.unwrap(), Vec::new());
    fixture.remove_cluster(one).await;
    a_deleted_cluster_has_nothing_left(repo, one).await;
}

async fn a_deleted_cluster_has_nothing_left(repo: Repo<'_>, cluster: Uuid) {
    let gone = slice_of(repo, cluster, full_request(T0 + FAR)).await;
    assert_eq!(
        gone.state(),
        PolicyState::default(),
        "the rows went with the cluster"
    );
    assert_eq!(repo.pending_outbox(cluster, 10).await.unwrap(), Vec::new());
    assert!(
        !repo
            .due_clusters(T0 + FAR, 1_000)
            .await
            .unwrap()
            .contains(&cluster)
    );
    let late = repo.commit(cluster, StateChange::empty(0, T0)).await;
    assert!(matches!(late, Err(RepoError::Reference { .. })), "{late:?}");
}

async fn four_old_entries_and_notices(repo: Repo<'_>, cluster: Uuid) {
    let mut change = StateChange::empty(0, T0);
    for age in [0, 10, 20, 30] {
        change.log.push(log_entry(cluster, T0 + age, "opened"));
        let mut notice = notice_for(cluster);
        notice.step = age as u32;
        let identity = notice_identity(&notice);
        change.outbox.push(NewOutbox { identity, notice });
    }
    committed(repo, cluster, change).await;
    let pending = repo.pending_outbox(cluster, 10).await.unwrap();
    let sent: Vec<i64> = pending.iter().take(3).map(|e| e.id).collect();
    repo.mark_outbox_sent(cluster, &sent, T0 + 15)
        .await
        .unwrap();
}

pub(super) async fn retention_removes_old_log_and_sent_notices_only(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    four_old_entries_and_notices(repo, cluster).await;
    let other = fixture.cluster().await;
    let none = repo.prune(cluster, T0 - 1, T0 - 1, 100).await.unwrap();
    assert_eq!(
        (none.removed.decisions, none.removed.outbox, none.more),
        (0, 0, false),
        "nothing is old enough"
    );
    let elsewhere = repo.prune(other, T0 + 100, T0 + 100, 100).await.unwrap();
    assert_eq!(
        (elsewhere.removed.decisions, elsewhere.removed.outbox),
        (0, 0),
        "another cluster's rows are not ours"
    );
    retention_stops_at_the_limit_and_at_a_notice_that_waits(repo, cluster).await;
}

async fn retention_stops_at_the_limit_and_at_a_notice_that_waits(repo: Repo<'_>, cluster: Uuid) {
    let first = repo.prune(cluster, T0 + 20, T0 + 15, 1).await.unwrap();
    let held = "the limit holds, oldest first; the notices were sent AT the bound, not before it";
    assert_eq!(
        (first.removed.decisions, first.removed.outbox),
        (1, 0),
        "{held}"
    );
    assert!(first.more, "it took a full batch of one: rows may be left");
    let rest = repo.prune(cluster, T0 + 20, T0 + 16, 100).await.unwrap();
    assert_eq!(rest.removed.decisions, 1, "the entry at T0 + 10 was left");
    assert_eq!(rest.removed.outbox, 3, "the three that were sent");
    assert!(!rest.more, "a batch far below its limit is the end");
    assert_eq!(
        repo.pending_outbox(cluster, 10).await.unwrap().len(),
        1,
        "a notice that waits is never removed"
    );
    assert_eq!(repo.decision_log(cluster, 10).await.unwrap().len(), 2);
}

/// S9b-3 (S9b-2 QA F-12): a prune is judged by the rows it SELECTED. A full batch of either kind says `more`, a short
/// one and an empty one do not.
pub(super) async fn a_prune_says_whether_it_took_a_full_batch_of_either_kind(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    four_old_entries_and_notices(repo, cluster).await;
    let log_only = prune_of(repo, cluster, (T0 + 25, T0), 3).await;
    assert_eq!(
        log_only,
        (3, 0, true),
        "three log rows, a full batch of three"
    );
    let nothing = prune_of(repo, cluster, (T0 + 25, T0), 3).await;
    assert_eq!(nothing, (0, 0, false), "the log is drained");
    let outbox_only = prune_of(repo, cluster, (T0 - 1, T0 + 16), 3).await;
    assert_eq!(
        outbox_only,
        (0, 3, true),
        "three sent notices, a full batch of three"
    );
    let short = prune_of(repo, cluster, (T0 + 100, T0 + 100), 3).await;
    assert_eq!(
        short,
        (1, 0, false),
        "one log row left, the notice that waits stays"
    );
}

/// (decision rows removed, notices removed, `more`) of one prune of `cluster` before `(decisions, sent)`.
async fn prune_of(
    repo: Repo<'_>,
    cluster: Uuid,
    before: (Secs, Secs),
    limit: usize,
) -> (u64, u64, bool) {
    let batch = repo
        .prune(cluster, before.0, before.1, limit)
        .await
        .unwrap();
    (batch.removed.decisions, batch.removed.outbox, batch.more)
}

/// S9b-3 (S9b-2 QA F-17): the streak of failed retention passes is stored with the full tick, read back with the next
/// slice, doubles the delay to the next full tick and is reset by a pass that did not fail; a commit that is not a
/// full tick leaves it alone.
pub(super) async fn a_failing_retention_backs_off_and_a_clean_pass_resets_it(
    repo: Repo<'_>,
    fixture: Fixture<'_>,
) {
    let cluster = fixture.cluster().await;
    repo.save_policy(cluster, &rich_policy(), 0, T0)
        .await
        .unwrap();
    let mut at = T0;
    let mut full = slice_of(repo, cluster, full_request(at)).await;
    assert_eq!(full.retention_failures, 0, "a cluster that never failed");
    for (failures, wait) in [(1, 300), (2, 600), (3, 1_200), (4, 2_400)] {
        let mut failed = StateChange::empty(full.version, at);
        failed.full_tick_done = true;
        failed.retention_unfinished = true;
        failed.retention_failures = failures;
        committed(repo, cluster, failed).await;
        the_cluster_is_due_after(repo, cluster, at, wait).await;
        at += wait;
        full = slice_of(repo, cluster, full_request(at)).await;
        assert!(full.full, "failure {failures}: the retry is a full tick");
        assert_eq!(full.retention_failures, failures);
        the_slice_with_the_policy_carries_the_streak(repo, cluster, at, failures).await;
    }
    a_commit_that_is_no_full_tick_keeps_the_streak_and_a_clean_pass_resets_it(repo, cluster, at)
        .await;
}

/// The slice that also carries the policy (the evaluator's tick asks for it) carries the streak as well.
async fn the_slice_with_the_policy_carries_the_streak(
    repo: Repo<'_>,
    cluster: Uuid,
    at: Secs,
    failures: u32,
) {
    let with_policy = crate::policy_repo::SliceRequest {
        policy: true,
        ..full_request(at)
    };
    let carried = slice_of(repo, cluster, with_policy).await;
    assert_eq!(
        carried.retention_failures, failures,
        "the streak rides with the policy"
    );
}

/// The cluster is due `wait` seconds after `at` and not one second before.
async fn the_cluster_is_due_after(repo: Repo<'_>, cluster: Uuid, at: Secs, wait: Secs) {
    let early = repo.due_clusters(at + wait - 1, 100).await.unwrap();
    assert!(!early.contains(&cluster), "not before {wait} s");
    let due = repo.due_clusters(at + wait, 100).await.unwrap();
    assert!(due.contains(&cluster), "due after {wait} s");
}

async fn a_commit_that_is_no_full_tick_keeps_the_streak_and_a_clean_pass_resets_it(
    repo: Repo<'_>,
    cluster: Uuid,
    at: Secs,
) {
    let full = slice_of(repo, cluster, full_request(at)).await;
    committed(repo, cluster, StateChange::empty(full.version, at)).await;
    let kept = slice_of(repo, cluster, keys_request(at, Vec::new())).await;
    assert_eq!(
        kept.retention_failures, 4,
        "an ordinary commit keeps the streak"
    );
    let mut clean = StateChange::empty(kept.version, at);
    clean.full_tick_done = true;
    committed(repo, cluster, clean).await;
    let after = slice_of(repo, cluster, keys_request(at, Vec::new())).await;
    assert_eq!(
        after.retention_failures, 0,
        "a pass that did not fail ends the streak"
    );
    let day = at + FULL_TICK_PERIOD_SECS;
    assert!(slice_of(repo, cluster, full_request(day)).await.full);
    assert!(!slice_of(repo, cluster, full_request(day - 1)).await.full);
}

pub(super) async fn extreme_times_and_hostile_text_survive(repo: Repo<'_>, fixture: Fixture<'_>) {
    let cluster = fixture.cluster().await;
    let hostile = "line\nbreak \"quote\" \\ back \u{1F4A5} '; DROP TABLE x; -- \u{202E}\t";
    let k = key_with_dim(cluster, hostile);
    let mut value = AlertState::new(
        &alert(&k, Severity::Critical, &[("k\"ey", hostile)]),
        i64::MIN,
    );
    value.opened_at = i64::MAX;
    let mut change = StateChange::empty(0, i64::MAX);
    change.alerts.upsert.push(RowWrite {
        key: k.dedupe_key(),
        value: value.clone(),
        wake_at: Some(NEVER),
    });
    let history = vec![i64::MIN, 0, i64::MAX];
    change.flaps.upsert.push(RowWrite {
        key: k.dedupe_key(),
        value: history.clone(),
        wake_at: None,
    });
    let version = committed(repo, cluster, change).await;
    let slice = slice_of(repo, cluster, keys_request(0, vec![k.clone()])).await;
    assert_eq!(slice.alerts[&k.dedupe_key()].value, value);
    assert_eq!(slice.alerts[&k.dedupe_key()].wake_at, Some(NEVER));
    assert_eq!(slice.flaps[&k.dedupe_key()].value, history);
    a_group_of_two_thousand_members(repo, cluster, version).await;
}

async fn a_group_of_two_thousand_members(repo: Repo<'_>, cluster: Uuid, version: i64) {
    let members: Vec<String> = (0..2_000).map(|n| format!("{n:0>110}")).collect();
    let group = GroupState {
        route: id(1),
        opened_at: 1,
        flush_at: 2,
        members: members.clone(),
    };
    let name = "g|[Some(\"x\")]".to_string();
    let mut change = StateChange::empty(version, T0);
    change.groups.upsert.push(RowWrite {
        key: name.clone(),
        value: group,
        wake_at: Some(2),
    });
    committed(repo, cluster, change).await;
    let slice = slice_of(repo, cluster, keys_request(0, Vec::new())).await;
    assert_eq!(
        slice.groups[&name].value.members, members,
        "a group of two thousand members"
    );
}
