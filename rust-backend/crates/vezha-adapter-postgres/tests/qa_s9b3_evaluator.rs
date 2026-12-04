//! VEZHA-208 S9b-3 QA, plain tier (no database): attacks on the pieces of the evaluator S9b-3 added, over the in-memory
//! store with scripted prune answers and a manual clock (no sleep): the text of a reported failure (F-16), the streak
//! against a hostile sequence of passes (F-17), and an independent walk over EVERY text of a stored policy for a NUL
//! (F-13). The file lives in this crate because it is the one that turns the `test-support` doubles on.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::Value;
use uuid::Uuid;
use vezha_application::policy_repo::retention_retry_secs;
use vezha_application::testing::{
    InMemoryPolicyStore, ManualClock, POLICY_T0, PolicyFixture, RecordingPause, ScriptedJitter,
};
use vezha_application::{
    Backoff, CommitOutcome, LoggedDecision, NotificationPolicyRepo, OutboxEntry, PolicyEvaluator,
    PruneBatch, Pruned, RepoError, SaveOutcome, SliceRequest, StateChange, StateSlice,
    StoredPolicy,
};
use vezha_domain::notification_policy::{
    EscalationStep, Grouping, LabelMatcher, LabelOp, PolicyIssue, PolicySet, Repeat, Route, Scope,
    Secs, Silence, Target, validate_policy,
};

const MAX_ERROR_TEXT_CHARS: usize = 200;
const PRUNE_MAX_ROUNDS: usize = 10;

/// The in-memory store whose prune answers what the test scripted (the empty batch, which ends a pass, if nothing).
struct Scripted {
    inner: Arc<InMemoryPolicyStore>,
    script: Mutex<VecDeque<Result<PruneBatch, RepoError>>>,
}

impl Scripted {
    fn say(&self, answers: impl IntoIterator<Item = Result<PruneBatch, RepoError>>) {
        self.script.lock().unwrap().extend(answers);
    }
}

#[async_trait]
impl NotificationPolicyRepo for Scripted {
    async fn load_policy(&self, cluster: Uuid) -> Result<StoredPolicy, RepoError> {
        self.inner.load_policy(cluster).await
    }

    async fn save_policy(
        &self,
        cluster: Uuid,
        policy: &PolicySet,
        expected_version: i64,
        now: Secs,
    ) -> Result<SaveOutcome, RepoError> {
        self.inner
            .save_policy(cluster, policy, expected_version, now)
            .await
    }

    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, RepoError> {
        self.inner.load_slice(cluster, request).await
    }

    async fn commit(&self, cluster: Uuid, change: StateChange) -> Result<CommitOutcome, RepoError> {
        self.inner.commit(cluster, change).await
    }

    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError> {
        self.inner.due_clusters(now, limit).await
    }

    async fn pending_outbox(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, RepoError> {
        self.inner.pending_outbox(cluster, limit).await
    }

    async fn mark_outbox_sent(
        &self,
        cluster: Uuid,
        ids: &[i64],
        now: Secs,
    ) -> Result<u64, RepoError> {
        self.inner.mark_outbox_sent(cluster, ids, now).await
    }

    async fn decision_log(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<LoggedDecision>, RepoError> {
        self.inner.decision_log(cluster, limit).await
    }

    async fn prune(
        &self,
        _cluster: Uuid,
        _decisions_before: Secs,
        _sent_before: Secs,
        _limit: usize,
    ) -> Result<PruneBatch, RepoError> {
        let next = self.script.lock().unwrap().pop_front();
        next.unwrap_or_else(|| Ok(PruneBatch::default()))
    }
}

struct World {
    store: Arc<Scripted>,
    clock: Arc<ManualClock>,
    eval: PolicyEvaluator,
}

/// A cluster with a policy saved (so its full tick is due at once) over a store that prunes as scripted.
async fn world() -> World {
    let inner = Arc::new(InMemoryPolicyStore::new());
    let cluster = inner.cluster().await;
    let store = Arc::new(Scripted {
        inner,
        script: Mutex::new(VecDeque::new()),
    });
    let clock = Arc::new(ManualClock::at_unix(POLICY_T0));
    let backoff = Backoff::new(
        Arc::new(RecordingPause::default()),
        Arc::new(ScriptedJitter::always(0)),
    );
    let eval = PolicyEvaluator::new(store.clone(), clock.clone(), backoff);
    let route = Route::new(
        Uuid::from_u128(1),
        vec![Target::Channel(Uuid::from_u128(11))],
    );
    let saved = eval
        .save_policy(cluster, &PolicySet::routed(vec![route]), 0)
        .await;
    assert!(matches!(saved, Ok(SaveOutcome::Saved { .. })), "{saved:?}");
    World { store, clock, eval }
}

async fn failing_with(text: &str) -> String {
    let w = world().await;
    w.store.say([Err(RepoError::Internal(text.to_string()))]);
    let summary = w.eval.tick_due(10).await.unwrap();
    summary.retention_errors[0].error.clone()
}

/// CHARACTERISATION, not a requirement: the text is cleaned with `char::is_control`, the category `Cc` only. A line
/// separator (U+2028), a paragraph separator (U+2029), a bidirectional override (U+202E), a zero-width space (U+200B)
/// and a byte order mark (U+FEFF) pass through unchanged. The adapter's own text cannot hold one today (the server
/// message of a few SQLSTATE classes, an object name), so this is a note and not a defect; a caller that writes the
/// text to a plain-text log where U+2028 breaks a line should clean it itself.
#[tokio::test]
async fn the_failure_text_keeps_the_separators_and_format_characters_that_are_not_cc() {
    let text = failing_with("a\u{2028}b\u{2029}c\u{202E}d\u{200B}e\u{FEFF}f").await;
    for c in ['\u{2028}', '\u{2029}', '\u{202E}', '\u{200B}', '\u{FEFF}'] {
        assert!(text.contains(c), "{c:?} is cleaned now: {text:?}");
    }
    assert!(!text.chars().any(char::is_control));
}

#[tokio::test]
async fn the_failure_text_cut_never_splits_a_character_and_the_bound_is_in_characters() {
    for unit in ["\u{1F4A5}", "\u{e9}", "a", "\u{4e2d}\u{301}"] {
        let text = failing_with(&unit.repeat(500)).await;
        assert_eq!(text.chars().count(), MAX_ERROR_TEXT_CHARS, "{unit:?}");
        assert!(text.len() <= MAX_ERROR_TEXT_CHARS * 4, "{unit:?}");
    }
}

/// What one pass does (the scripted prune answers), the streak it reports and the delay to the next full tick.
type Pass = (Vec<Result<PruneBatch, RepoError>>, u32, i64);

fn budget() -> Vec<Result<PruneBatch, RepoError>> {
    let more = PruneBatch {
        removed: Pruned {
            decisions: 1,
            outbox: 0,
        },
        more: true,
    };
    (0..PRUNE_MAX_ROUNDS).map(|_| Ok(more)).collect()
}

/// failure, failure, budget, failure x3, clean, failure, budget: after each pass the cluster waits the delay of the
/// streak that pass ended (a budget pass or a clean pass ends it), never an older one.
#[tokio::test]
async fn a_hostile_sequence_of_passes_always_waits_the_delay_of_the_streak_that_just_ended() {
    let w = world().await;
    let fail = || vec![Err(RepoError::Timeout)];
    let clean = || vec![Ok(PruneBatch::default())];
    let plan: [Pass; 9] = [
        (fail(), 1, 300),
        (fail(), 2, 600),
        (budget(), 0, 300),
        (fail(), 1, 300),
        (fail(), 2, 600),
        (fail(), 3, 1_200),
        (clean(), 0, 86_400),
        (fail(), 1, 300),
        (budget(), 0, 300),
    ];
    for (step, (answers, streak, delay)) in plan.into_iter().enumerate() {
        w.store.say(answers);
        let summary = w.eval.tick_due(10).await.unwrap();
        let listed: Vec<u32> = summary.retention_errors.iter().map(|f| f.streak).collect();
        let want: Vec<u32> = if streak > 0 { vec![streak] } else { vec![] };
        assert_eq!(listed, want, "step {step}");
        if streak > 0 {
            assert_eq!(retention_retry_secs(streak), delay, "step {step}");
        }
        w.clock.advance_seconds(delay - 1);
        let early = w.eval.tick_due(10).await.unwrap();
        assert_eq!(early.ticked, 0, "step {step}: due a second early");
        w.clock.advance_seconds(1);
    }
}

fn matcher(name: &str, op: LabelOp) -> LabelMatcher {
    LabelMatcher {
        name: name.to_string(),
        op,
    }
}

fn a_scope_with_every_label_operator() -> Scope {
    let labels = vec![
        matcher("n1", LabelOp::Eq("v1".to_string())),
        matcher("n2", LabelOp::Ne("v2".to_string())),
        matcher("n3", LabelOp::OneOf(vec!["a".to_string(), "b".to_string()])),
        matcher("n4", LabelOp::Present),
        matcher("n5", LabelOp::Absent),
    ];
    Scope {
        labels,
        ..Scope::default()
    }
}

fn a_route_with_every_text() -> Route {
    let id = Uuid::from_u128;
    let mut route = Route::new(id(1), vec![Target::Channel(id(11))]);
    route.name = "name".to_string();
    route.scope = a_scope_with_every_label_operator();
    route.grouping = Some(Grouping {
        group_by: vec!["g1".to_string(), "g2".to_string()],
        wait_secs: 10,
    });
    route.steps = vec![EscalationStep {
        delay_secs: 5,
        targets: vec![Target::Channel(id(12))],
    }];
    route.repeat = Some(Repeat {
        every_secs: 600,
        max_repeats: 2,
    });
    route
}

fn every_text_set() -> PolicySet {
    let id = Uuid::from_u128;
    let silence = Silence {
        id: id(7),
        creator: id(8),
        created_at: 1,
        comment: "comment".to_string(),
        scope: a_scope_with_every_label_operator(),
        start: 10,
        end: 20,
        recurrence: None,
    };
    let mut policy = PolicySet::routed(vec![a_route_with_every_text()]);
    policy.silences.push(silence);
    policy
}

/// Every path to a string of `value` (an index or a key at each step).
fn string_paths(value: &Value, here: &mut Vec<String>, found: &mut Vec<Vec<String>>) {
    match value {
        Value::String(_) => found.push(here.clone()),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                here.push(i.to_string());
                string_paths(item, here, found);
                here.pop();
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                here.push(key.clone());
                string_paths(item, here, found);
                here.pop();
            }
        }
        _ => {}
    }
}

fn replace_at(value: &mut Value, path: &[String], text: &str) {
    let Some((first, rest)) = path.split_first() else {
        *value = Value::String(text.to_string());
        return;
    };
    let next = match value {
        Value::Array(items) => items.get_mut(first.parse::<usize>().unwrap()).unwrap(),
        Value::Object(map) => map.get_mut(first).unwrap(),
        _ => unreachable!(),
    };
    replace_at(next, rest, text);
}

/// The policy is serialised to the JSON the store keeps, each string of it is replaced in turn by a text with a NUL,
/// and the result is read back as a policy: whenever it still is one, the validation must refuse it. A text field the
/// list of places forgot (a field added later included) fails here without anybody naming it.
#[test]
fn every_string_of_the_stored_policy_that_can_hold_a_nul_is_refused_when_it_does() {
    let policy = every_text_set();
    assert_eq!(validate_policy(&policy), Vec::<PolicyIssue>::new());
    let json = serde_json::to_value(&policy).unwrap();
    let mut paths = Vec::new();
    string_paths(&json, &mut Vec::new(), &mut paths);
    let (free_text, missed) = the_texts_with_a_nul_that_are_not_refused(&json, &paths);
    eprintln!("STRINGS {}: free text {free_text}", paths.len());
    assert!(
        free_text >= 14,
        "the walk found only {free_text} free texts"
    );
    assert!(missed.is_empty(), "a NUL here is not refused: {missed:?}");
}

/// (how many strings are free text, the paths of the free texts whose NUL the validation does not refuse).
fn the_texts_with_a_nul_that_are_not_refused(
    json: &Value,
    paths: &[Vec<String>],
) -> (usize, Vec<String>) {
    let (mut free_text, mut missed) = (0, Vec::new());
    for path in paths {
        let mut changed = json.clone();
        replace_at(&mut changed, path, "x\u{0}y");
        let Ok(read) = serde_json::from_value::<PolicySet>(changed) else {
            continue;
        };
        free_text += 1;
        let refused = validate_policy(&read)
            .iter()
            .any(|issue| matches!(issue, PolicyIssue::NulInText(_)));
        if !refused {
            missed.push(path.join("/"));
        }
    }
    (free_text, missed)
}
