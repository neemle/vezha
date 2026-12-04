//! The notification policy store port, its double and its contract suite (VEZHA-208 S9b), and the proof that the
//! suite goes RED on deliberately flawed stores: a store that ignores the version, one that writes the outbox of a
//! refused commit, one that lets a slice read other clusters' rows, one that marks other clusters' notices, one that
//! forgets a limit, and so on. Each flaw is the double with ONE thing wrong; a flaw the suite lets through is a hole in
//! the suite.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::notification_policy::Secs;

use crate::policy_repo::{
    CommitOutcome, LoggedDecision, NotificationPolicyRepo, OutboxEntry, PruneBatch, SaveOutcome,
    SliceRequest, StateChange, StateSlice, StoredPolicy,
};
use crate::repo::RepoError;
use crate::testing::{InMemoryPolicyStore, block_on, port_contract_notification_policy_repo};
use vezha_domain::notification_policy::PolicySet;

/// The panic text of a suite run that went red (empty when it did not).
fn red_text<F: std::future::Future<Output = ()>>(run: F) -> String {
    match catch_unwind(AssertUnwindSafe(|| block_on(run))) {
        Ok(()) => String::new(),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "a panic with no text".to_string()),
    }
}

#[test]
fn the_double_passes_the_policy_repo_contract() {
    let store = InMemoryPolicyStore::new();
    block_on(port_contract_notification_policy_repo(&store, &store));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    Sound,
    CommitIgnoresTheVersion,
    RefusedCommitStillWritesItsNotices,
    SaveIgnoresTheVersion,
    SliceLoadsEverythingThatIsDue,
    SliceIgnoresTheDueLimit,
    SliceLeaksOtherClusters,
    NoClusterWakeup,
    MarkSentIgnoresTheCluster,
    MarkSentCountsWhatWasAlreadySent,
    PruneIgnoresTheLimit,
    DecisionLogOldestFirst,
    DecisionLogIgnoresTheLimit,
    PendingOutboxIgnoresTheLimit,
    CommitDropsTheOutbox,
    CommitDropsTheHeldClears,
    CommitDropsTheLog,
    FullTickNeverMoves,
    DueClustersIgnoresTheLimit,
    SliceNeverCarriesThePolicy,
    SliceCarriesTheFirstPolicyForEver,
    SliceCarriesThePolicyUnasked,
    RetentionHintIgnored,
    PruneNeverSaysMore,
    PruneAlwaysSaysMore,
    PruneSaysMoreOfTheLogOnly,
    RetentionStreakNotStored,
    RetentionStreakNeverRead,
}

const FLAWS: [Flaw; 27] = [
    Flaw::CommitIgnoresTheVersion,
    Flaw::RefusedCommitStillWritesItsNotices,
    Flaw::SaveIgnoresTheVersion,
    Flaw::SliceLoadsEverythingThatIsDue,
    Flaw::SliceIgnoresTheDueLimit,
    Flaw::SliceLeaksOtherClusters,
    Flaw::NoClusterWakeup,
    Flaw::MarkSentIgnoresTheCluster,
    Flaw::MarkSentCountsWhatWasAlreadySent,
    Flaw::PruneIgnoresTheLimit,
    Flaw::DecisionLogOldestFirst,
    Flaw::DecisionLogIgnoresTheLimit,
    Flaw::PendingOutboxIgnoresTheLimit,
    Flaw::CommitDropsTheOutbox,
    Flaw::CommitDropsTheHeldClears,
    Flaw::CommitDropsTheLog,
    Flaw::FullTickNeverMoves,
    Flaw::DueClustersIgnoresTheLimit,
    Flaw::SliceNeverCarriesThePolicy,
    Flaw::SliceCarriesTheFirstPolicyForEver,
    Flaw::SliceCarriesThePolicyUnasked,
    Flaw::RetentionHintIgnored,
    Flaw::PruneNeverSaysMore,
    Flaw::PruneAlwaysSaysMore,
    Flaw::PruneSaysMoreOfTheLogOnly,
    Flaw::RetentionStreakNotStored,
    Flaw::RetentionStreakNeverRead,
];

/// The double with one thing wrong.
struct Flawed {
    inner: Arc<InMemoryPolicyStore>,
    flaw: Flaw,
    seen: Mutex<Vec<Uuid>>,
    first_policy: Mutex<BTreeMap<Uuid, StoredPolicy>>,
}

impl Flawed {
    fn new(flaw: Flaw) -> Self {
        Flawed {
            inner: Arc::new(InMemoryPolicyStore::new()),
            flaw,
            seen: Mutex::new(Vec::new()),
            first_policy: Mutex::new(BTreeMap::new()),
        }
    }

    /// The flaws of what the cluster's own row says: its earliest wake-up and its retention failure streak.
    fn spoil_the_head(&self, slice: &mut StateSlice) {
        match self.flaw {
            Flaw::NoClusterWakeup => slice.wakeup = None,
            Flaw::RetentionStreakNeverRead => slice.retention_failures = 0,
            _ => {}
        }
    }

    /// The flaws of what a commit says about the retention of its full tick.
    fn spoil_the_retention(&self, change: &mut StateChange) {
        match self.flaw {
            Flaw::RetentionHintIgnored => change.retention_unfinished = false,
            Flaw::RetentionStreakNotStored => change.retention_failures = 0,
            _ => {}
        }
    }

    /// The flaws of the policy a slice carries.
    fn spoil_the_policy(&self, cluster: Uuid, slice: &mut StateSlice) {
        match self.flaw {
            Flaw::SliceNeverCarriesThePolicy => slice.policy = StoredPolicy::default(),
            Flaw::SliceCarriesTheFirstPolicyForEver if slice.policy.version > 0 => {
                let mut first = self.first_policy.lock().unwrap();
                slice.policy = first
                    .entry(cluster)
                    .or_insert_with(|| slice.policy.clone())
                    .clone();
            }
            _ => {}
        }
    }

    fn remember(&self, cluster: Uuid) {
        let mut seen = self.seen.lock().unwrap();
        if !seen.contains(&cluster) {
            seen.push(cluster);
        }
    }

    fn others(&self, cluster: Uuid) -> Vec<Uuid> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .copied()
            .filter(|c| *c != cluster)
            .collect()
    }

    /// The flaw of `SliceLeaksOtherClusters`: the alerts of every other cluster seen so far join the slice.
    async fn leak_other_clusters(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
        slice: &mut StateSlice,
    ) -> Result<(), RepoError> {
        for other in self.others(cluster) {
            let everything = SliceRequest {
                due: true,
                now: i64::MAX,
                ..request.clone()
            };
            let theirs = self.inner.load_slice(other, &everything).await?;
            slice.alerts.extend(theirs.alerts);
        }
        Ok(())
    }

    async fn version_of(&self, cluster: Uuid) -> i64 {
        let request = SliceRequest {
            now: 0,
            keys: Vec::new(),
            due: false,
            due_limit: 1,
            allow_full: false,
            policy: false,
        };
        self.inner
            .load_slice(cluster, &request)
            .await
            .map_or(0, |s| s.version)
    }
}

#[async_trait]
impl NotificationPolicyRepo for Flawed {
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
        self.remember(cluster);
        let expected = if self.flaw == Flaw::SaveIgnoresTheVersion {
            self.inner.load_policy(cluster).await?.version
        } else {
            expected_version
        };
        self.inner.save_policy(cluster, policy, expected, now).await
    }

    async fn load_slice(
        &self,
        cluster: Uuid,
        request: &SliceRequest,
    ) -> Result<StateSlice, RepoError> {
        let mut asked = request.clone();
        match self.flaw {
            Flaw::SliceLoadsEverythingThatIsDue => {
                asked.due = true;
                asked.now = i64::MAX;
            }
            Flaw::SliceIgnoresTheDueLimit => asked.due_limit = usize::MAX,
            Flaw::SliceCarriesThePolicyUnasked => asked.policy = true,
            _ => {}
        }
        let mut slice = self.inner.load_slice(cluster, &asked).await?;
        if request.policy {
            self.spoil_the_policy(cluster, &mut slice);
        }
        self.spoil_the_head(&mut slice);
        if self.flaw == Flaw::SliceLeaksOtherClusters {
            self.leak_other_clusters(cluster, request, &mut slice)
                .await?;
        }
        Ok(slice)
    }

    async fn commit(
        &self,
        cluster: Uuid,
        mut change: StateChange,
    ) -> Result<CommitOutcome, RepoError> {
        self.remember(cluster);
        self.spoil_the_retention(&mut change);
        match self.flaw {
            Flaw::CommitIgnoresTheVersion => {
                change.expected_version = self.version_of(cluster).await
            }
            Flaw::CommitDropsTheOutbox => change.outbox.clear(),
            Flaw::CommitDropsTheHeldClears => change.held_clears = Default::default(),
            Flaw::CommitDropsTheLog => change.log.clear(),
            Flaw::FullTickNeverMoves => change.full_tick_done = false,
            Flaw::RefusedCommitStillWritesItsNotices => {
                let current = self.version_of(cluster).await;
                if current != change.expected_version {
                    let mut leak = StateChange::empty(current, change.now);
                    leak.outbox = change.outbox.clone();
                    self.inner.commit(cluster, leak).await?;
                }
            }
            _ => {}
        }
        self.inner.commit(cluster, change).await
    }

    async fn due_clusters(&self, now: Secs, limit: usize) -> Result<Vec<Uuid>, RepoError> {
        let limit = if self.flaw == Flaw::DueClustersIgnoresTheLimit {
            usize::MAX
        } else {
            limit
        };
        self.inner.due_clusters(now, limit).await
    }

    async fn pending_outbox(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, RepoError> {
        let limit = if self.flaw == Flaw::PendingOutboxIgnoresTheLimit {
            usize::MAX
        } else {
            limit
        };
        self.inner.pending_outbox(cluster, limit).await
    }

    async fn mark_outbox_sent(
        &self,
        cluster: Uuid,
        ids: &[i64],
        now: Secs,
    ) -> Result<u64, RepoError> {
        match self.flaw {
            Flaw::MarkSentIgnoresTheCluster => {
                let mut marked = self.inner.mark_outbox_sent(cluster, ids, now).await?;
                for other in self.others(cluster) {
                    marked += self.inner.mark_outbox_sent(other, ids, now).await?;
                }
                Ok(marked)
            }
            Flaw::MarkSentCountsWhatWasAlreadySent => {
                self.inner.mark_outbox_sent(cluster, ids, now).await?;
                Ok(ids.len() as u64)
            }
            _ => self.inner.mark_outbox_sent(cluster, ids, now).await,
        }
    }

    async fn decision_log(
        &self,
        cluster: Uuid,
        limit: usize,
    ) -> Result<Vec<LoggedDecision>, RepoError> {
        let limit = if self.flaw == Flaw::DecisionLogIgnoresTheLimit {
            usize::MAX
        } else {
            limit
        };
        let mut log = self.inner.decision_log(cluster, limit).await?;
        if self.flaw == Flaw::DecisionLogOldestFirst {
            log.reverse();
        }
        Ok(log)
    }

    async fn prune(
        &self,
        cluster: Uuid,
        decisions_before: Secs,
        sent_before: Secs,
        limit: usize,
    ) -> Result<PruneBatch, RepoError> {
        let limit = if self.flaw == Flaw::PruneIgnoresTheLimit {
            usize::MAX
        } else {
            limit
        };
        let mut batch = self
            .inner
            .prune(cluster, decisions_before, sent_before, limit)
            .await?;
        match self.flaw {
            Flaw::PruneNeverSaysMore => batch.more = false,
            Flaw::PruneAlwaysSaysMore => batch.more = true,
            Flaw::PruneSaysMoreOfTheLogOnly => {
                batch.more = limit > 0 && batch.removed.decisions >= limit as u64;
            }
            _ => {}
        }
        Ok(batch)
    }
}

#[test]
fn the_contract_goes_red_on_each_of_the_flawed_stores() {
    for flaw in FLAWS {
        let store = Flawed::new(flaw);
        let text = red_text(port_contract_notification_policy_repo(
            &store,
            store.inner.as_ref(),
        ));
        assert!(
            !text.is_empty(),
            "the contract let the flaw {flaw:?} through"
        );
    }
}

#[test]
fn the_wrapper_with_no_flaw_passes_so_it_adds_no_failure_of_its_own() {
    let store = Flawed::new(Flaw::Sound);
    let text = red_text(port_contract_notification_policy_repo(
        &store,
        store.inner.as_ref(),
    ));
    assert_eq!(text, "");
}
