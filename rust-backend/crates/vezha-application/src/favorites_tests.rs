//! The process favourites port (VEZHA-35 PG1): the contract suite on the double, the "not wired" answers, the scripted failure
//! of the double, and (the part that matters) proof that the contract suite turns RED against an implementation that breaks a
//! line of it: wrong order, no uniqueness, a looser or a trimmed key, a name cut in bytes or at 63 / 65 characters, a missing
//! audit row, the wrong actor, a delete that says yes twice, no foreign key, no cascade, an address that is not kept.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use uuid::Uuid;

use crate::favorites::{
    AUDIT_NAME_CHARACTERS, CreateOutcome, FavoriteOwnership, NewProcessFavorite, ProcessFavorite,
    ProcessFavorites,
};
use crate::testing::{
    AuditEntry, Doubles, FavoritesFixture, InMemoryFavorites, ManualClock, block_on, join_all,
    port_contract_process_favorites,
};
use crate::{NotWired, Ports, RepoError};

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

fn double() -> InMemoryFavorites {
    InMemoryFavorites::new(Arc::new(ManualClock::at_unix(1_798_761_600)))
}

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let favorites = double();
    block_on(port_contract_process_favorites(&favorites, &favorites));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_process_favorites(
        ports.favorites.as_ref(),
        doubles.favorites.as_ref(),
    ));
}

#[test]
fn join_all_returns_every_output_in_the_order_given() {
    let out = block_on(join_all(vec![
        std::future::ready(1),
        std::future::ready(2),
        std::future::ready(3),
    ]));
    assert_eq!(out, vec![1, 2, 3]);
    // futures that finish in another order than they were given: the outputs keep the order given
    let queue = crate::testing::queue::Queue::<u8>::default();
    let out = block_on(join_all(vec![
        Box::pin(async { queue.pop().await.map(u32::from) })
            as std::pin::Pin<Box<dyn std::future::Future<Output = Option<u32>> + '_>>,
        Box::pin(async {
            queue.push(9);
            Some(2)
        }),
    ]));
    assert_eq!(out, vec![Some(9), Some(2)]);
    let none: Vec<u8> = block_on(join_all(Vec::<std::future::Ready<u8>>::new()));
    assert!(none.is_empty());
}

#[test]
fn every_unwired_favourites_call_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "process_favorites",
            operation,
        })
    };
    block_on(async {
        let id = Uuid::nil();
        assert_eq!(
            ports.favorites.cluster_owner(id).await,
            Err(nw("cluster_owner"))
        );
        assert_eq!(ports.favorites.list(id).await, Err(nw("list")));
        let new = NewProcessFavorite {
            id,
            user_id: id,
            cluster_id: id,
            cmdline_pattern: "p".into(),
            display_name: "n".into(),
        };
        assert_eq!(
            ports.favorites.create(new, Some("ip")).await,
            Err(nw("create"))
        );
        assert_eq!(ports.favorites.ownership(id).await, Err(nw("ownership")));
        assert_eq!(
            ports.favorites.delete(id, id, Some("ip")).await,
            Err(nw("delete"))
        );
    });
}

#[test]
fn a_scripted_failure_fails_every_call_and_changes_nothing() {
    let favorites = double();
    block_on(async {
        let owner = favorites.user().await;
        let cluster = favorites.cluster(owner).await;
        let new = NewProcessFavorite {
            id: favorites.id().await,
            user_id: owner,
            cluster_id: cluster,
            cmdline_pattern: "p".into(),
            display_name: "n".into(),
        };
        favorites.fail_with(Some(RepoError::Unavailable("down".into())));
        assert!(matches!(
            favorites.cluster_owner(cluster).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            favorites.list(cluster).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            favorites.create(new.clone(), Some("ip")).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            favorites.ownership(new.id).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            favorites.delete(new.id, owner, Some("ip")).await,
            Err(RepoError::Unavailable(_))
        ));
        assert_eq!(favorites.stored(), 0);
        favorites.fail_with(None);
        assert!(matches!(
            favorites.create(new, Some("ip")).await,
            Ok(CreateOutcome::Created(_))
        ));
        assert_eq!(favorites.stored(), 1);
    });
}

#[test]
fn the_error_texts_hold_what_they_were_given_and_nothing_else() {
    assert!(RepoError::is_timeout(&RepoError::Timeout));
    assert!(RepoError::is_timeout(&RepoError::LockNotAvailable));
    assert!(!RepoError::is_timeout(&RepoError::Retryable));
    assert!(RepoError::Unavailable("pool exhausted".into()).is_unavailable());
    assert!(!RepoError::ConnectionLost.is_unavailable());
    assert_eq!(
        RepoError::Conflict {
            constraint: Some("c".into())
        }
        .to_string(),
        "unique violation (constraint c)"
    );
    assert_eq!(
        RepoError::Reference { constraint: None }.to_string(),
        "foreign key violation (constraint unnamed)"
    );
    assert_eq!(
        RepoError::NotNull {
            column: Some("k".into())
        }
        .to_string(),
        "not-null violation (column k)"
    );
    assert_eq!(
        RepoError::Unavailable("held off".into()).to_string(),
        "database unavailable (held off)"
    );
}

// -- the contract turns red on a broken implementation ------------------------------------------------------------------------

/// What the broken implementation gets wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    /// The list is newest first.
    NewestFirst,
    /// A second create of the pair is stored again.
    NoUniqueness,
    /// The pattern is compared without regard to case.
    CaseInsensitiveKey,
    /// The pattern is trimmed before it is compared and stored.
    TrimmedKey,
    /// The pair is unique across the whole table, not per cluster.
    UniqueAcrossClusters,
    /// The audit name is cut at 63 characters.
    NameCutAt63,
    /// The audit name is cut at 65 characters.
    NameCutAt65,
    /// The audit name is cut in BYTES (64 bytes), splitting a character.
    NameCutInBytes,
    /// The create writes no audit row.
    NoCreateAudit,
    /// The delete's audit row names the maker of the favourite, not the deleting actor.
    DeleteAuditNamesTheMaker,
    /// The client address of the audit rows is dropped.
    NoClientAddress,
    /// A delete that finds nothing still says `true`.
    DeleteAlwaysTrue,
    /// A cluster or user that does not exist is accepted (no foreign key).
    NoForeignKey,
    /// Deleting a cluster leaves its favourites and the cluster itself.
    NoCascade,
    /// `ownership` answers a wrong cluster.
    OwnershipOfTheWrongCluster,
    /// A duplicate also writes an audit row.
    DuplicateWritesAudit,
    /// The fixture does not let time pass (rows made one after the other share `created_at`).
    NoSettle,
}

struct Flawed {
    inner: InMemoryFavorites,
    flaw: Flaw,
    /// the clusters the fixture made
    clusters: Mutex<Vec<Uuid>>,
    /// the full display names of what was created
    full_names: Mutex<HashMap<Uuid, String>>,
    /// audit rows the broken implementation writes on top of the double's
    extra_audit: Mutex<Vec<(Uuid, AuditEntry)>>,
}

impl Flawed {
    fn new(flaw: Flaw) -> Self {
        Flawed {
            inner: double(),
            flaw,
            clusters: Mutex::default(),
            full_names: Mutex::default(),
            extra_audit: Mutex::default(),
        }
    }

    fn is(&self, flaw: Flaw) -> bool {
        self.flaw == flaw
    }
}

#[async_trait]
impl ProcessFavorites for Flawed {
    async fn cluster_owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.inner.cluster_owner(cluster).await
    }

    async fn list(&self, cluster: Uuid) -> Result<Vec<ProcessFavorite>, RepoError> {
        let mut rows = self.inner.list(cluster).await?;
        if self.is(Flaw::NewestFirst) {
            rows.reverse();
        }
        Ok(rows)
    }

    async fn create(
        &self,
        mut new: NewProcessFavorite,
        ip: Option<&str>,
    ) -> Result<CreateOutcome, RepoError> {
        if self.is(Flaw::TrimmedKey) {
            new.cmdline_pattern = new.cmdline_pattern.trim().to_string();
        }
        if self.is(Flaw::CaseInsensitiveKey) {
            // looks the pair up case-insensitively through the list, then stores what was given
            let wanted = new.cmdline_pattern.to_lowercase();
            if self
                .inner
                .list(new.cluster_id)
                .await?
                .iter()
                .any(|f| f.cmdline_pattern.to_lowercase() == wanted)
            {
                return Ok(CreateOutcome::Duplicate);
            }
        }
        if self.is(Flaw::UniqueAcrossClusters) {
            // a pattern that exists in ANY cluster the double knows is refused: probe every cluster by trying its list
            let clusters = self.clusters.lock().unwrap().clone();
            for cluster in clusters {
                if self
                    .inner
                    .list(cluster)
                    .await?
                    .iter()
                    .any(|f| f.cmdline_pattern == new.cmdline_pattern)
                {
                    return Ok(CreateOutcome::Duplicate);
                }
            }
        }
        let outcome = self.inner.create(new.clone(), ip).await;
        match (&outcome, self.flaw) {
            (Ok(CreateOutcome::Duplicate), Flaw::NoUniqueness) => {
                // stores it again under its own id by making the pair unique through a different pattern
                let mut again = new;
                again.cmdline_pattern.push('\u{0}');
                self.inner.create(again, ip).await
            }
            (Ok(CreateOutcome::Duplicate), Flaw::DuplicateWritesAudit) => {
                self.extra_audit.lock().unwrap().push((
                    new.cluster_id,
                    AuditEntry {
                        actor_id: new.user_id,
                        action: crate::favorites::AUDIT_CREATE_PROCESS_FAVORITE.to_string(),
                        resource_type: crate::favorites::AUDIT_RESOURCE_PROCESS_FAVORITE
                            .to_string(),
                        resource_id: Some(new.id),
                        name: Some(
                            new.display_name
                                .chars()
                                .take(AUDIT_NAME_CHARACTERS)
                                .collect(),
                        ),
                        client_ip: ip.map(str::to_string),
                    },
                ));
                outcome
            }
            (Err(RepoError::Reference { .. }), Flaw::NoForeignKey) => Ok(CreateOutcome::Duplicate),
            (Ok(CreateOutcome::Created(row)), _) => {
                self.full_names
                    .lock()
                    .unwrap()
                    .insert(row.id, row.display_name.clone());
                outcome
            }
            _ => outcome,
        }
    }

    async fn ownership(&self, favorite: Uuid) -> Result<Option<FavoriteOwnership>, RepoError> {
        let found = self.inner.ownership(favorite).await?;
        if self.is(Flaw::OwnershipOfTheWrongCluster) {
            return Ok(found.map(|o| FavoriteOwnership {
                cluster_id: o.user_id,
                ..o
            }));
        }
        Ok(found)
    }

    async fn delete(
        &self,
        favorite: Uuid,
        actor: Uuid,
        ip: Option<&str>,
    ) -> Result<bool, RepoError> {
        let actor = if self.is(Flaw::DeleteAuditNamesTheMaker) {
            self.inner
                .ownership(favorite)
                .await?
                .map_or(actor, |o| o.user_id)
        } else {
            actor
        };
        let deleted = self.inner.delete(favorite, actor, ip).await?;
        Ok(deleted || self.is(Flaw::DeleteAlwaysTrue))
    }
}

#[async_trait]
impl FavoritesFixture for Flawed {
    async fn id(&self) -> Uuid {
        self.inner.id().await
    }

    async fn user(&self) -> Uuid {
        self.inner.user().await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        let cluster = self.inner.cluster(owner).await;
        self.clusters.lock().unwrap().push(cluster);
        cluster
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        if !self.is(Flaw::NoCascade) {
            self.inner.remove_cluster(cluster).await;
        }
    }

    async fn audit(&self, cluster: Uuid) -> Vec<AuditEntry> {
        let mut rows = self.inner.audit(cluster).await;
        rows.extend(
            self.extra_audit
                .lock()
                .unwrap()
                .iter()
                .filter(|(c, _)| *c == cluster)
                .map(|(_, e)| e.clone()),
        );
        if self.is(Flaw::NoCreateAudit) {
            rows.retain(|a| a.action != crate::favorites::AUDIT_CREATE_PROCESS_FAVORITE);
        }
        for row in &mut rows {
            let name = row.name.clone().unwrap_or_default();
            match self.flaw {
                Flaw::NameCutAt63 => {
                    row.name = Some(name.chars().take(AUDIT_NAME_CHARACTERS - 1).collect())
                }
                Flaw::NameCutAt65 => {
                    row.name = Some(self.inner_full_name(
                        row.resource_id,
                        &name,
                        AUDIT_NAME_CHARACTERS + 1,
                    ))
                }
                Flaw::NameCutInBytes => {
                    let mut cut = 64.min(name.len());
                    while !name.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    row.name = Some(name[..cut].to_string());
                }
                Flaw::NoClientAddress => row.client_ip = None,
                _ => {}
            }
        }
        rows
    }

    async fn settle(&self) {
        if !self.is(Flaw::NoSettle) {
            self.inner.settle().await;
        }
    }
}

impl Flawed {
    /// The first `characters` characters of the full display name of the favourite (kept when it was created).
    fn inner_full_name(&self, favorite: Option<Uuid>, bounded: &str, characters: usize) -> String {
        favorite
            .and_then(|id| self.full_names.lock().unwrap().get(&id).cloned())
            .unwrap_or_else(|| bounded.to_string())
            .chars()
            .take(characters)
            .collect()
    }
}

fn red(flaw: Flaw) -> String {
    let flawed = Flawed::new(flaw);
    panic_text(|| block_on(port_contract_process_favorites(&flawed, &flawed)))
        .unwrap_or_else(|| panic!("the contract suite must turn red on {flaw:?}"))
}

#[test]
fn the_contract_is_red_on_a_list_that_is_newest_first() {
    assert!(red(Flaw::NewestFirst).contains("oldest first"));
}

#[test]
fn the_contract_is_red_on_a_pair_that_is_not_unique() {
    assert!(red(Flaw::NoUniqueness).contains("duplicate"));
}

#[test]
fn the_contract_is_red_on_a_key_that_ignores_case() {
    assert!(red(Flaw::CaseInsensitiveKey).contains("byte for byte"));
}

#[test]
fn the_contract_is_red_on_a_key_that_is_trimmed() {
    let text = red(Flaw::TrimmedKey);
    assert!(
        text.contains("byte for byte") || text.contains("stored as given"),
        "{text}"
    );
}

#[test]
fn the_contract_is_red_on_uniqueness_across_clusters() {
    assert!(red(Flaw::UniqueAcrossClusters).contains("refused as a duplicate"));
}

#[test]
fn the_contract_is_red_on_an_audit_name_cut_at_63_65_or_in_bytes() {
    for flaw in [Flaw::NameCutAt63, Flaw::NameCutAt65, Flaw::NameCutInBytes] {
        let text = red(flaw);
        assert!(text.contains("audit row"), "{flaw:?}: {text}");
    }
}

#[test]
fn the_contract_is_red_on_missing_audit_rows_and_a_dropped_address() {
    assert!(red(Flaw::NoCreateAudit).contains("audit"));
    assert!(red(Flaw::NoClientAddress).contains("audit row"));
}

#[test]
fn the_contract_is_red_on_the_wrong_actor_of_the_delete_row() {
    assert!(red(Flaw::DeleteAuditNamesTheMaker).contains("deleting actor"));
}

#[test]
fn the_contract_is_red_on_a_delete_that_says_yes_twice() {
    assert!(red(Flaw::DeleteAlwaysTrue).contains("deleting"));
}

#[test]
fn the_contract_is_red_without_foreign_keys_and_without_the_cascade() {
    assert!(red(Flaw::NoForeignKey).contains("Reference"));
    assert!(red(Flaw::NoCascade).contains("deleted cluster"));
}

#[test]
fn the_contract_is_red_on_a_wrong_ownership_and_a_duplicate_that_writes_audit() {
    assert!(red(Flaw::OwnershipOfTheWrongCluster).contains("maker"));
    assert!(red(Flaw::DuplicateWritesAudit).contains("duplicate"));
}

#[test]
fn the_contract_is_red_when_the_fixture_lets_no_time_pass() {
    assert!(red(Flaw::NoSettle).contains("created_at grows"));
}

#[test]
fn the_audit_name_helper_cuts_in_characters_not_bytes() {
    let name: String = "\u{1F600}".repeat(70);
    let cut: String = name.chars().take(AUDIT_NAME_CHARACTERS).collect();
    assert_eq!(cut.chars().count(), 64);
    assert_eq!(cut.len(), 64 * 4);
}
