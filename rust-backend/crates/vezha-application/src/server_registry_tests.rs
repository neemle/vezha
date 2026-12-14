//! The server registry port (VEZHA-29 S-RAW-7): the contract suite on the double, the "not wired" answers, the scripted failure of the
//! double, and proof that the contract turns RED against an implementation that breaks one line of it (eight wrappers over the double,
//! each with ONE flaw): a list newest first, a list that drops a server, an update that ignores the alias, a clear that keeps the alias,
//! an update that answers the row from before, a pause that is not stored, a delete of what is not there that is an error, and a delete
//! that swallows its failure.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::entities::Server;

use crate::server_registry::{AliasChange, ServerRegistry, ServerUpdate};
use crate::testing::{
    Doubles, InMemoryServerRegistry, ManualClock, RegistryFixture, block_on,
    port_contract_server_registry,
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

fn double() -> Arc<InMemoryServerRegistry> {
    Arc::new(InMemoryServerRegistry::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))))
}

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let registry = double();
    block_on(port_contract_server_registry(
        registry.as_ref(),
        registry.as_ref(),
    ));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_server_registry(
        ports.server_registry.as_ref(),
        doubles.server_registry.as_ref(),
    ));
}

#[test]
fn an_unwired_port_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let registry = ports.server_registry.as_ref();
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "server_registry",
            operation,
        })
    };
    block_on(async {
        assert_eq!(
            registry
                .list_by_cluster(Uuid::nil())
                .await
                .err()
                .expect("an error"),
            nw("list_by_cluster")
        );
        assert_eq!(
            registry.get(Uuid::nil()).await.err().expect("an error"),
            nw("get")
        );
        assert_eq!(
            registry
                .update(
                    Uuid::nil(),
                    ServerUpdate {
                        name: None,
                        ingest_mode: None,
                        alias: AliasChange::Keep
                    }
                )
                .await
                .err()
                .expect("an error"),
            nw("update")
        );
        assert_eq!(
            registry
                .set_platform_paused(Uuid::nil(), true)
                .await
                .err()
                .expect("an error"),
            nw("set_platform_paused")
        );
        assert_eq!(
            registry.delete(Uuid::nil()).await.err().expect("an error"),
            nw("delete")
        );
    });
}

#[test]
fn a_scripted_failure_fails_every_method_and_changes_nothing() {
    let registry = double();
    block_on(async {
        let cluster = registry.cluster().await;
        let server = registry.server(cluster, "scripted").await;
        registry.fail_with(Some(RepoError::ConnectionLost));
        assert_eq!(
            registry
                .list_by_cluster(cluster)
                .await
                .err()
                .expect("an error"),
            RepoError::ConnectionLost
        );
        assert_eq!(
            registry.get(server).await.err().expect("an error"),
            RepoError::ConnectionLost
        );
        assert_eq!(
            registry.delete(server).await.err().expect("an error"),
            RepoError::ConnectionLost
        );
        assert_eq!(
            registry
                .set_platform_paused(server, true)
                .await
                .err()
                .expect("an error"),
            RepoError::ConnectionLost
        );
        registry.fail_with(None);
        let row = registry.get(server).await.unwrap().expect("still there");
        assert!(!row.platform_paused, "a failing call changed nothing");
    });
}

#[derive(Clone, Copy, Debug)]
enum Flaw {
    NewestFirst,
    ListDropsTheLast,
    UpdateIgnoresTheAlias,
    ClearKeepsTheAlias,
    UpdateAnswersTheRowFromBefore,
    PauseIsNotStored,
    DeleteOfAnUnknownServerIsAnError,
    DeleteSwallowsItsFailure,
}

struct Flawed {
    inner: Arc<InMemoryServerRegistry>,
    flaw: Option<Flaw>,
}

#[async_trait]
impl ServerRegistry for Flawed {
    async fn list_by_cluster(&self, cluster: Uuid) -> Result<Vec<Server>, RepoError> {
        let mut rows = self.inner.list_by_cluster(cluster).await?;
        match self.flaw {
            Some(Flaw::NewestFirst) => rows.reverse(),
            Some(Flaw::ListDropsTheLast) => {
                rows.pop();
            }
            _ => {}
        }
        Ok(rows)
    }

    async fn get(&self, server: Uuid) -> Result<Option<Server>, RepoError> {
        self.inner.get(server).await
    }

    async fn update(
        &self,
        server: Uuid,
        mut update: ServerUpdate,
    ) -> Result<Option<Server>, RepoError> {
        match self.flaw {
            Some(Flaw::UpdateIgnoresTheAlias) => update.alias = AliasChange::Keep,
            Some(Flaw::ClearKeepsTheAlias) if update.alias == AliasChange::Clear => {
                update.alias = AliasChange::Keep;
            }
            Some(Flaw::UpdateAnswersTheRowFromBefore) => {
                let before = self.inner.get(server).await?;
                self.inner.update(server, update).await?;
                return Ok(before);
            }
            _ => {}
        }
        self.inner.update(server, update).await
    }

    async fn set_platform_paused(
        &self,
        server: Uuid,
        paused: bool,
    ) -> Result<Option<Server>, RepoError> {
        if matches!(self.flaw, Some(Flaw::PauseIsNotStored)) && paused {
            return self.inner.set_platform_paused(server, false).await;
        }
        self.inner.set_platform_paused(server, paused).await
    }

    async fn delete(&self, server: Uuid) -> Result<(), RepoError> {
        match self.flaw {
            Some(Flaw::DeleteOfAnUnknownServerIsAnError) => {
                if self.inner.get(server).await?.is_none() {
                    return Err(RepoError::Internal("no such server".into()));
                }
                self.inner.delete(server).await
            }
            Some(Flaw::DeleteSwallowsItsFailure) => {
                let _ = self.inner.delete(server).await;
                Ok(())
            }
            _ => self.inner.delete(server).await,
        }
    }
}

fn red(flaw: Option<Flaw>) -> Option<String> {
    let inner = double();
    let flawed = Flawed {
        inner: inner.clone(),
        flaw,
    };
    panic_text(|| block_on(port_contract_server_registry(&flawed, inner.as_ref())))
}

#[test]
fn the_wrapper_without_a_flaw_passes_the_contract() {
    assert_eq!(red(None), None);
}

macro_rules! plant {
    ($name:ident, $flaw:expr) => {
        #[test]
        fn $name() {
            let text = red(Some($flaw))
                .expect(concat!("the contract must be red for ", stringify!($flaw)));
            assert!(!text.is_empty(), "a red contract says why");
        }
    };
}

plant!(
    the_contract_is_red_on_a_list_newest_first,
    Flaw::NewestFirst
);
plant!(
    the_contract_is_red_on_a_list_that_drops_a_server,
    Flaw::ListDropsTheLast
);
plant!(
    the_contract_is_red_on_an_update_that_ignores_the_alias,
    Flaw::UpdateIgnoresTheAlias
);
plant!(
    the_contract_is_red_on_a_clear_that_keeps_the_alias,
    Flaw::ClearKeepsTheAlias
);
plant!(
    the_contract_is_red_on_an_update_that_answers_the_row_from_before,
    Flaw::UpdateAnswersTheRowFromBefore
);
plant!(
    the_contract_is_red_on_a_pause_that_is_not_stored,
    Flaw::PauseIsNotStored
);
plant!(
    the_contract_is_red_on_a_delete_of_an_unknown_server_that_is_an_error,
    Flaw::DeleteOfAnUnknownServerIsAnError
);
plant!(
    the_contract_is_red_on_a_delete_that_swallows_its_failure,
    Flaw::DeleteSwallowsItsFailure
);
