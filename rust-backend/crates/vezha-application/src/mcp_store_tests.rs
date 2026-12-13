//! The MCP store port (VEZHA-29 S-RAW-3): the contract suite on the double, the "not wired" answers, the scripted failure of the double,
//! and proof that the contract suite turns RED against an implementation that breaks a line of it (the plants: sixteen wrappers over the
//! double, each with ONE flaw): a token that never expires, a cap that counts revoked tokens, a refused mint that stores the token
//! anyway, a second revoke that says yes, a revoke-all and a list in the wrong order, a role derived for somebody with no row, a hidden
//! cluster that is not hidden, a paused account that is not paused, a touch that writes every time, an explicit owner whose account is
//! deleted, capabilities written when they did not change, a second finish that says yes, a gauge that is off by one, a refused change of
//! the settings that is written anyway.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;

use crate::mcp_store::{
    AuditRow, CallFacts, Grant, GrantRow, McpStore, MintOutcome, MintToken, RevokeAllAudit,
    RevokeAudit, RevokeOutcome, ServerMcp, SettingsDecide, SettingsOutcome, SettingsVerdict, Step,
    StepError, TokenListItem, TokenRow,
};
use crate::testing::{
    Doubles, InMemoryMcpStore, ManualClock, McpFixture, block_on, port_contract_mcp_store,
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

fn double() -> InMemoryMcpStore {
    InMemoryMcpStore::new(Arc::new(ManualClock::at_unix(1_798_761_600)))
}

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let store = double();
    block_on(port_contract_mcp_store(&store, &store));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_mcp_store(
        ports.mcp_store.as_ref(),
        doubles.mcp_store.as_ref(),
    ));
}

#[test]
fn an_unwired_port_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let store = ports.mcp_store.as_ref();
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "mcp_store",
            operation,
        })
    };
    block_on(async {
        assert_eq!(
            store.find_token_by_hash(&[1]).await.unwrap_err(),
            nw("find_token_by_hash")
        );
        assert_eq!(
            store.touch_token(Uuid::nil(), None).await.unwrap_err(),
            nw("touch_token")
        );
        assert_eq!(
            store
                .count_unfinished_calls_within(1, 2, Duration::from_secs(1))
                .await
                .unwrap_err(),
            nw("count_unfinished_calls_within")
        );
        let failed = store
            .revoke_all_tokens(Uuid::nil(), Uuid::nil(), "r", &|_| unreachable!())
            .await
            .unwrap_err();
        assert_eq!(failed.step, Step::Begin);
        assert_eq!(failed.error, nw("revoke_all_tokens"));
    });
}

#[test]
fn a_scripted_failure_fails_every_call_and_changes_nothing() {
    let store = double();
    block_on(async {
        let owner = store.user().await;
        let cluster = store.cluster(owner).await;
        store.fail_with(Some(RepoError::Unavailable("down".into())));
        assert!(matches!(
            store.list_tokens(cluster).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            store.find_token_by_hash(&[1]).await,
            Err(RepoError::Unavailable(_))
        ));
        let failed = store
            .revoke_all_tokens(cluster, owner, "r", &|_| unreachable!())
            .await
            .unwrap_err();
        assert_eq!(failed.step, Step::Begin, "{failed}");
        store.fail_with(None);
        assert!(store.list_tokens(cluster).await.unwrap().is_empty());
    });
}

// -- the contract turns red on a broken implementation ------------------------------------------------------------------------

/// What the broken implementation gets wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    /// `expired` is never true.
    NeverExpires,
    /// The cap counts every token of the cluster, revoked and expired ones included.
    CapCountsEveryToken,
    /// A mint that names a server of another cluster stores the token with the servers that ARE the cluster's.
    ForeignServerDropped,
    /// A second revoke of a revoked token says it revoked it.
    SecondRevokeSaysYes,
    /// Revoke-all answers the newest token first.
    RevokeAllNewestFirst,
    /// The list of tokens is oldest first.
    ListOldestFirst,
    /// A minter with no member row has the role `Admin` in the facts.
    RoleFromNowhere,
    /// The facts never say that the cluster is hidden.
    HiddenNeverSaid,
    /// The facts never say that the minting user is platform-paused.
    PausedNeverSaid,
    /// A touch says it wrote, every time.
    TouchAlwaysWrites,
    /// The explicit owner is whoever is the owner by the role, whatever the standing of the account.
    OwnerIgnoresStanding,
    /// Capabilities say they were written when they did not change.
    CapabilitiesAlwaysWritten,
    /// A second finish of a call says it recorded the outcome.
    SecondFinishSaysYes,
    /// The gauge counts one call too many.
    GaugeOffByOne,
    /// A refused change of the settings is applied anyway (mode `read`).
    RefusalIsApplied,
    /// The grants of another cluster's servers are listed with the token's.
    GrantRowsAcrossClusters,
}

struct Flawed {
    inner: InMemoryMcpStore,
    flaw: Option<Flaw>,
}

impl Flawed {
    fn is(&self, flaw: Flaw) -> bool {
        self.flaw == Some(flaw)
    }
}

#[async_trait]
impl McpStore for Flawed {
    async fn find_token_by_hash(&self, hash: &[u8]) -> Result<Option<TokenRow>, RepoError> {
        let mut row = self.inner.find_token_by_hash(hash).await?;
        if self.is(Flaw::NeverExpires)
            && let Some(row) = row.as_mut()
        {
            row.expired = false;
        }
        Ok(row)
    }

    async fn load_call_facts(
        &self,
        token: Uuid,
        server: Uuid,
    ) -> Result<Option<CallFacts>, RepoError> {
        let mut facts = self.inner.load_call_facts(token, server).await?;
        if let Some(facts) = facts.as_mut() {
            if self.is(Flaw::RoleFromNowhere) && facts.explicit_role.is_none() {
                facts.explicit_role = Some("Admin".to_string());
            }
            if self.is(Flaw::HiddenNeverSaid) {
                facts.cluster_hidden = false;
            }
            if self.is(Flaw::PausedNeverSaid) {
                facts.user_paused = false;
            }
        }
        Ok(facts)
    }

    async fn touch_token(&self, token: Uuid, ip: Option<&str>) -> Result<u64, RepoError> {
        let rows = self.inner.touch_token(token, ip).await?;
        Ok(if self.is(Flaw::TouchAlwaysWrites) {
            1
        } else {
            rows
        })
    }

    async fn list_grant_rows(&self, token: Uuid, limit: i64) -> Result<Vec<GrantRow>, RepoError> {
        // (the flaw: the rows of the token whatever cluster the server is in; the double cannot be asked for them, so the flaw is
        // the answer of an implementation that dropped the cluster comparison: one extra row, a copy of the first with another id)
        let mut rows = self.inner.list_grant_rows(token, limit).await?;
        if self.is(Flaw::GrantRowsAcrossClusters)
            && let Some(first) = rows.first().cloned()
        {
            rows.push(crate::mcp_store::GrantRow {
                server_id: Uuid::from_u128(0xdead),
                name: "0-foreign".to_string(),
                ..first
            });
            rows.sort_by(|a, b| (&a.name, a.server_id).cmp(&(&b.name, b.server_id)));
        }
        Ok(rows)
    }

    async fn is_explicit_owner(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
        let owner = self.inner.is_explicit_owner(cluster, user).await?;
        if self.is(Flaw::OwnerIgnoresStanding) {
            // the owner by the role alone (a hidden cluster still hides it)
            return Ok(self.inner.explicit_role(cluster, user).await?.as_deref() == Some("Owner"));
        }
        Ok(owner)
    }

    async fn explicit_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
        self.inner.explicit_role(cluster, user).await
    }

    async fn set_agent_capabilities(
        &self,
        server: Uuid,
        capabilities: &[String],
    ) -> Result<u64, RepoError> {
        let rows = self
            .inner
            .set_agent_capabilities(server, capabilities)
            .await?;
        Ok(if self.is(Flaw::CapabilitiesAlwaysWritten) {
            1
        } else {
            rows
        })
    }

    async fn insert_audit_row(&self, row: &AuditRow<'_>) -> Result<Uuid, RepoError> {
        self.inner.insert_audit_row(row).await
    }

    async fn finish_audit_row(
        &self,
        id: Uuid,
        status: &str,
        patch_json: &str,
    ) -> Result<u64, RepoError> {
        let rows = self.inner.finish_audit_row(id, status, patch_json).await?;
        // (only a row that WAS a call: the id of nothing stays 0 so that the flaw is the second finish and not the unknown id)
        let known = rows == 0 && self.is(Flaw::SecondFinishSaysYes) && id != Uuid::nil();
        Ok(if known && status == "error" { 1 } else { rows })
    }

    async fn count_unfinished_calls_within(
        &self,
        older_than_secs: i64,
        window_secs: i64,
        limit: Duration,
    ) -> Result<i64, RepoError> {
        let n = self
            .inner
            .count_unfinished_calls_within(older_than_secs, window_secs, limit)
            .await?;
        Ok(if self.is(Flaw::GaugeOffByOne) {
            n + 1
        } else {
            n
        })
    }

    async fn list_tokens(&self, cluster: Uuid) -> Result<Vec<TokenListItem>, RepoError> {
        let mut tokens = self.inner.list_tokens(cluster).await?;
        if self.is(Flaw::ListOldestFirst) {
            tokens.reverse();
        }
        Ok(tokens)
    }

    async fn list_grants(&self, cluster: Uuid) -> Result<Vec<Grant>, RepoError> {
        self.inner.list_grants(cluster).await
    }

    async fn server_mcp(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
    ) -> Result<Option<ServerMcp>, RepoError> {
        self.inner.server_mcp(cluster, server, capability).await
    }

    async fn mint_token(&self, mint: MintToken<'_>) -> Result<MintOutcome, StepError> {
        if self.is(Flaw::CapCountsEveryToken) {
            let all = self
                .inner
                .list_tokens(mint.token.cluster_id)
                .await
                .map_err(|error| StepError {
                    step: Step::CountActive,
                    error,
                })?;
            if i64::try_from(all.len()).unwrap_or(i64::MAX) >= mint.max_active {
                return Ok(MintOutcome::LimitReached);
            }
        }
        if self.is(Flaw::ForeignServerDropped) {
            let mut own = Vec::new();
            for server in mint.servers {
                let known = self
                    .inner
                    .server_mcp(mint.token.cluster_id, *server, "")
                    .await
                    .map_err(|error| StepError {
                        step: Step::CountServers,
                        error,
                    })?;
                if known.is_some() {
                    own.push(*server);
                }
            }
            if !own.is_empty() && own.len() != mint.servers.len() {
                return self
                    .inner
                    .mint_token(MintToken {
                        servers: &own,
                        ..mint
                    })
                    .await;
            }
        }
        self.inner.mint_token(mint).await
    }

    async fn revoke_token(
        &self,
        cluster: Uuid,
        token: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAudit<'_>,
    ) -> Result<RevokeOutcome, StepError> {
        let outcome = self
            .inner
            .revoke_token(cluster, token, revoked_by, reason, audit)
            .await?;
        Ok(
            if self.is(Flaw::SecondRevokeSaysYes) && outcome == RevokeOutcome::AlreadyRevoked {
                RevokeOutcome::Revoked
            } else {
                outcome
            },
        )
    }

    async fn revoke_all_tokens(
        &self,
        cluster: Uuid,
        revoked_by: Uuid,
        reason: &str,
        audit: RevokeAllAudit<'_>,
    ) -> Result<Vec<Uuid>, StepError> {
        let mut ids = self
            .inner
            .revoke_all_tokens(cluster, revoked_by, reason, audit)
            .await?;
        if self.is(Flaw::RevokeAllNewestFirst) {
            ids.reverse();
        }
        Ok(ids)
    }

    async fn change_server_settings(
        &self,
        cluster: Uuid,
        server: Uuid,
        capability: &str,
        decide: SettingsDecide<'_>,
    ) -> Result<SettingsOutcome, StepError> {
        if self.is(Flaw::RefusalIsApplied) {
            return self
                .inner
                .change_server_settings(cluster, server, capability, &|current: &ServerMcp| {
                    match decide(current) {
                        SettingsVerdict::Refuse => SettingsVerdict::Apply {
                            audits: Vec::new(),
                            mode: "read".to_string(),
                            full_for_secs: None,
                            roots_json: None,
                            updated_by: Uuid::nil(),
                        },
                        apply => apply,
                    }
                })
                .await;
        }
        self.inner
            .change_server_settings(cluster, server, capability, decide)
            .await
    }
}

/// The whole contract on a store with `flaw`; the text of the panic when it went red.
fn red(flaw: Flaw) -> String {
    let store = Flawed {
        inner: double(),
        flaw: Some(flaw),
    };
    panic_text(|| block_on(port_contract_mcp_store(&store, &store.inner)))
        .unwrap_or_else(|| panic!("the contract passed on a store with the flaw {flaw:?}"))
}

#[test]
fn the_wrapper_without_a_flaw_passes_the_contract() {
    let store = Flawed {
        inner: double(),
        flaw: None,
    };
    block_on(port_contract_mcp_store(&store, &store.inner));
}

#[test]
fn the_contract_is_red_on_a_token_that_never_expires() {
    assert!(red(Flaw::NeverExpires).contains("is not expired"));
}

#[test]
fn the_contract_is_red_on_a_cap_that_counts_every_token() {
    assert!(red(Flaw::CapCountsEveryToken).contains("still counts against the cap"));
}

#[test]
fn the_contract_is_red_on_a_mint_that_drops_the_foreign_server() {
    assert!(red(Flaw::ForeignServerDropped).contains("a mint with"));
}

#[test]
fn the_contract_is_red_on_a_second_revoke_that_says_yes() {
    assert!(red(Flaw::SecondRevokeSaysYes).contains("AlreadyRevoked"));
}

#[test]
fn the_contract_is_red_on_a_revoke_all_in_the_wrong_order() {
    assert!(red(Flaw::RevokeAllNewestFirst).contains("oldest first"));
}

#[test]
fn the_contract_is_red_on_a_list_in_the_wrong_order() {
    assert!(red(Flaw::ListOldestFirst).contains("newest first"));
}

#[test]
fn the_contract_is_red_on_a_role_that_comes_from_nowhere() {
    assert!(red(Flaw::RoleFromNowhere).contains("a role came from nowhere"));
}

#[test]
fn the_contract_is_red_on_a_hidden_cluster_that_is_not_hidden() {
    assert!(red(Flaw::HiddenNeverSaid).contains("deleted owner does not hide the cluster"));
}

#[test]
fn the_contract_is_red_on_a_paused_account_that_is_not_paused() {
    assert!(red(Flaw::PausedNeverSaid).contains("the marks of the minting user"));
}

#[test]
fn the_contract_is_red_on_a_touch_that_writes_every_time() {
    assert!(red(Flaw::TouchAlwaysWrites).contains("within the minute from the same address"));
}

#[test]
fn the_contract_is_red_on_an_explicit_owner_whose_account_is_not_in_good_standing() {
    assert!(red(Flaw::OwnerIgnoresStanding).contains("account is an explicit owner"));
}

#[test]
fn the_contract_is_red_on_capabilities_written_when_nothing_changed() {
    assert!(red(Flaw::CapabilitiesAlwaysWritten).contains("the same empty set"));
}

#[test]
fn the_contract_is_red_on_a_second_finish_that_says_yes() {
    assert!(red(Flaw::SecondFinishSaysYes).contains("a second finish"));
}

#[test]
fn the_contract_is_red_on_a_gauge_that_counts_one_too_many() {
    assert!(red(Flaw::GaugeOffByOne).contains("the gauge reads past its window"));
}

#[test]
fn the_contract_is_red_on_a_refusal_that_is_applied() {
    assert!(red(Flaw::RefusalIsApplied).contains("Refused"));
}

#[test]
fn the_contract_is_red_on_grant_rows_of_another_cluster() {
    assert!(red(Flaw::GrantRowsAcrossClusters).contains("of its own cluster's servers"));
}
