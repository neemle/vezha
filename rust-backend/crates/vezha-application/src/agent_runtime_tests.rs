//! The agent runtime port (VEZHA-29 S-RAW-7): the contract suite on the double, the "not wired" answers, the scripted failure of the
//! double (no method turns a failure into a fact), and proof that the contract turns RED against an implementation that breaks one
//! line of it (sixteen wrappers over the double, each with ONE flaw, each red for the rule it breaks).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Timestamp};
use vezha_domain::ip_stick::PinState;
use vezha_domain::policy::{GeoRule, LicenceFacts};

use crate::agent_runtime::{AgentRuntime, BootstrapGrant, CaRow, HelloRecord, PolicyRow};
use crate::testing::{
    AccountMark, AgentFixture, Doubles, InMemoryAgentRuntime, ManualClock, block_on,
    port_contract_agent_runtime,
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

fn double() -> Arc<InMemoryAgentRuntime> {
    Arc::new(InMemoryAgentRuntime::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))))
}

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let runtime = double();
    block_on(port_contract_agent_runtime(
        runtime.as_ref(),
        runtime.as_ref(),
    ));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_agent_runtime(
        ports.agent_runtime.as_ref(),
        doubles.agent_runtime.as_ref(),
    ));
}

#[test]
fn an_unwired_port_names_itself_and_the_operation_and_never_answers() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let runtime = ports.agent_runtime.as_ref();
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "agent_runtime",
            operation,
        })
    };
    block_on(async {
        assert_eq!(
            runtime.policy_row(Uuid::nil()).await.unwrap_err(),
            nw("policy_row")
        );
        assert_eq!(
            runtime.licence_facts(Uuid::nil()).await.unwrap_err(),
            nw("licence_facts")
        );
        assert_eq!(
            runtime.geo_rules(Uuid::nil()).await.unwrap_err(),
            nw("geo_rules")
        );
        assert_eq!(
            runtime
                .pin_address(Uuid::nil(), "1.2.3.4")
                .await
                .unwrap_err(),
            nw("pin_address")
        );
        assert_eq!(
            runtime.touch_last_seen(Uuid::nil()).await.unwrap_err(),
            nw("touch_last_seen")
        );
        assert_eq!(
            runtime
                .take_bootstrap_token(vec![0], Uuid::nil())
                .await
                .unwrap_err(),
            nw("take_bootstrap_token")
        );
        assert_eq!(runtime.load_ca().await.unwrap_err(), nw("load_ca"));
        assert_eq!(
            runtime.cert_revoked("a").await.unwrap_err(),
            nw("cert_revoked")
        );
        assert!(!runtime.backing_off());
    });
}

/// FAIL CLOSED: with the store failing, every method that gates something is an error and none an answer; and nothing is changed.
#[test]
fn a_scripted_failure_is_an_error_of_every_method_and_never_an_answer() {
    let runtime = double();
    block_on(async {
        let owner = runtime.account(AccountMark::Active, "Reject").await;
        let cluster = runtime.cluster(owner, None).await;
        let server = runtime.server(cluster).await;
        runtime
            .issue_bootstrap_token(vec![1; 32], server, 30)
            .await
            .unwrap();
        runtime.fail_with(Some(RepoError::ConnectionLost));
        let lost = RepoError::ConnectionLost;
        assert_eq!(runtime.policy_row(server).await.unwrap_err(), lost);
        assert_eq!(runtime.licence_facts(server).await.unwrap_err(), lost);
        assert_eq!(runtime.geo_rules(owner).await.unwrap_err(), lost);
        assert_eq!(
            runtime.pin_address(server, "1.2.3.4").await.unwrap_err(),
            lost
        );
        assert_eq!(
            runtime
                .take_bootstrap_token(vec![1; 32], server)
                .await
                .unwrap_err(),
            lost
        );
        assert_eq!(runtime.load_ca().await.unwrap_err(), lost);
        assert_eq!(
            runtime.cert_revoked("abc").await.unwrap_err(),
            lost,
            "a failed revocation read is not 'not revoked'"
        );
        runtime.fail_with(None);
        assert!(
            runtime
                .take_bootstrap_token(vec![1; 32], server)
                .await
                .unwrap()
                .is_some(),
            "a failed take did not spend the token"
        );
    });
}

/// S-RAW-7b: the owner's mismatch policy is a column of the policy row; a server whose owner has NO account row (the double can say it;
/// on a database `clusters.owner_id` is a foreign key) reads no policy and the standing `Missing`, never a default text.
#[test]
fn an_owner_without_an_account_reads_no_policy_and_a_missing_standing() {
    use vezha_domain::access::OwnerState;
    let runtime = double();
    block_on(async {
        let cluster = runtime.cluster(Uuid::from_u128(0x7b), None).await;
        let server = runtime.server(cluster).await;
        let row = runtime
            .policy_row(server)
            .await
            .expect("the read")
            .expect("a row");
        assert_eq!(row.ip_mismatch_policy, None);
        assert_eq!(row.owner.state, OwnerState::Missing);
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    TakeTwice,
    RestoreOverwrites,
    RestoreExtends,
    RestoreResurrects,
    GeoWithoutTheGlobalRules,
    GlobalRulesFirst,
    LicencesOldestFirst,
    PolicyRowWithoutCollectors,
    OwnerAlwaysActive,
    PinAnswersTheAddressAsked,
    HelloOverwritesArch,
    TouchDoesNothing,
    RevokedFailsOpen,
    RevokeIsNotIdempotent,
    InsertCaAlwaysWins,
    MismatchPolicyAlwaysAllow,
}

struct Flawed {
    inner: Arc<InMemoryAgentRuntime>,
    flaw: Option<Flaw>,
}

impl Flawed {
    fn is(&self, flaw: Flaw) -> bool {
        self.flaw == Some(flaw)
    }
}

#[async_trait]
impl AgentRuntime for Flawed {
    async fn policy_row(&self, server: Uuid) -> Result<Option<PolicyRow>, RepoError> {
        let mut row = self.inner.policy_row(server).await?;
        if let Some(row) = row.as_mut() {
            if self.is(Flaw::PolicyRowWithoutCollectors) {
                row.enabled_collectors_json = None;
            }
            if self.is(Flaw::OwnerAlwaysActive) {
                row.owner.state = vezha_domain::access::OwnerState::Active;
            }
            if self.is(Flaw::MismatchPolicyAlwaysAllow) {
                row.ip_mismatch_policy = Some("Allow".to_string());
            }
        }
        Ok(row)
    }

    async fn licence_facts(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        let mut facts = self.inner.licence_facts(server).await?;
        if let (Some(facts), true) = (facts.as_mut(), self.is(Flaw::LicencesOldestFirst)) {
            facts.assignments.reverse();
        }
        Ok(facts)
    }

    async fn geo_rules(&self, owner: Uuid) -> Result<Vec<GeoRule>, RepoError> {
        let mut rules = self.inner.geo_rules(owner).await?;
        if self.is(Flaw::GeoWithoutTheGlobalRules) {
            rules.truncate(rules.len().saturating_sub(2));
        }
        if self.is(Flaw::GlobalRulesFirst) {
            rules.reverse();
        }
        Ok(rules)
    }

    async fn pin_address(
        &self,
        server: Uuid,
        address: &str,
    ) -> Result<Option<PinState>, RepoError> {
        let stands = self.inner.pin_address(server, address).await?;
        if self.is(Flaw::PinAnswersTheAddressAsked) {
            return Ok(stands.map(|s| PinState {
                pinned_ip: address.to_string(),
                ..s
            }));
        }
        Ok(stands)
    }

    async fn record_hello(&self, server: Uuid, mut record: HelloRecord) -> Result<(), RepoError> {
        if self.is(Flaw::HelloOverwritesArch) && record.arch.is_none() {
            record.arch = Some(String::new());
        }
        self.inner.record_hello(server, record).await
    }

    async fn touch_last_seen(&self, server: Uuid) -> Result<(), RepoError> {
        if self.is(Flaw::TouchDoesNothing) {
            return Ok(());
        }
        self.inner.touch_last_seen(server).await
    }

    fn backing_off(&self) -> bool {
        self.inner.backing_off()
    }

    async fn issue_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        ttl: i32,
    ) -> Result<(), RepoError> {
        self.inner.issue_bootstrap_token(hash, server, ttl).await
    }

    async fn take_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
    ) -> Result<Option<BootstrapGrant>, RepoError> {
        let taken = self
            .inner
            .take_bootstrap_token(hash.clone(), server)
            .await?;
        if let (Some(grant), true) = (&taken, self.is(Flaw::TakeTwice)) {
            self.inner
                .restore_bootstrap_token(hash, server, grant.expires_at)
                .await?;
        }
        Ok(taken)
    }

    async fn restore_bootstrap_token(
        &self,
        hash: Vec<u8>,
        server: Uuid,
        mut expires_at: Timestamp,
    ) -> Result<bool, RepoError> {
        if self.is(Flaw::RestoreOverwrites) {
            self.inner
                .restore_bootstrap_token(hash, server, expires_at)
                .await?;
            return Ok(true);
        }
        if self.is(Flaw::RestoreExtends) {
            expires_at = datetime::plus_minutes(expires_at, 120);
        }
        if self.is(Flaw::RestoreResurrects) {
            expires_at = datetime::plus_minutes(expires_at, 24 * 60 * 365);
        }
        self.inner
            .restore_bootstrap_token(hash, server, expires_at)
            .await
    }

    async fn load_ca(&self) -> Result<Option<CaRow>, RepoError> {
        self.inner.load_ca().await
    }

    async fn insert_ca(&self, cert_pem: &str, key_pem: &str) -> Result<bool, RepoError> {
        let wrote = self.inner.insert_ca(cert_pem, key_pem).await?;
        Ok(wrote || self.is(Flaw::InsertCaAlwaysWins))
    }

    async fn cert_revoked(&self, serial_hex: &str) -> Result<bool, RepoError> {
        let revoked = self.inner.cert_revoked(serial_hex).await?;
        Ok(revoked && !self.is(Flaw::RevokedFailsOpen))
    }

    async fn revoke_cert(
        &self,
        serial_hex: &str,
        server: Option<Uuid>,
        reason: &str,
    ) -> Result<bool, RepoError> {
        let wrote = self.inner.revoke_cert(serial_hex, server, reason).await?;
        Ok(wrote || self.is(Flaw::RevokeIsNotIdempotent))
    }
}

fn red(flaw: Option<Flaw>) -> Option<String> {
    let inner = double();
    let flawed = Flawed {
        inner: inner.clone(),
        flaw,
    };
    panic_text(|| block_on(port_contract_agent_runtime(&flawed, inner.as_ref())))
}

#[test]
fn the_wrapper_without_a_flaw_passes_the_contract() {
    assert_eq!(red(None), None);
}

macro_rules! plant {
    ($name:ident, $flaw:expr, $needle:expr) => {
        #[test]
        fn $name() {
            let text = red(Some($flaw))
                .expect(concat!("the contract must be red for ", stringify!($flaw)));
            assert!(
                text.contains($needle),
                "red, but not for the rule `{}`: {text}",
                $needle
            );
        }
    };
}

plant!(
    the_contract_is_red_on_a_token_that_is_taken_twice,
    Flaw::TakeTwice,
    "a taken token is gone"
);
plant!(
    the_contract_is_red_on_a_restore_over_a_present_row,
    Flaw::RestoreOverwrites,
    "never overwritten"
);
plant!(
    the_contract_is_red_on_a_restore_that_extends_the_lifetime,
    Flaw::RestoreExtends,
    "original expiry"
);
plant!(
    the_contract_is_red_on_a_restore_of_an_expired_token,
    Flaw::RestoreResurrects,
    "original expiry"
);
plant!(
    the_contract_is_red_on_geo_rules_without_the_global_blocks,
    Flaw::GeoWithoutTheGlobalRules,
    "then the global blocks"
);
plant!(
    the_contract_is_red_on_global_geo_rules_before_the_owners,
    Flaw::GlobalRulesFirst,
    "owner's blocks come first"
);
plant!(
    the_contract_is_red_on_licences_oldest_first,
    Flaw::LicencesOldestFirst,
    "newest activation first"
);
plant!(
    the_contract_is_red_on_a_policy_row_without_the_collectors,
    Flaw::PolicyRowWithoutCollectors,
    "enabled_collectors_json"
);
plant!(
    the_contract_is_red_on_an_owner_that_is_always_active,
    Flaw::OwnerAlwaysActive,
    "the standing of an account marked"
);
plant!(
    the_contract_is_red_on_a_pin_that_answers_the_address_asked,
    Flaw::PinAnswersTheAddressAsked,
    "left:"
);
plant!(
    the_contract_is_red_on_a_hello_that_overwrites_the_arch,
    Flaw::HelloOverwritesArch,
    "keeps the stored one"
);
plant!(
    the_contract_is_red_on_a_refresh_that_stamps_nothing,
    Flaw::TouchDoesNothing,
    "stamps last_seen_at"
);
plant!(
    the_contract_is_red_on_a_revoked_serial_that_reads_as_not_revoked,
    Flaw::RevokedFailsOpen,
    "assertion"
);
plant!(
    the_contract_is_red_on_a_second_revoke_that_says_yes,
    Flaw::RevokeIsNotIdempotent,
    "writes nothing"
);
plant!(
    the_contract_is_red_on_a_second_ca_that_wins,
    Flaw::InsertCaAlwaysWins,
    "the second loses"
);
plant!(
    the_contract_is_red_on_a_mismatch_policy_that_always_reads_allow,
    Flaw::MismatchPolicyAlwaysAllow,
    "left:"
);
