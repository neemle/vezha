//! The accounts port (VEZHA-29 S-RAW-11): the contract suite on the double and on the double behind `Ports`, the "not wired" answers, the
//! scripted failure of the double, and proof that the contract suite turns RED against an implementation that breaks a line of it (the
//! plants: thirteen flaws of the double, each ONE rule switched off, each asserted to go red with the text of the rule it breaks).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use uuid::Uuid;

use crate::accounts::{Accounts, ProvisionStep};
use crate::testing::accounts::Flaw;
use crate::testing::{
    AccountFixture, AccountSpec, Doubles, InMemoryAccounts, ManualClock, block_on,
    port_contract_accounts,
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

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at_unix(1_798_761_600))
}

#[test]
fn the_contract_passes_on_the_double() {
    let store = InMemoryAccounts::new(clock());
    block_on(port_contract_accounts(&store, &store));
}

#[test]
fn the_contract_passes_on_the_double_behind_ports() {
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_accounts(
        ports.accounts.as_ref(),
        doubles.accounts.as_ref(),
    ));
}

fn red(flaw: Flaw) -> String {
    let store = InMemoryAccounts::with_flaw(clock(), flaw);
    panic_text(|| block_on(port_contract_accounts(&store, &store)))
        .unwrap_or_else(|| panic!("the contract passed on a store with the flaw {flaw:?}"))
}

macro_rules! plant {
    ($name:ident, $flaw:expr, $rule:expr) => {
        #[test]
        fn $name() {
            let text = red($flaw);
            assert!(
                text.contains($rule),
                "the contract went red, but not on its rule `{}`: {text}",
                $rule
            );
        }
    };
}

plant!(
    the_contract_is_red_on_a_lookup_that_ignores_the_case,
    Flaw::EmailIgnoresCase,
    "the comparison is EXACT"
);
plant!(
    the_contract_is_red_on_an_admin_flag_written_to_a_deleted_account,
    Flaw::AdminFlagWritesDeleted,
    "a deleted account is a tombstone"
);
plant!(
    the_contract_is_red_on_a_provision_that_overwrites_what_is_there,
    Flaw::ProvisionOverwritesAll,
    "keeps its password column"
);
plant!(
    the_contract_is_red_on_a_provision_that_takes_another_accounts_id,
    Flaw::ProvisionStealsTheId,
    "another account's id is an error"
);
plant!(
    the_contract_is_red_on_a_legacy_lookup_that_is_case_sensitive,
    Flaw::LegacyIsCaseSensitive,
    "is found in any case"
);
plant!(
    the_contract_is_red_on_a_legacy_e_mail_that_is_not_lower_cased,
    Flaw::LegacyEmailNotLowered,
    "the e-mail is lower-cased"
);
plant!(
    the_contract_is_red_on_an_acceptance_that_grants_an_owner_invitation,
    Flaw::AcceptGrantsOwner,
    "the grantable invitations of the e-mail"
);
plant!(
    the_contract_is_red_on_an_acceptance_that_lowers_a_role,
    Flaw::AcceptLowersRole,
    "never lowered"
);
plant!(
    the_contract_is_red_on_an_acceptance_that_never_raises_a_role,
    Flaw::AcceptNeverRaises,
    "an existing LOWER role is raised"
);
plant!(
    the_contract_is_red_on_an_acceptance_that_keeps_the_invitations,
    Flaw::AcceptKeepsInvitations,
    "the invitations it granted are consumed"
);
plant!(
    the_contract_is_red_on_an_acceptance_for_a_blocked_account,
    Flaw::AcceptForBlocked,
    "a blocked account is granted nothing"
);
plant!(
    the_contract_is_red_on_an_acceptance_that_consumes_what_it_did_not_grant,
    Flaw::AcceptConsumesTheRest,
    "no invitation makes an owner"
);
plant!(
    the_contract_is_red_on_an_acceptance_that_compares_the_e_mail_exactly,
    Flaw::AcceptIsCaseSensitive,
    "in any case, are granted"
);

#[test]
fn the_double_exhausts_the_flaws() {
    let flaws = [
        Flaw::EmailIgnoresCase,
        Flaw::AdminFlagWritesDeleted,
        Flaw::ProvisionOverwritesAll,
        Flaw::ProvisionStealsTheId,
        Flaw::LegacyIsCaseSensitive,
        Flaw::LegacyEmailNotLowered,
        Flaw::AcceptGrantsOwner,
        Flaw::AcceptLowersRole,
        Flaw::AcceptNeverRaises,
        Flaw::AcceptKeepsInvitations,
        Flaw::AcceptForBlocked,
        Flaw::AcceptConsumesTheRest,
        Flaw::AcceptIsCaseSensitive,
    ];
    for flaw in flaws {
        // an exhaustive match: a new flaw does not compile until it is listed here and given a plant above
        match flaw {
            Flaw::EmailIgnoresCase
            | Flaw::AdminFlagWritesDeleted
            | Flaw::ProvisionOverwritesAll
            | Flaw::ProvisionStealsTheId
            | Flaw::LegacyIsCaseSensitive
            | Flaw::LegacyEmailNotLowered
            | Flaw::AcceptGrantsOwner
            | Flaw::AcceptLowersRole
            | Flaw::AcceptNeverRaises
            | Flaw::AcceptKeepsInvitations
            | Flaw::AcceptForBlocked
            | Flaw::AcceptConsumesTheRest
            | Flaw::AcceptIsCaseSensitive => {}
        }
    }
    assert_eq!(flaws.len(), 13);
}

#[test]
fn an_unwired_accounts_port_fails_every_call_and_names_the_port_and_the_operation() {
    let ports = Ports::unwired(clock());
    let id = Uuid::from_u128(1);
    let not_wired = |error: RepoError, operation: &'static str| {
        assert_eq!(
            error,
            RepoError::NotWired(NotWired {
                port: "accounts",
                operation
            })
        );
    };
    block_on(async {
        let a = ports.accounts.as_ref();
        not_wired(a.by_email("x").await.err().expect("by_email"), "by_email");
        not_wired(a.by_id(id).await.err().expect("by_id"), "by_id");
        not_wired(
            a.legacy_by_email("x").await.err().expect("legacy"),
            "legacy_by_email",
        );
        not_wired(
            a.set_admin_flag(id, true).await.expect_err("flag"),
            "set_admin_flag",
        );
        let doubles = Doubles::new();
        let user = {
            let account = doubles
                .accounts
                .account(AccountSpec::live("u@x.test"))
                .await;
            doubles
                .accounts
                .by_id(account)
                .await
                .expect("by_id")
                .expect("row")
        };
        let failed = a.provision(&user).await.err().expect("provision");
        assert_eq!(failed.step, ProvisionStep::Upsert);
        not_wired(failed.error, "provision");
        // an acceptance that cannot run is a failure the sign-in survives, with no SQLSTATE to say
        assert_eq!(
            a.accept_invitations(id, "x")
                .await
                .expect_err("accept")
                .sqlstate,
            None
        );
    });
}

#[test]
fn a_scripted_failure_fails_every_call_and_changes_nothing() {
    let store = InMemoryAccounts::new(clock());
    block_on(async {
        let id = store.account(AccountSpec::live("keep@fail.test")).await;
        let user = store.by_id(id).await.expect("by_id").expect("row");
        store.fail_with(Some(RepoError::ConnectionLost));
        let boom = RepoError::ConnectionLost;
        assert_eq!(
            store.by_email("keep@fail.test").await.err(),
            Some(boom.clone())
        );
        assert_eq!(store.by_id(id).await.err(), Some(boom.clone()));
        assert_eq!(store.legacy_by_email("x").await.err(), Some(boom.clone()));
        assert_eq!(
            store.set_admin_flag(id, true).await.err(),
            Some(boom.clone())
        );
        let mut other = user.clone();
        other.id = Uuid::from_u128(5);
        other.email = "other@fail.test".to_string();
        assert_eq!(
            store.provision(&other).await.err().map(|e| e.error),
            Some(boom)
        );
        assert!(
            store
                .accept_invitations(id, "keep@fail.test")
                .await
                .is_err()
        );
        store.fail_with(None);
        assert!(
            store
                .by_email("other@fail.test")
                .await
                .expect("by_email")
                .is_none(),
            "a failing store stored nothing"
        );
        assert!(
            !store.stored(id).await.expect("row").is_admin,
            "and changed nothing"
        );
    });
}
