//! The personal-channel port (VEZHA-29 S-RAW-12): the contract suite on the double and on the double behind `Ports`, the "not wired"
//! answers, the scripted failure (every method an error, never a value), and proof that the contract suite turns RED against an
//! implementation that breaks a line of it (the plants: seventeen doubles, each with ONE rule broken, `PersonalFlaw`): a cap that counts
//! the verified, a cap that counts a cluster's channels, a listing with a cluster's channel in it, a rename of somebody else's channel, a
//! delete that leaves the code, a new code that keeps the old attempts, one guess too many, a code good at its instant, a lock that does
//! not refuse, a verify that keeps the code, a token redeemable twice, an expired token redeemed, a token consumed although its channel
//! could not be made, a sweep with no limit, a dead letter naming the newest twin, a table never pruned, a failing store that reads as
//! "no code".

use std::sync::Arc;

use uuid::Uuid;

use crate::personal_channels::PersonalChannels;
use crate::testing::{
    Doubles, InMemoryPersonalChannels, ManualClock, PersonalFixture, PersonalFlaw, block_on,
    contract_personal_channels_failing_store_is_an_error, port_contract_personal_channels,
};
use crate::{NotWired, Ports, RepoError};

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).err()?;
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
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let store = InMemoryPersonalChannels::new(clock());
    block_on(port_contract_personal_channels(&store, &store));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_personal_channels(
        ports.personal_channels.as_ref(),
        doubles.personal_channels.as_ref(),
    ));
}

#[test]
fn a_failing_store_is_an_error_on_every_method_and_the_double_works_again_after() {
    let store = InMemoryPersonalChannels::new(clock());
    block_on(contract_personal_channels_failing_store_is_an_error(
        &store,
        &store,
        &|error| store.fail_with(error),
    ));
    block_on(port_contract_personal_channels(&store, &store));
}

#[test]
fn an_unwired_port_names_itself_and_the_operation() {
    let ports = Ports::unwired(clock());
    let store = ports.personal_channels.as_ref();
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "personal_channels",
            operation,
        })
    };
    let id = Uuid::nil();
    let now = vezha_domain::datetime::from_unix(0, 0).expect("an instant");
    assert_eq!(
        store.channel_owner(id).await_now().unwrap_err(),
        nw("channel_owner")
    );
    assert_eq!(
        store.list_channels(id).await_now().unwrap_err(),
        nw("list_channels")
    );
    assert_eq!(
        store
            .take_verify_attempt(id, now, 5)
            .await_now()
            .unwrap_err(),
        nw("take_verify_attempt"),
        "a port nobody wired is an error on the gate that counts guesses, never an answer"
    );
    assert_eq!(
        store
            .take_lifetime_attempt(id, now, now, 25)
            .await_now()
            .unwrap_err(),
        nw("take_lifetime_attempt")
    );
    assert_eq!(
        store.delete_channel(id).await_now().unwrap_err().error,
        nw("delete_channel")
    );
    assert_eq!(
        store
            .redeem_telegram_link(&[], id, "{}")
            .await_now()
            .unwrap_err(),
        nw("redeem_telegram_link")
    );
}

/// `block_on` for a one-line call.
trait AwaitNow: std::future::Future + Sized {
    fn await_now(self) -> Self::Output {
        block_on(self)
    }
}
impl<F: std::future::Future> AwaitNow for F {}

/// The whole contract on a store with `flaw`; the text of the panic when it went red.
fn red(flaw: PersonalFlaw) -> String {
    let store = InMemoryPersonalChannels::planted(clock(), flaw);
    panic_text(|| {
        block_on(async {
            port_contract_personal_channels(&store, &store).await;
            // the failure contract is part of the suite
            contract_personal_channels_failing_store_is_an_error(&store, &store, &|error| {
                store.fail_with(error)
            })
            .await;
        });
    })
    .unwrap_or_else(|| panic!("the contract passed on a store with the flaw {flaw:?}"))
}

#[test]
fn the_contract_is_red_on_a_cap_that_counts_the_verified() {
    assert!(red(PersonalFlaw::CapCountsVerified).contains("RULE cap"));
}

#[test]
fn the_contract_is_red_on_a_cap_that_counts_a_clusters_channels() {
    assert!(red(PersonalFlaw::CapCountsClusterChannels).contains("RULE personal-only"));
}

#[test]
fn the_contract_is_red_on_a_listing_with_a_cluster_channel_in_it() {
    assert!(red(PersonalFlaw::ListIncludesClusterChannels).contains("RULE personal-only"));
}

#[test]
fn the_contract_is_red_on_a_rename_of_somebody_elses_channel() {
    assert!(red(PersonalFlaw::RenameAnyUser).contains("RULE own-only"));
}

#[test]
fn the_contract_is_red_on_a_delete_that_leaves_the_code() {
    assert!(red(PersonalFlaw::DeleteLeavesTheCode).contains("RULE delete-unit"));
}

#[test]
fn the_contract_is_red_on_a_new_code_that_keeps_the_old_attempts() {
    assert!(red(PersonalFlaw::NewCodeKeepsAttempts).contains("RULE code"));
}

#[test]
fn the_contract_is_red_on_one_guess_too_many() {
    assert!(red(PersonalFlaw::OneGuessTooMany).contains("RULE attempts"));
}

#[test]
fn the_contract_is_red_on_a_code_that_is_good_at_its_instant() {
    assert!(red(PersonalFlaw::CodeGoodAtItsInstant).contains("RULE attempts"));
}

#[test]
fn the_contract_is_red_on_a_lock_that_does_not_refuse() {
    assert!(red(PersonalFlaw::LockIgnored).contains("RULE lifetime"));
}

#[test]
fn the_contract_is_red_on_a_verify_that_keeps_the_code() {
    assert!(red(PersonalFlaw::VerifyKeepsTheCode).contains("RULE verify"));
}

#[test]
fn the_contract_is_red_on_a_token_redeemable_twice() {
    assert!(red(PersonalFlaw::TokenNotConsumed).contains("RULE links"));
}

#[test]
fn the_contract_is_red_on_an_expired_token_that_is_redeemed() {
    assert!(red(PersonalFlaw::ExpiredTokenRedeemed).contains("RULE links"));
}

#[test]
fn the_contract_is_red_on_a_token_consumed_although_its_channel_could_not_be_made() {
    assert!(red(PersonalFlaw::TokenConsumedWhenTheInsertFails).contains("UNUSED"));
}

#[test]
fn the_contract_is_red_on_a_sweep_with_no_limit() {
    assert!(red(PersonalFlaw::SweepIgnoresLimit).contains("`limit`"));
}

#[test]
fn the_contract_is_red_on_a_dead_letter_that_names_the_newest_twin() {
    assert!(red(PersonalFlaw::DeadLetterNewestChannel).contains("OLDEST"));
}

#[test]
fn the_contract_is_red_on_a_dead_letter_table_that_is_never_pruned() {
    assert!(red(PersonalFlaw::NoPrune).contains("RULE dead-letters"));
}

#[test]
fn the_contract_is_red_on_a_failing_store_that_reads_as_no_code() {
    assert!(red(PersonalFlaw::FailOpenNoCode).contains("RULE fail-closed"));
}

#[test]
fn every_flaw_is_planted_once() {
    // (the list of the plants above is the list of the variants: a new variant needs its test)
    let flaws = [
        PersonalFlaw::CapCountsVerified,
        PersonalFlaw::CapCountsClusterChannels,
        PersonalFlaw::ListIncludesClusterChannels,
        PersonalFlaw::RenameAnyUser,
        PersonalFlaw::DeleteLeavesTheCode,
        PersonalFlaw::NewCodeKeepsAttempts,
        PersonalFlaw::OneGuessTooMany,
        PersonalFlaw::CodeGoodAtItsInstant,
        PersonalFlaw::LockIgnored,
        PersonalFlaw::VerifyKeepsTheCode,
        PersonalFlaw::TokenNotConsumed,
        PersonalFlaw::ExpiredTokenRedeemed,
        PersonalFlaw::TokenConsumedWhenTheInsertFails,
        PersonalFlaw::SweepIgnoresLimit,
        PersonalFlaw::DeadLetterNewestChannel,
        PersonalFlaw::NoPrune,
        PersonalFlaw::FailOpenNoCode,
    ];
    for flaw in flaws {
        assert!(!red(flaw).is_empty(), "{flaw:?}");
    }
}

#[allow(dead_code)]
fn the_fixture_trait_is_object_safe(fixture: &dyn PersonalFixture, port: &dyn PersonalChannels) {
    let _ = (fixture, port);
}
