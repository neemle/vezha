//! The mail-guard port (VEZHA-29 S-RAW-12): the contract suite on the double and behind `Ports`, the "not wired" answers, the scripted
//! failure (every method an error: a limit whose store cannot be read never says "allowed"), and the PLANTS (eleven doubles, each with ONE
//! rule broken, `MailFlaw`): a ceiling one too high, a count below 0, a purge of every day, an hour window with its edge in it, a refusal
//! that is recorded, a daily cap that is not checked, a row that keeps sends older than a day, a refund that takes every equal entry, a
//! first send that is checked, a failing store that reads as "taken", a purge of one log that purges the other.

use std::sync::Arc;

use crate::mail_guard::{MailGuard, SendKey};
use crate::testing::{
    Doubles, InMemoryMailGuard, MailFlaw, ManualClock, block_on,
    contract_mail_guard_failing_store_is_an_error, port_contract_mail_guard,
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

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let store = InMemoryMailGuard::new();
    block_on(port_contract_mail_guard(&store, &store));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_mail_guard(
        ports.mail_guard.as_ref(),
        doubles.mail_guard.as_ref(),
    ));
}

#[test]
fn a_failing_store_is_an_error_on_every_method_and_the_double_works_again_after() {
    let store = InMemoryMailGuard::new();
    block_on(contract_mail_guard_failing_store_is_an_error(
        &store,
        &|error| store.fail_with(error),
    ));
    block_on(port_contract_mail_guard(&store, &store));
}

#[test]
fn an_unwired_port_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let store = ports.mail_guard.as_ref();
    let now = crate::testing::mail_guard_base_instant();
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "mail_guard",
            operation,
        })
    };
    assert_eq!(
        block_on(store.take_day_slot(now, 10)).unwrap_err(),
        nw("take_day_slot"),
        "a limit nobody wired is an error: the mail is refused, never sent"
    );
    assert_eq!(
        block_on(store.reserve_send(&SendKey::Address("k".into()), now, 3, 10)).unwrap_err(),
        nw("reserve_send")
    );
}

fn red(flaw: MailFlaw) -> String {
    let store = InMemoryMailGuard::planted(flaw);
    panic_text(|| {
        block_on(async {
            port_contract_mail_guard(&store, &store).await;
            contract_mail_guard_failing_store_is_an_error(&store, &|error| store.fail_with(error))
                .await;
        });
    })
    .unwrap_or_else(|| panic!("the contract passed on a store with the flaw {flaw:?}"))
}

#[test]
fn every_flaw_turns_the_contract_red_with_the_rule_it_breaks() {
    for (flaw, rule) in [
        (MailFlaw::CeilingOffByOne, "RULE day"),
        (MailFlaw::ReleaseGoesNegative, "RULE day"),
        (MailFlaw::PurgeDaysDeletesAll, "RULE day"),
        (MailFlaw::HourWindowInclusive, "RULE sends"),
        (MailFlaw::RefusalRecords, "RULE sends"),
        (MailFlaw::DayCapIgnored, "RULE sends"),
        (MailFlaw::SlideKeepsOldSends, "RULE sends"),
        (MailFlaw::RefundTakesAllEqual, "RULE refund"),
        (MailFlaw::FirstSendChecked, "RULE sends"),
        (MailFlaw::FailOpenDaySlot, "RULE fail-closed"),
        (MailFlaw::PurgeBothLogs, "RULE purge"),
    ] {
        let text = red(flaw);
        assert!(
            text.contains(rule),
            "{flaw:?} was caught by {text:?}, not by {rule}"
        );
    }
}

#[allow(dead_code)]
fn the_port_is_object_safe(port: &dyn MailGuard) {
    let _ = port;
}
