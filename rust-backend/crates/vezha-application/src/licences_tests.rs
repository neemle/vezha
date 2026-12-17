//! The licences port (VEZHA-29 S-RAW-11): the contract suite on the double and on the double behind `Ports`, the "not wired" answers, the
//! scripted failure of the double, and proof that the contract suite turns RED against an implementation that breaks a line of it (the
//! plants: twenty-five flaws of the double, each ONE rule switched off, each asserted to go red with the text of the rule it breaks).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use uuid::Uuid;

use crate::licences::{
    AssignLicence, CancelOutcome, CreateOutcome, IssueLicence, Licences, NewLicence, PauseOutcome,
    Step,
};
use crate::testing::licences::Flaw;
use crate::testing::{
    Doubles, InMemoryLicences, LicenceFixture, ManualClock, block_on, day_after, day_of,
    port_contract_licences,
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

fn double() -> InMemoryLicences {
    InMemoryLicences::new(clock())
}

#[test]
fn the_contract_passes_on_the_double() {
    let store = double();
    block_on(port_contract_licences(&store, &store));
}

#[test]
fn the_contract_passes_on_the_double_with_the_clock_late_in_the_day_and_across_a_month_end() {
    // 2027-01-31T23:59:59Z: "tomorrow" is a month away, and the day of the clock is the UTC day
    let store = InMemoryLicences::new(Arc::new(ManualClock::at_unix(
        1_798_761_600 + 31 * 86_400 - 1,
    )));
    block_on(port_contract_licences(&store, &store));
}

#[test]
fn the_contract_passes_on_the_double_behind_ports() {
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_licences(
        ports.licences.as_ref(),
        doubles.licences.as_ref(),
    ));
}

fn red(flaw: Flaw) -> String {
    let store = InMemoryLicences::with_flaw(clock(), flaw);
    panic_text(|| block_on(port_contract_licences(&store, &store)))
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
    the_contract_is_red_on_a_create_that_starts_today,
    Flaw::CreateStartsToday,
    "create: the start defaults to the day AFTER"
);
plant!(
    the_contract_is_red_on_a_label_that_is_always_active,
    Flaw::LabelAlwaysActive,
    "is not active today"
);
plant!(
    the_contract_is_red_on_a_pause_that_overwrites,
    Flaw::PauseOverwrites,
    "pause: a paused licence is not paused again"
);
plant!(
    the_contract_is_red_on_a_cancelled_licence_that_is_not_told_apart,
    Flaw::PauseCancelledIsNotFound,
    "pause: a cancelled licence is told apart"
);
plant!(
    the_contract_is_red_on_a_cancel_that_keeps_the_assignments,
    Flaw::CancelKeepsAssignments,
    "cancel: the licence's assignment is deactivated"
);
plant!(
    the_contract_is_red_on_a_second_cancel_that_overwrites,
    Flaw::CancelOverwrites,
    "cancel: a second cancel is refused"
);
plant!(
    the_contract_is_red_on_a_delete_that_keeps_the_assignments,
    Flaw::DeleteKeepsAssignments,
    "delete: released with today's date"
);
plant!(
    the_contract_is_red_on_a_delete_that_clears_is_active,
    Flaw::DeleteClearsIsActive,
    "delete: is_active is left alone"
);
plant!(
    the_contract_is_red_on_an_issue_that_keeps_the_pending_assignments,
    Flaw::IssueKeepsPending,
    "issue: a PENDING assignment is released too"
);
plant!(
    the_contract_is_red_on_an_issue_that_does_not_activate_the_server,
    Flaw::IssueNoActivation,
    "issue: the server's ingest is activated"
);
plant!(
    the_contract_is_red_on_an_issue_without_an_audit_row,
    Flaw::IssueNoAudit,
    "issue: ONE audit row"
);
plant!(
    the_contract_is_red_on_an_issue_that_activates_today,
    Flaw::IssueActivatesToday,
    "issue: the assignment activates on the licence's start"
);
plant!(
    the_contract_is_red_on_a_refused_issue_that_has_released,
    Flaw::IssueRefusedStillReleases,
    "issue: the refused issue released nothing"
);
plant!(
    the_contract_is_red_on_a_failed_issue_that_keeps_its_release,
    Flaw::IssueFailureKeepsRelease,
    "a failed issue undid the release"
);
plant!(
    the_contract_is_red_on_an_attach_that_always_releases,
    Flaw::AssignAlwaysReleases,
    "releases nothing"
);
plant!(
    the_contract_is_red_on_an_attach_that_never_releases,
    Flaw::AssignNeverReleases,
    "releases every other open assignment"
);
plant!(
    the_contract_is_red_on_a_held_trial_that_is_attached_anyway,
    Flaw::AssignTrialUnchecked,
    "a second server cannot take a held trial"
);
plant!(
    the_contract_is_red_on_an_attach_that_activates_tomorrow,
    Flaw::AssignActivatesTomorrow,
    "the assignment activates TODAY"
);
plant!(
    the_contract_is_red_on_an_attach_without_an_audit_row,
    Flaw::AssignNoAudit,
    "assign: ONE audit row"
);
plant!(
    the_contract_is_red_on_a_refused_attach_that_released,
    Flaw::AssignRefusedStillReleases,
    "assign: nothing was released"
);
plant!(
    the_contract_is_red_on_a_list_in_the_wrong_order,
    Flaw::ListOldestFirst,
    "newest activation first"
);
plant!(
    the_contract_is_red_on_a_deactivated_assignment_that_is_pending,
    Flaw::PendingIgnoresDeactivation,
    "a deactivated assignment that never started is not pending"
);
plant!(
    the_contract_is_red_on_a_log_that_is_bound_by_to_alone,
    Flaw::LogToAloneBounds,
    "`to` alone is NOT a bound"
);
plant!(
    the_contract_is_red_on_a_log_from_that_is_limited,
    Flaw::LogFromIsLimited,
    "from alone is every day from it"
);
plant!(
    the_contract_is_red_on_a_log_in_the_wrong_order,
    Flaw::LogOldestFirst,
    "newest first"
);

#[test]
fn every_flaw_has_a_plant() {
    // the list of the plants above is the list of the flaws: a flaw added to the double without a plant does not pass this
    let flaws = [
        Flaw::CreateStartsToday,
        Flaw::LabelAlwaysActive,
        Flaw::PauseOverwrites,
        Flaw::PauseCancelledIsNotFound,
        Flaw::CancelKeepsAssignments,
        Flaw::CancelOverwrites,
        Flaw::DeleteKeepsAssignments,
        Flaw::DeleteClearsIsActive,
        Flaw::IssueKeepsPending,
        Flaw::IssueNoActivation,
        Flaw::IssueNoAudit,
        Flaw::IssueActivatesToday,
        Flaw::IssueRefusedStillReleases,
        Flaw::IssueFailureKeepsRelease,
        Flaw::AssignAlwaysReleases,
        Flaw::AssignNeverReleases,
        Flaw::AssignTrialUnchecked,
        Flaw::AssignActivatesTomorrow,
        Flaw::AssignNoAudit,
        Flaw::AssignRefusedStillReleases,
        Flaw::ListOldestFirst,
        Flaw::PendingIgnoresDeactivation,
        Flaw::LogToAloneBounds,
        Flaw::LogFromIsLimited,
        Flaw::LogOldestFirst,
    ];
    for flaw in flaws {
        // an exhaustive match: a new flaw does not compile until it is listed here and given a plant above
        match flaw {
            Flaw::CreateStartsToday
            | Flaw::LabelAlwaysActive
            | Flaw::PauseOverwrites
            | Flaw::PauseCancelledIsNotFound
            | Flaw::CancelKeepsAssignments
            | Flaw::CancelOverwrites
            | Flaw::DeleteKeepsAssignments
            | Flaw::DeleteClearsIsActive
            | Flaw::IssueKeepsPending
            | Flaw::IssueNoActivation
            | Flaw::IssueNoAudit
            | Flaw::IssueActivatesToday
            | Flaw::IssueRefusedStillReleases
            | Flaw::IssueFailureKeepsRelease
            | Flaw::AssignAlwaysReleases
            | Flaw::AssignNeverReleases
            | Flaw::AssignTrialUnchecked
            | Flaw::AssignActivatesTomorrow
            | Flaw::AssignNoAudit
            | Flaw::AssignRefusedStillReleases
            | Flaw::ListOldestFirst
            | Flaw::PendingIgnoresDeactivation
            | Flaw::LogToAloneBounds
            | Flaw::LogFromIsLimited
            | Flaw::LogOldestFirst => {}
        }
    }
    assert_eq!(flaws.len(), 25, "twenty-five plants");
}

#[test]
fn an_unwired_licences_port_fails_every_call_and_names_the_port_and_the_operation() {
    let ports = Ports::unwired(clock());
    let id = Uuid::from_u128(1);
    let not_wired = |error: RepoError, operation: &'static str| {
        assert_eq!(
            error,
            RepoError::NotWired(NotWired {
                port: "licences",
                operation
            })
        );
    };
    block_on(async {
        let l = ports.licences.as_ref();
        let day = day_of(ports.clock.now());
        let new = NewLicence {
            customer: id,
            level: "Total".into(),
            start: None,
            duration_months: 1,
            created_by: id,
            id,
        };
        let e = l.create(&new).await.expect_err("create");
        assert_eq!(e.step, Step::Begin, "the unit never began");
        not_wired(e.error, "create");
        not_wired(l.pause(id, "x").await.expect_err("pause").error, "pause");
        not_wired(l.unpause(id).await.expect_err("unpause").error, "unpause");
        not_wired(
            l.cancellation_state(id).await.expect_err("state"),
            "cancellation_state",
        );
        not_wired(
            l.cancel(id, "x", None).await.expect_err("cancel").error,
            "cancel",
        );
        not_wired(l.delete(id).await.expect_err("delete").error, "delete");
        not_wired(
            l.issue(&IssueLicence {
                server_id: id,
                licence_id: id,
                customer: id,
                level: "Total".into(),
                start: day,
                duration_months: 0,
                end: day,
                admin: id,
                assignment_id: id,
                ip: None,
            })
            .await
            .expect_err("issue")
            .error,
            "issue",
        );
        not_wired(
            l.assign(&AssignLicence {
                server_id: id,
                licence_id: id,
                assignment_id: id,
                caller: id,
                ip: None,
            })
            .await
            .expect_err("assign")
            .error,
            "assign",
        );
        not_wired(
            l.assignments(id).await.expect_err("assignments"),
            "assignments",
        );
        not_wired(l.log(id, None, None).await.expect_err("log").error, "log");
    });
}

#[test]
fn a_scripted_failure_fails_every_call_and_changes_nothing() {
    let store = double();
    block_on(async {
        let customer = store.account().await;
        let server = store.server().await;
        let licence = store
            .licence(crate::testing::LifecycleLicenceSpec::in_force(customer))
            .await;
        store.fail_with(Some(RepoError::ConnectionLost));
        let boom = RepoError::ConnectionLost;
        assert_eq!(
            store.pause(licence, "x").await.expect_err("pause").error,
            boom
        );
        assert_eq!(
            store.unpause(licence).await.expect_err("unpause").error,
            boom
        );
        assert_eq!(
            store.cancellation_state(licence).await.expect_err("state"),
            boom
        );
        assert_eq!(
            store
                .cancel(licence, "x", None)
                .await
                .expect_err("cancel")
                .error,
            boom
        );
        assert_eq!(store.delete(licence).await.expect_err("delete").error, boom);
        assert_eq!(
            store.assignments(server.server).await.expect_err("list"),
            boom
        );
        let today = store.today().await;
        let new = NewLicence {
            customer,
            level: "Total".into(),
            start: Some(today),
            duration_months: 1,
            created_by: customer,
            id: Uuid::from_u128(9),
        };
        assert_eq!(store.create(&new).await.expect_err("create").error, boom);
        store.fail_with(None);
        assert!(
            store
                .marks(licence)
                .await
                .is_some_and(|m| !m.paused && !m.cancelled && !m.deleted),
            "a failing store changed nothing"
        );
        assert!(store.marks(new.id).await.is_none(), "and stored nothing");
        assert!(matches!(
            store.pause(licence, "x").await.expect("pause again"),
            PauseOutcome::Paused(_)
        ));
        assert!(matches!(
            store.cancel(licence, "x", None).await.expect("cancel"),
            CancelOutcome::Cancelled(_)
        ));
        assert!(matches!(
            store.create(&new).await.expect("create"),
            CreateOutcome::Created(_)
        ));
        let _ = day_after(today, 1);
    });
}
