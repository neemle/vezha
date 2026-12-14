//! VEZHA-29 S-RAW-13: the audit log port. The double passes its own contract; then the contract is held to its power to turn RED: each plant
//! below breaks ONE rule in a wrapper of the double (everything else is the double) and asserts that the suite fails and on which section.
//! A flaw the suite lets through is a hole in the suite, and the Postgres adapter (which runs the same suite) would be free to have it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime;

use crate::audit_log::{AuditEntry, AuditLog, AuditPage, AuditWindow, PageError, age_secs_between};
use crate::repo::RepoError;
use crate::testing::{InMemoryAuditLog, ManualClock, block_on, port_contract_audit_log};
use crate::unwired::Unwired;

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

fn double() -> Arc<InMemoryAuditLog> {
    Arc::new(InMemoryAuditLog::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))))
}

#[test]
fn the_double_passes_the_audit_log_contract() {
    let log = double();
    block_on(port_contract_audit_log(&*log, &*log));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plant {
    /// no flaw: the wrapper behaves as the double (the contract must pass it)
    Unbroken,
    /// a write answers Ok and stores nothing (the pipeline that loses rows and says so to nobody)
    OkWithoutStoring,
    /// a write is stored twice
    StoresTwice,
    /// a refused write answers Ok (the caller would never count the loss)
    SwallowsRefusals,
    /// the page comes oldest first
    OldestFirst,
    /// the window ends are exclusive
    ExclusiveEnds,
    /// the total is the length of the page
    TotalIsThePage,
    /// the offset is ignored
    OffsetIgnored,
    /// the actor's e-mail is never read
    NoEmails,
    /// a row without metadata reads as an empty text instead of `{}`
    NoMetadataIsEmptyText,
    /// the age of every row is zero
    AgeIsZero,
    /// metadata that is not JSON is stored anyway (the wrapper hands the double a valid text)
    AcceptsNonJson,
    /// the limit is ignored
    LimitIgnored,
}

struct Broken {
    inner: Arc<InMemoryAuditLog>,
    plant: Plant,
}

#[async_trait]
impl AuditLog for Broken {
    async fn append(&self, entry: &AuditEntry) -> Result<(), RepoError> {
        match self.plant {
            Plant::OkWithoutStoring => Ok(()),
            Plant::StoresTwice => {
                self.inner.append(entry).await?;
                self.inner.append(entry).await
            }
            Plant::SwallowsRefusals => self.inner.append(entry).await.or(Ok(())),
            Plant::AcceptsNonJson => {
                let mut valid = entry.clone();
                if valid.metadata_json.is_some() {
                    valid.metadata_json = Some("{}".to_string());
                }
                self.inner.append(&valid).await
            }
            _ => self.inner.append(entry).await,
        }
    }

    async fn page(
        &self,
        cluster_id: Uuid,
        window: &AuditWindow,
        limit: i64,
        offset: i64,
    ) -> Result<AuditPage, PageError> {
        let (limit, offset) = match self.plant {
            Plant::OffsetIgnored => (limit, 0),
            Plant::LimitIgnored => (1000, offset),
            _ => (limit, offset),
        };
        let mut page = self.inner.page(cluster_id, window, limit, offset).await?;
        match self.plant {
            Plant::OldestFirst => page.items.reverse(),
            Plant::ExclusiveEnds => {
                let strict = *window;
                page.items.retain(|r| {
                    strict.from.is_none_or(|f| r.created_at > f)
                        && strict.to.is_none_or(|t| r.created_at < t)
                });
                page.total = i64::try_from(page.items.len()).unwrap_or(0);
            }
            Plant::TotalIsThePage => page.total = i64::try_from(page.items.len()).unwrap_or(0),
            Plant::NoEmails => page.items.iter_mut().for_each(|r| r.actor_email = None),
            Plant::NoMetadataIsEmptyText => page.items.iter_mut().for_each(|r| {
                if r.metadata_text == "{}" {
                    r.metadata_text = String::new();
                }
            }),
            Plant::AgeIsZero => page.items.iter_mut().for_each(|r| r.age_secs = 0),
            _ => {}
        }
        Ok(page)
    }
}

fn caught(plant: Plant) -> Option<String> {
    let inner = double();
    let broken = Broken {
        inner: inner.clone(),
        plant,
    };
    panic_text(|| block_on(port_contract_audit_log(&broken, &*inner)))
}

#[test]
fn an_unbroken_wrapper_passes() {
    assert_eq!(caught(Plant::Unbroken), None);
}

#[test]
fn every_plant_turns_the_audit_log_contract_red() {
    for plant in [
        Plant::OkWithoutStoring,
        Plant::StoresTwice,
        Plant::SwallowsRefusals,
        Plant::OldestFirst,
        Plant::ExclusiveEnds,
        Plant::TotalIsThePage,
        Plant::OffsetIgnored,
        Plant::NoEmails,
        Plant::NoMetadataIsEmptyText,
        Plant::AgeIsZero,
        Plant::AcceptsNonJson,
        Plant::LimitIgnored,
    ] {
        assert!(
            caught(plant).is_some(),
            "{plant:?} survived the audit log contract"
        );
    }
}

#[test]
fn the_unwired_port_refuses_every_call_and_names_itself() {
    let port: &dyn AuditLog = &Unwired;
    let entry = AuditEntry {
        cluster_id: Uuid::nil(),
        actor_id: Uuid::nil(),
        action: "X".into(),
        resource_type: "Y".into(),
        resource_id: None,
        metadata_json: None,
        ip: None,
    };
    let error = block_on(port.append(&entry)).expect_err("never Ok");
    assert!(matches!(error, RepoError::NotWired(_)), "{error:?}");
    assert!(error.to_string().contains("audit_log"), "{error}");
    let error =
        block_on(port.page(Uuid::nil(), &AuditWindow::default(), 1, 0)).expect_err("never Ok");
    assert!(matches!(error.error, RepoError::NotWired(_)), "{error:?}");
}

#[test]
fn the_age_is_the_difference_rounded_to_the_nearest_second_halves_away_from_zero() {
    let s = 1_000_000_i128;
    assert_eq!(age_secs_between(10 * s, 10 * s), 0);
    assert_eq!(age_secs_between(10 * s + 499_999, 10 * s), 0);
    assert_eq!(
        age_secs_between(10 * s + 500_000, 10 * s),
        1,
        "a half goes up"
    );
    assert_eq!(age_secs_between(10 * s + 1_499_999, 10 * s), 1);
    assert_eq!(age_secs_between(10 * s + 1_500_000, 10 * s), 2);
    // a row from the future is negative, a half goes away from zero (numeric to bigint)
    assert_eq!(age_secs_between(10 * s, 10 * s + 499_999), 0);
    assert_eq!(age_secs_between(10 * s, 10 * s + 500_000), -1);
    assert_eq!(age_secs_between(10 * s, 12 * s), -2);
    let _ = datetime::unix_secs;
}
