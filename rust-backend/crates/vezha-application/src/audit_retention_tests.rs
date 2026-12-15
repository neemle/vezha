//! VEZHA-29 S-RAW-13: the audit retention port. The double passes its own contract; then each plant breaks ONE rule in a wrapper of the
//! double and the suite must turn red. A retention delete that is not bounded, not ordered or not classed destroys evidence, so the suite
//! is held to its power to catch each of those.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use async_trait::async_trait;

use crate::audit_retention::{
    AuditRetention, Due, MCP_RETENTION_DAYS, RetentionRun, RowClass, RunBounds,
};
use crate::testing::{
    InMemoryAuditRetention, ManualClock, block_on, port_contract_audit_retention,
};
use crate::unwired::Unwired;

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

fn double() -> Arc<InMemoryAuditRetention> {
    Arc::new(InMemoryAuditRetention::new(Arc::new(ManualClock::at_unix(
        1_798_761_600,
    ))))
}

#[test]
fn the_double_passes_the_audit_retention_contract() {
    let store = double();
    block_on(port_contract_audit_retention(&*store, &*store));
}

#[test]
fn the_mcp_class_keeps_the_longer_of_the_global_days_and_the_constant() {
    assert_eq!(MCP_RETENTION_DAYS, 180);
    assert_eq!(RowClass::Ordinary.keep_days(30), 30);
    assert_eq!(RowClass::Mcp.keep_days(30), 180);
    assert_eq!(RowClass::Mcp.keep_days(180), 180);
    assert_eq!(RowClass::Mcp.keep_days(365), 365);
    assert_eq!(RowClass::Mcp.keep_days(36_500), 36_500);
    assert_eq!(RowClass::Ordinary.keep_days(1), 1);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plant {
    Unbroken,
    /// the limit of a batch is multiplied by ten
    IgnoresTheLimit,
    /// the `Mcp` class deletes the ordinary class
    McpDeletesOrdinary,
    /// the cutoff is a day late
    CutoffADayLate,
    /// the count says nothing is due
    CountsNothing,
    /// a failed delete is a batch of nothing
    SwallowsDeleteErrors,
    /// a batch answers one more than it deleted
    CountsOneTooMany,
    /// a session that cannot be opened is an empty session that deletes nothing and fails nothing
    OpenNeverFails,
    /// a batch answers the limit whatever it deleted
    AlwaysAFullBatch,
    /// the session reports no bounds (a run that is not bounded by the database)
    BoundsNotSet,
}

struct Broken {
    inner: Arc<InMemoryAuditRetention>,
    plant: Plant,
}

struct BrokenRun {
    inner: Box<dyn RetentionRun>,
    plant: Plant,
}

struct NullRun;

#[async_trait]
impl RetentionRun for NullRun {
    async fn count_due(&mut self, _days: i32) -> Result<Due, String> {
        Ok(Due {
            rows: 0,
            oldest: None,
        })
    }
    async fn delete_batch(&mut self, _: RowClass, _: i32, _: i64) -> Result<u64, String> {
        Ok(0)
    }
    async fn bounds(&mut self) -> Result<(String, String), String> {
        Ok(("0".to_string(), "0".to_string()))
    }
}

#[async_trait]
impl AuditRetention for Broken {
    async fn open_run(&self, bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String> {
        match self.inner.open_run(bounds).await {
            Ok(inner) => Ok(Box::new(BrokenRun {
                inner,
                plant: self.plant,
            })),
            Err(_) if self.plant == Plant::OpenNeverFails => Ok(Box::new(NullRun)),
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl RetentionRun for BrokenRun {
    async fn count_due(&mut self, days: i32) -> Result<Due, String> {
        let mut due = self.inner.count_due(days).await?;
        if self.plant == Plant::CountsNothing {
            due.rows = 0;
            due.oldest = None;
        }
        Ok(due)
    }

    async fn delete_batch(
        &mut self,
        class: RowClass,
        days: i32,
        limit: i64,
    ) -> Result<u64, String> {
        let (class, days, limit) = match self.plant {
            Plant::IgnoresTheLimit => (class, days, limit * 10),
            Plant::McpDeletesOrdinary if class == RowClass::Mcp => {
                (RowClass::Ordinary, days, limit)
            }
            Plant::CutoffADayLate => (class, days + 1, limit),
            _ => (class, days, limit),
        };
        let result = self.inner.delete_batch(class, days, limit).await;
        match (self.plant, result) {
            (Plant::SwallowsDeleteErrors, Err(_)) => Ok(0),
            (Plant::CountsOneTooMany, Ok(n)) => Ok(n + 1),
            (Plant::AlwaysAFullBatch, Ok(_)) => Ok(u64::try_from(limit).unwrap_or(0)),
            (_, other) => other,
        }
    }

    async fn bounds(&mut self) -> Result<(String, String), String> {
        let bounds = self.inner.bounds().await?;
        if self.plant == Plant::BoundsNotSet {
            return Ok(("0".to_string(), "0".to_string()));
        }
        Ok(bounds)
    }
}

fn caught(plant: Plant) -> Option<String> {
    let inner = double();
    let broken = Broken {
        inner: inner.clone(),
        plant,
    };
    panic_text(|| block_on(port_contract_audit_retention(&broken, &*inner)))
}

#[test]
fn an_unbroken_wrapper_passes() {
    assert_eq!(caught(Plant::Unbroken), None);
}

#[test]
fn every_plant_turns_the_audit_retention_contract_red() {
    for plant in [
        Plant::IgnoresTheLimit,
        Plant::McpDeletesOrdinary,
        Plant::CutoffADayLate,
        Plant::CountsNothing,
        Plant::SwallowsDeleteErrors,
        Plant::CountsOneTooMany,
        Plant::OpenNeverFails,
        Plant::AlwaysAFullBatch,
        Plant::BoundsNotSet,
    ] {
        assert!(
            caught(plant).is_some(),
            "{plant:?} survived the audit retention contract"
        );
    }
}

#[test]
fn the_unwired_port_refuses_to_open_a_run() {
    let port: &dyn AuditRetention = &Unwired;
    let error = block_on(port.open_run(crate::testing::contract_bounds()))
        .map(|_| ())
        .expect_err("never a session");
    assert!(error.contains("audit_retention"), "{error}");
}

#[test]
fn the_double_records_the_bounds_each_run_asked_for() {
    let store = double();
    let bounds = crate::testing::contract_bounds();
    block_on(store.open_run(bounds)).map(|_| ()).expect("open");
    assert_eq!(store.opened(), vec![bounds]);
}
