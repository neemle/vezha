//! The contract suite of the audit retention port (VEZHA-29 S-RAW-13): `port_contract_audit_retention(port, fixture)`. It runs against the
//! in-memory double in this crate's tests and, unchanged, against the Postgres adapter on a disposable database (the adapter's
//! `tests/audit_retention_contract.rs`). The rows are evidence, so the sections pin what a batch may NOT do as much as what it does: never
//! a row that is not due, never more than the limit, never a row of the other class, never a row another session holds.

use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;

use crate::audit_retention::{AuditRetention, MCP_RETENTION_DAYS, RowClass, RunBounds};

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait RetentionFixture: Send + Sync {
    /// Removes every audit row.
    async fn clear(&self);
    /// Adds a row of `action`, `age_secs` seconds old; its id.
    async fn add(&self, action: &str, age_secs: i64) -> Uuid;
    /// The ids of the rows that are left.
    async fn remaining(&self) -> Vec<Uuid>;
    /// Another session takes the row `id` for update and holds it until [`RetentionFixture::release`].
    async fn hold(&self, id: Uuid);
    /// Ends every hold.
    async fn release(&self);
    /// Makes the port's session refuse to open (a database that cannot be reached), or stops doing so.
    async fn set_unreachable(&self, unreachable: bool);
    /// Makes every delete fail (a planted trigger), or stops doing so.
    async fn set_deletes_fail(&self, fail: bool);
}

const DAY: i64 = 86_400;

/// The bounds a contract run asks for.
pub fn contract_bounds() -> RunBounds {
    RunBounds {
        statement_timeout: Duration::from_secs(30),
        lock_timeout: Duration::from_secs(5),
        connect_limit: Duration::from_secs(10),
    }
}

/// Runs every section on `port`.
pub async fn port_contract_audit_retention(port: &dyn AuditRetention, fx: &dyn RetentionFixture) {
    contract_the_ordinary_class_goes_after_the_days(port, fx).await;
    contract_the_mcp_class_is_kept_for_the_longer_of_the_days_and_180(port, fx).await;
    contract_a_batch_is_bounded_oldest_first_and_short_at_the_end(port, fx).await;
    contract_a_class_never_touches_the_other(port, fx).await;
    contract_the_edge_of_the_cutoff(port, fx).await;
    contract_a_held_row_is_skipped_not_waited_for(port, fx).await;
    contract_count_due(port, fx).await;
    contract_the_session_holds_the_bounds_it_was_asked_for(port).await;
    contract_failures_are_errors_and_delete_nothing(port, fx).await;
}

async fn contract_the_session_holds_the_bounds_it_was_asked_for(port: &dyn AuditRetention) {
    let mut run = port
        .open_run(RunBounds {
            statement_timeout: Duration::from_millis(300),
            lock_timeout: Duration::from_secs(5),
            connect_limit: Duration::from_secs(10),
        })
        .await
        .expect("open");
    assert_eq!(
        run.bounds().await.expect("bounds"),
        ("300ms".to_string(), "5s".to_string()),
        "the session runs under the bounds the run asked for"
    );
    // zero would mean "no bound" to the server: a run that asks for it gets one millisecond
    let mut run = port
        .open_run(RunBounds {
            statement_timeout: Duration::ZERO,
            lock_timeout: Duration::ZERO,
            connect_limit: Duration::from_secs(10),
        })
        .await
        .expect("open");
    assert_eq!(
        run.bounds().await.expect("bounds"),
        ("1ms".to_string(), "1ms".to_string()),
        "a zero bound is one millisecond, never none"
    );
}

async fn contract_the_ordinary_class_goes_after_the_days(
    port: &dyn AuditRetention,
    fx: &dyn RetentionFixture,
) {
    fx.clear().await;
    let old = fx.add("TerminalOpen", 40 * DAY).await;
    let older = fx.add("ServiceRestart", 400 * DAY).await;
    let young = fx.add("TerminalOpen", 10 * DAY).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    let deleted = run
        .delete_batch(RowClass::Ordinary, 30, 100)
        .await
        .expect("batch");
    assert_eq!(deleted, 2, "the two rows older than 30 days");
    let left = fx.remaining().await;
    assert_eq!(left, vec![young], "{old:?} {older:?} are gone");
    // nothing more is due: a short batch
    assert_eq!(
        run.delete_batch(RowClass::Ordinary, 30, 100)
            .await
            .expect("again"),
        0
    );
}

async fn contract_the_mcp_class_is_kept_for_the_longer_of_the_days_and_180(
    port: &dyn AuditRetention,
    fx: &dyn RetentionFixture,
) {
    let keep = i64::from(MCP_RETENTION_DAYS);
    fx.clear().await;
    let at_100 = fx.add("McpCall", 100 * DAY).await;
    let at_200 = fx.add("McpTokenCreate", 200 * DAY).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    // a global setting of 30 days: an Mcp row is kept for 180, not 30
    let deleted = run
        .delete_batch(RowClass::Mcp, 30, 100)
        .await
        .expect("batch");
    assert_eq!(deleted, 1, "only the Mcp row older than 180 days");
    assert_eq!(fx.remaining().await, vec![at_100]);
    // a global setting LONGER than 180 days keeps them as long as everything else
    fx.clear().await;
    let at_300 = fx.add("McpCall", (keep + 120) * DAY).await;
    let deleted = run
        .delete_batch(RowClass::Mcp, 365, 100)
        .await
        .expect("batch");
    assert_eq!(deleted, 0, "365 days outlives the 180");
    assert_eq!(fx.remaining().await, vec![at_300]);
    let deleted = run
        .delete_batch(RowClass::Mcp, 200, 100)
        .await
        .expect("batch");
    assert_eq!(deleted, 1, "300 days is older than 200");
    let _ = at_200;
}

async fn contract_a_batch_is_bounded_oldest_first_and_short_at_the_end(
    port: &dyn AuditRetention,
    fx: &dyn RetentionFixture,
) {
    fx.clear().await;
    let mut ids = Vec::new();
    // five due rows of different ages, the oldest first in `ids`
    for n in (0..5).rev() {
        ids.push(fx.add("TerminalOpen", (40 + n) * DAY).await);
    }
    let survivor = fx.add("TerminalOpen", DAY).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    let first = run
        .delete_batch(RowClass::Ordinary, 30, 2)
        .await
        .expect("first");
    assert_eq!(first, 2, "a full batch is exactly the limit");
    let left = fx.remaining().await;
    assert_eq!(left.len(), 4);
    assert!(
        !left.contains(&ids[0]) && !left.contains(&ids[1]),
        "the two OLDEST went first"
    );
    let second = run
        .delete_batch(RowClass::Ordinary, 30, 2)
        .await
        .expect("second");
    assert_eq!(second, 2);
    let third = run
        .delete_batch(RowClass::Ordinary, 30, 2)
        .await
        .expect("third");
    assert_eq!(third, 1, "a short batch: nothing more is due");
    assert_eq!(fx.remaining().await, vec![survivor]);
    let none = run
        .delete_batch(RowClass::Ordinary, 30, 2)
        .await
        .expect("none");
    assert_eq!(none, 0);
}

async fn contract_a_class_never_touches_the_other(
    port: &dyn AuditRetention,
    fx: &dyn RetentionFixture,
) {
    fx.clear().await;
    let ordinary = fx.add("TerminalOpen", 500 * DAY).await;
    let mcp = fx.add("McpCall", 500 * DAY).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    assert_eq!(
        run.delete_batch(RowClass::Mcp, 30, 100).await.expect("mcp"),
        1
    );
    assert_eq!(
        fx.remaining().await,
        vec![ordinary],
        "the ordinary row stays"
    );
    assert_eq!(
        run.delete_batch(RowClass::Ordinary, 30, 100)
            .await
            .expect("ordinary"),
        1
    );
    assert!(fx.remaining().await.is_empty());
    let _ = mcp;
    // an action that merely CONTAINS Mcp, or starts with a lower-case mcp, is an ordinary row
    fx.clear().await;
    let inside = fx.add("RevokeMcpToken", 500 * DAY).await;
    let lower = fx.add("mcpcall", 500 * DAY).await;
    let exact = fx.add("Mcp", 500 * DAY).await;
    assert_eq!(
        run.delete_batch(RowClass::Mcp, 30, 100).await.expect("mcp"),
        1,
        "only the action that starts with `Mcp`"
    );
    assert_eq!(
        {
            let mut left = fx.remaining().await;
            left.sort();
            left
        },
        {
            let mut want = vec![inside, lower];
            want.sort();
            want
        }
    );
    let _ = exact;
}

async fn contract_the_edge_of_the_cutoff(port: &dyn AuditRetention, fx: &dyn RetentionFixture) {
    fx.clear().await;
    // an hour either side of 30 days (the clock moves while the test runs: an hour is far from any delay)
    let just_inside = fx.add("TerminalOpen", 30 * DAY - 3_600).await;
    let just_outside = fx.add("TerminalOpen", 30 * DAY + 3_600).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    assert_eq!(
        run.delete_batch(RowClass::Ordinary, 30, 100)
            .await
            .expect("batch"),
        1
    );
    assert_eq!(fx.remaining().await, vec![just_inside]);
    let _ = just_outside;
}

async fn contract_a_held_row_is_skipped_not_waited_for(
    port: &dyn AuditRetention,
    fx: &dyn RetentionFixture,
) {
    fx.clear().await;
    let held = fx.add("TerminalOpen", 90 * DAY).await;
    let free = fx.add("TerminalOpen", 80 * DAY).await;
    fx.hold(held).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    let deleted = run
        .delete_batch(RowClass::Ordinary, 30, 100)
        .await
        .expect("a held row is skipped, the batch does not wait");
    assert_eq!(deleted, 1);
    assert_eq!(
        fx.remaining().await,
        vec![held],
        "the held row is still there"
    );
    fx.release().await;
    assert_eq!(
        run.delete_batch(RowClass::Ordinary, 30, 100)
            .await
            .expect("after the release"),
        1
    );
    assert!(fx.remaining().await.is_empty());
    let _ = free;
}

async fn contract_count_due(port: &dyn AuditRetention, fx: &dyn RetentionFixture) {
    fx.clear().await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    let empty = run.count_due(30).await.expect("count");
    assert_eq!((empty.rows, empty.oldest), (0, None), "nothing is due");
    fx.add("TerminalOpen", 40 * DAY).await;
    fx.add("TerminalOpen", 50 * DAY).await;
    fx.add("TerminalOpen", 5 * DAY).await;
    fx.add("McpCall", 100 * DAY).await; // not due: kept 180 days
    fx.add("McpCall", 200 * DAY).await; // due
    let due = run.count_due(30).await.expect("count");
    assert_eq!(due.rows, 3, "two ordinary and one Mcp row are due");
    assert!(due.oldest.is_some(), "and the oldest of them is named");
    // counting deletes nothing
    assert_eq!(fx.remaining().await.len(), 5);
    let wide = run.count_due(365).await.expect("count");
    assert_eq!((wide.rows, wide.oldest), (0, None));
}

async fn contract_failures_are_errors_and_delete_nothing(
    port: &dyn AuditRetention,
    fx: &dyn RetentionFixture,
) {
    fx.clear().await;
    let due = fx.add("TerminalOpen", 90 * DAY).await;
    fx.set_deletes_fail(true).await;
    let mut run = port.open_run(contract_bounds()).await.expect("open");
    run.delete_batch(RowClass::Ordinary, 30, 100)
        .await
        .expect_err("a failing delete is an error, never a count");
    assert_eq!(
        fx.remaining().await,
        vec![due],
        "a failed batch deleted nothing"
    );
    fx.set_deletes_fail(false).await;
    fx.set_unreachable(true).await;
    assert!(
        port.open_run(contract_bounds()).await.is_err(),
        "a database that cannot be reached is an error"
    );
    fx.set_unreachable(false).await;
}
