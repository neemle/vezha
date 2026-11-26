//! TEST-ONLY fault injection for the atomicity tests of VEZHA-33 (S1; the later slices reuse it).
//!
//! A multi-statement write is atomic when a failure of ANY of its statements leaves nothing of the
//! others behind. The suite proves it with two techniques, both here:
//!
//! * [`plant_failure`]: a trigger on the table of the SECOND statement that raises an exception
//!   (the technique of `vezha106_qa`'s group delete). [`assert_atomic_under_planted_failure`] is the
//!   whole pattern: probe, plant, run the operation (it must fail), probe again (nothing changed),
//!   remove the trigger, run it again (it must succeed and change what the probe reads).
//! * [`cuttable_pool`]: a pool whose connections go through `FaultyPostgres::forwarding`, so a test can
//!   `cut()` the database in the MIDDLE of a transaction (a connection that dies between two
//!   statements, or between the last statement and the commit) and `restore()` it for the retry.
//!
//! Nothing here touches production code.

use super::db_fault_harness::FaultyPostgres;
use super::*;
use crate::pg_pool::PoolConfig;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Makes the names of the planted objects unique within a database.
static PLANTED: AtomicUsize = AtomicUsize::new(0);

/// A failure planted on a table; [`remove`](PlantedFailure::remove) takes it out again.
pub(crate) struct PlantedFailure {
    table: String,
    trigger: String,
    function: String,
}

/// Plants a trigger on `table` that makes every `event` (`INSERT`, `UPDATE` or `DELETE`, one row at
/// a time, before the row is written) fail with `planted failure`.
pub(crate) async fn plant_failure(
    client: &tokio_postgres::Client,
    table: &str,
    event: &str,
) -> PlantedFailure {
    assert!(
        matches!(event, "INSERT" | "UPDATE" | "DELETE"),
        "an event is INSERT, UPDATE or DELETE: {event}"
    );
    assert!(
        table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "a plain table name: {table}"
    );
    let n = PLANTED.fetch_add(1, Ordering::SeqCst);
    let planted = PlantedFailure {
        table: table.to_string(),
        trigger: format!("planted_trigger_{n}"),
        function: format!("planted_fail_{n}"),
    };
    client
        .batch_execute(&format!(
            "CREATE FUNCTION {f}() RETURNS trigger LANGUAGE plpgsql AS \
             $body$ BEGIN RAISE EXCEPTION 'planted failure'; END $body$; \
             CREATE TRIGGER {t} BEFORE {event} ON {table} \
             FOR EACH ROW EXECUTE FUNCTION {f}();",
            f = planted.function,
            t = planted.trigger,
        ))
        .await
        .expect("the failure can be planted");
    planted
}

impl PlantedFailure {
    /// Takes the trigger and its function out again.
    pub(crate) async fn remove(self, client: &tokio_postgres::Client) {
        client
            .batch_execute(&format!(
                "DROP TRIGGER {t} ON {table}; DROP FUNCTION {f}();",
                t = self.trigger,
                table = self.table,
                f = self.function,
            ))
            .await
            .expect("the planted failure can be removed");
    }
}

/// The pattern. `probe` reads what the operation changes (a count, a status, a list) as a string;
/// `action` is the operation under test (a handler call, a function of the pool) and answers whether it
/// succeeded. With a failure planted on `table`'s `event` the action must fail and `probe` must read
/// what it read before (all or nothing); with the failure removed the action must succeed and `probe`
/// must read something else (it is not vacuous: the action does change what the probe reads).
///
/// Returns what the probe read before and after the successful run.
pub(crate) async fn assert_atomic_under_planted_failure<A, AF, P, PF>(
    admin: &tokio_postgres::Client,
    table: &str,
    event: &str,
    what: &str,
    probe: P,
    action: A,
) -> (String, String)
where
    A: Fn() -> AF,
    AF: Future<Output = bool>,
    P: Fn() -> PF,
    PF: Future<Output = String>,
{
    let before = probe().await;
    let planted = plant_failure(admin, table, event).await;
    let failed = !action().await;
    let after_failure = probe().await;
    planted.remove(admin).await;
    assert!(
        failed,
        "{what}: the action must fail while a failure is planted on {table} ({event})"
    );
    assert_eq!(
        after_failure, before,
        "{what}: a failure on {table} ({event}) left a part of the operation behind"
    );
    assert!(
        action().await,
        "{what}: the retry, with the failure removed, must succeed"
    );
    let after_retry = probe().await;
    assert_ne!(
        after_retry, before,
        "{what}: the successful run changed nothing the probe reads (the probe is vacuous)"
    );
    (before, after_retry)
}

/// A pool whose connections reach the database through a proxy a test can cut and restore.
pub(crate) struct CuttablePool {
    pub(crate) proxy: FaultyPostgres,
    pub(crate) pool: PgPool,
}

/// A pool of `size` places on `database_url`, behind `FaultyPostgres::forwarding`.
pub(crate) async fn cuttable_pool(database_url: &str, size: usize) -> CuttablePool {
    let proxy = FaultyPostgres::forwarding(database_url).await;
    let pool = PgPool::with_config(proxy.url(), "cuttable", PoolConfig::new(size))
        .await
        .expect("the proxy forwards to the database");
    CuttablePool { proxy, pool }
}
