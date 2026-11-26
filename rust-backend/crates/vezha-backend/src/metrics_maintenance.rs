//! The skeleton that runs the partition manager, the rollup worker and the retention / vacuum
//! steps of the plain-PostgreSQL metrics storage (VEZHA-31, handoff D6). NOT started by anything
//! yet: the one line that would start it (`spawn_from_lookup`, next to the audit retention worker
//! in business-api) is the first step of a later slice, because `main.rs` is being edited by other
//! branches. Until then the production behaviour is unchanged by construction.
//!
//! The switch is `METRICS_MAINTENANCE` (`mode_from_value`): UNSET, blank, `off`, `false`, `0` = OFF
//! (today's behaviour, and the default); `on`, `true`, `1` = ON; anything else is OFF with an ERROR
//! line (the workers create and drop tables: an unclear value must not start them).
//!
//! Even when ON the workers act on a `Storage::Partitioned` metrics database only
//! (`metrics_partition::detect_storage`). On a TimescaleDB one (`Legacy`), on an ordinary table
//! (`Unpartitioned`, the test stand-ins) or on an empty database (`Absent`) a cycle does nothing
//! and the loop says so ONCE, so a release that contains the workers can run before any data moves
//! and a rollback is a connection string.
//!
//! One cycle (`maintenance_cycle`), each step on its own schedule in `run_loop`:
//!
//! * ensure the partitions of both tables (every 10 minutes and at start; the writer's retry in
//!   `metrics_partition` is the safety net between two runs);
//! * the rollup (every 15 seconds), only on the connection that holds the rollup advisory lock;
//! * the retention of the raw table (guarded by the rollup watermark) and of the rollup table;
//! * `VACUUM (ANALYZE)` of the closed partitions, once each.
//!
//! The worker runs under a supervisor (`supervise`): a panic is logged, counted and the worker
//! starts again after a delay.

#![allow(dead_code)] // the first slices are library code: the wiring is a later slice (TESTING.md)

use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use prometheus_client::metrics::counter::Counter;
use tracing::{error, info, warn};

use crate::datetime::Timestamp;
use crate::metrics_partition::{
    EnsureReport, PartitionSpec, Storage, db_now, detect_storage, ensure_at,
};
use crate::metrics_retention::{
    Cycle, DropOutcome, RollupGuard, RunLimits, Settings, retention_cycle, rollup_covered_up_to,
    settings_from_lookup, vacuum_closed,
};
use crate::metrics_rollup::{
    CycleLimits, CycleOutcome, RollupState, cycle_logged, try_become_leader,
};

pub(crate) const ENV_MODE: &str = "METRICS_MAINTENANCE";
const ENSURE_INTERVAL: Duration = Duration::from_secs(10 * 60);
const FIRST_RUN_DELAY: Duration = Duration::from_secs(30);
const RESTART_DELAY: Duration = Duration::from_secs(5 * 60);
const RECONNECT_DELAY: Duration = Duration::from_secs(60);

pub(crate) fn maintenance_panics() -> &'static Counter<u64, AtomicU64> {
    static PANICS: OnceLock<Counter<u64, AtomicU64>> = OnceLock::new();
    PANICS.get_or_init(Counter::default)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Off,
    On,
}

/// The value of `METRICS_MAINTENANCE`; `Err` carries the text for the log, the caller treats it as
/// `Mode::Off`.
pub(crate) fn mode_from_value(raw: Option<&str>) -> Result<Mode, String> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(Mode::Off);
    };
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(Mode::On),
        "off" | "false" | "0" | "no" => Ok(Mode::Off),
        _ => Err(format!(
            "{ENV_MODE} is not on or off: the metrics maintenance stays OFF"
        )),
    }
}

/// Which steps a cycle runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Steps {
    pub ensure: bool,
    pub rollup: bool,
    pub retention: bool,
    pub vacuum: bool,
}

impl Steps {
    pub(crate) const ALL: Steps = Steps {
        ensure: true,
        rollup: true,
        retention: true,
        vacuum: true,
    };
}

/// The state one worker connection carries between cycles.
#[derive(Debug, Default)]
pub(crate) struct Context {
    /// this connection holds the rollup advisory lock (a session lock: taken once)
    pub leader: bool,
    /// the first retention cycle of a start still owes its report
    pub first_retention_done: bool,
    /// the idle verdict was logged
    pub idle_logged: bool,
    /// the rollup's memory between cycles: the window that keeps failing, and the skip policy
    pub rollup: RollupState,
}

impl Context {
    /// A context with the rollup's skip policy (`METRICS_ROLLUP_SKIP_AFTER_FAILURES`).
    pub(crate) fn with_skip_after(skip_after: Option<u32>) -> Self {
        Self {
            rollup: RollupState::with_skip_after(skip_after),
            ..Self::default()
        }
    }
}

/// What one cycle did.
#[derive(Debug, Default)]
pub(crate) struct CycleReport {
    pub storage: Option<Storage>,
    /// the storage is not `Partitioned`: nothing was done
    pub idle: bool,
    pub ensured: Vec<(String, EnsureReport)>,
    pub rollup: Option<Result<CycleOutcome, String>>,
    pub raw_retention: Option<DropOutcome>,
    pub rollup_retention: Option<DropOutcome>,
    pub vacuumed: Vec<String>,
    /// every step error, for the log
    pub errors: Vec<String>,
}

/// One cycle at the database clock `now` on `client` (a connection with its run bounds set).
pub(crate) async fn maintenance_cycle(
    client: &tokio_postgres::Client,
    ctx: &mut Context,
    settings: &Settings,
    limits: &RunLimits,
    steps: Steps,
    now: Timestamp,
) -> CycleReport {
    let mut report = CycleReport::default();
    let storage = match detect_storage(client, crate::metrics_partition::RAW_TABLE).await {
        Ok(storage) => storage,
        Err(cause) => {
            report.errors.push(format!("storage detection: {cause}"));
            return report;
        }
    };
    report.storage = Some(storage);
    if storage != Storage::Partitioned {
        report.idle = true;
        if !ctx.idle_logged {
            ctx.idle_logged = true;
            info!(
                ?storage,
                "metrics maintenance idle: the metrics database is not the partitioned storage"
            );
        }
        return report;
    }
    let (raw, rollup) = (PartitionSpec::raw(), PartitionSpec::rollup());
    if steps.ensure {
        for spec in [&raw, &rollup] {
            match ensure_at(client, spec, now).await {
                Ok(done) => report.ensured.push((spec.parent().to_string(), done)),
                Err(cause) => report
                    .errors
                    .push(format!("ensure {}: {cause}", spec.parent())),
            }
        }
    }
    if steps.rollup {
        if !ctx.leader {
            match try_become_leader(client).await {
                Ok(won) => ctx.leader = won,
                Err(cause) => report.errors.push(format!("rollup lock: {cause}")),
            }
        }
        if ctx.leader {
            // counted and logged once per cycle by `cycle_logged`; a stuck window is isolated there
            let result = cycle_logged(client, now, &CycleLimits::default(), &mut ctx.rollup).await;
            if let Err(cause) = &result {
                report.errors.push(format!("rollup: {cause}"));
            }
            report.rollup = Some(result);
        }
    }
    if steps.retention {
        let first = !ctx.first_retention_done;
        let guard = rollup_covered_up_to(client)
            .await
            .unwrap_or(RollupGuard::CoveredUpTo(None));
        let raw_cycle = Cycle {
            retention: settings.raw,
            guard,
            now,
            dry_run: settings.dry_run,
            report_first: first,
        };
        let rollup_cycle_params = Cycle {
            retention: settings.rollup,
            guard: RollupGuard::NotRequired,
            ..raw_cycle
        };
        match retention_cycle(client, &raw, &raw_cycle, limits).await {
            Ok(outcome) => report.raw_retention = Some(outcome),
            Err(cause) => report.errors.push(format!("raw retention: {cause}")),
        }
        match retention_cycle(client, &rollup, &rollup_cycle_params, limits).await {
            Ok(outcome) => report.rollup_retention = Some(outcome),
            Err(cause) => report.errors.push(format!("rollup retention: {cause}")),
        }
        // the report is owed until a cycle wrote it for both tables
        ctx.first_retention_done =
            report.raw_retention.is_some() && report.rollup_retention.is_some();
    }
    if steps.vacuum && !settings.dry_run {
        for spec in [&raw, &rollup] {
            match vacuum_closed(client, spec, now).await {
                Ok(done) => report.vacuumed.extend(done),
                Err(cause) => report
                    .errors
                    .push(format!("vacuum {}: {cause}", spec.parent())),
            }
        }
    }
    report
}

/// A spawned task that is aborted when the guard is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn panic_text(err: tokio::task::JoinError) -> String {
    match err.try_into_panic() {
        Ok(payload) => payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic with no text".to_string()),
        Err(other) => other.to_string(),
    }
}

/// Runs `make()` as a task and starts it again after `restart_delay` when it panics (logged at
/// ERROR and counted) or ends. A cancelled task (the runtime is shutting down) ends the
/// supervisor.
pub(crate) async fn supervise<F, Fut>(make: F, restart_delay: Duration)
where
    F: Fn() -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        let mut task = AbortOnDrop(tokio::spawn(make()));
        match (&mut task.0).await {
            Ok(()) => warn!(
                ?restart_delay,
                "metrics maintenance worker ended (it never should); starting it again"
            ),
            Err(err) if err.is_panic() => {
                let panics = maintenance_panics().inc() + 1;
                error!(
                    panics_total = panics,
                    ?restart_delay,
                    panic = %panic_text(err),
                    "metrics maintenance worker panicked; starting it again"
                );
            }
            Err(_cancelled) => return,
        }
        tokio::time::sleep(restart_delay).await;
    }
}

/// The worker: one connection of its own (kept, because it holds the rollup lock), a cycle every
/// 15 seconds, the other steps on their own schedules. Never returns; a lost connection drops the
/// lock and is made again after a delay.
pub(crate) async fn run_loop(
    conn_str: String,
    settings: Settings,
    limits: RunLimits,
    skip_after: Option<u32>,
) {
    tokio::time::sleep(FIRST_RUN_DELAY).await;
    let mut ctx = Context::with_skip_after(skip_after);
    let mut client: Option<tokio_postgres::Client> = None;
    let mut next_ensure = Instant::now();
    let mut next_retention = Instant::now();
    loop {
        let Some(conn) = client.as_ref() else {
            match crate::metrics_retention::connect_for_run(&conn_str, &limits).await {
                Ok(fresh) => {
                    ctx.leader = false; // a new session: no lock yet
                    client = Some(fresh);
                }
                Err(cause) => {
                    warn!(%cause, "metrics maintenance: no database connection of its own");
                    tokio::time::sleep(RECONNECT_DELAY).await;
                }
            }
            continue;
        };
        let started = Instant::now();
        let steps = Steps {
            ensure: started >= next_ensure,
            rollup: true,
            retention: started >= next_retention,
            vacuum: started >= next_retention,
        };
        let outcome = match db_now(conn).await {
            Ok(now) => {
                let report =
                    maintenance_cycle(conn, &mut ctx, &settings, &limits, steps, now).await;
                if steps.ensure && report.errors.iter().all(|e| !e.starts_with("ensure")) {
                    next_ensure = started + ENSURE_INTERVAL;
                }
                if steps.retention {
                    next_retention = started
                        + report
                            .raw_retention
                            .as_ref()
                            .map_or(crate::metrics_retention::RUN_INTERVAL, |o| {
                                crate::metrics_retention::wait_after(&Ok(o.clone()))
                            });
                }
                for cause in &report.errors {
                    // the rollup's failure was counted and logged (once) by `cycle_logged`
                    if !cause.starts_with("rollup:") {
                        warn!(%cause, "metrics maintenance step failed");
                    }
                }
                Ok(report)
            }
            Err(cause) => Err(cause),
        };
        match outcome {
            Ok(report) => {
                let wait = report.rollup.as_ref().map_or(
                    crate::metrics_rollup::CYCLE_INTERVAL,
                    crate::metrics_rollup::wait_after,
                );
                tokio::time::sleep(wait).await;
            }
            Err(cause) => {
                // the connection is not answering: drop it (and the lock with it) and reconnect
                warn!(%cause, "metrics maintenance lost its connection");
                client = None;
                tokio::time::sleep(RECONNECT_DELAY).await;
            }
        }
    }
}

/// Reads the settings and starts the worker (`conn_str` is the metrics database's; `None` when the
/// process has none). Starts NOTHING unless `METRICS_MAINTENANCE` is on, so the default is today's
/// behaviour. Logs what it decided, once. Not called by any service yet.
pub(crate) fn spawn_from_lookup(
    conn_str: Option<String>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<tokio::task::JoinHandle<()>> {
    match mode_from_value(lookup(ENV_MODE).as_deref()) {
        Ok(Mode::Off) => return None,
        Ok(Mode::On) => {}
        Err(message) => {
            error!(%message, "metrics maintenance is OFF: the setting is unclear");
            return None;
        }
    }
    let Some(conn_str) = conn_str else {
        warn!("metrics maintenance is not running: this process has no metrics database");
        return None;
    };
    let (settings, problems) = settings_from_lookup(lookup);
    for problem in &problems {
        error!(%problem, "metrics retention setting is invalid (that retention is OFF, or a dry run)");
    }
    info!(
        raw = ?settings.raw,
        rollup = ?settings.rollup,
        dry_run = settings.dry_run,
        "metrics maintenance worker started"
    );
    let skip_after = crate::metrics_rollup::skip_after_from_value(
        lookup(crate::metrics_rollup::ENV_SKIP_AFTER).as_deref(),
    )
    .unwrap_or_else(|problem| {
        error!(%problem, "metrics rollup setting is invalid (a failing window is retried, never skipped)");
        None
    });
    info!(
        rollup_skip_after_failures = ?skip_after,
        "metrics rollup failure policy (None = retry a failing window for ever)"
    );
    let limits = RunLimits::default();
    Some(tokio::spawn(supervise(
        move || run_loop(conn_str.clone(), settings, limits, skip_after),
        RESTART_DELAY,
    )))
}
