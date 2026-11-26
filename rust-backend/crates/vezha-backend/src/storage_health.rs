//! Storage-health gauges of the metrics database on the business API's `/metrics` (VEZHA-2, slice S1).
//!
//! Why: BUG-004 (the TimescaleDB job scheduler starved for about 20 days) and BUG-005 (the continuous
//! aggregate that grew past the raw table) were both found only when the disk was full: nothing in the
//! repository looked at the background jobs or at the sizes. These gauges make the same signature
//! visible to a Prometheus that already scrapes `/metrics` with the bearer token:
//!
//! | gauge | meaning |
//! |---|---|
//! | `vezha_metrics_job_overdue_seconds{job_id,proc_name,hypertable}` | now minus `next_start` of a scheduled job, 0 when it is not late. The BUG-004 signature is a `next_start` frozen in the past |
//! | `vezha_metrics_job_last_success_age_seconds{...}` | now minus the last successful finish (absent for a job that never finished) |
//! | `vezha_metrics_uncompressed_chunks_overdue` | chunks of `metric_samples` that are not compressed although their range ended more than 2 days ago (the policy compresses after 1 day) |
//! | `vezha_metrics_uncompressed_overdue_bytes` | the size of those chunks |
//! | `vezha_metrics_hypertable_bytes{name}` | total size of `metric_samples` and of the aggregate `metric_samples_1m` |
//! | `vezha_metrics_database_bytes` | `pg_database_size` of the metrics database |
//! | `vezha_metrics_storage_up` | 1 when the last read of the storage views worked, 0 when it failed or timed out |
//!
//! How it is bounded and how it degrades:
//!
//! * One read per [`CACHE_TTL`] (60 s) however many scrapes arrive (a gate serialises the readers); a read
//!   that FAILED is retried after [`RETRY_AFTER_FAILURE`] (15 s), so a sick database is not asked every
//!   scrape either. Stale while revalidate: while a read is in flight, the other scrapes serve the series
//!   they have at once ([`Refresh::Stale`]) instead of queueing behind it; only before the very first
//!   answer do they wait for it. The whole read is cut at [`READ_DEADLINE`] (5 s, under Prometheus' 10 s
//!   scrape timeout), so the one scrape that carries a read is never late either.
//! * Label values (`proc_name`, `hypertable`, `name`) come from the catalog and `prometheus-client`
//!   writes them unescaped, so [`label_value`] replaces `\`, `"`, newlines and other control characters
//!   by `_` and cuts a value at 128 characters before it becomes a label.
//! * The TimescaleDB system jobs (`policy_telemetry`, `policy_job_stat_history_retention`) are NOT in the
//!   job series by default (the telemetry job is permanently late when `telemetry_level = off`);
//!   `STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS=1` includes them. The alert rules select `proc_name`
//!   (compression, refresh) and are not affected either way.
//! * Every statement carries its own `statement_timeout` of [`STATEMENT_TIMEOUT_MS`] (2 s, set with
//!   `SET LOCAL` in the same simple-query batch, so it is part of one implicit transaction and cannot leak
//!   to the other users of the pool's single shared connection), and the whole read has a backstop deadline.
//! * No metrics database, no series at all. A database WITHOUT TimescaleDB (the CI Postgres, a developer
//!   stand-in) or without the `metric_samples` table serves `vezha_metrics_database_bytes` and
//!   `vezha_metrics_storage_up 1` and NO TimescaleDB series: an absent series says "not measurable here",
//!   a 0 would say "healthy" or "empty". A failed or timed-out read removes every series but
//!   `vezha_metrics_storage_up 0`: a stale size next to an outage would mislead.
//!
//! The SQL is in constants at the top, behind the [`StorageSource`] trait, so the gauge logic is tested
//! with fake readings in the plain tier and the SQL against plain-table stand-ins of the TimescaleDB
//! views in the database tier (the CI Postgres has no extension). Production verification against a real
//! TimescaleDB is the owner's: `curl -H "Authorization: Bearer ..." /metrics | grep vezha_metrics_`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use tokio_postgres::SimpleQueryMessage;
use tracing::{info, warn};

/// How long a reading is served before the next scrape reads again.
pub(crate) const CACHE_TTL: Duration = Duration::from_secs(60);
/// How soon a scrape reads again after a read that failed.
pub(crate) const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(15);
/// The bound the database puts on each statement of a read.
pub(crate) const STATEMENT_TIMEOUT_MS: u32 = 2_000;
/// The backstop around a whole read (a connection that does not answer at all, a pool that queues).
/// Below Prometheus' default scrape timeout of 10 s, so the scrape that carries a read answers in time
/// even when the read runs into the deadline (each statement keeps its own 2 s bound).
pub(crate) const READ_DEADLINE: Duration = Duration::from_secs(5);
/// The longest label value that is served; a longer one is cut.
pub(crate) const MAX_LABEL_VALUE_CHARS: usize = 128;
/// The environment variable that adds the TimescaleDB system jobs to the job series.
pub(crate) const INCLUDE_SYSTEM_JOBS_VAR: &str = "STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS";

/// First statement of a read: the database size and whether everything the TimescaleDB statements need
/// exists (the views, the two functions and the table). Every name is looked up with `to_regclass` /
/// `to_regproc`, which answer NULL for a missing object or schema instead of raising an error.
pub(crate) const PROBE_SQL: &str = "SELECT pg_database_size(current_database())::bigint, \
     (to_regclass('timescaledb_information.jobs') IS NOT NULL \
      AND to_regclass('timescaledb_information.job_stats') IS NOT NULL \
      AND to_regclass('timescaledb_information.chunks') IS NOT NULL \
      AND to_regclass('timescaledb_information.continuous_aggregates') IS NOT NULL \
      AND to_regproc('hypertable_size') IS NOT NULL \
      AND to_regproc('chunks_detailed_size') IS NOT NULL \
      AND to_regclass('metric_samples') IS NOT NULL)";

/// The two TimescaleDB system jobs (telemetry, the job-history retention). They belong to no hypertable
/// and are not Vezha's storage: with `telemetry_level = off` the telemetry job is permanently "late",
/// which would be noise next to the alert rules (those select `proc_name`, so they never saw it).
/// The names are written out in [`JOBS_SQL`]; a test pins that the two agree (this list is not read at run time).
#[cfg(test)]
pub(crate) const SYSTEM_JOB_PROCS: [&str; 2] =
    ["policy_telemetry", "policy_job_stat_history_retention"];

/// The jobs statement; `$filter` is the text after `WHERE j.scheduled`.
macro_rules! jobs_sql {
    ($filter:literal) => {
        concat!(
            "SELECT s.job_id::bigint, j.proc_name::text, \
            COALESCE(ca.view_name, j.hypertable_name, '')::text, \
            EXTRACT(EPOCH FROM (now() - s.last_successful_finish))::float8, \
            EXTRACT(EPOCH FROM (now() - s.next_start))::float8 \
     FROM timescaledb_information.jobs j \
     JOIN timescaledb_information.job_stats s ON s.job_id = j.job_id \
     LEFT JOIN timescaledb_information.continuous_aggregates ca \
            ON ca.materialization_hypertable_schema = j.hypertable_schema \
           AND ca.materialization_hypertable_name = j.hypertable_name \
     WHERE j.scheduled",
            $filter,
            " ORDER BY s.job_id"
        )
    };
}

/// The scheduled background jobs with their lateness, WITHOUT the system jobs of [`SYSTEM_JOB_PROCS`]
/// (the default). A job of a continuous aggregate belongs to its materialization hypertable
/// (`_materialized_hypertable_N`); the join names it by the aggregate's view.
pub(crate) const JOBS_SQL: &str =
    jobs_sql!(" AND j.proc_name NOT IN ('policy_telemetry', 'policy_job_stat_history_retention')");

/// The same with the system jobs (`STORAGE_HEALTH_INCLUDE_SYSTEM_JOBS=1`).
pub(crate) const JOBS_WITH_SYSTEM_SQL: &str = jobs_sql!("");

/// Chunks of `metric_samples` still uncompressed more than 2 days after their range ended (the
/// compression policy is 1 day, so a day of slack) and their total size.
pub(crate) const OVERDUE_CHUNKS_SQL: &str = "SELECT count(*)::bigint, COALESCE(sum(d.total_bytes), 0)::bigint \
     FROM timescaledb_information.chunks c \
     JOIN chunks_detailed_size('metric_samples') d \
       ON d.chunk_schema = c.chunk_schema AND d.chunk_name = c.chunk_name \
     WHERE c.hypertable_name = 'metric_samples' \
       AND NOT c.is_compressed \
       AND c.range_end < now() - INTERVAL '2 days'";

/// Total size of the raw hypertable and of the hypertable that stores the aggregate.
pub(crate) const HYPERTABLE_SIZES_SQL: &str = "SELECT 'metric_samples'::text, hypertable_size('metric_samples')::bigint \
     UNION ALL \
     SELECT ca.view_name::text, \
            hypertable_size(format('%I.%I', ca.materialization_hypertable_schema, \
                                   ca.materialization_hypertable_name)::regclass)::bigint \
     FROM timescaledb_information.continuous_aggregates ca \
     WHERE ca.hypertable_name = 'metric_samples'";

/// One scheduled TimescaleDB job.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct JobReading {
    pub job_id: i64,
    pub proc_name: String,
    pub hypertable: String,
    /// `None` for a job that never finished successfully.
    pub last_success_age_seconds: Option<f64>,
    /// `None` when the job has no finite `next_start`.
    pub overdue_seconds: Option<f64>,
}

/// What only a TimescaleDB database can answer.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TimescaleReading {
    pub jobs: Vec<JobReading>,
    pub overdue_chunks: i64,
    pub overdue_chunk_bytes: i64,
    pub hypertable_bytes: Vec<(String, i64)>,
}

/// One read of the metrics database.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct StorageReading {
    pub database_bytes: i64,
    /// `None`: the database has no TimescaleDB (or no `metric_samples`): its series stay absent.
    pub timescale: Option<TimescaleReading>,
}

/// Why a read failed: the database's own text, or what was wrong with its answer.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ReadError(pub String);

pub(crate) type ReadFuture<'a> =
    Pin<Box<dyn Future<Output = Result<StorageReading, ReadError>> + Send + 'a>>;

/// Where a reading comes from: the metrics pool in production, fake readings in the plain tier.
pub(crate) trait StorageSource: Send + Sync {
    fn read(&self) -> ReadFuture<'_>;
}

/// The metrics pool of the business API.
pub(crate) struct PoolSource {
    pub pool: crate::PgPool,
    /// Add the TimescaleDB system jobs to the job series ([`INCLUDE_SYSTEM_JOBS_VAR`]).
    pub include_system_jobs: bool,
}

impl StorageSource for PoolSource {
    fn read(&self) -> ReadFuture<'_> {
        Box::pin(async move {
            let conn = self
                .pool
                .get()
                .await
                .map_err(|e| ReadError(format!("pool: 0x{:08X}", e.code)))?;
            let client: &tokio_postgres::Client = &conn;
            let statements = Statements::production(self.include_system_jobs);
            read_with(client, STATEMENT_TIMEOUT_MS, statements).await
        })
    }
}

/// Runs `sql` with `statement_timeout` set for it alone. The two statements go in ONE simple-query
/// message, which Postgres runs as one implicit transaction, so `SET LOCAL` ends with it and nothing
/// another task sends on the same connection can run inside it. The rows come back as text.
pub(crate) async fn bounded_rows(
    client: &tokio_postgres::Client,
    timeout_ms: u32,
    sql: &str,
) -> Result<Vec<tokio_postgres::SimpleQueryRow>, ReadError> {
    let batch = format!("SET LOCAL statement_timeout = {timeout_ms}; {sql}");
    let messages = client.simple_query(&batch).await.map_err(|e| {
        // tokio_postgres prints a server error as just "db error": the server's text is what helps
        ReadError(match e.as_db_error() {
            Some(db) => format!("query: {} ({})", db.message(), db.code().code()),
            None => format!("query: {e}"),
        })
    })?;
    Ok(messages
        .into_iter()
        .filter_map(|message| match message {
            SimpleQueryMessage::Row(row) => Some(row),
            _ => None,
        })
        .collect())
}

fn cell(row: &tokio_postgres::SimpleQueryRow, at: usize) -> Result<Option<&str>, ReadError> {
    row.try_get(at)
        .map_err(|e| ReadError(format!("column {at}: {e}")))
}

fn required(row: &tokio_postgres::SimpleQueryRow, at: usize) -> Result<&str, ReadError> {
    cell(row, at)?.ok_or_else(|| ReadError(format!("column {at} is NULL")))
}

fn int(row: &tokio_postgres::SimpleQueryRow, at: usize) -> Result<i64, ReadError> {
    let text = required(row, at)?;
    text.parse()
        .map_err(|_| ReadError(format!("column {at} is not an integer: {text}")))
}

/// A float cell: NULL and the non-finite values (`Infinity` is the `next_start` of a job that is
/// not going to run again) are `None`.
fn finite_float(row: &tokio_postgres::SimpleQueryRow, at: usize) -> Result<Option<f64>, ReadError> {
    match cell(row, at)? {
        None => Ok(None),
        Some(text) => text
            .parse::<f64>()
            .map(|value| value.is_finite().then_some(value))
            .map_err(|_| ReadError(format!("column {at} is not a number: {text}"))),
    }
}

/// The statements of a read (the production ones, or a changed copy in a test that plants a failure).
pub(crate) struct Statements<'a> {
    pub probe: &'a str,
    pub jobs: &'a str,
    pub overdue_chunks: &'a str,
    pub hypertable_sizes: &'a str,
}

impl Statements<'static> {
    pub(crate) const PRODUCTION: Statements<'static> = Statements {
        probe: PROBE_SQL,
        jobs: JOBS_SQL,
        overdue_chunks: OVERDUE_CHUNKS_SQL,
        hypertable_sizes: HYPERTABLE_SIZES_SQL,
    };
    /// The production statements with the system jobs of the job series.
    pub(crate) const WITH_SYSTEM_JOBS: Statements<'static> = Statements {
        jobs: JOBS_WITH_SYSTEM_SQL,
        ..Self::PRODUCTION
    };

    /// The statements a production read runs: with the system jobs only when asked for.
    pub(crate) fn production(include_system_jobs: bool) -> &'static Statements<'static> {
        if include_system_jobs {
            &Self::WITH_SYSTEM_JOBS
        } else {
            &Self::PRODUCTION
        }
    }
}

/// The whole read with the production statements (without the system jobs); the tests' shorthand.
#[cfg(test)]
pub(crate) async fn read_storage(
    client: &tokio_postgres::Client,
    timeout_ms: u32,
) -> Result<StorageReading, ReadError> {
    read_with(client, timeout_ms, &Statements::PRODUCTION).await
}

/// The read: the probe, then (when the database has TimescaleDB) the three statements.
pub(crate) async fn read_with(
    client: &tokio_postgres::Client,
    timeout_ms: u32,
    sql: &Statements<'_>,
) -> Result<StorageReading, ReadError> {
    let probe = bounded_rows(client, timeout_ms, sql.probe).await?;
    let probe = probe
        .first()
        .ok_or_else(|| ReadError("the probe answered no row".into()))?;
    let database_bytes = int(probe, 0)?;
    if required(probe, 1)? != "t" {
        return Ok(StorageReading {
            database_bytes,
            timescale: None,
        });
    }

    let mut jobs = Vec::new();
    for row in bounded_rows(client, timeout_ms, sql.jobs).await? {
        jobs.push(JobReading {
            job_id: int(&row, 0)?,
            proc_name: required(&row, 1)?.to_string(),
            hypertable: required(&row, 2)?.to_string(),
            last_success_age_seconds: finite_float(&row, 3)?,
            overdue_seconds: finite_float(&row, 4)?,
        });
    }
    let chunks = bounded_rows(client, timeout_ms, sql.overdue_chunks).await?;
    let chunks = chunks
        .first()
        .ok_or_else(|| ReadError("the chunk statement answered no row".into()))?;
    let (overdue_chunks, overdue_chunk_bytes) = (int(chunks, 0)?, int(chunks, 1)?);
    let mut hypertable_bytes = Vec::new();
    for row in bounded_rows(client, timeout_ms, sql.hypertable_sizes).await? {
        // a hypertable the extension could not size (NULL) is left out, not shown as 0
        if cell(&row, 1)?.is_some() {
            hypertable_bytes.push((required(&row, 0)?.to_string(), int(&row, 1)?));
        }
    }
    Ok(StorageReading {
        database_bytes,
        timescale: Some(TimescaleReading {
            jobs,
            overdue_chunks,
            overdue_chunk_bytes,
            hypertable_bytes,
        }),
    })
}

type Labels = Vec<(String, String)>;
type IntFamily = Family<Labels, Gauge<i64, AtomicI64>>;
type FloatFamily = Family<Labels, Gauge<f64, AtomicU64>>;

/// What [`StorageGauges::refresh`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refresh {
    /// the last answer is still fresh: nothing was read
    Cached,
    /// another scrape is reading right now and an earlier answer exists: that (stale) answer is served
    /// at once instead of waiting for the read (the very first read is waited for, there is nothing to serve)
    Stale,
    /// the database was read and the series replaced
    Read,
    /// the read failed or timed out: only `vezha_metrics_storage_up 0` is served
    Failed,
}

/// The gauges and their cache; owned by [`crate::metrics::VezhaMetrics`] (one per process, so a test's
/// own metrics object counts alone).
pub struct StorageGauges {
    storage_up: IntFamily,
    database_bytes: IntFamily,
    job_last_success_age: FloatFamily,
    job_overdue: FloatFamily,
    overdue_chunks: IntFamily,
    overdue_chunk_bytes: IntFamily,
    hypertable_bytes: IntFamily,
    /// Held for a whole read; the time before which the last answer is served again.
    gate: tokio::sync::Mutex<Option<Instant>>,
    /// Set once a read has finished (it worked or it failed): from then on a scrape that finds a read in
    /// flight serves the series it has instead of queueing behind that read.
    answered: AtomicBool,
    ttl: Duration,
    retry_after_failure: Duration,
    deadline: Duration,
    /// Whether the job series include the TimescaleDB system jobs ([`INCLUDE_SYSTEM_JOBS_VAR`]).
    include_system_jobs: bool,
}

impl Default for StorageGauges {
    /// The production settings; the system jobs are included when [`INCLUDE_SYSTEM_JOBS_VAR`] is truthy.
    fn default() -> Self {
        let include = include_system_jobs(&|name| std::env::var(name).ok());
        Self::with_settings(CACHE_TTL, RETRY_AFTER_FAILURE, READ_DEADLINE).with_system_jobs(include)
    }
}

/// Is [`INCLUDE_SYSTEM_JOBS_VAR`] set to a truthy value (1/true/yes/on)? `lookup` reads the environment.
pub(crate) fn include_system_jobs(lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    lookup(INCLUDE_SYSTEM_JOBS_VAR).is_some_and(|value| crate::is_truthy_env_flag(&value))
}

/// A value that is safe between the quotes of a Prometheus label: backslash, double quote, newline and
/// every other control character become `_` (the library writes a value as it is, and one such character
/// makes a scraper reject the whole scrape), and at most [`MAX_LABEL_VALUE_CHARS`] characters are kept.
pub(crate) fn label_value(raw: &str) -> String {
    raw.chars()
        .take(MAX_LABEL_VALUE_CHARS)
        .map(|c| {
            if c == '\\' || c == '"' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn no_labels() -> Labels {
    Vec::new()
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

impl StorageGauges {
    pub(crate) fn with_settings(
        ttl: Duration,
        retry_after_failure: Duration,
        deadline: Duration,
    ) -> Self {
        Self {
            storage_up: Family::default(),
            database_bytes: Family::default(),
            job_last_success_age: Family::default(),
            job_overdue: Family::default(),
            overdue_chunks: Family::default(),
            overdue_chunk_bytes: Family::default(),
            hypertable_bytes: Family::default(),
            gate: tokio::sync::Mutex::new(None),
            answered: AtomicBool::new(false),
            ttl,
            retry_after_failure,
            deadline,
            include_system_jobs: false,
        }
    }

    /// The same settings with the system jobs in (or out of) the job series.
    pub(crate) fn with_system_jobs(mut self, include: bool) -> Self {
        self.include_system_jobs = include;
        self
    }

    /// Does the production source of this gauge set ask for the system jobs?
    pub(crate) fn includes_system_jobs(&self) -> bool {
        self.include_system_jobs
    }

    /// Puts the families in the scrape registry (a clone shares the series).
    pub(crate) fn register(&self, registry: &mut Registry) {
        registry.register(
            "vezha_metrics_storage_up",
            "1 when the last read of the metrics database's storage views worked, 0 when it failed or timed out (absent: no metrics database)",
            self.storage_up.clone(),
        );
        registry.register(
            "vezha_metrics_database_bytes",
            "Size of the metrics database (pg_database_size)",
            self.database_bytes.clone(),
        );
        registry.register(
            "vezha_metrics_job_last_success_age_seconds",
            "Seconds since a TimescaleDB background job of the metrics database last finished successfully (absent without TimescaleDB or for a job that never did)",
            self.job_last_success_age.clone(),
        );
        registry.register(
            "vezha_metrics_job_overdue_seconds",
            "Seconds a scheduled TimescaleDB background job is past its next start, 0 when it is not late (absent without TimescaleDB)",
            self.job_overdue.clone(),
        );
        registry.register(
            "vezha_metrics_uncompressed_chunks_overdue",
            "Chunks of metric_samples still uncompressed more than 2 days after their range ended (absent without TimescaleDB)",
            self.overdue_chunks.clone(),
        );
        registry.register(
            "vezha_metrics_uncompressed_overdue_bytes",
            "Total size of the chunks counted by vezha_metrics_uncompressed_chunks_overdue (absent without TimescaleDB)",
            self.overdue_chunk_bytes.clone(),
        );
        registry.register(
            "vezha_metrics_hypertable_bytes",
            "Total size of the metric_samples hypertable and of the hypertable of its continuous aggregate, by name (absent without TimescaleDB)",
            self.hypertable_bytes.clone(),
        );
    }

    /// Reads the database unless the last answer is still fresh at `now`, and replaces the series.
    ///
    /// One read at a time (the gate). A caller that finds a read in flight does NOT queue behind it once
    /// an answer exists: it returns [`Refresh::Stale`] and the scrape serves the series it has (stale
    /// while revalidate), so a hung read costs the scrape that carries it at most the deadline and no
    /// other scrape anything. Before the first answer there is nothing to serve, so callers queue on the
    /// gate and take the answer of the read they waited for (at most one deadline). The gate guard is
    /// dropped with the future, so a scrape cancelled mid-read does not leave the gate held.
    pub(crate) async fn refresh(&self, source: &dyn StorageSource, now: Instant) -> Refresh {
        let mut due = match self.gate.try_lock() {
            Ok(guard) => guard,
            Err(_) if self.answered.load(Ordering::Acquire) => return Refresh::Stale,
            Err(_) => self.gate.lock().await,
        };
        if due.is_some_and(|until| now < until) {
            return Refresh::Cached;
        }
        let outcome = match tokio::time::timeout(self.deadline, source.read()).await {
            Ok(Ok(reading)) => Ok(reading),
            Ok(Err(ReadError(cause))) => Err(cause),
            Err(_) => Err(format!("no answer within {:?}", self.deadline)),
        };
        // set before the gate is released: whoever finds the gate taken after this serves the series
        self.answered.store(true, Ordering::Release);
        match outcome {
            Ok(reading) => {
                if self.storage_up_value() == Some(0) {
                    info!("storage health: the metrics database answers again");
                }
                self.apply(&reading);
                *due = Some(now + self.ttl);
                Refresh::Read
            }
            Err(cause) => {
                if self.storage_up_value() != Some(0) {
                    warn!(%cause, "storage health: the metrics database could not be read; only vezha_metrics_storage_up 0 is served");
                }
                self.fail();
                *due = Some(now + self.retry_after_failure);
                Refresh::Failed
            }
        }
    }

    fn storage_up_value(&self) -> Option<i64> {
        self.storage_up.get(&no_labels()).map(|gauge| gauge.get())
    }

    fn clear_series(&self) {
        self.database_bytes.clear();
        self.job_last_success_age.clear();
        self.job_overdue.clear();
        self.overdue_chunks.clear();
        self.overdue_chunk_bytes.clear();
        self.hypertable_bytes.clear();
    }

    fn fail(&self) {
        self.clear_series();
        self.storage_up.get_or_create(&no_labels()).set(0);
    }

    fn apply(&self, reading: &StorageReading) {
        self.clear_series();
        self.storage_up.get_or_create(&no_labels()).set(1);
        self.database_bytes
            .get_or_create(&no_labels())
            .set(reading.database_bytes);
        let Some(timescale) = &reading.timescale else {
            return;
        };
        for job in &timescale.jobs {
            let id = job.job_id.to_string();
            let key = labels(&[
                ("job_id", &id),
                ("proc_name", &label_value(&job.proc_name)),
                ("hypertable", &label_value(&job.hypertable)),
            ]);
            if let Some(age) = job.last_success_age_seconds {
                self.job_last_success_age
                    .get_or_create(&key)
                    .set(age.max(0.0));
            }
            if let Some(late) = job.overdue_seconds {
                self.job_overdue.get_or_create(&key).set(late.max(0.0));
            }
        }
        self.overdue_chunks
            .get_or_create(&no_labels())
            .set(timescale.overdue_chunks);
        self.overdue_chunk_bytes
            .get_or_create(&no_labels())
            .set(timescale.overdue_chunk_bytes);
        for (name, bytes) in &timescale.hypertable_bytes {
            self.hypertable_bytes
                .get_or_create(&labels(&[("name", &label_value(name))]))
                .set(*bytes);
        }
    }
}

/// Called by the scrape of the business API: refreshes the gauges from the metrics database (no
/// metrics database, no series).
pub(crate) async fn refresh_gauges(state: &crate::AppState) {
    let Some(ref pool) = state.metrics_db else {
        return;
    };
    let source = PoolSource {
        pool: pool.clone(),
        include_system_jobs: state.metrics.storage.includes_system_jobs(),
    };
    state.metrics.storage.refresh(&source, Instant::now()).await;
}
