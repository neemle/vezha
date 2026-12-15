//! VEZHA-29 S-RAW-13 (TEST SUPPORT): the spelling the retention tests have always used, over the store port.
//!
//! Before the slice the worker's functions took a `tokio_postgres::Client` (`run_once(&client, ..)`, `count_due(&client, ..)`), a database
//! URL (`connect_for_run(url, ..)`, `run_cycle(url, ..)`) or the in-tree pool (`start(pool, ..)`). They take the store port now
//! (`vezha_application::AuditRetention`), which the composition root builds over the adapter. The tests of the retention (a few hundred
//! lines of them in five files, written against a real Postgres) keep their bodies: each of them imports THESE functions instead of the
//! worker's, and they open the session of a run through the port, on the database the client or the URL names. Nothing here decides
//! anything: every function forwards to the worker's.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use vezha_application::audit_retention::{AuditRetention, RetentionRun};

use crate::audit_retention::{self as worker, Due, RunLimits, RunOutcome, Settings};

/// The store port over the database at `url` (the composition root's own function, [`crate::bootstrap::config::audit_retention_config`]).
pub(crate) fn retention_over(url: &str) -> Arc<dyn AuditRetention> {
    let config = crate::bootstrap::config::audit_retention_config(url).expect("a usable URL");
    Arc::new(vezha_adapter_postgres::PgAuditRetention::new(&config).expect("the store"))
}

/// The URL of the database a client of a test is connected to: the disposable server's admin URL with the database the client reports.
async fn url_of(client: &tokio_postgres::Client) -> String {
    let name: String = client
        .query_one("SELECT current_database()", &[])
        .await
        .expect("the name of the database")
        .get(0);
    let admin = crate::pg_test_harness::admin_url_from_env().expect("the disposable server");
    crate::pg_test_harness::url_for_database(&admin, &name).expect("a URL")
}

/// A session of a run that a test opened itself (`connect_for_run`), the way the tests held the connection of a run.
pub(crate) struct Own {
    run: tokio::sync::Mutex<Box<dyn RetentionRun>>,
}

impl Own {
    /// What the server holds as the bounds of this session.
    pub(crate) async fn bounds(&self) -> (String, String) {
        self.run.lock().await.bounds().await.expect("the bounds")
    }
}

/// `connect_for_run(url, limits)` of the worker, on the database at `url`.
pub(crate) async fn connect_for_run(url: &str, limits: &RunLimits) -> Result<Own, String> {
    let run = worker::connect_for_run(&*retention_over(url), limits).await?;
    Ok(Own {
        run: tokio::sync::Mutex::new(run),
    })
}

type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the tests hand to `run_once` and `count_due`: a client of the database (a session is opened on it for the call) or a session of
/// their own.
pub(crate) trait RunTarget: Sync {
    fn run_once<'a>(&'a self, days: u32, limits: &'a RunLimits) -> Fut<'a, RunOutcome>;
    fn count_due<'a>(&'a self, days: u32) -> Fut<'a, Result<Due, String>>;
}

impl RunTarget for tokio_postgres::Client {
    fn run_once<'a>(&'a self, days: u32, limits: &'a RunLimits) -> Fut<'a, RunOutcome> {
        Box::pin(async move {
            let url = url_of(self).await;
            let mut run = worker::connect_for_run(&*retention_over(&url), limits)
                .await
                .expect("the session of a run");
            worker::run_once(&mut *run, days, limits).await
        })
    }

    fn count_due<'a>(&'a self, days: u32) -> Fut<'a, Result<Due, String>> {
        Box::pin(async move {
            let url = url_of(self).await;
            let limits = RunLimits::default();
            let mut run = worker::connect_for_run(&*retention_over(&url), &limits)
                .await
                .expect("the session of a run");
            worker::count_due(&mut *run, days).await
        })
    }
}

impl RunTarget for Own {
    fn run_once<'a>(&'a self, days: u32, limits: &'a RunLimits) -> Fut<'a, RunOutcome> {
        Box::pin(async move {
            let mut run = self.run.lock().await;
            worker::run_once(&mut **run, days, limits).await
        })
    }

    fn count_due<'a>(&'a self, days: u32) -> Fut<'a, Result<Due, String>> {
        Box::pin(async move {
            let mut run = self.run.lock().await;
            worker::count_due(&mut **run, days).await
        })
    }
}

/// `run_once` of the worker on `target`.
pub(crate) async fn run_once(target: &impl RunTarget, days: u32, limits: &RunLimits) -> RunOutcome {
    target.run_once(days, limits).await
}

/// `count_due` of the worker on `target`.
pub(crate) async fn count_due(target: &impl RunTarget, days: u32) -> Result<Due, String> {
    target.count_due(days).await
}

/// `run_cycle` of the worker on the database at `url`.
pub(crate) async fn run_cycle(
    url: &str,
    settings: Settings,
    limits: &RunLimits,
    first: bool,
) -> std::time::Duration {
    worker::run_cycle(&*retention_over(url), settings, limits, first).await
}

/// `run_cycle_reporting` of the worker on the database at `url`.
pub(crate) async fn run_cycle_reporting(
    url: &str,
    settings: Settings,
    limits: &RunLimits,
    first: bool,
) -> (std::time::Duration, bool) {
    worker::run_cycle_reporting(&*retention_over(url), settings, limits, first).await
}

/// `start` of the worker over the store at `url` (the tests used to hand it the pool they opened).
pub(crate) fn pool_of_url(url: &str) -> Arc<dyn AuditRetention> {
    retention_over(url)
}

/// A typed statement as `debug_query` prints it (`SELECT .. -- binds: [a, b]`) with its binds written in, to be explained: numbers, texts,
/// uuids, an array of uuids and the interval of days (the binds of the retention's statements).
pub(crate) fn inline_binds(statement: &str) -> String {
    let (sql, binds) = statement
        .split_once(" -- binds: ")
        .unwrap_or((statement, "[]"));
    let binds = binds.trim();
    // (ONE pair of brackets is the list of binds: a bind that is itself a list, the ids of a delete, keeps its own)
    let inner = binds
        .strip_prefix('[')
        .and_then(|b| b.strip_suffix(']'))
        .unwrap_or(binds);
    let mut values = Vec::new();
    let (mut depth, mut start) = (0_i32, 0_usize);
    for (at, c) in inner.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                values.push(inner[start..at].trim().to_string());
                start = at + 1;
            }
            _ => {}
        }
    }
    if !inner.trim().is_empty() {
        values.push(inner[start..].trim().to_string());
    }
    let mut out = sql.to_string();
    for (at, value) in values.iter().enumerate().rev() {
        let literal = if value.len() == 36 && value.matches('-').count() == 4 {
            format!("'{value}'::uuid")
        } else if value.parse::<i64>().is_ok() {
            value.clone()
        } else if value.starts_with('"') {
            format!("'{}'", value.trim_matches('"').replace('\'', "''"))
        } else if value.starts_with("PgInterval") {
            let days = value
                .split("days: ")
                .nth(1)
                .and_then(|r| r.split([',', ' ']).next())
                .and_then(|d| d.parse::<i64>().ok())
                .expect("the days of the interval");
            format!("make_interval(days => {days})")
        } else if value.starts_with('[') {
            let ids: Vec<String> = value
                .trim_matches(|c| c == '[' || c == ']')
                .split(", ")
                .map(|id| format!("'{}'::uuid", id.trim_matches('"')))
                .collect();
            format!("ARRAY[{}]", ids.join(","))
        } else {
            panic!("a bound value this helper cannot write in: {value}")
        };
        out = out.replace(&format!("${}", at + 1), &literal);
    }
    assert!(!out.contains('$'), "an unbound placeholder is left: {out}");
    out
}
