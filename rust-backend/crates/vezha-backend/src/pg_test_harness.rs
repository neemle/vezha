//! Disposable-Postgres test harness (VEZHA-42).
//!
//! `TestDb::create()` hands a test its own, isolated database on a throwaway
//! Postgres server and removes it again when the value is dropped - on
//! success, on an error and on a panic (unwinding).
//!
//! How it works (details and the operator commands: `rust-backend/TESTING.md`):
//!
//! * The server is found through `VEZHA_TEST_DATABASE_URL` (an admin URL such
//!   as `postgres://postgres@127.0.0.1:54330/postgres`). `scripts/test-db.*`
//!   starts a matching container.
//! * A *template* database `vezha_tpl_<hash>` is built once. `<hash>` is a
//!   stable FNV-1a hash of `BUSINESS_SCHEMA_SQL`, so any schema change yields
//!   a new template. The schema is applied through `apply_migration`, the
//!   same function `vezha-backend migrate` uses in production.
//! * Every test gets `CREATE DATABASE vezha_t_<uuid> TEMPLATE vezha_tpl_<hash>`,
//!   a file-level copy of the template - cheap, and no per-test schema run.
//!
//! Tests that need a database stay `#[ignore]`d so a plain `cargo test` needs
//! no server.

use crate::{BUSINESS_SCHEMA_SQL, apply_migration, connect_postgres};
use anyhow::{Context, Result, anyhow, bail};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio_postgres::error::SqlState;
use uuid::Uuid;
/// Environment variable holding the admin URL of the disposable server.
pub(crate) const ADMIN_URL_ENV: &str = "VEZHA_TEST_DATABASE_URL";

/// Prefix of the per-test databases (`vezha_t_<uuid>`).
pub(crate) const TEST_DB_PREFIX: &str = "vezha_t_";

/// Prefix of the template databases (`vezha_tpl_<hash>`).
pub(crate) const TEMPLATE_PREFIX: &str = "vezha_tpl_";

/// The turn of a test that opens dozens of database connections at once (the attempt races of
/// VEZHA-102, VEZHA-165 and VEZHA-201: 16 to 40 connections each). The disposable Postgres allows
/// 200 (`max_connections`, set explicitly and checked: `REQUIRED_MAX_CONNECTIONS`) and the database tier runs eight tests at a time, so without a turn two
/// or three of them together, or one of them and the ordinary tests, ran the server out of connections
/// (`FATAL: sorry, too many clients already`) in whichever test connected next. One such test at a
/// time; the ordinary tests need a handful of connections each. Held for the whole test.
pub(crate) static BULK_CONNECTIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Peak number of client connections the whole database tier has open at once with
/// `--test-threads 8` (VEZHA-238: sampled at about 58 on a Postgres with `max_connections=100`; one
/// `BULK_CONNECTIONS` test holds 40 of them, the seven other tests a handful each; 60 in two runs at
/// 50 ms sampling with the 19 tests of VEZHA-231 in). **VEZHA-35 PG2c-1b: 105** (the whole tier, 2091
/// tests, 8 threads, a Postgres of `max_connections=300`, `pg_stat_activity` sampled every 200 ms for
/// 24 minutes, 5165 samples, the sampler's own session included: 18 samples at 100 or more), after the
/// repositories' pools (PG2c-1: 2 + 4, PG2c-1b: 2 + 8 per state that serves a crowd) came into the test
/// fixtures; the first hosted tier on a server of 100 met `FATAL: sorry, too many clients already`.
/// Rounded up to 110.
const DB_TIER_PEAK_CONNECTIONS: i64 = 110;

/// Room on top of the peak: a second test process on the same server, an admin session, the cleanup
/// threads of tests that end while the next ones start, a slower machine that overlaps more.
const DB_TIER_HEADROOM_CONNECTIONS: i64 = 90;

/// What the tier needs from the server's `max_connections` (VEZHA-238, raised from 100 to 200 by
/// VEZHA-35 PG2c-1b). `scripts/ci/start-postgres.sh`, `scripts/test-db.sh` and `scripts/test-db.ps1` set
/// it explicitly (`-c max_connections=200`) so no run depends on a default. (The PRODUCTION accounting
/// is another thing: a business-api replica holds 22 connections of the stack's own Postgres: 10 + 8 + 2 + 2 since the notification pool of VEZHA-208 S7b-2.) A server below it is
/// refused by `TestDb` before the first database is made, with one message that names the fix, instead
/// of `FATAL: sorry, too many clients already` in whichever test connects next and a database leaked
/// by a cleanup that could not connect.
pub(crate) const REQUIRED_MAX_CONNECTIONS: i64 =
    DB_TIER_PEAK_CONNECTIONS + DB_TIER_HEADROOM_CONNECTIONS;

/// The longest a test waits for a statement of the code under test to queue behind a lock another
/// session of the test holds (`wait_for_a_queued_statement`). A bound against a hang, not a timing
/// expectation: on a loaded hosted runner (the whole database tier at `--test-threads 8`) the
/// request, the handler and its connection can need far more than the ten seconds that 200 polls of
/// 50 ms gave (a CI flake of VEZHA-87), and a test that passes waits only as long as the statement
/// needs.
pub(crate) const QUEUED_STATEMENT_DEADLINE: StdDuration = StdDuration::from_secs(90);

/// Waits until a statement whose text starts with `prefix` is queued behind a lock in the database
/// of `watcher` (a session of the test's own database, so a test of another database that runs the
/// same statement at the same time is not counted), polling every 25 ms until `deadline`.
/// `Err` says how long it waited and what the server showed, as the count of statements with that
/// prefix whatever they waited for: 0 means the handler never got to its statement (slow, or the
/// prefix does not match), above 0 means it ran and waited for something else (or had finished).
/// The caller releases the lock before it looks at the result, so a failed wait cannot hang the
/// handler.
pub(crate) async fn wait_for_a_queued_statement_within(
    watcher: &tokio_postgres::Client,
    prefix: &str,
    deadline: StdDuration,
) -> std::result::Result<(), String> {
    let pattern = format!("{prefix}%");
    let started = std::time::Instant::now();
    loop {
        let row = watcher
            .query_one(
                "SELECT count(*) FILTER (WHERE wait_event_type = 'Lock'), count(*) \
                 FROM pg_stat_activity \
                 WHERE datname = current_database() AND pid <> pg_backend_pid() AND query LIKE $1",
                &[&pattern],
            )
            .await
            .map_err(|error| format!("reading pg_stat_activity: {error}"))?;
        let (queued, with_prefix): (i64, i64) = (row.get(0), row.get(1));
        if queued >= 1 {
            return Ok(());
        }
        let waited = started.elapsed();
        if waited >= deadline {
            return Err(format!(
                "after {waited:?}: {with_prefix} statement(s) starting with `{prefix}` in this \
                 database, none waiting for a lock"
            ));
        }
        tokio::time::sleep(StdDuration::from_millis(25)).await;
    }
}

/// `wait_for_a_queued_statement_within` with `QUEUED_STATEMENT_DEADLINE`.
pub(crate) async fn wait_for_a_queued_statement(
    watcher: &tokio_postgres::Client,
    prefix: &str,
) -> std::result::Result<(), String> {
    wait_for_a_queued_statement_within(watcher, prefix, QUEUED_STATEMENT_DEADLINE).await
}

/// Key of the session-level advisory lock that serialises template creation
/// and clone creation across tests and across test processes. ("VEZHA042")
const HARNESS_LOCK_KEY: i64 = 0x5645_5a48_4130_3432;

/// How long to wait for the server to drop the sessions on the template.
const TEMPLATE_IDLE_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// FNV-1a, 64 bit. Implemented here on purpose: `std`'s `DefaultHasher` is
/// not guaranteed stable between releases, and the result names a database
/// that has to be the same across runs and processes.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Template database name for a schema script.
pub(crate) fn template_name_for(schema_sql: &str) -> String {
    format!("{TEMPLATE_PREFIX}{:016x}", fnv1a_64(schema_sql.as_bytes()))
}

/// The text the business template is NAMED by: the baseline script and the names of every migration of the business set (VEZHA-29 S-RAW-9b).
/// A service that starts runs the baseline AND every later migration (the views and the indexes the platform administrator's lists read are
/// migrations 10 to 14), so the template a test clones is built the same way, and a new migration is a new template name: a template of an
/// older checkout (the baseline alone) is never reused for a tree that needs the views.
fn business_template_key() -> String {
    format!(
        "{BUSINESS_SCHEMA_SQL}\n-- migrations: {}",
        vezha_adapter_postgres::MigrationSet::Business
            .names()
            .join(",")
    )
}

/// Template database name of the production business schema: the baseline and the migrations after it (see [`business_template_key`]).
pub(crate) fn business_template_name() -> String {
    template_name_for(&business_template_key())
}

/// Environment variable that lets the harness use a server that is not on the loopback interface
/// (VEZHA-101). The value `1` allows it; anything else (or unset) keeps the guard on.
pub(crate) const ALLOW_REMOTE_ENV: &str = "VEZHA_TEST_DATABASE_ALLOW_REMOTE";

/// The host part of a `postgres://` URL, lower-cased: the userinfo (everything up to the last `@` of
/// the authority), the port, the path, the query and the fragment are cut away; an IPv6 literal loses
/// its brackets. `None` when the string has no `scheme://` or the authority is empty.
fn url_host(url: &str) -> Option<String> {
    let (_scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split_once(']')?.0
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Whether the query part of the URL carries a `host=` or `hostaddr=` parameter, which the Postgres
/// client lets override the host of the authority (so the authority alone would prove nothing).
fn url_query_overrides_host(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return false;
    };
    let query = query.split('#').next().unwrap_or_default();
    query.split('&').any(|pair| {
        let key = pair
            .split('=')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        key == "host" || key == "hostaddr"
    })
}

/// Whether the Postgres CLIENT, parsing the URL the way it really connects, would reach loopback
/// only: every host is a TCP `localhost` or a loopback IP, every `hostaddr` is a loopback IP, there
/// is at least one host. This parser (`tokio_postgres::Config`) differs from a textbook URL parser:
/// it cuts the userinfo at the FIRST `@` of the whole string (so an `@` in the path, the query or
/// after a `#` starts the real host), it accepts a comma-separated host list with a port after each
/// host, and it percent-decodes the parameter names (`?%68ost=`). A guard that reads the host
/// differently from the client is bypassable, so the guard asks the client (VEZHA-101 QA).
fn client_reaches_loopback_only(url: &str) -> bool {
    use tokio_postgres::config::Host;
    let Ok(config) = url.parse::<tokio_postgres::Config>() else {
        return false;
    };
    let loopback_name = |name: &str| {
        name.eq_ignore_ascii_case("localhost")
            || name
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    };
    !config.get_hosts().is_empty()
        && config
            .get_hosts()
            .iter()
            .all(|host| matches!(host, Host::Tcp(name) if loopback_name(name)))
        && config.get_hostaddrs().iter().all(|ip| ip.is_loopback())
}

/// The loopback guard (VEZHA-101), a pure function on strings so it needs no database. The harness
/// CREATES and DROPS databases, so it must never be pointed at a shared or production server by a
/// stray `VEZHA_TEST_DATABASE_URL`. `None` when the URL names a loopback host (`localhost`, an
/// IPv4 `127.x.x.x`, `::1`) or when `allow_remote` is set; otherwise the refusal. The message names
/// the variable and the override but never the URL (it can carry a password), not even its host.
pub(crate) fn loopback_problem(admin_url: &str, allow_remote: bool) -> Option<String> {
    if allow_remote {
        return None;
    }
    // Both readers must agree: the textbook reading (authority, userinfo cut at the last `@`) AND
    // the client's own reading (`client_reaches_loopback_only`); the stricter one wins.
    // And the string must start with one of the two URL prefixes: `connect_postgres` hands exactly
    // those to the client unchanged, and reads any other string as a `;`-separated .NET-style
    // connection string (`normalize_pg_connection_string`), a THIRD reading in which a later
    // `host=` wins: `host=localhost application_name=x;host=evil.example;dbname=a;user=b;x=://localhost/`
    // looks loopback to both readers above and connects to evil.example (VEZHA-101 TL).
    let url_prefix = admin_url.starts_with("postgres://") || admin_url.starts_with("postgresql://");
    let loopback = url_prefix
        && client_reaches_loopback_only(admin_url)
        && !url_query_overrides_host(admin_url)
        && url_host(admin_url).is_some_and(|host| {
            host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
    if loopback {
        return None;
    }
    Some(format!(
        "{ADMIN_URL_ENV} does not point at a loopback host (127.0.0.1, localhost or ::1), or could \
         not be parsed, and this harness creates and drops databases, so it refuses to touch that \
         server (the URL is not shown: it can contain a password). Use a disposable local \
         Postgres, or, for a throwaway server you own on another host (a container name on a \
         docker network, a CI service host), set {ALLOW_REMOTE_ENV}=1 (see rust-backend/TESTING.md)"
    ))
}

/// Reads the admin URL from the environment and applies the loopback guard BEFORE anything is
/// created (every way to make a test database starts here).
pub(crate) fn admin_url_from_env() -> Result<String> {
    let url = std::env::var(ADMIN_URL_ENV).map_err(|_| {
        anyhow!(
            "set {ADMIN_URL_ENV} to the admin URL of a disposable Postgres, e.g. \
             postgres://postgres@127.0.0.1:54330/postgres \
             (start one with scripts/test-db.ps1 or scripts/test-db.sh start; see rust-backend/TESTING.md)"
        )
    })?;
    refuse_non_loopback(&url)?;
    Ok(url)
}

/// The loopback guard with the override read from the environment (only the exact value `1`).
fn refuse_non_loopback(admin_url: &str) -> Result<()> {
    let allow_remote = std::env::var(ALLOW_REMOTE_ENV).is_ok_and(|v| v == "1");
    match loopback_problem(admin_url, allow_remote) {
        Some(problem) => bail!("{problem}"),
        None => Ok(()),
    }
}

/// Same server and credentials as `admin_url`, different database: swaps the
/// path segment of a `postgres://` URL and keeps any `?query` part.
pub(crate) fn url_for_database(admin_url: &str, database: &str) -> Result<String> {
    if !(admin_url.starts_with("postgres://") || admin_url.starts_with("postgresql://")) {
        bail!("{ADMIN_URL_ENV} must be a postgres:// URL, got a different form");
    }
    let (without_query, query) = match admin_url.split_once('?') {
        Some((head, q)) => (head, format!("?{q}")),
        None => (admin_url, String::new()),
    };
    let (base, _old_database) = without_query
        .rsplit_once('/')
        .filter(|(base, _)| !base.ends_with('/') && base.contains("://"))
        .ok_or_else(|| anyhow!("{ADMIN_URL_ENV} must name a database, e.g. .../postgres"))?;
    Ok(format!("{base}/{database}{query}"))
}

/// The refusal for a server whose `max_connections` is below `REQUIRED_MAX_CONNECTIONS`, `None` when it
/// is enough. The text is the whole story in one place: what was found, what the tier needs and why,
/// and how to fix it. No URL in it (an admin URL can carry a password).
pub(crate) fn max_connections_problem(max_connections: i64) -> Option<String> {
    max_connections_problem_for(max_connections, REQUIRED_MAX_CONNECTIONS)
}

/// `max_connections_problem` with the need as a parameter (the tests ask a real server for more than it
/// has, to see the refusal without a second server).
fn max_connections_problem_for(max_connections: i64, required: i64) -> Option<String> {
    if max_connections >= required {
        return None;
    }
    Some(format!(
        "the disposable Postgres allows only max_connections={max_connections}, but the database test tier needs at \
         least {required} (it peaks at about {DB_TIER_PEAK_CONNECTIONS} open connections with 8 test threads; \
         one test alone opens 40). With less, tests fail with \"sorry, too many clients already\" at random and a \
         failed cleanup leaves a database behind, so no test database is created. Restart the server with \
         max_connections of {required} or more: scripts/ci/start-postgres.sh, scripts/test-db.sh and \
         scripts/test-db.ps1 start it with `-c max_connections={required}`; on another server set it in \
         postgresql.conf or run `postgres -c max_connections={required}` (a restart is needed). \
         See rust-backend/TESTING.md, section 2."
    ))
}

/// The verdict on the server's `max_connections`, decided once by the first caller and handed to every
/// caller after it (the process-wide one is `SERVER_CAPACITY`; the tests make their own).
struct CapacityVerdict(tokio::sync::OnceCell<std::result::Result<(), String>>);

impl CapacityVerdict {
    const fn new() -> Self {
        Self(tokio::sync::OnceCell::const_new())
    }

    /// Reads `SHOW max_connections` on the first call and returns the same refusal
    /// (`max_connections_problem_for`) to every call after it: the whole tier fails fast and alike
    /// instead of failing one random test at a time. A failure to READ the setting is returned to its
    /// caller as an error of its own (never as a capacity message) and is not remembered.
    async fn check(&self, admin: &tokio_postgres::Client, required: i64) -> Result<()> {
        let verdict = self
            .0
            .get_or_try_init(|| async {
                let shown: String = admin
                    .query_one("SHOW max_connections", &[])
                    .await
                    .context("failed to read max_connections of the test server")?
                    .get(0);
                let max_connections: i64 = shown
                    .trim()
                    .parse()
                    .with_context(|| format!("max_connections is not a number: {shown:?}"))?;
                Ok::<_, anyhow::Error>(
                    match max_connections_problem_for(max_connections, required) {
                        Some(problem) => Err(problem),
                        None => Ok(()),
                    },
                )
            })
            .await?;
        match verdict {
            Ok(()) => Ok(()),
            Err(problem) => Err(anyhow!("{problem}")),
        }
    }
}

/// Opens the admin session of a test database creation. A server that has no free connection at all
/// refuses even this one (SQLSTATE 53300, "sorry, too many clients already"), before the capacity
/// verdict can be read: with a cap far below the need and tests that fail fast, some tests meet that
/// instead of the refusal (VEZHA-238 QA: 15 of 309 at max_connections=20). It is the same problem, so it
/// gets the same pointer instead of a bare FATAL.
async fn connect_admin(admin_url: &str) -> Result<tokio_postgres::Client> {
    connect_postgres(admin_url, "test-admin")
        .await
        .map_err(|err| {
            let full = err.chain().any(|cause| {
                cause
                    .downcast_ref::<tokio_postgres::Error>()
                    .is_some_and(|pg| pg.code() == Some(&SqlState::TOO_MANY_CONNECTIONS))
            });
            if !full {
                return err;
            }
            err.context(format!(
                "the disposable Postgres has no free connection (too many clients): the database test tier needs \
                 max_connections of at least {REQUIRED_MAX_CONNECTIONS} and a server that no other client keeps full; \
                 see rust-backend/TESTING.md, section 2"
            ))
        })
}

/// The process-wide verdict: one `SHOW max_connections` per test process. The two public creators
/// pass it, with `REQUIRED_MAX_CONNECTIONS`, to the `*_checked` creators that do the work; the tests
/// call those with a verdict and a need of their own (VEZHA-238 TL: so that a creation that ignored
/// the verdict is caught by a test and not only by a run against a server with too few connections).
static SERVER_CAPACITY: CapacityVerdict = CapacityVerdict::new();

/// Removes a database when dropped, including during a panic. The removal runs
/// on its own thread with its own runtime, so it works while the test's
/// runtime is shutting down or unwinding. `DROP ... IF EXISTS`, so a guard can
/// be created before the database and is harmless if it never came to exist.
pub(crate) struct DatabaseGuard {
    admin_url: String,
    name: String,
    /// A template database must lose its flag before it can be dropped.
    is_template: bool,
}

impl DatabaseGuard {
    pub(crate) fn new(admin_url: &str, name: &str, is_template: bool) -> Self {
        // Names are interpolated into DDL unquoted: only generated,
        // lowercase identifiers are allowed.
        debug_assert!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "unsafe database name {name:?}"
        );
        Self {
            admin_url: admin_url.to_string(),
            name: name.to_string(),
            is_template,
        }
    }
}

/// How often the cleanup of a database tries before it gives up (VEZHA-238): a server that is
/// momentarily full or restarting must not make a test leak its database.
const CLEANUP_ATTEMPTS: u32 = 5;

/// Pause before the second cleanup attempt; attempt `n` waits `n - 1` times this (0.25 s, 0.5 s, ...).
const CLEANUP_RETRY_DELAY: StdDuration = StdDuration::from_millis(250);

/// First words of the line written when a database could not be removed. `scripts/ci/backend-tests.sh`
/// fails the database tier when its log holds this text, so a leak is never silent in CI.
pub(crate) const LEAK_MARKER: &str = "pg_test_harness: LEAKED DATABASE";

/// Writes straight to the process's stderr. `eprintln!` is captured by the test harness and thrown away
/// for a test that passes, which is exactly when a leak matters (the test is green and the database is
/// still there).
fn say_loudly(message: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr().lock(), "{message}");
}

/// Runs `op` (given the attempt number, from 1) until it succeeds, at most `attempts` times, pausing
/// `delay * (attempt - 1)` before every attempt after the first. The error of the last attempt is
/// returned, with the number of attempts in its context.
async fn retry_with_backoff<T, Fut>(
    attempts: u32,
    delay: StdDuration,
    mut op: impl FnMut(u32) -> Fut,
) -> Result<T>
where
    Fut: std::future::Future<Output = Result<T>>,
{
    let attempts = attempts.max(1);
    let mut attempt = 1;
    loop {
        match op(attempt).await {
            Ok(value) => return Ok(value),
            Err(err) if attempt >= attempts => {
                return Err(err.context(format!("gave up after {attempts} attempt(s)")));
            }
            Err(_) => {
                tokio::time::sleep(delay * attempt).await;
                attempt += 1;
            }
        }
    }
}

/// One attempt to remove a database: connect, and drop it. Idempotent: a database that is not there is
/// a success (`DROP DATABASE IF EXISTS`; a template is only un-flagged when it exists).
async fn remove_database_once(admin_url: &str, name: &str, is_template: bool) -> Result<()> {
    let admin = connect_postgres(admin_url, "test-cleanup").await?;
    if is_template {
        // A template must lose its flag before it can be dropped.
        let exists = admin
            .query_opt("SELECT 1 FROM pg_database WHERE datname = $1", &[&name])
            .await?
            .is_some();
        if !exists {
            return Ok(());
        }
        admin
            .batch_execute(&format!("ALTER DATABASE {name} IS_TEMPLATE false"))
            .await?;
    }
    admin
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await?;
    Ok(())
}

/// Removes a database, retrying the connection and the statement (see `retry_with_backoff`).
/// Idempotent: a database that is already gone is a success, so a second call, a guard of a database
/// that was never created and a later sweep of the same name are all harmless.
pub(crate) async fn remove_database(
    admin_url: &str,
    name: &str,
    is_template: bool,
    attempts: u32,
    delay: StdDuration,
) -> Result<()> {
    retry_with_backoff(attempts, delay, |_| {
        remove_database_once(admin_url, name, is_template)
    })
    .await
}

/// A database whose cleanup failed on every attempt.
struct Leak {
    admin_url: String,
    name: String,
    is_template: bool,
}

/// The databases this process could not remove. Every cleanup that works sweeps the list, so a
/// leak caused by a server that was briefly unreachable or full is repaired by the next test that
/// ends; what is still on the list at the end is on the log (see `LEAK_MARKER`).
struct LeakLog(std::sync::Mutex<Vec<Leak>>);

impl LeakLog {
    const fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Leak>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn remember(&self, leak: Leak) {
        let mut leaks = self.lock();
        if !leaks.iter().any(|known| known.name == leak.name) {
            leaks.push(leak);
        }
    }

    fn names(&self) -> Vec<String> {
        self.lock().iter().map(|leak| leak.name.clone()).collect()
    }

    /// Tries once to remove every remembered database; returns how many are gone now. The ones that
    /// still cannot be removed stay on the list.
    async fn sweep(&self, delay: StdDuration) -> usize {
        let pending = std::mem::take(&mut *self.lock());
        let mut recovered = 0;
        for leak in pending {
            match remove_database(&leak.admin_url, &leak.name, leak.is_template, 2, delay).await {
                Ok(()) => {
                    say_loudly(&format!(
                        "pg_test_harness: the database {} that an earlier cleanup could not remove is removed now",
                        leak.name
                    ));
                    recovered += 1;
                }
                Err(_) => self.remember(leak),
            }
        }
        recovered
    }
}

static LEAKS: LeakLog = LeakLog::new();

impl Drop for DatabaseGuard {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let name = self.name.clone();
        let is_template = self.is_template;
        let _ = std::thread::spawn(move || {
            let leak = |name: &str, why: String| {
                say_loudly(&format!(
                    "{LEAK_MARKER} {name}: {why}. Remove it by hand: DROP DATABASE {name} WITH (FORCE); \
                     (rust-backend/TESTING.md, \"Stale databases\")"
                ));
            };
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                leak(&name, "no cleanup runtime could be started".to_string());
                return;
            };
            rt.block_on(async {
                match remove_database(
                    &admin_url,
                    &name,
                    is_template,
                    CLEANUP_ATTEMPTS,
                    CLEANUP_RETRY_DELAY,
                )
                .await
                {
                    Ok(()) => {
                        LEAKS.sweep(CLEANUP_RETRY_DELAY).await;
                    }
                    Err(err) => {
                        leak(&name, format!("the cleanup failed: {err:#}"));
                        LEAKS.remember(Leak {
                            admin_url,
                            name,
                            is_template,
                        });
                    }
                }
            });
        })
        .join();
    }
}

/// An isolated database for one test. Dropping it removes the database.
pub(crate) struct TestDb {
    name: String,
    url: String,
    admin_url: String,
    _guard: DatabaseGuard,
}

impl TestDb {
    /// A copy of the production business schema (template + clone).
    pub(crate) async fn create() -> Result<TestDb> {
        let admin_url = admin_url_from_env()?;
        Self::create_from_template(&admin_url, &business_template_name(), BUSINESS_SCHEMA_SQL).await
    }

    /// An empty database with no schema at all, for tests that exercise the
    /// code that applies the schema itself.
    pub(crate) async fn create_empty() -> Result<TestDb> {
        Self::create_empty_checked(&SERVER_CAPACITY, REQUIRED_MAX_CONNECTIONS).await
    }

    /// `create_empty` with the capacity verdict and the need as parameters (see `SERVER_CAPACITY`).
    async fn create_empty_checked(capacity: &CapacityVerdict, required: i64) -> Result<TestDb> {
        let admin_url = admin_url_from_env()?;
        let admin = connect_admin(&admin_url).await?;
        capacity.check(&admin, required).await?;
        let db = Self::guarded(
            &admin_url,
            &format!("{TEST_DB_PREFIX}{}", Uuid::new_v4().simple()),
        )?;
        admin
            .batch_execute(&format!("CREATE DATABASE {}", db.name))
            .await
            .with_context(|| format!("failed to create test database {}", db.name))?;
        Ok(db)
    }

    /// Template-and-clone with an explicit template name and schema script.
    /// `create()` is this with the production schema; the smoke tests use it
    /// with a throwaway template.
    pub(crate) async fn create_from_template(
        admin_url: &str,
        template: &str,
        schema_sql: &str,
    ) -> Result<TestDb> {
        // This creator takes the URL as an argument, so the guard cannot rely on `admin_url_from_env`
        // (VEZHA-101 TL): the same check, before anything is connected to or created.
        refuse_non_loopback(admin_url)?;
        Self::create_from_template_checked(
            admin_url,
            template,
            schema_sql,
            &SERVER_CAPACITY,
            REQUIRED_MAX_CONNECTIONS,
        )
        .await
    }

    /// `create_from_template` with the capacity verdict and the need as parameters (see
    /// `SERVER_CAPACITY`).
    async fn create_from_template_checked(
        admin_url: &str,
        template: &str,
        schema_sql: &str,
        capacity: &CapacityVerdict,
        required: i64,
    ) -> Result<TestDb> {
        let admin = connect_admin(admin_url).await?;
        capacity.check(&admin, required).await?;
        // The guard exists before the database does: if the CREATE below
        // fails half way, or this future is dropped, the name is still swept.
        let db = Self::guarded(
            admin_url,
            &format!("{TEST_DB_PREFIX}{}", Uuid::new_v4().simple()),
        )?;

        // Session-level advisory lock on the admin connection. It is held for
        // BOTH the template build and the clone below, on purpose:
        //  * parallel tests and parallel test processes build the template
        //    exactly once (the existence check happens inside the lock);
        //  * clones are serialised. `CREATE DATABASE ... TEMPLATE` needs the
        //    template to have no other sessions and can fail with "source
        //    database is being accessed by other users" when two clones (or
        //    a clone and a still-closing build session) overlap. A retry loop
        //    would only make the race rarer and the tests timing-dependent;
        //    serialising removes it. Cloning a schema-sized template takes a
        //    few milliseconds, so the cost is negligible. If a holder dies,
        //    the server releases the lock with its session.
        admin
            .execute("SELECT pg_advisory_lock($1)", &[&HARNESS_LOCK_KEY])
            .await
            .context("failed to take the harness advisory lock")?;
        let built = Self::clone_under_lock(&admin, admin_url, template, schema_sql, &db.name).await;
        let _ = admin
            .execute("SELECT pg_advisory_unlock($1)", &[&HARNESS_LOCK_KEY])
            .await;
        built?;
        Ok(db)
    }

    fn guarded(admin_url: &str, name: &str) -> Result<TestDb> {
        Ok(TestDb {
            name: name.to_string(),
            url: url_for_database(admin_url, name)?,
            admin_url: admin_url.to_string(),
            _guard: DatabaseGuard::new(admin_url, name, false),
        })
    }

    async fn clone_under_lock(
        admin: &tokio_postgres::Client,
        admin_url: &str,
        template: &str,
        schema_sql: &str,
        clone: &str,
    ) -> Result<()> {
        ensure_template(admin, admin_url, template, schema_sql).await?;
        admin
            .batch_execute(&format!("CREATE DATABASE {clone} TEMPLATE {template}"))
            .await
            .with_context(|| format!("failed to clone {template} into {clone}"))?;
        Ok(())
    }

    /// Connection URL of this database (same server and credentials as the
    /// admin URL).
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// Database name, `vezha_t_<uuid>`.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Admin URL of the server this database lives on.
    pub(crate) fn admin_url(&self) -> &str {
        &self.admin_url
    }
}

/// Makes sure `template` exists, is complete and is marked `IS_TEMPLATE`.
/// Must be called with the harness advisory lock held.
async fn ensure_template(
    admin: &tokio_postgres::Client,
    admin_url: &str,
    template: &str,
    schema_sql: &str,
) -> Result<()> {
    let existing = admin
        .query_opt(
            "SELECT datistemplate FROM pg_database WHERE datname = $1",
            &[&template],
        )
        .await?;
    match existing {
        // `IS_TEMPLATE` is switched on last, so it doubles as the "build
        // finished" marker.
        Some(row) if row.get::<_, bool>(0) => return Ok(()),
        // A previous run died half way: same name, never marked complete.
        Some(_) => {
            admin
                .batch_execute(&format!("DROP DATABASE {template} WITH (FORCE)"))
                .await
                .with_context(|| format!("failed to drop the half-built template {template}"))?;
        }
        None => {}
    }

    let build = async {
        admin
            .batch_execute(&format!("CREATE DATABASE {template}"))
            .await?;
        // The production schema path (`vezha-backend migrate`).
        apply_migration(
            &url_for_database(admin_url, template)?,
            schema_sql,
            "test-template",
        )
        .await?;
        // The business template is what a START builds: the baseline above is recorded and idempotent, and the migrator then applies every
        // migration after it (the views and the indexes of VEZHA-29 S-RAW-9b, the helper function of S-RAW-1), as a service does.
        if template == business_template_name() {
            vezha_adapter_postgres::migrate_up(
                &url_for_database(admin_url, template)?,
                vezha_adapter_postgres::MigrationSet::Business,
                &vezha_adapter_postgres::MigrationLimits {
                    connect: StdDuration::from_secs(10),
                    phase: StdDuration::from_secs(300),
                    lock_timeout: StdDuration::from_secs(60),
                    statement_timeout: StdDuration::from_secs(120),
                    idle_in_transaction_timeout: StdDuration::from_secs(120),
                },
            )
            .await
            .map_err(|e| anyhow!("the migrations of the business test template: {e}"))?;
        }
        wait_until_unused(admin, template).await?;
        admin
            .batch_execute(&format!("ALTER DATABASE {template} IS_TEMPLATE true"))
            .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if let Err(err) = build {
        // Leave nothing half-built behind for the next run to trip over.
        let _ = admin
            .batch_execute(&format!("DROP DATABASE IF EXISTS {template} WITH (FORCE)"))
            .await;
        return Err(err.context(format!("failed to build the test template {template}")));
    }
    Ok(())
}

/// `CREATE DATABASE ... TEMPLATE x` needs no session on `x`. The migration's
/// connection closes asynchronously, so wait for the server to notice, and
/// terminate whatever is left after a grace period.
async fn wait_until_unused(admin: &tokio_postgres::Client, database: &str) -> Result<()> {
    let started = Instant::now();
    let mut terminated = false;
    loop {
        let sessions: i64 = admin
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity \
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
                &[&database],
            )
            .await?
            .get(0);
        if sessions == 0 {
            return Ok(());
        }
        if started.elapsed() > TEMPLATE_IDLE_TIMEOUT {
            bail!("{database} still has {sessions} session(s) after {TEMPLATE_IDLE_TIMEOUT:?}");
        }
        if !terminated && started.elapsed() > StdDuration::from_secs(1) {
            admin
                .execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE datname = $1 AND pid <> pg_backend_pid()",
                    &[&database],
                )
                .await?;
            terminated = true;
        }
        tokio::time::sleep(StdDuration::from_millis(25)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Number of the two isolation tests that have inserted their row. Lets
    /// each wait (bounded) for the other, so with parallel test threads the
    /// two really overlap; with `--test-threads 1` the wait just times out.
    static INSERTED: AtomicUsize = AtomicUsize::new(0);

    async fn count_databases(admin_url: &str, where_clause: &str, name: &str) -> Result<i64> {
        let admin = connect_postgres(admin_url, "test-probe").await?;
        let row = admin
            .query_one(
                &format!("SELECT count(*)::bigint FROM pg_database WHERE {where_clause}"),
                &[&name],
            )
            .await?;
        Ok(row.get(0))
    }

    async fn emails_in(client: &tokio_postgres::Client) -> Vec<String> {
        client
            .query("SELECT email FROM app_users ORDER BY email", &[])
            .await
            .unwrap()
            .iter()
            .map(|r| r.get::<_, String>(0))
            .collect()
    }

    /// Inserts one `app_users` row, waits (bounded) for the sibling test to do
    /// the same, then asserts this database holds exactly its own row.
    async fn insert_then_see_only_own_row(label: &str) -> Result<()> {
        let db = TestDb::create().await?;
        let client = connect_postgres(db.url(), "isolation").await?;
        let id = Uuid::new_v4();
        let email = format!("{label}-{id}@isolation.test");
        client
            .execute(
                "INSERT INTO app_users (id, email, password, name) VALUES ($1, $2, 'x', $3)",
                &[&id, &email, &label],
            )
            .await?;

        INSERTED.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + StdDuration::from_millis(2500);
        while INSERTED.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            tokio::time::sleep(StdDuration::from_millis(25)).await;
        }

        let emails = emails_in(&client).await;
        anyhow::ensure!(
            emails == vec![email.clone()],
            "{label}: expected only {email}, saw {emails:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn parallel_isolation_a() {
        insert_then_see_only_own_row("a").await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn parallel_isolation_b() {
        insert_then_see_only_own_row("b").await.unwrap();
    }

    /// Deterministic variant of the isolation check: two databases alive at
    /// the same time in one test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn two_simultaneous_databases_are_independent() {
        let (one, two) = tokio::try_join!(TestDb::create(), TestDb::create()).unwrap();
        assert_ne!(one.name(), two.name());
        assert!(one.name().starts_with(TEST_DB_PREFIX));
        let c1 = connect_postgres(one.url(), "one").await.unwrap();
        let c2 = connect_postgres(two.url(), "two").await.unwrap();
        for (client, email) in [(&c1, "one@x.test"), (&c2, "two@x.test")] {
            client
                .execute(
                    "INSERT INTO app_users (id, email, password, name) VALUES ($1, $2, 'x', 'n')",
                    &[&Uuid::new_v4(), &email],
                )
                .await
                .unwrap();
        }
        assert_eq!(emails_in(&c1).await, vec!["one@x.test".to_string()]);
        assert_eq!(emails_in(&c2).await, vec!["two@x.test".to_string()]);
    }

    /// The database is gone after a panic unwinds through the owner.
    #[test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    fn database_is_removed_after_a_panicking_test() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = rt.block_on(TestDb::create()).unwrap();
        let name = db.name().to_string();
        let admin_url = db.admin_url().to_string();
        assert_eq!(
            rt.block_on(count_databases(&admin_url, "datname = $1", &name))
                .unwrap(),
            1,
            "the database exists while the TestDb is alive"
        );

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = db;
            panic!("deliberate panic while holding a TestDb");
        }));
        assert!(outcome.is_err(), "the body must have panicked");

        assert_eq!(
            rt.block_on(count_databases(&admin_url, "datname = $1", &name))
                .unwrap(),
            0,
            "the database must be gone after the unwind"
        );
    }

    /// Dropping on the normal path removes the database too, even while a
    /// connection to it is still open (WITH (FORCE)).
    #[test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    fn database_is_removed_with_an_open_connection() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (name, admin_url) = rt.block_on(async {
            let db = TestDb::create().await.unwrap();
            let _open = connect_postgres(db.url(), "still-open").await.unwrap();
            (db.name().to_string(), db.admin_url().to_string())
            // `db` and the open client drop here.
        });
        assert_eq!(
            rt.block_on(count_databases(&admin_url, "datname = $1", &name))
                .unwrap(),
            0
        );
    }

    /// Many concurrent creations against a template that does not exist yet:
    /// all succeed (an unguarded race would make the losers fail with
    /// "database already exists"), and exactly one template results.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn template_is_built_once_under_concurrency() {
        const N: usize = 8;
        let admin_url = admin_url_from_env().unwrap();
        let schema = "CREATE TABLE harness_marker (n INT PRIMARY KEY);";
        // A throwaway template, so the real one other tests use is untouched.
        let template = format!("{TEMPLATE_PREFIX}probe_{}", Uuid::new_v4().simple());
        let _template_guard = DatabaseGuard::new(&admin_url, &template, true);

        let mut tasks = Vec::new();
        for _ in 0..N {
            let (admin_url, template) = (admin_url.clone(), template.clone());
            tasks.push(tokio::spawn(async move {
                TestDb::create_from_template(&admin_url, &template, schema).await
            }));
        }
        let mut dbs = Vec::new();
        for task in tasks {
            dbs.push(
                task.await
                    .unwrap()
                    .expect("every concurrent create succeeds"),
            );
        }
        assert_eq!(dbs.len(), N);

        assert_eq!(
            count_databases(&admin_url, "datname = $1 AND datistemplate", &template)
                .await
                .unwrap(),
            1,
            "exactly one template, marked IS_TEMPLATE"
        );
        for db in &dbs {
            let client = connect_postgres(db.url(), "marker").await.unwrap();
            let present = client
                .query_one(
                    "SELECT to_regclass('public.harness_marker') IS NOT NULL",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0);
            assert!(present, "{} was cloned from the built template", db.name());
        }
    }

    /// Pure helpers: known FNV-1a vectors, a template name that is stable and
    /// schema-dependent, and the URL swap. No database needed, so this one
    /// runs in every plain `cargo test`.
    #[test]
    fn template_naming_and_url_helpers() {
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(business_template_name(), business_template_name());
        assert_ne!(template_name_for("a"), template_name_for("b"));
        assert_eq!(
            url_for_database("postgres://u@h:1/postgres?sslmode=disable", "x").unwrap(),
            "postgres://u@h:1/x?sslmode=disable"
        );
        assert!(url_for_database("host=h dbname=postgres", "x").is_err());
    }

    /// The loopback guard (VEZHA-101) is a pure function on URL strings: no database needed.
    #[test]
    fn the_loopback_guard_accepts_loopback_hosts_and_refuses_the_rest_without_echoing_the_url() {
        for ok in [
            "postgres://postgres@127.0.0.1:54330/postgres",
            "postgresql://postgres@localhost/postgres",
            "postgres://postgres@[::1]:5432/postgres",
            "postgres://postgres@[::1]/postgres",
            "postgres://postgres@LOCALHOST:5432/postgres",
            "postgres://u:p%40ss@127.0.0.1:5432/postgres?sslmode=disable",
            "postgres://127.0.0.1",
        ] {
            assert_eq!(loopback_problem(ok, false), None, "{ok}");
        }
        for bad in [
            "postgres://postgres@db.example.com:5432/postgres",
            "postgres://postgres@v101-pg:5432/postgres",
            "postgres://postgres@172.17.0.2:5432/postgres",
            "postgres://postgres@localhost.evil.com/postgres",
            "postgres://postgres@127.0.0.1.evil.com/postgres",
            "postgres://127.0.0.1@evil.com/postgres",
            "postgres://localhost:5432@evil.com/postgres",
            "postgres://postgres@evil.com/127.0.0.1",
            "postgres://postgres@evil.com/postgres?x=127.0.0.1",
            "postgres://postgres@[::2]/postgres",
            "postgres://postgres@127.0.0.1,evil.com/postgres",
            "postgres://postgres@localhost/postgres?host=evil.com",
            "postgres://postgres@localhost/postgres?sslmode=disable&hostaddr=10.0.0.9",
            "postgres:///postgres",
            "host=localhost dbname=postgres",
            "not a url at all",
            "",
        ] {
            let problem = loopback_problem(bad, false).unwrap_or_else(|| panic!("allowed: {bad}"));
            assert!(problem.contains(ADMIN_URL_ENV) && problem.contains(ALLOW_REMOTE_ENV));
            for secret in ["evil", "v101-pg", "172.17", "example.com", "p%40ss"] {
                assert!(!problem.contains(secret), "the refusal echoes {secret}");
            }
        }
        // a password in a refused URL never reaches the message
        let leaky = "postgres://admin:hunter2@db.internal:5432/postgres";
        let problem = loopback_problem(leaky, false).unwrap();
        assert!(!problem.contains("hunter2") && !problem.contains("db.internal"));
    }

    /// VEZHA-101 QA: the guard must read the URL the way the Postgres client does, or it can be
    /// bypassed. `tokio_postgres` cuts the userinfo at the FIRST `@` of the whole string (an `@` in
    /// the path, the query or after a `#` starts the real host), takes a comma-separated host list
    /// with a port after each host, and percent-decodes parameter names. Every URL below connects the
    /// client to `evil.example` (first or on fallback) while its authority alone looks like loopback.
    #[test]
    fn the_loopback_guard_cannot_be_bypassed_by_a_url_the_client_reads_differently() {
        for bad in [
            "postgres://127.0.0.1#@evil.example/postgres",
            "postgres://localhost/postgres?application_name=x@evil.example",
            "postgres://localhost/postgres@evil.example",
            "postgres://u:p@ss@localhost:5432/postgres",
            "postgres://localhost:5432,evil.example:5432/postgres",
            "postgres://127.0.0.1:5432,evil.example/postgres",
            "postgres://[::1]:5432,evil.example:5432/postgres",
            "postgres://[::1]x/postgres",
            "postgres://localhost/postgres?%68ost=evil.example",
            "postgres://localhost/postgres?%68ostaddr=10.0.0.9",
            "postgres://localhost/postgres?hostaddr=10.0.0.9",
            "postgres://127.0.0.1:5432/postgres?host=localhost,evil.example",
            // not a URL: `connect_postgres` reads such a string as a `;`-separated .NET-style
            // connection string, where the later `host=` wins (VEZHA-101 TL)
            "host=localhost application_name=x;host=evil.example;dbname=a;user=b;x=://localhost/",
            " postgres://localhost/postgres",
            "POSTGRES://localhost/postgres",
            "Host=localhost;Database=a;Username=b;x=://localhost/",
        ] {
            let problem = loopback_problem(bad, false).unwrap_or_else(|| panic!("allowed: {bad}"));
            assert!(!problem.contains("evil") && !problem.contains("10.0.0.9"));
        }
        // and what is accepted really is loopback to the client
        for ok in [
            "postgres://postgres@127.0.0.1:54330/postgres",
            "postgres://postgres@[::1]:5432/postgres",
            "postgres://postgres@LOCALHOST/postgres?sslmode=disable",
            "postgres://u:p%40ss@127.0.0.1:5432/postgres",
        ] {
            assert_eq!(loopback_problem(ok, false), None, "{ok}");
            assert!(client_reaches_loopback_only(ok), "{ok}");
        }
    }

    /// The explicit override lets every host through (VEZHA-101), and only it does.
    #[test]
    fn the_loopback_guard_override_allows_other_hosts() {
        for url in [
            "postgres://postgres@db.example.com:5432/postgres",
            "postgres://postgres@v101-pg:5432/postgres",
            "postgres://postgres@127.0.0.1.evil.com/postgres",
            "junk",
        ] {
            assert_eq!(loopback_problem(url, true), None, "{url}");
            assert!(loopback_problem(url, false).is_some(), "{url}");
        }
    }

    /// The URL parsing under the guard: userinfo, port, IPv6 brackets, query, case.
    #[test]
    fn the_loopback_guard_parses_userinfo_port_ipv6_and_query() {
        assert_eq!(url_host("postgres://h/db").as_deref(), Some("h"));
        assert_eq!(url_host("postgres://u:p@H:5432/db").as_deref(), Some("h"));
        assert_eq!(url_host("postgres://u:p@w@h:5432/db").as_deref(), Some("h"));
        assert_eq!(url_host("postgres://[::1]:5432/db").as_deref(), Some("::1"));
        assert_eq!(
            url_host("postgres://u@[::1]/db?x=1").as_deref(),
            Some("::1")
        );
        assert_eq!(url_host("postgres://h?x=1").as_deref(), Some("h"));
        assert_eq!(url_host("postgres:///db"), None);
        assert_eq!(url_host("postgres://[::1/db"), None);
        assert_eq!(url_host("no scheme"), None);
        assert!(url_query_overrides_host("postgres://h/db?a=1&Host=x"));
        assert!(!url_query_overrides_host(
            "postgres://h/db?ahost=1&sslmode=disable"
        ));
        assert!(!url_query_overrides_host("postgres://h/db"));
    }

    /// `admin_url_from_env` applies the guard before it hands out a URL, and the error does not carry
    /// the URL. Runs in a child process: the environment is global to the test binary.
    #[test]
    fn admin_url_from_env_refuses_a_remote_host_before_anything_is_created() {
        const CHILD: &str = "VEZHA_101_GUARD_CHILD";
        if std::env::var(CHILD).is_ok() {
            let outcome = admin_url_from_env();
            match outcome {
                Ok(_) => println!("GUARD_ALLOWED"),
                Err(err) => {
                    let text = format!("{err:#}");
                    assert!(text.contains(ALLOW_REMOTE_ENV), "{text}");
                    assert!(!text.contains("hunter2") && !text.contains("evil.example"));
                    // the creator that takes the URL as an argument is guarded too (VEZHA-101 TL):
                    // it refuses at once, before it connects to anything
                    let url = "postgres://postgres:hunter2@evil.example:5432/postgres";
                    let created = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(TestDb::create_from_template(
                            url,
                            "vezha_tpl_guard",
                            "SELECT 1",
                        ));
                    let text = format!("{:#}", created.err().expect("the creator must refuse"));
                    assert!(text.contains(ALLOW_REMOTE_ENV), "{text}");
                    assert!(!text.contains("hunter2") && !text.contains("evil.example"));
                    println!("GUARD_REFUSED");
                }
            }
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let run = |allow: Option<&str>| {
            let mut cmd = std::process::Command::new(&exe);
            cmd.args([
                "--exact",
                "pg_test_harness::tests::admin_url_from_env_refuses_a_remote_host_before_anything_is_created",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(
                ADMIN_URL_ENV,
                "postgres://postgres:hunter2@evil.example:5432/postgres",
            )
            .env_remove(ALLOW_REMOTE_ENV);
            if let Some(v) = allow {
                cmd.env(ALLOW_REMOTE_ENV, v);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(run(None).contains("GUARD_REFUSED"));
        assert!(run(Some("yes")).contains("GUARD_REFUSED"));
        assert!(run(Some("1")).contains("GUARD_ALLOWED"));
    }

    /// A server below the need is refused with ONE message that says what was found, what is needed
    /// and how to fix it (VEZHA-238); the need itself is the bound, not a lucky number.
    #[test]
    fn a_server_with_too_few_connections_is_refused_with_the_need_and_the_fix() {
        // The need is the measured peak plus the headroom, and it is 200: what the scripts pass.
        assert_eq!(
            REQUIRED_MAX_CONNECTIONS,
            DB_TIER_PEAK_CONNECTIONS + DB_TIER_HEADROOM_CONNECTIONS
        );
        assert_eq!(REQUIRED_MAX_CONNECTIONS, 200);
        assert!(max_connections_problem(REQUIRED_MAX_CONNECTIONS).is_none());
        assert!(max_connections_problem(REQUIRED_MAX_CONNECTIONS + 1).is_none());
        assert!(max_connections_problem(200).is_none());
        for too_few in [REQUIRED_MAX_CONNECTIONS - 1, 48, 20, 1] {
            let message = max_connections_problem(too_few)
                .unwrap_or_else(|| panic!("max_connections={too_few} must be refused"));
            assert!(
                message.contains(&format!("max_connections={too_few}")),
                "what was found: {message}"
            );
            assert!(
                message.contains(&format!("at least {REQUIRED_MAX_CONNECTIONS}")),
                "what is needed: {message}"
            );
            assert!(
                message.contains(&format!("-c max_connections={REQUIRED_MAX_CONNECTIONS}"))
                    && message.contains("scripts/ci/start-postgres.sh")
                    && message.contains("rust-backend/TESTING.md"),
                "how to fix it: {message}"
            );
            assert!(
                !message.contains("postgres://"),
                "an admin URL can carry a password and is never printed: {message}"
            );
        }
    }

    /// Both ways to make a test database (`create_empty`, and `create_from_template`, which `create`
    /// uses) check the server's `max_connections` before they make anything (VEZHA-238). A source pin
    /// of the production part of this file: a refactor that drops one call would let that path fail
    /// with "too many clients" again.
    #[test]
    fn both_ways_to_create_a_test_database_check_the_server_capacity_first() {
        let own_source = include_str!("pg_test_harness.rs").replace("\r\n", "\n");
        let production = own_source.split("#[cfg(test)]").next().unwrap();
        // The text of a method of `impl TestDb`: from its signature to its closing brace, which is the
        // first line that is just `    }` (nested blocks are indented deeper).
        let method = |signature: &str| -> &str {
            let start = production
                .find(signature)
                .unwrap_or_else(|| panic!("{signature} not found"));
            let rest = &production[start..];
            let end = rest
                .find("\n    }\n")
                .unwrap_or_else(|| panic!("{signature} has no end"));
            &rest[..end]
        };
        // The two creators that do the work: connect, then ask the verdict, then make the guard (and
        // so the database), in that order and in their own bodies.
        for creator in [
            "async fn create_empty_checked(",
            "async fn create_from_template_checked(",
        ] {
            let own = method(creator);
            let connect = own
                .find("connect_admin(")
                .unwrap_or_else(|| panic!("{creator} no longer connects"));
            let check = own
                .find("capacity.check(&admin, required).await?;")
                .unwrap_or_else(|| panic!("{creator} does not check the server capacity"));
            let made = own
                .find("Self::guarded(")
                .unwrap_or_else(|| panic!("{creator} no longer makes a database"));
            assert!(
                connect < check && check < made,
                "{creator}: connect, then check the capacity, then make the database"
            );
        }
        // The two public creators hand it the process-wide verdict and the real need.
        for creator in [
            "pub(crate) async fn create_empty(",
            "pub(crate) async fn create_from_template(",
        ] {
            let own = method(creator);
            assert!(
                own.contains("&SERVER_CAPACITY") && own.contains("REQUIRED_MAX_CONNECTIONS"),
                "{creator} must pass SERVER_CAPACITY and REQUIRED_MAX_CONNECTIONS"
            );
        }
        assert_eq!(
            production
                .matches("capacity.check(&admin, required).await?;")
                .count(),
            2,
            "exactly the two creators ask the verdict"
        );
        assert_eq!(
            production.matches("&SERVER_CAPACITY").count(),
            2,
            "and only the two public creators hand over the process-wide verdict"
        );
    }

    /// The scripts that start the disposable Postgres set the cap the harness demands (VEZHA-238), so
    /// CI and every local run agree and none depends on the server's default. A source pin: the
    /// scripts are plain text next to this crate's repository root.
    #[test]
    fn the_scripts_that_start_the_disposable_postgres_pass_the_connection_cap_the_tier_needs() {
        let scripts = [
            (
                "scripts/ci/start-postgres.sh",
                include_str!("../../../../scripts/ci/start-postgres.sh"),
            ),
            (
                "scripts/test-db.sh",
                include_str!("../../../../scripts/test-db.sh"),
            ),
            (
                "scripts/test-db.ps1",
                include_str!("../../../../scripts/test-db.ps1"),
            ),
        ];
        for (path, text) in scripts {
            let caps: Vec<&str> = text.split("-c max_connections=").skip(1).collect();
            assert!(
                !caps.is_empty(),
                "{path} must start Postgres with `-c max_connections=N`"
            );
            for after in caps {
                let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
                let cap: i64 = digits
                    .parse()
                    .unwrap_or_else(|_| panic!("{path}: `-c max_connections=` without a number"));
                assert!(
                    cap >= REQUIRED_MAX_CONNECTIONS,
                    "{path} sets max_connections={cap}, below the {REQUIRED_MAX_CONNECTIONS} the tier needs"
                );
            }
        }
    }

    /// The retry helper: it stops at the first success, uses every attempt on a persistent failure and
    /// reports the LAST error with the number of attempts.
    #[tokio::test]
    async fn a_retried_operation_runs_until_it_succeeds_and_then_gives_up_with_the_last_error() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let delay = StdDuration::from_millis(1);

        let value = retry_with_backoff(5, delay, |attempt| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt < 3 {
                    bail!("attempt {attempt} fails")
                }
                Ok(attempt)
            }
        })
        .await
        .unwrap();
        assert_eq!((value, calls.load(Ordering::SeqCst)), (3, 3));

        calls.store(0, Ordering::SeqCst);
        let err = retry_with_backoff::<(), _>(4, delay, |attempt| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move { bail!("attempt {attempt} fails") }
        })
        .await
        .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 4, "every attempt is used");
        let text = format!("{err:#}");
        assert!(
            text.contains("attempt 4 fails") && text.contains("gave up after 4 attempt(s)"),
            "the last error and the count: {text}"
        );

        calls.store(0, Ordering::SeqCst);
        let _ = retry_with_backoff::<(), _>(0, delay, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { bail!("always") }
        })
        .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "zero attempts still tries once"
        );
    }

    /// A cleanup that cannot connect uses every attempt and then fails (it never reports success),
    /// the database is remembered, and a later sweep that still cannot connect keeps it. No server:
    /// nothing listens on port 1 of the loopback interface.
    #[tokio::test]
    async fn a_cleanup_that_cannot_connect_fails_after_every_attempt_and_is_remembered() {
        let nowhere = "postgres://postgres@127.0.0.1:1/postgres";
        let delay = StdDuration::from_millis(1);
        let err = remove_database(nowhere, "vezha_t_unreachable", false, 3, delay)
            .await
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("gave up after 3 attempt(s)") && text.contains("test-cleanup"),
            "{text}"
        );

        let log = LeakLog::new();
        log.remember(Leak {
            admin_url: nowhere.to_string(),
            name: "vezha_t_unreachable".to_string(),
            is_template: false,
        });
        log.remember(Leak {
            admin_url: nowhere.to_string(),
            name: "vezha_t_unreachable".to_string(),
            is_template: false,
        });
        assert_eq!(log.names(), vec!["vezha_t_unreachable".to_string()], "once");
        assert_eq!(
            log.sweep(delay).await,
            0,
            "still unreachable: nothing recovered"
        );
        assert_eq!(
            log.names(),
            vec!["vezha_t_unreachable".to_string()],
            "and still remembered"
        );
    }

    /// Removing a database is idempotent: the second removal, a name that never existed and a template
    /// flag on a database that is gone are all successes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn removing_a_database_twice_or_one_that_never_existed_is_harmless() {
        let db = TestDb::create().await.unwrap();
        let (name, admin_url) = (db.name().to_string(), db.admin_url().to_string());
        let delay = StdDuration::from_millis(10);
        for round in 1..=2 {
            remove_database(&admin_url, &name, false, 2, delay)
                .await
                .unwrap_or_else(|err| panic!("removal {round} of {name}: {err:#}"));
            assert_eq!(
                count_databases(&admin_url, "datname = $1", &name)
                    .await
                    .unwrap(),
                0
            );
        }
        let never = format!("{TEST_DB_PREFIX}never_{}", Uuid::new_v4().simple());
        remove_database(&admin_url, &never, false, 2, delay)
            .await
            .unwrap();
        let never_template = format!("{TEMPLATE_PREFIX}never_{}", Uuid::new_v4().simple());
        remove_database(&admin_url, &never_template, true, 2, delay)
            .await
            .unwrap();
        // The guard of the database that is already gone drops quietly (and the helper returns).
        drop(db);
    }

    /// A database whose cleanup failed is removed by the next sweep once the server answers, and the
    /// list is empty afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_database_a_cleanup_could_not_remove_is_removed_by_the_next_sweep() {
        let admin_url = admin_url_from_env().unwrap();
        let db = TestDb::create_empty().await.unwrap();
        let name = db.name().to_string();
        assert_eq!(
            count_databases(&admin_url, "datname = $1", &name)
                .await
                .unwrap(),
            1
        );
        let log = LeakLog::new();
        log.remember(Leak {
            admin_url: admin_url.clone(),
            name: name.clone(),
            is_template: false,
        });
        assert_eq!(log.sweep(StdDuration::from_millis(10)).await, 1);
        assert!(log.names().is_empty());
        assert_eq!(
            count_databases(&admin_url, "datname = $1", &name)
                .await
                .unwrap(),
            0
        );
        drop(db);
    }

    /// The wiring of the sweep (VEZHA-238 TL): the cleanup of an ENDING test, when it works, sweeps the
    /// process-wide list of databases that an earlier cleanup could not remove. The sweep above is
    /// tested on a list of its own; this one is the guard's drop and the real `LEAKS`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_cleanup_that_works_sweeps_the_databases_an_earlier_cleanup_could_not_remove() {
        let admin_url = admin_url_from_env().unwrap();
        let left_behind = TestDb::create_empty().await.unwrap();
        let ending = TestDb::create_empty().await.unwrap();
        let name = left_behind.name().to_string();
        LEAKS.remember(Leak {
            admin_url: admin_url.clone(),
            name: name.clone(),
            is_template: false,
        });
        // The guard of `ending` removes its database; that works, so it sweeps the list.
        drop(ending);
        // Another test's cleanup may take the list at the same moment: wait (bounded) for the result.
        let waited = Instant::now();
        loop {
            let on_server = count_databases(&admin_url, "datname = $1", &name)
                .await
                .unwrap();
            if on_server == 0 && !LEAKS.names().contains(&name) {
                break;
            }
            assert!(
                waited.elapsed() < StdDuration::from_secs(10),
                "{name} is still on the server ({on_server}) or on the list after a cleanup that works"
            );
            tokio::time::sleep(StdDuration::from_millis(25)).await;
        }
        drop(left_behind);
    }

    // ---- QA of VEZHA-238: the capacity verdict against a real server, the connection error that
    // is not a capacity message, the leak line on the raw stderr of a passing test, the CI gate's
    // reaction to the two marker lines ----

    /// A server that cannot be reached is a CONNECTION error (it names the connection), never a
    /// capacity message, and nothing is created for it (no guard, so no cleanup thread either).
    #[tokio::test]
    async fn an_unreachable_server_is_a_connection_error_and_not_a_capacity_refusal() {
        let nowhere = "postgres://postgres@127.0.0.1:1/postgres";
        let err = TestDb::create_from_template(nowhere, "vezha_tpl_unreachable", "SELECT 1")
            .await
            .err()
            .unwrap_or_else(|| panic!("a database cannot be made on a server that is not there"));
        let text = format!("{err:#}");
        assert!(
            text.contains("failed to connect to test-admin database"),
            "{text}"
        );
        assert!(
            !text.contains("max_connections") && !text.contains("allows only"),
            "a refused connection is not a capacity verdict: {text}"
        );
    }

    /// A TCP endpoint that answers the first connection with a FATAL `ErrorResponse` of the given SQLSTATE
    /// and message, as a Postgres does before it lets a session in; returns the URL to connect to.
    async fn a_server_that_answers_every_connection_with_a_fatal(
        sqlstate: &'static str,
        message: &'static str,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            loop {
                let mut len = [0u8; 4];
                socket.read_exact(&mut len).await.unwrap();
                let mut rest = vec![0u8; u32::from_be_bytes(len) as usize - 4];
                socket.read_exact(&mut rest).await.unwrap();
                if u32::from_be_bytes(len) == 8 {
                    socket.write_all(b"N").await.unwrap(); // an SSLRequest: no TLS here
                    continue;
                }
                break; // the startup message
            }
            let mut fields = Vec::new();
            for (tag, value) in [
                (b'S', "FATAL"),
                (b'V', "FATAL"),
                (b'C', sqlstate),
                (b'M', message),
            ] {
                fields.push(tag);
                fields.extend_from_slice(value.as_bytes());
                fields.push(0);
            }
            fields.push(0);
            let mut reply = vec![b'E'];
            reply.extend_from_slice(&u32::try_from(fields.len() + 4).unwrap().to_be_bytes());
            reply.extend_from_slice(&fields);
            socket.write_all(&reply).await.unwrap();
        });
        format!("postgres://postgres@127.0.0.1:{port}/postgres")
    }

    /// A server with NO free connection refuses even the admin session of the creation (SQLSTATE 53300)
    /// before the capacity verdict can be read; that is explained with the same pointer (the need and
    /// TESTING.md section 2) and keeps the server's own words. Any other FATAL stays as it is.
    #[tokio::test]
    async fn a_server_with_no_free_connection_is_explained_and_other_fatal_errors_are_not() {
        let full = a_server_that_answers_every_connection_with_a_fatal(
            "53300",
            "sorry, too many clients already",
        )
        .await;
        let err = TestDb::create_from_template(&full, "vezha_tpl_full", "SELECT 1")
            .await
            .err()
            .unwrap_or_else(|| panic!("a full server cannot make a database"));
        let text = format!("{err:#}");
        assert!(
            text.contains("has no free connection")
                && text.contains(&format!("at least {REQUIRED_MAX_CONNECTIONS}"))
                && text.contains("rust-backend/TESTING.md")
                && text.contains("sorry, too many clients already"),
            "{text}"
        );
        assert!(!text.contains("postgres://"), "no URL: {text}");

        let wrong_password = a_server_that_answers_every_connection_with_a_fatal(
            "28P01",
            "password authentication failed",
        )
        .await;
        let err = TestDb::create_from_template(&wrong_password, "vezha_tpl_auth", "SELECT 1")
            .await
            .err()
            .unwrap_or_else(|| panic!("a refused login cannot make a database"));
        let text = format!("{err:#}");
        assert!(
            text.contains("password authentication failed") && !text.contains("no free connection"),
            "another FATAL is not a capacity problem: {text}"
        );
    }

    /// Environment switch of the child run of the next test.
    const LEAK_CHILD_ENV: &str = "VEZHA_QA_LEAK_CHILD";

    /// Run by `the_leak_line_of_a_failed_cleanup_survives_the_capture_of_a_passing_test` in a child
    /// process and a no-op everywhere else: a test that PASSES while the cleanup of its database cannot
    /// connect (nothing listens on port 1).
    #[test]
    fn leak_child_a_passing_test_whose_cleanup_cannot_connect() {
        if std::env::var_os(LEAK_CHILD_ENV).is_none() {
            return;
        }
        drop(DatabaseGuard::new(
            "postgres://postgres@127.0.0.1:1/postgres",
            "vezha_t_leakchild",
            false,
        ));
        // The cleanup thread of the guard also REMEMBERS the database (the next cleanup that works
        // sweeps it, see `a_cleanup_that_works_sweeps_...`). Asserted here, in the child process, so
        // that the list of the parent test process (and its log) is not touched (VEZHA-238 TL).
        assert_eq!(
            LEAKS.names(),
            vec!["vezha_t_leakchild".to_string()],
            "the failed cleanup of a guard is remembered, once"
        );
    }

    /// The leak line is on the RAW stderr of the test process: libtest's capture throws away what a
    /// passing test prints with `eprintln!`, and a leak matters exactly when the test is green.
    /// Runs the child above in a real libtest process (default capture, the test passes) and reads its
    /// stderr. Also bounds the cleanup: five attempts against a refused port take seconds, not minutes.
    #[test]
    fn the_leak_line_of_a_failed_cleanup_survives_the_capture_of_a_passing_test() {
        let started = Instant::now();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["leak_child_a_passing", "--test-threads", "1"])
            .env(LEAK_CHILD_ENV, "1")
            .env_remove(ADMIN_URL_ENV)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed"),
            "the child test must PASS (that is the point): {stdout}\n{stderr}"
        );
        assert!(
            stderr.contains(&format!("{LEAK_MARKER} vezha_t_leakchild: ")),
            "the leak line must be on the raw stderr of a passing test: {stderr}"
        );
        assert!(
            stderr.contains("DROP DATABASE vezha_t_leakchild WITH (FORCE)"),
            "the line says how to remove it by hand: {stderr}"
        );
        assert!(
            started.elapsed() < StdDuration::from_secs(30),
            "a cleanup that cannot connect must give up in seconds: {:?}",
            started.elapsed()
        );
    }

    /// Runs `scripts/ci/backend-tests.sh db` with a fake `cargo` that prints `cargo_output` and exits
    /// with `cargo_rc`; returns (exit code, stdout, stderr). The real script, a canned log.
    #[cfg(unix)]
    fn run_the_db_gate_on_a_canned_log(cargo_output: &str, cargo_rc: i32) -> (i32, String, String) {
        use std::os::unix::fs::PermissionsExt;
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let work = std::env::temp_dir().join(format!(
            "vezha-gate-test-{}-{}",
            std::process::id(),
            RUNS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(work.join("bin")).unwrap();
        let fake = work.join("bin").join("cargo");
        std::fs::write(
            &fake,
            "#!/bin/sh\ncat \"$FAKE_CARGO_OUTPUT\"\nexit \"$FAKE_CARGO_RC\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(work.join("output.txt"), cargo_output).unwrap();
        let out = std::process::Command::new("bash")
            .arg(root.join("scripts/ci/backend-tests.sh"))
            .arg("db")
            .env_clear()
            .env(
                "PATH",
                format!(
                    "{}:/usr/local/bin:/usr/bin:/bin",
                    work.join("bin").display()
                ),
            )
            .env("HOME", &work)
            .env("TMPDIR", &work)
            .env(
                "VEZHA_TEST_DATABASE_URL",
                "postgres://postgres@127.0.0.1:1/postgres",
            )
            .env("FAKE_CARGO_OUTPUT", work.join("output.txt"))
            .env("FAKE_CARGO_RC", cargo_rc.to_string())
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&work);
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// The CI gate of the database tier (VEZHA-238) reacts to the two marker lines of the harness: a leak
    /// line fails the tier even when every test passed, the refusal fails it with ONE closing message,
    /// and a clean log is not flagged. A canned log through the real `scripts/ci/backend-tests.sh`.
    #[test]
    fn the_db_gate_fails_on_a_leak_line_and_on_the_refusal_and_does_not_flag_a_clean_log() {
        if !cfg!(unix) {
            eprintln!("skipped: the gate script needs a Unix shell");
            return;
        }
        #[cfg(unix)]
        {
            let passed = "test result: ok. 99999 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n";

            // Every test passed, one database was leaked; the line sits in the middle of a libtest line,
            // as a line of another thread does.
            let leaked = format!(
                "running 99999 tests\ntest some::test ... {LEAK_MARKER} vezha_t_0123456789abcdef0123456789abcdef: the cleanup failed: gave up after 5 attempt(s). Remove it by hand: DROP DATABASE vezha_t_0123456789abcdef0123456789abcdef WITH (FORCE);\nok\n{passed}"
            );
            let (code, _stdout, stderr) = run_the_db_gate_on_a_canned_log(&leaked, 0);
            assert_ne!(code, 0, "a leak fails the tier: {stderr}");
            assert!(
                stderr.contains("could not remove test database"),
                "the gate names the failure: {stderr}"
            );
            assert!(
                stderr.contains("vezha_t_0123456789abcdef0123456789abcdef"),
                "and repeats the leaked name: {stderr}"
            );

            // The server has too few connections: 307 tests, one panic each, all alike.
            let one_refusal = max_connections_problem(48).unwrap();
            let refused: String = (0..307)
                .map(|n| format!("test t{n} ... FAILED\n\nthread 't{n}' panicked at x.rs:1:1:\ncalled `Result::unwrap()` on an `Err` value: {one_refusal}\n"))
                .collect();
            let refused = format!(
                "{refused}test result: FAILED. 0 passed; 307 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.50s\n"
            );
            let (code, _stdout, stderr) = run_the_db_gate_on_a_canned_log(&refused, 101);
            assert_ne!(code, 0, "{stderr}");
            assert!(stderr.contains("too few connections"), "{stderr}");
            assert_eq!(
                stderr.matches("allows only max_connections=48").count(),
                1,
                "the closing message is said once: {stderr}"
            );

            // A clean log: neither marker is reported (the exit code is not asserted: the drift
            // check after the tiers needs a git work tree, which a source archive may not be).
            let (_code, stdout, stderr) = run_the_db_gate_on_a_canned_log(passed, 0);
            assert!(
                stdout.contains("backend-tests: db: 99999 passed"),
                "{stdout}\n{stderr}"
            );
            assert!(
                !stderr.contains("could not remove") && !stderr.contains("too few connections"),
                "a clean log is not flagged: {stderr}"
            );
        }
    }

    /// The capacity verdict against a REAL server: a server that has fewer connections than the tier asks
    /// for is refused with the same single message by every caller that asks at once (the value in
    /// it is the one the server reports), and a server that has enough is let through. The second server
    /// is not needed: the need is a parameter here, and the real one is above what the server allows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_real_server_with_fewer_connections_than_asked_is_refused_alike_to_every_caller() {
        let admin_url = admin_url_from_env().unwrap();
        let probe = connect_postgres(&admin_url, "test-probe").await.unwrap();
        let shown: String = probe
            .query_one("SHOW max_connections", &[])
            .await
            .unwrap()
            .get(0);
        let allowed: i64 = shown.trim().parse().unwrap();
        assert!(
            allowed >= REQUIRED_MAX_CONNECTIONS,
            "the harness lets no other server through"
        );

        let asked = allowed + 1;
        let expected = max_connections_problem_for(allowed, asked).unwrap();
        let verdict = Arc::new(CapacityVerdict::new());
        let callers: Vec<_> = (0..12)
            .map(|_| {
                let (admin_url, verdict) = (admin_url.clone(), verdict.clone());
                tokio::spawn(async move {
                    let admin = connect_postgres(&admin_url, "test-capacity").await?;
                    verdict.check(&admin, asked).await
                })
            })
            .collect();
        for caller in callers {
            let err = caller
                .await
                .unwrap()
                .expect_err("a server with fewer connections than asked is refused");
            assert_eq!(format!("{err:#}"), expected, "every caller: the same text");
        }
        assert!(
            expected.contains(&format!("max_connections={allowed}"))
                && expected.contains(&format!("at least {asked}"))
                && !expected.contains("postgres://"),
            "{expected}"
        );
        // Asked for exactly what the server has, it is let through (>=, not >), and so is less.
        for enough in [allowed, allowed - 1] {
            CapacityVerdict::new()
                .check(&probe, enough)
                .await
                .unwrap_or_else(|err| panic!("{allowed} allowed, {enough} asked: {err:#}"));
        }
    }

    /// A failure to READ the setting is an error of its own (it says so, and it is not a capacity
    /// message), and it is not remembered: the next caller with a working connection gets a real verdict.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn a_failed_read_of_max_connections_is_an_error_of_its_own_and_is_not_remembered() {
        let admin_url = admin_url_from_env().unwrap();
        let doomed = connect_postgres(&admin_url, "test-doomed").await.unwrap();
        let pid: i32 = doomed
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        let killer = connect_postgres(&admin_url, "test-killer").await.unwrap();
        killer
            .execute("SELECT pg_terminate_backend($1)", &[&pid])
            .await
            .unwrap();
        let waited = Instant::now();
        while !doomed.is_closed() {
            assert!(waited.elapsed() < StdDuration::from_secs(10), "not closed");
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }

        let verdict = CapacityVerdict::new();
        let err = verdict
            .check(&doomed, REQUIRED_MAX_CONNECTIONS)
            .await
            .expect_err("a dead connection cannot read the setting");
        let text = format!("{err:#}");
        assert!(
            text.contains("failed to read max_connections of the test server"),
            "{text}"
        );
        assert!(
            !text.contains("allows only"),
            "a failed read is not a capacity verdict: {text}"
        );

        // Not remembered: a working connection now gets the real verdict, in both directions.
        let alive = connect_postgres(&admin_url, "test-alive").await.unwrap();
        verdict
            .check(&alive, REQUIRED_MAX_CONNECTIONS)
            .await
            .unwrap();
        let refused = CapacityVerdict::new();
        assert!(refused.check(&doomed, 1).await.is_err());
        let err = refused
            .check(&alive, i64::from(i32::MAX))
            .await
            .expect_err("the verdict follows the working connection");
        assert!(format!("{err:#}").contains("allows only max_connections="));
    }

    /// The two creators HONOUR the verdict (VEZHA-238 TL): asked for more connections than the real
    /// server allows, each refuses with the capacity message and makes nothing (no template is built);
    /// asked for exactly what it allows, each makes its database. Until now only a run against a server
    /// that really had too few connections (`scripts/ci/test-db-capacity.sh`, not part of CI) could tell
    /// a creator that asks the verdict and ignores the answer from one that obeys it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn both_creators_refuse_a_server_with_fewer_connections_than_asked_and_make_nothing() {
        let admin_url = admin_url_from_env().unwrap();
        let probe = connect_postgres(&admin_url, "test-probe").await.unwrap();
        let shown: String = probe
            .query_one("SHOW max_connections", &[])
            .await
            .unwrap()
            .get(0);
        let allowed: i64 = shown.trim().parse().unwrap();
        let asked = allowed + 1;
        let expected = max_connections_problem_for(allowed, asked).unwrap();
        let schema = "CREATE TABLE refusal_marker (n INT PRIMARY KEY);";
        // A throwaway template, so the real one other tests use is untouched.
        let template = format!("{TEMPLATE_PREFIX}probe_{}", Uuid::new_v4().simple());
        let _template_guard = DatabaseGuard::new(&admin_url, &template, true);

        let refused = TestDb::create_from_template_checked(
            &admin_url,
            &template,
            schema,
            &CapacityVerdict::new(),
            asked,
        )
        .await
        .err()
        .expect("create_from_template obeys a refusing verdict");
        assert_eq!(format!("{refused:#}"), expected);
        assert_eq!(
            count_databases(&admin_url, "datname = $1", &template)
                .await
                .unwrap(),
            0,
            "a refused creation builds no template"
        );
        let refused = TestDb::create_empty_checked(&CapacityVerdict::new(), asked)
            .await
            .err()
            .expect("create_empty obeys a refusing verdict");
        assert_eq!(format!("{refused:#}"), expected);

        // Asked for exactly what the server has (>=, not >), both make their database.
        let verdict = CapacityVerdict::new();
        let empty = TestDb::create_empty_checked(&verdict, allowed)
            .await
            .unwrap();
        let cloned =
            TestDb::create_from_template_checked(&admin_url, &template, schema, &verdict, allowed)
                .await
                .unwrap();
        for db in [&empty, &cloned] {
            assert_eq!(
                count_databases(&admin_url, "datname = $1", db.name())
                    .await
                    .unwrap(),
                1,
                "{} exists",
                db.name()
            );
        }
    }

    /// The production template: exactly one of it on the server, complete and
    /// marked as a template, however many databases are cloned at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn production_template_is_unique_and_stable() {
        let admin_url = admin_url_from_env().unwrap();
        let mut tasks = Vec::new();
        for _ in 0..6 {
            tasks.push(tokio::spawn(TestDb::create()));
        }
        let mut dbs = Vec::new();
        for task in tasks {
            dbs.push(task.await.unwrap().unwrap());
        }
        let template = business_template_name();
        assert_eq!(
            count_databases(&admin_url, "datname = $1 AND datistemplate", &template)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            count_databases(&admin_url, "datname = $1", &template)
                .await
                .unwrap(),
            1
        );
    }
}
