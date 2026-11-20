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

use super::*;

/// Environment variable holding the admin URL of the disposable server.
pub(crate) const ADMIN_URL_ENV: &str = "VEZHA_TEST_DATABASE_URL";

/// Prefix of the per-test databases (`vezha_t_<uuid>`).
pub(crate) const TEST_DB_PREFIX: &str = "vezha_t_";

/// Prefix of the template databases (`vezha_tpl_<hash>`).
pub(crate) const TEMPLATE_PREFIX: &str = "vezha_tpl_";

/// The turn of a test that opens dozens of database connections at once (the attempt races of
/// VEZHA-102, VEZHA-165 and VEZHA-201: 16 to 40 connections each). The disposable Postgres allows
/// 100 (`max_connections`, set explicitly and checked: `REQUIRED_MAX_CONNECTIONS`) and the database tier runs eight tests at a time, so without a turn two
/// or three of them together, or one of them and the ordinary tests, ran the server out of connections
/// (`FATAL: sorry, too many clients already`) in whichever test connected next. One such test at a
/// time; the ordinary tests need a handful of connections each. Held for the whole test.
pub(crate) static BULK_CONNECTIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Peak number of client connections the whole database tier has open at once with
/// `--test-threads 8` (VEZHA-238: sampled at about 58 on a Postgres with `max_connections=100`; one
/// `BULK_CONNECTIONS` test holds 40 of them, the seven other tests a handful each).
const DB_TIER_PEAK_CONNECTIONS: i64 = 60;

/// Room on top of the peak: a second test process on the same server, an admin session, the cleanup
/// threads of tests that end while the next ones start, a slower machine that overlaps more.
const DB_TIER_HEADROOM_CONNECTIONS: i64 = 40;

/// What the tier needs from the server's `max_connections` (VEZHA-238). It is Postgres's own default
/// (100), and `scripts/ci/start-postgres.sh`, `scripts/test-db.sh` and `scripts/test-db.ps1` set it
/// explicitly (`-c max_connections=100`) so no run depends on a lucky default. A server below it is
/// refused by `TestDb` before the first database is made, with one message that names the fix, instead
/// of `FATAL: sorry, too many clients already` in whichever test connects next and a database leaked
/// by a cleanup that could not connect.
pub(crate) const REQUIRED_MAX_CONNECTIONS: i64 =
    DB_TIER_PEAK_CONNECTIONS + DB_TIER_HEADROOM_CONNECTIONS;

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

/// Template database name of the production business schema.
pub(crate) fn business_template_name() -> String {
    template_name_for(BUSINESS_SCHEMA_SQL)
}

/// Reads the admin URL from the environment.
pub(crate) fn admin_url_from_env() -> Result<String> {
    std::env::var(ADMIN_URL_ENV).map_err(|_| {
        anyhow!(
            "set {ADMIN_URL_ENV} to the admin URL of a disposable Postgres, e.g. \
             postgres://postgres@127.0.0.1:54330/postgres \
             (start one with scripts/test-db.ps1 or scripts/test-db.sh start; see rust-backend/TESTING.md)"
        )
    })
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
    if max_connections >= REQUIRED_MAX_CONNECTIONS {
        return None;
    }
    Some(format!(
        "the disposable Postgres allows only max_connections={max_connections}, but the database test tier needs at \
         least {REQUIRED_MAX_CONNECTIONS} (it peaks at about {DB_TIER_PEAK_CONNECTIONS} open connections with 8 test threads; \
         one test alone opens 40). With less, tests fail with \"sorry, too many clients already\" at random and a \
         failed cleanup leaves a database behind, so no test database is created. Restart the server with \
         max_connections of {REQUIRED_MAX_CONNECTIONS} or more: scripts/ci/start-postgres.sh, scripts/test-db.sh and \
         scripts/test-db.ps1 start it with `-c max_connections={REQUIRED_MAX_CONNECTIONS}`; on another server set it in \
         postgresql.conf or run `postgres -c max_connections={REQUIRED_MAX_CONNECTIONS}` (a restart is needed). \
         See rust-backend/TESTING.md, section 2."
    ))
}

/// Checks `SHOW max_connections` once per process, on the first admin connection of the first test
/// database, and returns the same refusal (`max_connections_problem`) to every test after it: the
/// whole tier fails fast and alike instead of failing one random test at a time. A failure to READ the
/// setting is returned to its caller and not remembered.
async fn ensure_server_capacity(admin: &tokio_postgres::Client) -> Result<()> {
    static VERDICT: tokio::sync::OnceCell<std::result::Result<(), String>> =
        tokio::sync::OnceCell::const_new();
    let verdict = VERDICT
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
            Ok::<_, anyhow::Error>(match max_connections_problem(max_connections) {
                Some(problem) => Err(problem),
                None => Ok(()),
            })
        })
        .await?;
    match verdict {
        Ok(()) => Ok(()),
        Err(problem) => Err(anyhow!("{problem}")),
    }
}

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
        let admin_url = admin_url_from_env()?;
        let admin = connect_postgres(&admin_url, "test-admin").await?;
        ensure_server_capacity(&admin).await?;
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
        let admin = connect_postgres(admin_url, "test-admin").await?;
        ensure_server_capacity(&admin).await?;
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

    /// A server below the need is refused with ONE message that says what was found, what is needed
    /// and how to fix it (VEZHA-238); the need itself is the bound, not a lucky number.
    #[test]
    fn a_server_with_too_few_connections_is_refused_with_the_need_and_the_fix() {
        // The need is the measured peak plus the headroom, and it is 100: what the scripts pass.
        assert_eq!(
            REQUIRED_MAX_CONNECTIONS,
            DB_TIER_PEAK_CONNECTIONS + DB_TIER_HEADROOM_CONNECTIONS
        );
        assert_eq!(REQUIRED_MAX_CONNECTIONS, 100);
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
        let production = include_str!("pg_test_harness.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for creator in [
            "pub(crate) async fn create_empty(",
            "pub(crate) async fn create_from_template(",
        ] {
            let start = production
                .find(creator)
                .unwrap_or_else(|| panic!("{creator} not found"));
            let body = &production[start..];
            let connect = body
                .find("connect_postgres(")
                .unwrap_or_else(|| panic!("{creator} no longer connects"));
            let check = body
                .find("ensure_server_capacity(&admin).await?;")
                .unwrap_or_else(|| panic!("{creator} does not check the server capacity"));
            let first_create = body
                .find("CREATE DATABASE")
                .unwrap_or_else(|| panic!("{creator} no longer creates a database"));
            assert!(
                connect < check && check < first_create,
                "{creator}: connect, then check the capacity, then create the database"
            );
            // The check must come before the NEXT function starts, i.e. be this function's own.
            let next_fn = body[1..]
                .find("\n    pub(crate) ")
                .map_or(body.len(), |at| at + 1);
            assert!(
                check < next_fn,
                "{creator}: the capacity check is not in its own body"
            );
        }
        assert_eq!(
            production
                .matches("ensure_server_capacity(&admin).await?;")
                .count(),
            2,
            "exactly the two creators call it"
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
