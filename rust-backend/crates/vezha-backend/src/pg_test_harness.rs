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
/// 100 (`max_connections`) and the database tier runs eight tests at a time, so without a turn two
/// or three of them together, or one of them and the ordinary tests, ran the server out of connections
/// (`FATAL: sorry, too many clients already`) in whichever test connected next. One such test at a
/// time; the ordinary tests need a handful of connections each. Held for the whole test.
pub(crate) static BULK_CONNECTIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

impl Drop for DatabaseGuard {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let name = self.name.clone();
        let is_template = self.is_template;
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                eprintln!("pg_test_harness: could not start a cleanup runtime for {name}");
                return;
            };
            rt.block_on(async {
                let admin = match connect_postgres(&admin_url, "test-cleanup").await {
                    Ok(admin) => admin,
                    Err(err) => {
                        eprintln!("pg_test_harness: cleanup of {name} could not connect: {err:#}");
                        return;
                    }
                };
                if is_template {
                    // Fails harmlessly when the database does not exist.
                    let _ = admin
                        .batch_execute(&format!("ALTER DATABASE {name} IS_TEMPLATE false"))
                        .await;
                }
                if let Err(err) = admin
                    .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
                    .await
                {
                    eprintln!("pg_test_harness: cleanup of {name} failed: {err}");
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
