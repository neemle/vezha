//! VEZHA-35 PG1 QA (independent review): what the slice's own tests leave open, found by attacking it.
//!
//! * the TLS refusal (F2): which spellings of the keys of the .NET and URL forms are refused, which are not, and that no
//!   error of any shape holds a value (plain tier);
//! * the repository pool (accounting): `connect` holds ONE connection and `lazy` none, the pool never goes over its size, and
//!   idle connections stay open (database tier);
//! * the server errors the dev's tests could not provoke (F4): 53300 (a role with a connection limit) at connect time and
//!   53400 (`temp_file_limit`) at statement time, and what the port says for them;
//! * the transaction of `create` under SERIALIZABLE (a retryable failure leaves nothing behind), the race of equal patterns,
//!   the race of deletes, the order of equal `created_at`, a NUL character and an injection-shaped value (database tier).
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_adapter_postgres::{
    PgConfig, PgProcessFavorites, PgRepositories, RepoError as AdapterError, Unavailable,
};
use vezha_application::testing::FavoritesFixture;
use vezha_application::{
    ClusterDirectory, CreateOutcome, NewProcessFavorite, ProcessFavorites, RepoError as PortError,
};

const SECRET: &str = "hunter2-qa-secret";

// ---- F2: the refusal of TLS ---------------------------------------------------------------------------------------------

fn refused(raw: &str) -> Option<String> {
    PgConfig::new(raw, 1).err().map(|e| e.to_string())
}

/// Every spelling of the .NET keys that ask for TLS is refused, the key is named, and no value (the password and the value of
/// the key itself) is in the text.
#[test]
fn qa_tls_requirements_in_the_dotnet_form_are_refused_in_every_spelling_and_hold_no_value() {
    let base = format!("Host=db;Port=5432;Database=d;Username=u;Password={SECRET}");
    let asking = [
        "SSL Mode=Require",
        "SslMode=Require",
        "ssl mode=require",
        "SSL_MODE=Require",
        "ssl-mode = VerifyFull",
        "  SSL Mode  =  VerifyCA  ",
        "SSL Mode=\"Require\"",
        "SSLMode=Required",
        "SSL Mode=require ",
        "Encrypt=true",
        "ENCRYPT=Yes",
        "Encrypt=1",
        "Encrypt=Strict",
        "Encrypt=mandatory",
        "Encrypt=verbatim",
        "Root Certificate=/etc/ca.pem",
        "SSL Certificate=/etc/c.pem",
        "SSL Key=/etc/k.pem",
        "SSL Password=x",
        "Client Certificate=/etc/c.pem",
        "Client Certificate Key=/etc/k.pem",
        "Check Certificate Revocation=true",
        "SSL Mode=Disable;SSL Mode=Require",
        "SSL Mode=Disable;SslMode=Require",
    ];
    for extra in asking {
        let text = refused(&format!("{base};{extra}"))
            .unwrap_or_else(|| panic!("`{extra}` was accepted: the connection would run in clear"));
        assert!(
            !text.contains(SECRET),
            "the password is in the text: {text}"
        );
        assert!(
            !text.contains("Require") && !text.contains("VerifyFull") && !text.contains("/etc/"),
            "a value is in the text of `{extra}`: {text}"
        );
        // and when the TLS key comes first
        let text = refused(&format!("{extra};{base}")).expect("refused in the first position too");
        assert!(!text.contains(SECRET), "{text}");
    }
}

/// What does NOT ask for TLS is accepted (a deployment that says so on purpose keeps working).
#[test]
fn qa_what_does_not_ask_for_tls_is_accepted() {
    let base = format!("Host=db;Port=5432;Database=d;Username=u;Password={SECRET}");
    for extra in [
        "SSL Mode=Disable",
        "SSL Mode=Allow",
        "SSL Mode=Prefer",
        "Encrypt=false",
        "Encrypt=no",
        "Encrypt=optional",
        "Trust Server Certificate=true",
        "SSL Mode=Require;SSL Mode=Disable",
        "Pooling=true;Maximum Pool Size=20",
        "Include Error Detail=true",
    ] {
        assert!(
            refused(&format!("{base};{extra}")).is_none(),
            "`{extra}` must be accepted"
        );
    }
}

/// F-6 (a known gap of the PG1 QA, closed at the PG1 integration): the legacy and newer .NET keys that a provider reads as "use
/// TLS" are REFUSED, each naming ITS key and never the value (they were dropped, the string became `sslmode=disable` and the
/// link ran in clear; this test used to pin that). The same keys with a value that asks for nothing are accepted.
#[test]
fn qa_legacy_dotnet_tls_keys_are_refused_not_dropped() {
    let base = format!("Host=db;Port=5432;Database=d;Username=u;Password={SECRET}");
    for (extra, key) in [
        ("SSL=true", "`SSL`"),
        ("Ssl=True", "`SSL`"),
        ("SSL=yes", "`SSL`"),
        ("SSL=1", "`SSL`"),
        ("Use SSL Stream=true", "`Use SSL Stream`"),
        ("UseSslStream=true", "`Use SSL Stream`"),
        ("use_ssl_stream=On", "`Use SSL Stream`"),
        ("Channel Binding=Require", "`Channel Binding`"),
        ("channel_binding=require", "`Channel Binding`"),
        ("SSL Negotiation=direct", "`SSL Negotiation`"),
        ("SslNegotiation=Direct", "`SSL Negotiation`"),
        ("Gss Encryption Mode=Require", "`Gss Encryption Mode`"),
        ("GssEncMode=require", "`Gss Encryption Mode`"),
        // a value the reader does not know is not run in clear on a guess
        ("SSL=maybe", "`SSL`"),
        ("Channel Binding=sometimes", "`Channel Binding`"),
        ("SSL Negotiation=quic", "`SSL Negotiation`"),
    ] {
        for text in [
            refused(&format!("{base};{extra}")),
            refused(&format!("{extra};{base}")),
        ] {
            let text =
                text.unwrap_or_else(|| panic!("`{extra}` was accepted: the link runs in clear"));
            assert!(
                text.contains(key),
                "`{extra}` does not name its key: {text}"
            );
            assert!(
                !text.contains(SECRET),
                "the password is in the text: {text}"
            );
            let value = extra.split_once('=').unwrap().1;
            assert!(
                !text
                    .to_ascii_lowercase()
                    .contains(&value.to_ascii_lowercase())
                    || value.len() <= 3,
                "the value of `{extra}` is in the text: {text}"
            );
        }
    }
    for extra in [
        "SSL=false",
        "Use SSL Stream=false",
        "Channel Binding=Disable",
        "Channel Binding=Prefer",
        "SSL Negotiation=postgres",
        "Gss Encryption Mode=Disable",
        "Gss Encryption Mode=Prefer",
    ] {
        assert!(
            refused(&format!("{base};{extra}")).is_none(),
            "`{extra}` asks for nothing and must be accepted"
        );
    }
}

/// The URL form: the driver would fail the connect on `sslmode=require` with `NoTls` anyway; the refusal is earlier and names
/// the key. Spellings of the key and of the value, percent-encoding included, must never be accepted silently AND run in clear.
#[test]
fn qa_tls_requirements_in_the_url_form() {
    for query in [
        "sslmode=require",
        "sslmode=verify-ca",
        "sslmode=verify-full",
        "SSLMODE=require",
        "sslmode=REQUIRE",
        "x=1&sslmode=require",
        "sslmode=require&x=1",
        "sslrootcert=/etc/ca.pem",
        "sslcert=/c&sslkey=/k",
        "sslmode=bogus",
    ] {
        let url = format!("postgres://u:{SECRET}@db:5432/d?{query}");
        let text = refused(&url).unwrap_or_else(|| panic!("`{query}` was accepted"));
        assert!(!text.contains(SECRET), "{text}");
    }
    // percent-encoded key. FLIPPED in PG2c-7 (rulebook 701.1; it pinned "the refusal does not decode the key, the DRIVER does, and with
    // NoTls the driver fails the connect, loudly"): the refusal now reads the query with the driver's own sequence (`conn_url`), which
    // decodes a key as the driver does, so the encoded spelling is refused at the start as the plain one is, naming the key and never the
    // value; nothing the driver would read as a TLS requirement is accepted by the refusal any more
    let encoded = format!("postgres://u:{SECRET}@db:5432/d?ssl%6Dode=require");
    let text =
        refused(&encoded).expect("a percent-encoded `sslmode` is refused like the plain one");
    assert!(text.contains("sslmode"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    for query in [
        "sslmode=disable",
        "sslmode=allow",
        "sslmode=prefer",
        "application_name=x",
    ] {
        let url = format!("postgres://u:{SECRET}@db:5432/d?{query}");
        assert!(refused(&url).is_none(), "`{query}` is accepted");
    }
}

/// F6 on the config path: a malformed .NET string, whatever the shape, answers with a key or a position, never a value.
#[test]
fn qa_no_value_of_a_malformed_dotnet_string_is_in_the_error() {
    for raw in [
        format!("Host=db;Port=5432;Database=d;Username=u;Password={SECRET};{SECRET}"),
        SECRET.to_string(),
        format!("Host={SECRET}"),
        format!("Host=;Database=d;Username=u;Password={SECRET}"),
        format!("Port={SECRET};Host=h;Database=d;Username=u"),
        format!("Host=db;Database=;Username=u;Password={SECRET}"),
        format!("Host=db;Database=d;Username=;Password={SECRET}"),
        format!("=;Password={SECRET}"),
        format!("Password={SECRET};SSL Mode={SECRET}"),
        format!("Password={SECRET};Encrypt={SECRET}"),
        format!("Host=db;Database=d;Username=u;Password={SECRET};Root Certificate={SECRET}"),
    ] {
        match PgConfig::new(&raw, 1) {
            Ok(config) => {
                // accepted: the pool builds from it and the failure of a connect names no value either
                let dial = format!("{config:?}");
                assert!(!dial.contains(SECRET), "Debug of the config: {dial}");
            }
            Err(e) => assert!(!e.to_string().contains(SECRET), "{raw}: {e}"),
        }
    }
}

// ---- the repository pool: accounting ----------------------------------------------------------------------------------------

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

/// The sessions of ONE pool of this test, counted on the server (PG2c-1, PG2b QA F-10). The count used to be of EVERY backend of the test's
/// database (`WHERE datname = $1`), which is more than the pools' own: it also saw the AUTOVACUUM WORKER the server's launcher sends to a
/// database that has seen a few inserts (`backend_type = 'autovacuum worker'`, `datname` set, a few milliseconds long), so a worker that
/// came while the 24 callers ran was a "7th connection" (`peak 7` against a ceiling of 6) and one that came or went between two reads was
/// "something closes the connections": the test failed one run in twelve on a quiet server, with no fault in the pools (proved by the
/// diagnostic run of TESTING.md: the extra row of every failing sample was a non-client backend). The pool names its sessions
/// (`application_name` in the connection string, unique to the run) and the count asks for the CLIENT backends of that name only: the
/// fixture's and the admin's connections, a worker and whatever else the server runs are no longer in it, and the base count is gone.
const POOL_SESSIONS_SQL: &str = "SELECT count(*)::bigint AS n FROM pg_stat_activity \
     WHERE datname = $1 AND application_name = $2 AND backend_type = 'client backend' AND pid <> pg_backend_pid()";

async fn pool_sessions(admin: &mut AsyncPgConnection, database: &str, application: &str) -> i64 {
    diesel::sql_query(POOL_SESSIONS_SQL)
        .bind::<Text, _>(database)
        .bind::<Text, _>(application)
        .get_result::<Count>(admin)
        .await
        .unwrap()
        .n
}

/// The sessions of the directory pool and of the favourites' pool (by their names), in that order.
async fn pool_pair(
    admin: &mut AsyncPgConnection,
    database: &str,
    (directory, favorites): (&str, &str),
) -> (i64, i64) {
    (
        pool_sessions(admin, database, directory).await,
        pool_sessions(admin, database, favorites).await,
    )
}

/// The pool's configuration with its sessions named `application` (the server's `application_name`).
fn named_config(db: &FavoritesDb, application: &str, max_size: usize) -> PgConfig {
    let url = db.url();
    let separator = if url.contains('?') { '&' } else { '?' };
    common::config(
        &format!("{url}{separator}application_name={application}"),
        max_size,
    )
}

/// The count of the pool's sessions is scoped to the test's own pool, by the three things that make it the pool's and nobody else's
/// (plain: it needs no server). Without the `application_name` the count is the database's again, without the `backend_type` it sees
/// the autovacuum worker: the flaky test of PG2b QA F-10.
#[test]
fn the_count_of_a_pools_sessions_is_scoped_to_its_database_its_name_and_the_client_backends() {
    for needle in [
        "datname = $1",
        "application_name = $2",
        "backend_type = 'client backend'",
        "pid <> pg_backend_pid()",
    ] {
        assert!(
            POOL_SESSIONS_SQL.contains(needle),
            "the count of a pool's sessions lost `{needle}`: {POOL_SESSIONS_SQL}"
        );
    }
}

fn database_name(url: &str) -> String {
    url.rsplit('/')
        .next()
        .unwrap()
        .split('?')
        .next()
        .unwrap()
        .to_string()
}

fn new_favorite(user: Uuid, cluster: Uuid, pattern: &str, name: &str) -> NewProcessFavorite {
    NewProcessFavorite {
        id: Uuid::new_v4(),
        user_id: user,
        cluster_id: cluster,
        cmdline_pattern: pattern.to_string(),
        display_name: name.to_string(),
    }
}

/// What a set of repositories on TWO pools (the directory pool of four, the favourites' pool of two: PG2c-1) does to the server, counted in
/// `pg_stat_activity`: ten calls in sequence, five of each repository, hold ONE connection per pool (two: not one per repository on a
/// pool of its own, and not one for the two pools), and a crowd of 24 callers on both never takes it over six (four and two, sampled
/// while the crowd runs); what the crowd opened stays open (no idle timeout in the pool). Returns `(peak, idle after the crowd)`.
async fn exercise_the_two_pools(
    repositories: &Arc<PgRepositories>,
    admin: &mut AsyncPgConnection,
    name: &str,
    (directory, favorites): (&str, &str),
    cluster: Uuid,
) -> ((i64, i64), (i64, i64)) {
    // a sequential caller reuses its connection on each pool (PG2c-1: the clusters on the directory pool, the favourites on theirs)
    for _ in 0..5 {
        repositories.clusters.owner(cluster).await.unwrap();
        repositories.favorites.list(cluster).await.unwrap();
    }
    assert_eq!(
        (
            pool_sessions(admin, name, directory).await,
            pool_sessions(admin, name, favorites).await
        ),
        (1, 1),
        "ten calls in sequence, five of each repository: one connection per pool"
    );

    // a burst of 24 callers on pools of 4 and 2: at most 4 and 2, ever (sampled while they run)
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let repositories = repositories.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..10 {
                repositories.clusters.owner(cluster).await.unwrap();
                repositories.favorites.list(cluster).await.unwrap();
            }
        }));
    }
    let mut peak = (0, 0);
    for _ in 0..40 {
        peak.0 = peak.0.max(pool_sessions(admin, name, directory).await);
        peak.1 = peak.1.max(pool_sessions(admin, name, favorites).await);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert!(
        peak.0 <= 4 && peak.1 <= 2,
        "never over the size of each pool (4 and 2): peak {peak:?}"
    );
    let after = (
        pool_sessions(admin, name, directory).await,
        pool_sessions(admin, name, favorites).await,
    );
    assert!(
        (1..=4).contains(&after.0) && (1..=2).contains(&after.1),
        "the connections of the burst stay open after it: {after:?}"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        (
            pool_sessions(admin, name, directory).await,
            pool_sessions(admin, name, favorites).await
        ),
        after,
        "no idle timeout: nothing closes them"
    );
    (peak, after)
}

/// `connect` opens exactly ONE connection per pool (two: the start of a process), `lazy` opens none, and the repositories of either
/// constructor are on TWO pools (PG2c-1: the favourites on one of two, the directory and the access port on one of four): a burst never
/// goes over the sizes of the two together, and every connection the burst opened STAYS open when it is over (no idle timeout in the
/// pool): a business-api process holds 2..=min(4 + 2, in-tree sizes) connections for ALL its repositories for its whole life. The
/// checks run on `lazy` (the constructor the production start uses: `open_pg_adapters`) and on `connect` alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_repository_pool_opens_one_connection_at_connect_none_when_lazy_and_never_exceeds_its_size()
 {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let name = database_name(db.url());
    let mut admin = db.connection().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    // the pools name their sessions (unique to this run): the count is of THEIR sessions, not of the database's backends
    let tag = Uuid::new_v4().simple().to_string();
    let (directory, favorites) = (
        format!("f10-directory-{tag}"),
        format!("f10-favorites-{tag}"),
    );
    let pair = (directory.as_str(), favorites.as_str());

    // `lazy`: nothing at construction, then the two pools' accounting
    let lazy = Arc::new(
        PgRepositories::lazy(
            &named_config(&db, &directory, 4),
            &named_config(&db, &favorites, 2),
            &named_config(&db, &format!("f10-account-{tag}"), 2),
        )
        .unwrap(),
    );
    assert_eq!(
        pool_pair(&mut admin, &name, pair).await,
        (0, 0),
        "lazy opens nothing"
    );
    let (lazy_peak, lazy_idle) =
        exercise_the_two_pools(&lazy, &mut admin, &name, (&directory, &favorites), cluster).await;
    // the pools' connections end with them (the repositories are the only holders)
    drop(lazy);
    for _ in 0..50 {
        if pool_pair(&mut admin, &name, pair).await == (0, 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pool_pair(&mut admin, &name, pair).await,
        (0, 0),
        "the connections of the dropped repositories are closed"
    );

    // `connect`: one connection per pool at construction, then the same accounting
    let connected = Arc::new(
        PgRepositories::connect(
            &named_config(&db, &directory, 4),
            &named_config(&db, &favorites, 2),
            &named_config(&db, &format!("f10-account-{tag}"), 2),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        pool_pair(&mut admin, &name, pair).await,
        (1, 1),
        "connect opens exactly one connection per pool"
    );
    let (peak, after) = exercise_the_two_pools(
        &connected,
        &mut admin,
        &name,
        (&directory, &favorites),
        cluster,
    )
    .await;
    eprintln!(
        "qa pool accounting: lazy (0, 0) -> peak {lazy_peak:?}, idle {lazy_idle:?}; connect (1, 1), peak {peak:?}, idle after the burst {after:?}"
    );
}

// ---- F4 on a real server: the codes the dev could not provoke ------------------------------------------------------------------

/// A role of the disposable server. Roles belong to the CLUSTER, not to the test database: they outlive it, so the name is
/// unique to the run and the guard drops the role (and what it owns or may do in the test database) with the value. Declared
/// AFTER the database in a test so that it is dropped before it.
struct Role {
    name: String,
    database_url: String,
}

impl Role {
    /// The test database's URL as this role.
    fn url(&self) -> String {
        self.database_url
            .replacen("postgres@", &format!("{}@", self.name), 1)
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        let (url, name) = (self.database_url.clone(), self.name.clone());
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                if let Ok(mut admin) = AsyncPgConnection::establish(&url).await {
                    let _ = admin
                        .batch_execute(&format!("DROP OWNED BY {name}; DROP ROLE IF EXISTS {name}"))
                        .await;
                }
            });
        })
        .join();
    }
}

async fn limited_role(db: &FavoritesDb, kind: &str, settings: &str) -> Role {
    let mut admin = db.connection().await;
    let database = database_name(db.url());
    let role = format!("qa_{kind}_{}", &Uuid::new_v4().simple().to_string()[..12]);
    admin
        .batch_execute(&format!(
            "CREATE ROLE {role} LOGIN {settings}; GRANT CONNECT ON DATABASE {database} TO {role}; \
             GRANT USAGE ON SCHEMA public TO {role}; GRANT ALL ON ALL TABLES IN SCHEMA public TO {role};"
        ))
        .await
        .unwrap();
    Role {
        name: role,
        database_url: db.url().to_string(),
    }
}

/// 53300 (`too many connections for role`) is raised by the server at CONNECT time: it reaches the caller as the failed
/// attempt's cause, a 503 for the handler, with the server's own message and no connection string.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_53300_a_role_with_a_connection_limit_is_a_connect_cause_and_unavailable() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let role = limited_role(&db, "one", "CONNECTION LIMIT 1").await;
    let url = role.url();
    let mut config = common::config(&url, 4);
    config.reconnect_backoff = Duration::ZERO;
    // PG2b (PG2a QA F-4): the repositories are built on their pool by `PgRepositories` only (`PgProcessFavorites::connect` and
    // `::lazy`, which built a pool of their own, are gone)
    // (PG2c-1: `connect` opens one connection per pool, two, which a role of ONE does not fit: the first replica takes its one
    // connection lazily, by its first call, as it always could)
    let first = PgRepositories::lazy(&config, &config, &config)
        .unwrap()
        .favorites;
    // hold it: a second pool (a second replica) cannot connect
    let held = first.list(Uuid::new_v4()).await;
    assert!(held.is_ok(), "{held:?}");
    let second = PgRepositories::connect(&config, &config, &config).await;
    let error = second
        .err()
        .expect("the second connection is refused by the role's limit");
    let text = error.to_string();
    assert!(
        matches!(
            error,
            AdapterError::Unavailable(Unavailable::Connect(Some(_)))
        ),
        "{error:?}"
    );
    assert!(
        text.contains("too many connections") || text.contains("connection limit"),
        "{text}"
    );
    assert!(
        !text.contains("postgres://") && !text.contains("qa_one_conn@"),
        "{text}"
    );
    // through the port: the same error is `Unavailable` (the handler's 503), NOT a 500
    let lazy = PgRepositories::lazy(&config, &config, &config)
        .unwrap()
        .favorites;
    // `first` still holds the only connection of the role while it is idle in ITS pool
    let refused = lazy.list(Uuid::new_v4()).await.unwrap_err();
    assert!(refused.is_unavailable(), "{refused:?}");
    eprintln!("qa 53300 through the port: {refused}");
}

/// 53400 (`temp_file_limit` exceeded) is raised at STATEMENT time, by a sort that does not fit in `work_mem`. The mapping puts
/// the whole class 53 under `Unavailable(Overloaded)`: through the port that is `Unavailable`, which the handler answers with the
/// pool's 503 - where the code before the move answered 500 for any failed statement. A change of the status of an error, stated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_53400_a_statement_time_resource_error_is_unavailable_through_the_port() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let role = limited_role(&db, "temp", "").await;
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!(
            "ALTER ROLE {0} SET temp_file_limit = '64kB'; ALTER ROLE {0} SET work_mem = '64kB'",
            role.name
        ))
        .await
        .unwrap();
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    admin
        .batch_execute(&format!(
            "INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name, created_at) \
             SELECT md5(i::text)::uuid, '{user}', '{cluster}', repeat('p', 4000) || i, 'n', now() - i * interval '1 second' \
             FROM generate_series(1, 3000) AS i"
        ))
        .await
        .unwrap();
    let pool = vezha_adapter_postgres::PgPool::build(&common::config(&role.url(), 2)).unwrap();
    let repository = PgProcessFavorites::new(pool.clone());
    let error = repository.list(cluster).await.unwrap_err();
    eprintln!("qa 53400 through the port: {error:?}");
    assert!(
        error.is_unavailable(),
        "a class-53 error at statement time is `Unavailable` (the handler: 503): {error:?}"
    );
    // the text of the error holds no row of the table
    assert!(!format!("{error}").contains("pppp"), "{error}");
    // the connection is still usable afterwards (the error did not condemn it) and a small statement runs
    // (the small statement is the cluster directory's: the same pool, the same role)
    assert!(
        vezha_adapter_postgres::PgClusterDirectory::new(pool)
            .owner(cluster)
            .await
            .is_ok()
    );
}

// ---- the transaction of `create` ------------------------------------------------------------------------------------------------

/// Under SERIALIZABLE (a role setting, as a deployment could have) concurrent creates in one cluster fail with 40001: the
/// failure is `Retryable`, NOTHING of the failed create is left (no favourite, no audit row), so that a retry of the same
/// request is safe; the adapter and the handler do not retry (the handler answers 500). The ones that succeeded are complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_serialization_failure_of_a_create_leaves_nothing_behind() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let role = limited_role(&db, "ser", "").await;
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!(
            "ALTER ROLE {} SET default_transaction_isolation = 'serializable'",
            role.name
        ))
        .await
        .unwrap();
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let repository = Arc::new(PgProcessFavorites::new(
        vezha_adapter_postgres::PgPool::build(&common::config(&role.url(), 8)).unwrap(),
    ));
    let mut retryable = 0;
    let mut created = 0;
    for round in 0..6 {
        let mut tasks = Vec::new();
        for k in 0..8 {
            let repository = repository.clone();
            tasks.push(tokio::spawn(async move {
                repository
                    .create(
                        new_favorite(user, cluster, &format!("ser-{round}-{k}"), "n"),
                        Some("198.51.100.9"),
                    )
                    .await
            }));
        }
        for t in tasks {
            match t.await.unwrap() {
                Ok(CreateOutcome::Created(_)) => created += 1,
                Ok(CreateOutcome::Duplicate) => panic!("distinct patterns are never duplicates"),
                Err(PortError::Retryable) => retryable += 1,
                Err(other) => panic!("only a serialization failure is expected: {other:?}"),
            }
        }
    }
    let rows = repository.list(cluster).await.unwrap().len();
    #[derive(QueryableByName)]
    struct Audit {
        #[diesel(sql_type = BigInt)]
        n: i64,
    }
    let audits = diesel::sql_query(
        "SELECT count(*)::bigint AS n FROM audit_log WHERE action = 'CreateProcessFavorite'",
    )
    .get_result::<Audit>(&mut admin)
    .await
    .unwrap()
    .n;
    eprintln!(
        "qa serializable: created {created}, retryable {retryable}, rows {rows}, audit rows {audits}"
    );
    assert_eq!(rows, created, "a failed create left no favourite");
    assert_eq!(
        audits as usize, created,
        "and no audit row: both or neither"
    );
}

/// 64 concurrent creates of ONE pattern: exactly one is created and the rest are `Duplicate`, none is an error (the race of the
/// unique index is the `ON CONFLICT DO NOTHING`, not an error): the same on the pool of the dev (16) and on a pool of 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sixty_four_creates_of_one_pattern_make_one_favourite_and_one_audit_row() {
    let _ = NEEDS_DATABASE;
    for size in [16, 2] {
        let db = FavoritesDb::create().await;
        let fixture = db.fixture().await;
        let user = fixture.user().await;
        let cluster = fixture.cluster(user).await;
        let repository = db.repository(size);
        let mut tasks = Vec::new();
        for _ in 0..64 {
            let repository = repository.clone();
            tasks.push(tokio::spawn(async move {
                repository
                    .create(new_favorite(user, cluster, "one-pattern", "n"), None)
                    .await
            }));
        }
        let mut created = 0;
        let mut duplicates = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(CreateOutcome::Created(_)) => created += 1,
                Ok(CreateOutcome::Duplicate) => duplicates += 1,
                Err(e) => panic!("pool {size}: no create may fail in the race: {e:?}"),
            }
        }
        assert_eq!((created, duplicates), (1, 63), "pool {size}");
        assert_eq!(repository.list(cluster).await.unwrap().len(), 1);
        assert_eq!(fixture.audit(cluster).await.len(), 1, "one audit row");
    }
}

/// The same race on a database WITHOUT the unique index (a deployment that skipped it, VEZHA-135): the check-then-insert pair
/// is the old code's, and so is its hole: concurrent creates can both succeed. Pinned as a fact (the old code had it too).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_without_the_unique_index_the_race_can_make_a_pair_as_before_the_move() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    db.connection()
        .await
        .batch_execute("DROP INDEX idx_process_favorites_cluster_pattern")
        .await
        .unwrap();
    let repository = db.repository(16);
    let mut worst = 1;
    for round in 0..10 {
        let pattern = format!("no-index-{round}");
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let repository = repository.clone();
            let pattern = pattern.clone();
            tasks.push(tokio::spawn(async move {
                repository
                    .create(new_favorite(user, cluster, &pattern, "n"), None)
                    .await
            }));
        }
        let mut created = 0;
        for t in tasks {
            if matches!(t.await.unwrap(), Ok(CreateOutcome::Created(_))) {
                created += 1;
            }
        }
        worst = worst.max(created);
    }
    eprintln!("qa no unique index: most favourites made from one pattern in a race: {worst}");
    assert!(worst >= 1);
}

/// Eight deletes of ONE favourite at once: exactly one says `true` and writes the one audit row, the others `false` and write
/// nothing (no error): the TOCTOU of the handler (the ownership read, then the delete) cannot make a second audit row.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_eight_deletes_of_one_favourite_say_yes_once_and_write_one_audit_row() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let repository = db.repository(8);
    for round in 0..5 {
        let made = match repository
            .create(
                new_favorite(user, cluster, &format!("del-{round}"), "n"),
                None,
            )
            .await
            .unwrap()
        {
            CreateOutcome::Created(f) => f,
            CreateOutcome::Duplicate => panic!("fresh pattern"),
        };
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let repository = repository.clone();
            tasks.push(tokio::spawn(async move {
                repository.delete(made.id, user, Some("203.0.113.5")).await
            }));
        }
        let mut yes = 0;
        for t in tasks {
            if t.await.unwrap().unwrap() {
                yes += 1;
            }
        }
        assert_eq!(yes, 1, "round {round}");
    }
    let deletes = fixture
        .audit(cluster)
        .await
        .into_iter()
        .filter(|a| a.action == "DeleteProcessFavorite")
        .count();
    assert_eq!(deletes, 5, "one audit row per deleted favourite");
}

/// Equal `created_at` (two favourites made in one transaction time, or a clock that stands still): the list order of the tie is
/// whatever the plan gives. Pinned as a FACT: the port promises "oldest first" and says nothing of ties; the query has no
/// tie-break (`id`), the old query had none either. The order seen here is the heap order of the rows, not the id order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_order_of_equal_created_at_is_the_heap_order_not_the_id_order() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let repository = db.repository(2);
    // ids chosen so that the id order is the REVERSE of the insertion order
    let mut admin = db.connection().await;
    admin
        .batch_execute(&format!(
            "INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name, created_at) VALUES \
             ('00000000-0000-0000-0000-00000000000a', '{user}', '{cluster}', 'p-first',  'n', TIMESTAMPTZ '2031-01-01 00:00:00+00'), \
             ('00000000-0000-0000-0000-000000000009', '{user}', '{cluster}', 'p-second', 'n', TIMESTAMPTZ '2031-01-01 00:00:00+00'), \
             ('00000000-0000-0000-0000-000000000008', '{user}', '{cluster}', 'p-third',  'n', TIMESTAMPTZ '2031-01-01 00:00:00+00')"
        ))
        .await
        .unwrap();
    let listed: Vec<String> = repository
        .list(cluster)
        .await
        .unwrap()
        .into_iter()
        .map(|f| f.cmdline_pattern)
        .collect();
    assert_eq!(
        listed,
        ["p-first", "p-second", "p-third"],
        "a tie is listed in heap order today (nothing promises it)"
    );
}

/// A NUL character is not storable in a `text` column: the create is a (non-secret) error, nothing is written, and the same
/// connection serves the next call. A value shaped like an injection is a value. Both with a planted secret in the text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_nul_character_is_an_error_without_the_value_and_an_injection_is_a_value() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let repository = db.repository(1);
    for (pattern, name) in [
        (format!("nul-{SECRET}\u{0}-x"), "n".to_string()),
        ("ok-pattern".to_string(), format!("nul-{SECRET}\u{0}-y")),
    ] {
        let error = repository
            .create(
                new_favorite(user, cluster, &pattern, &name),
                Some("198.51.100.2"),
            )
            .await
            .unwrap_err();
        let shown = format!("{error} | {error:?}");
        assert!(!shown.contains(SECRET), "{shown}");
        assert!(
            repository.list(cluster).await.unwrap().is_empty(),
            "nothing was written"
        );
    }
    let nasty = format!("'; DROP TABLE process_favorites; -- {SECRET}");
    let made = repository
        .create(
            new_favorite(user, cluster, &nasty, "x'); DELETE FROM audit_log; --"),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(made, CreateOutcome::Created(ref f) if f.cmdline_pattern == nasty));
    assert_eq!(repository.list(cluster).await.unwrap().len(), 1);
    assert_eq!(fixture.audit(cluster).await.len(), 1);
}

/// The connection of a call that failed is not poisoned for the next one: a unique constraint of the table that the
/// `ON CONFLICT` does not cover (the PRIMARY KEY, `id`) cannot be hit, but a foreign key can: a create for a user or cluster
/// that does not exist is `Reference`, and the next call on the SAME single connection works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_failed_create_does_not_poison_the_next_call_on_the_same_connection() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let repository = db.repository(1);
    for k in 0..5 {
        let missing_cluster = repository
            .create(
                new_favorite(user, Uuid::new_v4(), &format!("fk-{k}"), "n"),
                None,
            )
            .await;
        assert!(
            matches!(missing_cluster, Err(PortError::Reference { .. })),
            "{missing_cluster:?}"
        );
        let missing_user = repository
            .create(
                new_favorite(Uuid::new_v4(), cluster, &format!("fk-{k}"), "n"),
                None,
            )
            .await;
        assert!(
            matches!(missing_user, Err(PortError::Reference { .. })),
            "{missing_user:?}"
        );
        let ok = repository
            .create(new_favorite(user, cluster, &format!("ok-{k}"), "n"), None)
            .await
            .unwrap();
        assert!(matches!(ok, CreateOutcome::Created(_)));
    }
    assert_eq!(repository.list(cluster).await.unwrap().len(), 5);
    assert_eq!(
        fixture.audit(cluster).await.len(),
        5,
        "no audit row for a refused create"
    );
}

/// The columns the repository does NOT write rely on the table's defaults (`audit_log.id`, `actor_type`, `created_at`;
/// `process_favorites.created_at`): the reflection test compares names, types and nullability and not defaults, and the contract
/// suite does not read these columns. Pinned here (a baseline whose `actor_type` default is not `User` survived every other test
/// of the adapter): the audit row says `User`, has an id, and shares its clock with the favourite (one transaction, one `now()`).
#[derive(QueryableByName)]
struct AuditDefaults {
    #[diesel(sql_type = Text)]
    actor_type: String,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    id_made: bool,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    same_clock: bool,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    clock_is_now: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_defaults_the_repository_relies_on_are_the_baselines() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let repository = db.repository(2);
    let made = match repository
        .create(
            new_favorite(user, cluster, "defaults", "d"),
            Some("198.51.100.3"),
        )
        .await
        .unwrap()
    {
        CreateOutcome::Created(f) => f,
        CreateOutcome::Duplicate => panic!("fresh pattern"),
    };
    let mut admin = db.connection().await;
    // the favourite's own clock is the database's `now()` too
    let favourite_clock: Vec<AuditDefaults> = diesel::sql_query(
        "SELECT 'x'::text AS actor_type, true AS id_made, true AS same_clock, \
                (created_at BETWEEN now() - interval '30 seconds' AND now() + interval '5 seconds') AS clock_is_now \
         FROM process_favorites WHERE id = $1",
    )
    .bind::<diesel::sql_types::Uuid, _>(made.id)
    .load(&mut admin)
    .await
    .unwrap();
    assert!(favourite_clock.len() == 1 && favourite_clock[0].clock_is_now);
    assert!(repository.delete(made.id, user, None).await.unwrap());
    let rows: Vec<AuditDefaults> = diesel::sql_query(
        "SELECT a.actor_type AS actor_type, (a.id IS NOT NULL) AS id_made, \
                (a.created_at = (SELECT min(created_at) FROM audit_log WHERE cluster_id = a.cluster_id AND action = 'CreateProcessFavorite') \
                 OR a.action = 'DeleteProcessFavorite') AS same_clock, \
                (a.created_at BETWEEN now() - interval '30 seconds' AND now() + interval '5 seconds') AS clock_is_now \
         FROM audit_log a WHERE a.cluster_id = $1 ORDER BY a.action",
    )
    .bind::<diesel::sql_types::Uuid, _>(cluster)
    .load(&mut admin)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "one create row, one delete row");
    for row in &rows {
        assert_eq!(
            row.actor_type, "User",
            "the default actor type of the baseline"
        );
        assert!(row.id_made && row.same_clock && row.clock_is_now);
    }
}

/// The duplicate pre-check of `create` exists for the database WITHOUT the unique index (VEZHA-135: the index is skipped with a
/// warning when the table already holds a pair twice): there the `ON CONFLICT DO NOTHING` has no conflict to see and only the
/// `SELECT .. LIMIT 1` answers the sequential duplicate, also when the pair is already stored twice (a plain select of the pair
/// would return two rows). The contract suite runs on the baseline WITH the index, so a mutant that removes the pre-check
/// survives it; this test is the one that kills it in the adapter's own tier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_database_without_the_unique_index_still_answers_the_sequential_duplicate() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let fixture = db.fixture().await;
    let user = fixture.user().await;
    let cluster = fixture.cluster(user).await;
    let mut admin = db.connection().await;
    admin
        .batch_execute("DROP INDEX idx_process_favorites_cluster_pattern")
        .await
        .unwrap();
    let repository = db.repository(2);
    let first = repository
        .create(new_favorite(user, cluster, "no-index", "a"), None)
        .await
        .unwrap();
    assert!(matches!(first, CreateOutcome::Created(_)));
    let second = repository
        .create(new_favorite(user, cluster, "no-index", "b"), None)
        .await
        .unwrap();
    assert!(
        matches!(second, CreateOutcome::Duplicate),
        "without the index only the pre-check can say it: {second:?}"
    );
    // a pair that is stored twice already (a database that was never cleaned): a duplicate, not an error
    admin
        .batch_execute(&format!(
            "INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name) VALUES \
             (gen_random_uuid(), '{user}', '{cluster}', 'pair', 'p1'), (gen_random_uuid(), '{user}', '{cluster}', 'pair', 'p2')"
        ))
        .await
        .unwrap();
    let third = repository
        .create(new_favorite(user, cluster, "pair", "p3"), None)
        .await;
    assert!(matches!(third, Ok(CreateOutcome::Duplicate)), "{third:?}");
    assert_eq!(
        fixture.audit(cluster).await.len(),
        1,
        "the refusals wrote no audit row"
    );
}

/// FLIPPED in PG2c-7 (rulebook 701.1; it was `qa_a_percent_encoded_sslmode_is_failed_by_the_driver_and_never_run_in_clear`): the refusal
/// read the KEY as written, so a percent-encoded key (`ssl%6Dode`) was not seen by it, and only the DRIVER, which decodes it, failed the
/// connect for want of a TLS connector. The refusal now reads the query as the driver does (`conn_url`), so the configuration itself is
/// refused, loudly and before any connection, naming the key; and the property this test stands for (the link is never run in clear on
/// that spelling) holds a step earlier. The pool is not built at all, so no connect is tried against the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_percent_encoded_sslmode_is_refused_at_the_configuration_and_never_run_in_clear() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let encoded = format!("{}?ssl%6Dode=require", db.url());
    let refusal = vezha_adapter_postgres::PgConfig::new(&encoded, 1).expect_err(
        "the percent-encoded `sslmode=require` was accepted: the link could run in clear",
    );
    eprintln!("qa percent-encoded sslmode=require: {refusal}");
    assert!(refusal.is_tls_refusal());
    assert!(refusal.to_string().contains("sslmode"));
}
