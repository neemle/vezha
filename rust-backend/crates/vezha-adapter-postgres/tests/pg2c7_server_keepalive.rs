//! VEZHA-35 PG2c-7 (F-4 of the PG2c-6 QA), against a real server: the four settings of the server's own dead-client detection reach the
//! session of a PLAIN role through the startup `options` of the pool's connection string. `tcp_keepalives_idle`,
//! `tcp_keepalives_interval`, `tcp_keepalives_count` and `tcp_user_timeout` are user-settable (`USERSET`): the role needs no privilege and
//! the server's configuration is not changed. A setting made for the role (`ALTER ROLE .. SET`) is a default of the session, the startup
//! option of the client wins over it (the role's value is applied first, the client's after it, `PGC_S_CLIENT` over `PGC_S_USER`).
//!
//! The role is created on the disposable server and dropped when the test ends, also when it fails (the drop of the guard).
mod common;

use common::{NEEDS_DATABASE, current_setting, database_url};
use diesel::sql_types::Bool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use std::time::Duration;
use uuid::Uuid;
use vezha_adapter_postgres::{PgConfig, PgPool, SocketGuard};

/// A role of the disposable server, dropped (with what it owns) on `Drop`.
struct Role {
    name: String,
    admin_url: String,
}

impl Role {
    async fn create(settings: &str) -> Self {
        let admin_url = database_url();
        let name = format!("pg2c7_plain_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut admin = AsyncPgConnection::establish(&admin_url)
            .await
            .expect("an admin connection");
        admin
            .batch_execute(&format!("CREATE ROLE {name} LOGIN {settings}"))
            .await
            .expect("a role");
        Self { name, admin_url }
    }

    /// The test server's URL with this role as the user (the server trusts every user of its loopback or its network).
    fn url(&self) -> String {
        let url = self
            .admin_url
            .replacen("://postgres@", &format!("://{}@", self.name), 1);
        assert_ne!(
            url, self.admin_url,
            "the test server URL names the user `postgres` (scripts/ci/start-postgres.sh)"
        );
        url
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        let (url, name) = (self.admin_url.clone(), self.name.clone());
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

/// The product's directory-pool configuration (guard with the server's half, statement and lock bounds) for `url`.
fn product_config(url: &str) -> PgConfig {
    PgConfig::new(url, 1)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production())
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2))
}

async fn setting<C>(conn: &mut C, name: &str) -> String
where
    C: std::ops::DerefMut<Target = AsyncPgConnection>,
{
    diesel::select(current_setting(name))
        .get_result::<String>(&mut **conn)
        .await
        .expect("a setting")
}

async fn plain_setting(conn: &mut AsyncPgConnection, name: &str) -> String {
    diesel::select(current_setting(name))
        .get_result::<String>(conn)
        .await
        .expect("a setting")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pg2c7_a_plain_role_gets_the_servers_dead_client_detection_through_the_startup_options() {
    let _ = NEEDS_DATABASE;
    let role = Role::create("").await;
    let pool = PgPool::build(&product_config(&role.url())).expect("the pool");
    let mut conn = pool.get().await.expect("a connection as the plain role");
    let privileged = diesel::select(diesel::dsl::sql::<Bool>(
        "(SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname = current_user)",
    ))
    .get_result::<bool>(&mut *conn)
    .await
    .expect("the role's attributes");
    assert!(!privileged, "premise: a role with LOGIN and nothing else");
    for (name, expected) in [
        // (the server prints these four as bare numbers: seconds, seconds, a count, milliseconds)
        ("tcp_keepalives_idle", "10"),
        ("tcp_keepalives_interval", "5"),
        ("tcp_keepalives_count", "3"),
        ("tcp_user_timeout", "30000"),
        // the bounds share the parameter and are still there
        ("statement_timeout", "15s"),
        ("lock_timeout", "2s"),
    ] {
        assert_eq!(setting(&mut conn, name).await, expected, "{name}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pg2c7_the_startup_options_win_over_a_setting_made_for_the_role() {
    let _ = NEEDS_DATABASE;
    let role = Role::create("").await;
    {
        let mut admin = AsyncPgConnection::establish(&database_url())
            .await
            .expect("an admin connection");
        admin
            .batch_execute(&format!(
                "ALTER ROLE {} SET tcp_keepalives_idle = 777; ALTER ROLE {} SET tcp_user_timeout = 123456",
                role.name, role.name
            ))
            .await
            .expect("role defaults");
    }
    // without the pool's options (a plain connection as the role) the role's defaults are what the session has
    let mut plain = AsyncPgConnection::establish(&role.url())
        .await
        .expect("a connection");
    assert_eq!(
        plain_setting(&mut plain, "tcp_keepalives_idle").await,
        "777"
    );
    assert_eq!(
        plain_setting(&mut plain, "tcp_user_timeout").await,
        "123456"
    );
    // with them the pool's value is the session's
    let pool = PgPool::build(&product_config(&role.url())).expect("the pool");
    let mut conn = pool.get().await.expect("a connection");
    assert_eq!(setting(&mut conn, "tcp_keepalives_idle").await, "10");
    assert_eq!(setting(&mut conn, "tcp_user_timeout").await, "30000");
}

/// The string of an operator who sets `options` is the operator's: the server-side detection is not added (nor are the bounds: the
/// repositories' pools refuse them for such a string and run without), and the pool still starts.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn pg2c7_an_operators_own_options_are_used_as_they_are() {
    let _ = NEEDS_DATABASE;
    let role = Role::create("").await;
    let url = format!(
        "{}?options=-c%20tcp_keepalives_idle%3D99%20-c%20work_mem%3D3MB",
        role.url()
    );
    let guarded = PgConfig::new(&url, 1)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production());
    let pool = PgPool::build(&guarded).expect("the pool");
    let mut conn = pool.get().await.expect("a connection");
    assert_eq!(setting(&mut conn, "tcp_keepalives_idle").await, "99");
    assert_eq!(setting(&mut conn, "work_mem").await, "3MB");
    // the operator's options are the whole server-side set: nothing of the pool's is added (the count is the system's, not 3)
    assert_ne!(setting(&mut conn, "tcp_keepalives_count").await, "3");
    assert_ne!(setting(&mut conn, "tcp_user_timeout").await, "30000");
}
