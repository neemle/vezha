//! Test support of the adapter: the disposable Postgres (`VEZHA_TEST_DATABASE_URL`, the variable of the backend's own
//! database tier: see rust-backend/TESTING.md, section 2) and the fault-injecting endpoint (`fault.rs`).
#![allow(dead_code, unused_imports)]
pub mod channels_db;
pub mod fault;
pub mod favorites_db;
pub mod netfault;
<<<<<<< HEAD
pub mod policy_db;
pub mod qa_s9b;
=======
pub mod qa_hole;
>>>>>>> run8-pg2c6-qa

use std::time::Duration;

use diesel::sql_types::{Double, Integer, Text};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::{PgConfig, PgPool};

diesel::define_sql_function! { fn pg_backend_pid() -> Integer; }
diesel::define_sql_function! { fn pg_sleep(secs: Double) -> Text; }
diesel::define_sql_function! { fn current_setting(name: Text) -> Text; }

/// The reason of every `#[ignore]` of a test that needs the server.
pub const NEEDS_DATABASE: &str =
    "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)";

/// The admin URL of the disposable server. A host that is not this machine needs `VEZHA_TEST_DATABASE_ALLOW_REMOTE=1`
/// (the backend's harness has the same rule): a test run must never be pointed at a database that holds data by
/// accident. The pool, gate and error tests create no database and no table outside their session (temporary tables only);
/// the repository tests (PG1, `favorites_db`) create a database of their own, `vezha_pg1_<uuid>`, with the baseline schema,
/// and drop it when they are done.
pub fn database_url() -> String {
    let url = std::env::var("VEZHA_TEST_DATABASE_URL").expect(
        "VEZHA_TEST_DATABASE_URL (the disposable Postgres, rust-backend/TESTING.md section 2)",
    );
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split('/').next())
        .and_then(|authority| authority.rsplit('@').next())
        .map(|hostport| hostport.rsplit_once(':').map_or(hostport, |(h, _)| h))
        .unwrap_or("");
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    assert!(
        local || std::env::var("VEZHA_TEST_DATABASE_ALLOW_REMOTE").as_deref() == Ok("1"),
        "the test database host is not local: set VEZHA_TEST_DATABASE_ALLOW_REMOTE=1 if it is disposable"
    );
    url
}

/// A configuration against `url` with short, test-sized bounds.
pub fn config(url: &str, max_size: usize) -> PgConfig {
    let mut c = PgConfig::new(url, max_size).expect("a usable connection string");
    c.acquire_timeout = Duration::from_secs(3);
    c.connect_timeout = Duration::from_secs(3);
    c.unauthenticated_timeout = Duration::from_secs(3);
    c.recycle_timeout = Duration::from_secs(1);
    c.reconnect_backoff = Duration::ZERO;
    c
}

pub async fn pid(conn: &mut AsyncPgConnection) -> i32 {
    diesel::select(pg_backend_pid())
        .get_result::<i32>(conn)
        .await
        .expect("pg_backend_pid")
}
