//! VEZHA-35 PG2a QA and TL review: the failures the slice's wire table names, provoked for REAL on a real server (the slice's own table
//! test raises its SQLSTATEs from a trigger with `RAISE`, which proves the mapping and not that the server answers what the table
//! assumes), and what a client that retries the 503 can do to the data.
//!
//! | test | what the server does | what it pins |
//! |---|---|---|
//! | `qa_a_real_serialization_failure_*` | a SERIALIZABLE role and a competing insert of the same pair, committed while the create waits for the unique index | 40001 for real: 503 `Retry-After: 1`, no audit row, the retry is the 409 |
//! | `qa_a_real_deadlock_victim_*` | two sessions that wait for each other (the delete holds the favourite, a trigger on the audit insert wants a row the second session holds) | 40P01 for real: 503 `Retry-After: 1`, the delete rolled back |
//! | `qa_a_real_statement_timeout_*` | a trigger that sleeps 20 s inside the audit insert | 57014 for real: the fixed 500 after 15 s, nothing written |
//! | `qa_a_real_temp_file_limit_*` | a role with `temp_file_limit` and a trigger that sorts too much | 53400 for real: 503 `Retry-After: 5` |
//! | `qa_a_read_only_role_*` | a role whose transactions are read only | 25006 for real: the fixed 500 on the writes, the reads work |
//! | `qa_sixteen_identical_creates_*` | 16 identical creates around a table lock that is released early, then one held past the `lock_timeout` | one favourite, one audit row, the rest 409 or 503, and a retry of every 503 ends in 409 |
//! | `qa_a_client_that_gives_up_*` | the client's future is dropped while the create waits for a lock | what the server and the pool are left with, and what the retry answers |
//! | `qa_writes_that_wait_for_a_lock_*` | eight writes wait for a lock with the pool of four | a read behind them is a 503 at the acquire bound, not a hang |
//! | `qa_the_owner_lookup_*` | `ACCESS EXCLUSIVE` on `clusters` for 17 s | finding F-1: the lookup had no bound of its own (200 after 17 s); since PG2b it was the 500 after the pool's 15 s `statement_timeout`, since PG2c-1b the 503 `Retry-After: 5` after the directory pool's 2 s `lock_timeout` |

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use uuid::Uuid;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call, run_sql,
    scalar, world_id,
};
use crate::auth_db_outage_tests::LogBuffer;
use crate::characterization::status_code_text;
use crate::http_harness::HttpResponse;

const FAVORITES: &str = "/api/clusters/{cluster_id}/process-favorites";

fn create_body(pattern: &str, display: &str) -> String {
    format!(
        r#"{{"clusterId":"{{cluster_id}}","cmdlinePattern":"{pattern}","displayName":"{display}"}}"#
    )
}

async fn footprint(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM process_favorites)::text || '/' || \
         (SELECT count(*) FROM audit_log WHERE resource_type = 'ProcessFavorite')::text",
    )
    .await
}

async fn probe(built: &Built, label: &str) -> tokio_postgres::Client {
    crate::connect_postgres(built.app.db.as_ref().expect("a database").url(), label)
        .await
        .expect("a probe connection")
}

/// Everything logged at any level on this thread, third-party crates included.
fn trace_capture() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

fn assert_busy(response: &HttpResponse, seconds: &str, context: &str) {
    assert_eq!(
        status_code_text(response),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "0x00090001".to_string(),
            "database temporarily unavailable".to_string()
        ),
        "{context}: {}",
        response.text()
    );
    assert_eq!(response.header("retry-after"), Some(seconds), "{context}");
    // the header is whole seconds and nothing else
    assert!(
        seconds.chars().all(|c| c.is_ascii_digit()),
        "{context}: the value is an integer number of seconds"
    );
}

fn assert_fixed_500(response: &HttpResponse, text: &str, context: &str) {
    assert_eq!(
        status_code_text(response),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "0x00FF0002".to_string(),
            text.to_string()
        ),
        "{context}: {}",
        response.text()
    );
    assert_eq!(response.header("retry-after"), None, "{context}");
}

/// A role of the disposable server, dropped with the guard.
struct Role {
    name: String,
    admin_url: String,
}

impl Role {
    async fn create(built: &Built, settings: &[&str]) -> Role {
        let name = format!("qa_{}", Uuid::new_v4().simple());
        let admin_url = built.app.db.as_ref().expect("a database").url().to_string();
        let admin = probe(built, "qa-role-admin").await;
        admin
            .batch_execute(&format!(
                "CREATE ROLE {name} LOGIN; GRANT ALL ON ALL TABLES IN SCHEMA public TO {name}; \
                 GRANT USAGE ON SCHEMA public TO {name}"
            ))
            .await
            .expect("create the role");
        for setting in settings {
            admin
                .batch_execute(&format!("ALTER ROLE {name} SET {setting}"))
                .await
                .expect("set the role's setting");
        }
        Role { name, admin_url }
    }

    fn url(&self) -> String {
        self.admin_url
            .replacen("//postgres@", &format!("//{}@", self.name), 1)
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
                if let Ok(admin) = crate::connect_postgres(&url, "qa-role-drop").await {
                    let _ = admin
                        .batch_execute(&format!("DROP OWNED BY {name}; DROP ROLE IF EXISTS {name}"))
                        .await;
                }
            });
        })
        .join();
    }
}

/// The repositories of the state over the role's connection string (the composition root's own constructor: two pools, lazy).
fn use_role(built: &mut Built, role: &Role) {
    let ports = crate::bootstrap::config::open_pg_adapters(&role.url(), 4).expect("the adapters");
    let mut state = (*built.app.state).clone();
    state.ports = std::sync::Arc::new(vezha_application::Ports {
        favorites: ports.favorites,
        clusters: ports.clusters,
        cluster_access: ports.cluster_access,
        ..(*state.ports).clone()
    });
    let state = std::sync::Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
}

/// Waits until a backend of this database waits for a lock in a statement that matches `statement` (an `ILIKE` pattern).
async fn wait_for_lock_waiter(watcher: &tokio_postgres::Client, statement: &str) {
    for _ in 0..100 {
        let rows = watcher
            .query(
                "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event_type = 'Lock' AND query ILIKE $1",
                &[&statement],
            )
            .await
            .expect("look for the waiter");
        if !rows.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nobody waited for a lock in `{statement}`");
}

/// 40001 for real. The pair a create inserts is also inserted by a second SERIALIZABLE session that has not committed: the create's
/// `INSERT .. ON CONFLICT DO NOTHING` waits for that session and, when it commits, finds a row its snapshot cannot see. The server
/// answers 40001 and the unit is retried by the client: the 503 with `Retry-After: 1`; the retry is the 409 of the stored pair.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_real_serialization_failure_is_a_503_with_retry_after_one_and_the_retry_is_a_409() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let role = Role::create(&built, &["default_transaction_isolation = 'serializable'"]).await;
    use_role(&mut built, &role);
    let (log, _guard) = trace_capture();
    let cluster = world_id(&built, "cluster_id");
    let owner = world_id(&built, "owner_user_id");
    let secret = format!("qa-secret-{}", Uuid::new_v4());
    let display = format!("qa-display-{}", Uuid::new_v4());
    let before = footprint(&built).await;

    let rival = probe(&built, "qa-rival").await;
    let watcher = probe(&built, "qa-watcher").await;
    rival
        .batch_execute(&format!(
            "BEGIN ISOLATION LEVEL SERIALIZABLE; INSERT INTO process_favorites \
             (id, user_id, cluster_id, cmdline_pattern, display_name, created_at) \
             VALUES (gen_random_uuid(), '{owner}', '{cluster}', '{secret}', 'by the rival', NOW())"
        ))
        .await
        .expect("the rival inserts the pair");
    let body = create_body(&secret, &display);
    let attempt = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body));
    let release = async {
        wait_for_lock_waiter(&watcher, "INSERT INTO \"process_favorites\"%").await;
        rival
            .batch_execute("COMMIT")
            .await
            .expect("the rival commits");
    };
    let (answer, ()) = tokio::join!(attempt, release);
    assert_busy(&answer, "1", "a serialization failure");
    let (rows, audit) = footprint(&built)
        .await
        .split_once('/')
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .unwrap();
    let (rows_before, audit_before) = before.split_once('/').unwrap();
    assert_eq!(
        (rows.parse::<u32>().unwrap(), audit.parse::<u32>().unwrap()),
        (
            rows_before.parse::<u32>().unwrap() + 1,
            audit_before.parse::<u32>().unwrap()
        ),
        "the rival's row is there; the failed create left no favourite and no audit row"
    );
    // the retry the 503 asks for
    let retry = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)).await;
    assert_eq!(retry.status, StatusCode::CONFLICT, "{}", retry.text());
    let logged = log.text();
    assert!(
        logged.contains("asked for the unit of work to be run again"),
        "the log says why: {logged}"
    );
    assert!(
        logged.contains("WARN vezha_backend::http::support") && !logged.contains("ERROR"),
        "a unit to retry is logged at warn, not error (an alert on the error line must not fire for it): {logged}"
    );
    assert!(
        !logged.contains(&secret) && !logged.contains(&display),
        "no bound value in any log line, TRACE included"
    );
    assert!(!answer.text().contains(&secret) && !answer.text().contains(&display));
}

/// 40P01 for real: the delete holds the favourite's row, a trigger on the audit insert wants a row a second session holds, and the
/// second session wants the favourite. The server picks the delete as the victim (its `deadlock_timeout` is the shorter): the 503 with
/// `Retry-After: 1`, the favourite is still there and no audit row was written.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_real_deadlock_victim_is_a_503_with_retry_after_one_and_the_delete_is_rolled_back() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let favorite = world_id(&built, "favorite_id");
    run_sql(
        &built,
        "CREATE TABLE qa_lock_row (id int PRIMARY KEY); INSERT INTO qa_lock_row VALUES (1); \
         CREATE FUNCTION qa_lock() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM 1 FROM qa_lock_row WHERE id = 1 FOR UPDATE; RETURN NEW; END $$; \
         CREATE TRIGGER qa_lock_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_lock()",
    )
    .await;
    let before = footprint(&built).await;
    let rival = probe(&built, "qa-rival").await;
    let watcher = probe(&built, "qa-watcher").await;
    rival
        .batch_execute("SET deadlock_timeout = '30s'; BEGIN; SELECT 1 FROM qa_lock_row WHERE id = 1 FOR UPDATE")
        .await
        .expect("the rival holds the row the trigger wants");
    let path = format!("{FAVORITES}/{favorite}");
    let deleted = call(&built, Some(Who::Owner), "DELETE", &path, None);
    let rival_turn = async {
        wait_for_lock_waiter(&watcher, "INSERT INTO \"audit_log\"%").await;
        // the delete holds the favourite and waits for the row: the rival now wants the favourite. (The clock of the bound below starts
        // HERE, when the delete is known to be waiting: the time the setup took on a slow host is not the detector's.)
        let waiting_since = Instant::now();
        let _ = rival
            .batch_execute(&format!(
                "SELECT 1 FROM process_favorites WHERE id = '{favorite}' FOR UPDATE; ROLLBACK"
            ))
            .await;
        waiting_since
    };
    let (answer, waiting_since) = tokio::join!(deleted, rival_turn);
    let waited = waiting_since.elapsed();
    assert_busy(&answer, "1", "a deadlock victim");
    // The detector cuts the wait after deadlock_timeout (1 s); the 5 s lock_timeout, which a missing detector would wait for, is the
    // ceiling (the answer's `Retry-After: 1` above already says which of the two ended it: this is the clock of the same fact).
    let lock_timeout = vezha_adapter_postgres::TxOptions::default().lock_timeout;
    assert!(
        waited < lock_timeout,
        "the deadlock detector acts after deadlock_timeout (1 s), not the lock_timeout ({lock_timeout:?}): {waited:?} after the wait began"
    );
    assert_eq!(
        footprint(&built).await,
        before,
        "the delete was rolled back"
    );
    run_sql(&built, "DROP TRIGGER qa_lock_audit ON audit_log").await;
    let again = call(&built, Some(Who::Owner), "DELETE", &path, None).await;
    assert_eq!(
        again.status,
        StatusCode::NO_CONTENT,
        "the retry: {}",
        again.text()
    );
    let twice = call(&built, Some(Who::Owner), "DELETE", &path, None).await;
    eprintln!(
        "qa: delete after a 503 retried: {}; and once more: {} {}",
        again.status,
        twice.status,
        twice.text()
    );
}

/// 57014 for real: a trigger sleeps inside the audit insert for 60 s, the 15 s `statement_timeout` cancels the statement (the sleep is
/// long so that the window between the bound and the sleep is a wide one: a slow host cannot make a cancelled statement look like one
/// that was left to run).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_real_statement_timeout_is_the_fixed_500_after_fifteen_seconds_and_nothing_is_written()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let (log, _guard) = trace_capture();
    run_sql(
        &built,
        "CREATE FUNCTION qa_sleep() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_sleep(60); RETURN NEW; END $$; \
         CREATE TRIGGER qa_sleep_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_sleep()",
    )
    .await;
    let before = footprint(&built).await;
    let secret = format!("qa-secret-{}", Uuid::new_v4());
    let started = Instant::now();
    let answer = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&create_body(&secret, "qa slow")),
    )
    .await;
    let took = started.elapsed();
    assert_fixed_500(&answer, "failed to create favorite", "a statement timeout");
    assert!(
        took >= Duration::from_secs(14) && took < Duration::from_secs(50),
        "the 15 s statement bound ended the create, not the 60 s sleep: {took:?}"
    );
    eprintln!(
        "qa: a statement that would have run 60 s was cancelled at {took:?}: {} {}",
        answer.status,
        answer.text()
    );
    assert_eq!(footprint(&built).await, before);
    let logged = log.text();
    assert!(!logged.contains(&secret), "no bound value in the log");
    assert!(
        logged.contains("ERROR vezha_backend::http::support: failed to create favorite"),
        "a statement timeout is the error line of the fixed 500: {logged}"
    );
}

/// 53400 for real: a role with `temp_file_limit` and a trigger whose sort spills past it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_real_temp_file_limit_is_a_503_with_retry_after_five() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let role = Role::create(&built, &["temp_file_limit = 100"]).await;
    run_sql(
        &built,
        "CREATE FUNCTION qa_spill() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN SET LOCAL work_mem = '64kB'; \
         PERFORM count(*) FROM (SELECT md5(g::text) AS m FROM generate_series(1, 400000) g ORDER BY 1) s; \
         RETURN NEW; END $$; \
         CREATE TRIGGER qa_spill_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION qa_spill()",
    )
    .await;
    use_role(&mut built, &role);
    let (log, _guard) = trace_capture();
    let before = footprint(&built).await;
    let favorite = world_id(&built, "favorite_id");
    let secret = format!("qa-secret-{}", Uuid::new_v4());
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&create_body(&secret, "qa spill")),
    )
    .await;
    assert_busy(&created, "5", "temp_file_limit on the create (53400)");
    let deleted = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{FAVORITES}/{favorite}"),
        None,
    )
    .await;
    assert_busy(&deleted, "5", "temp_file_limit on the delete (53400)");
    assert_eq!(footprint(&built).await, before);
    assert!(!log.text().contains(&secret), "no bound value in the log");
    // a read still works for the same role
    let listed = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
}

/// 25006 for real: a role whose transactions are read only. The reads work, the writes are the fixed 500 (a server setting, not a
/// condition that goes away by itself: nothing to retry).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_read_only_role_is_the_fixed_500_on_the_writes_and_the_reads_work() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let role = Role::create(&built, &["default_transaction_read_only = on"]).await;
    use_role(&mut built, &role);
    let before = footprint(&built).await;
    let favorite = world_id(&built, "favorite_id");
    let listed = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let created = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&create_body("qa ro", "qa")),
    )
    .await;
    let deleted = call(
        &built,
        Some(Who::Owner),
        "DELETE",
        &format!("{FAVORITES}/{favorite}"),
        None,
    )
    .await;
    eprintln!(
        "qa: read-only role: create {} {} / delete {} {}",
        created.status,
        created.text(),
        deleted.status,
        deleted.text()
    );
    assert_fixed_500(&created, "failed to create favorite", "25006 on the create");
    assert_fixed_500(&deleted, "failed to delete favorite", "25006 on the delete");
    assert_eq!(footprint(&built).await, before);
}

/// Sixteen identical creates around a lock, the retry storm a 503 with `Retry-After` invites. (a) The lock is released after 2 s,
/// inside the `lock_timeout`: every create is answered, one is the 201, the others the 409, and there is ONE favourite and ONE audit
/// row. (b) The lock is held past the `lock_timeout`: the writes that got a connection answer 503 at 5 s, the rest cannot get a
/// connection of the pool of four and answer 503 too, nothing is written; when the lock is released all sixteen retry at once and
/// again there is one 201 and the rest are 409: never two favourites, never two audit rows.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sixteen_identical_creates_around_a_lock_make_one_favourite_and_one_audit_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = footprint(&built).await;
    let (rows_before, audit_before) = {
        let (a, b) = before.split_once('/').unwrap();
        (a.parse::<u32>().unwrap(), b.parse::<u32>().unwrap())
    };
    let holder = probe(&built, "qa-holder").await;

    // (a) released inside the lock_timeout
    let body_a = create_body("qa storm a", "qa storm");
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .unwrap();
    let release = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        holder.batch_execute("ROLLBACK").await.unwrap();
    };
    let crowd = futures_util::future::join_all(
        (0..16).map(|_| call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body_a))),
    );
    let (answers, ()) = tokio::join!(crowd, release);
    let created = answers
        .iter()
        .filter(|r| r.status == StatusCode::CREATED)
        .count();
    let conflict = answers
        .iter()
        .filter(|r| r.status == StatusCode::CONFLICT)
        .count();
    eprintln!(
        "qa: (a) 16 creates, lock released at 2 s: {created} x 201, {conflict} x 409, others {:?}",
        answers
            .iter()
            .map(|r| r.status.as_u16())
            .filter(|s| *s != 201 && *s != 409)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        (created, conflict),
        (1, 15),
        "one create, fifteen duplicates"
    );
    assert_eq!(
        footprint(&built).await,
        format!("{}/{}", rows_before + 1, audit_before + 1)
    );

    // (b) held past the lock_timeout
    let body_b = create_body("qa storm b", "qa storm");
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = Instant::now();
    let answers = futures_util::future::join_all(
        (0..16).map(|_| call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body_b))),
    )
    .await;
    let waited = started.elapsed();
    let statuses: Vec<u16> = answers.iter().map(|r| r.status.as_u16()).collect();
    eprintln!(
        "qa: (b) 16 creates under a lock held past the lock_timeout answered {statuses:?} in {waited:?}"
    );
    for answer in &answers {
        assert_busy(
            answer,
            "5",
            "a create under a lock held past the lock_timeout",
        );
    }
    // The longest a create can honestly take is a place in the pool (the acquire bound) and then the lock (the `lock_timeout`), the
    // two bounds ONE request waits through (PG2a F-5: about 10 s, not 5). The ceiling is those two configured bounds with three times
    // their sum as slack: it fails a request that waits for ever (a hang, a bound that stopped working), not a slower runner (a hosted
    // runner measured 13.0 s here: a ceiling of 12 s was a statement about the host's speed; the behaviour is the status of every
    // answer above and the footprint below).
    let configured = vezha_adapter_postgres::config::DEFAULT_ACQUIRE_TIMEOUT
        + vezha_adapter_postgres::TxOptions::default().lock_timeout;
    let ceiling = configured * 3;
    assert!(
        waited < ceiling,
        "{waited:?}: not within {ceiling:?} (the acquire bound and the lock_timeout, {configured:?}, with three times that as slack): a hang, not the pool's bound"
    );
    assert_eq!(
        footprint(&built).await,
        format!("{}/{}", rows_before + 1, audit_before + 1),
        "nothing was written"
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    let retries = futures_util::future::join_all(
        (0..16).map(|_| call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body_b))),
    )
    .await;
    let created = retries
        .iter()
        .filter(|r| r.status == StatusCode::CREATED)
        .count();
    let conflict = retries
        .iter()
        .filter(|r| r.status == StatusCode::CONFLICT)
        .count();
    assert_eq!(
        (created, conflict),
        (1, 15),
        "the retry storm: one create, fifteen duplicates"
    );
    assert_eq!(
        footprint(&built).await,
        format!("{}/{}", rows_before + 2, audit_before + 2)
    );
    // the audit rows and the favourites agree one to one
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log a WHERE a.resource_type = 'ProcessFavorite' AND a.action LIKE '%reate%' \
             AND a.resource_id NOT IN (SELECT id FROM process_favorites)"
        )
        .await,
        "0",
        "no audit row of a create names a favourite that is not there"
    );
}

/// `state / wait event type / start of the statement` of every backend of the database except the probes of the test.
async fn backend_states(watcher: &tokio_postgres::Client) -> Vec<String> {
    watcher
        .query(
            "SELECT state, coalesce(wait_event_type, '-'), pid::text || ' xid=' || coalesce(backend_xid::text, '-') || ' ' || left(query, 60) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid() \
             AND application_name NOT LIKE 'qa-%' AND application_name NOT LIKE 'characterization%' ORDER BY pid",
            &[],
        )
        .await
        .expect("look at the backends")
        .into_iter()
        .map(|r| {
            format!(
                "{} / {} / {}",
                r.get::<_, Option<String>>(0).unwrap_or_default(),
                r.get::<_, String>(1),
                r.get::<_, String>(2)
            )
        })
        .collect()
}

/// A client that gives up (its connection closes, a proxy times out): the server drops the handler's future in the middle of the
/// create, while the INSERT waits for a lock. What is left on the server (a transaction open and idle?), what the pool gives the
/// next caller, and what the retry the client now sends answers.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_client_that_gives_up_during_a_lock_wait_leaves_no_open_transaction_and_a_retry_works()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let holder = probe(&built, "qa-holder").await;
    let watcher = probe(&built, "qa-watcher").await;
    // a pool with all four connections of the repositories open and idle (as a business-api that has served a few pages), so the
    // retry of the abandoned create is not bound to land on the connection the abandoned one used
    let warm = futures_util::future::join_all(
        (0..12).map(|_| call(&built, Some(Who::Owner), "GET", FAVORITES, None)),
    )
    .await;
    assert!(warm.iter().all(|r| r.status == StatusCode::OK));
    let before = footprint(&built).await;
    let pattern = "qa client gave up";
    let body = create_body(pattern, "qa");

    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .unwrap();
    let gave_up = tokio::time::timeout(
        Duration::from_millis(1_000),
        call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)),
    )
    .await;
    assert!(
        gave_up.is_err(),
        "the create is still waiting for the lock: the client gave up"
    );
    eprintln!(
        "qa: 1 s after the client gave up, still under the lock: {:#?}",
        backend_states(&watcher).await
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let after = backend_states(&watcher).await;
    eprintln!("qa: 1.5 s after the lock was released: {after:#?}");
    let dangling = after
        .iter()
        .filter(|s| s.starts_with("idle in transaction"))
        .count();
    let committed = scalar(
        &built,
        &format!(
            "SELECT count(*)::text FROM process_favorites WHERE cmdline_pattern = '{pattern}'"
        ),
    )
    .await;
    eprintln!(
        "qa: committed rows of the abandoned create: {committed}; backends idle in transaction: {dangling}"
    );
    let locks = watcher
        .query(
            "SELECT l.pid::text || ' ' || l.locktype || ' ' || l.mode || ' ' || coalesce(l.relation::regclass::text, '-') || ' ' || l.granted::text \
             FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
             WHERE a.state = 'idle in transaction' AND a.application_name NOT LIKE 'qa-%' AND l.locktype <> 'virtualxid' ORDER BY 1",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    eprintln!("qa: locks of the idle-in-transaction backend: {locks:#?}");

    // the retry the client now sends
    let started = Instant::now();
    let retry = call(&built, Some(Who::Owner), "POST", FAVORITES, Some(&body)).await;
    eprintln!(
        "qa: the retry after the abandoned create: {} {} in {:?}; footprint {} -> {}",
        retry.status,
        retry.text(),
        started.elapsed(),
        before,
        footprint(&built).await
    );
    eprintln!("qa: after the retry: {:#?}", backend_states(&watcher).await);
    // the pool keeps working: a different create commits and is visible to another session
    let other = call(
        &built,
        Some(Who::Owner),
        "POST",
        FAVORITES,
        Some(&create_body("qa after the abandoned one", "qa")),
    )
    .await;
    assert_eq!(other.status, StatusCode::CREATED, "{}", other.text());
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM process_favorites WHERE cmdline_pattern = 'qa after the abandoned one'").await,
        "1",
        "the create after the abandoned one is COMMITTED (visible to another session)"
    );
    assert_eq!(
        dangling, 0,
        "no backend is left idle in a transaction by the abandoned create"
    );
    assert!(
        retry.status == StatusCode::CREATED || retry.status == StatusCode::CONFLICT,
        "the retry of an abandoned create is the 201 or the 409, never a 503 or a 500: {} {}",
        retry.status,
        retry.text()
    );
    let (rows, audit) = {
        let f = footprint(&built).await;
        let (a, b) = f.split_once('/').unwrap();
        (a.parse::<u32>().unwrap(), b.parse::<u32>().unwrap())
    };
    let (rows_before, audit_before) = {
        let (a, b) = before.split_once('/').unwrap();
        (a.parse::<u32>().unwrap(), b.parse::<u32>().unwrap())
    };
    assert_eq!(
        rows - rows_before,
        audit - audit_before,
        "one audit row for every favourite made"
    );
}

/// The pool of four is shared by both repositories: eight writes wait for a table lock and hold their connections, so the owner
/// lookup of a read (a connection of the same pool) cannot get one. It must answer the pool's 503 at the acquire bound (5 s), not
/// hang; when the lock is released everything is served.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_writes_that_wait_for_a_lock_make_a_read_behind_them_a_503_at_the_acquire_bound_not_a_hang()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let (log, _guard) = trace_capture();
    let holder = probe(&built, "qa-holder").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE process_favorites IN SHARE ROW EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = Instant::now();
    let writes = futures_util::future::join_all((0..8).map(|n| {
        let body = create_body(&format!("qa hold {n}"), "qa");
        let built = &built;
        async move { call(built, Some(Who::Owner), "POST", FAVORITES, Some(&body)).await }
    }));
    let read = async {
        // let the writes take the pool first
        tokio::time::sleep(Duration::from_millis(500)).await;
        let at = Instant::now();
        let response = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
        (response, at.elapsed())
    };
    let (writes, (read, read_took)) = tokio::join!(writes, read);
    let write_statuses: Vec<u16> = writes.iter().map(|r| r.status.as_u16()).collect();
    eprintln!(
        "qa: 8 writes under a lock: {write_statuses:?} after {:?}; a read that came 0.5 s later: {} in {read_took:?}",
        started.elapsed(),
        read.status
    );
    // the read came 0.5 s after the writes took the pool: it is served as soon as the first writes give up their connections (their
    // lock_timeout, 5 s) or refused at its own acquire bound (5 s): either way within about 5.6 s, never a hang
    assert!(
        read.status == StatusCode::OK
            || status_code_text(&read).1 == "0x00090001" && read.header("retry-after") == Some("5"),
        "the read behind the waiting writes is served or the pool's 503: {} {}",
        read.status,
        read.text()
    );
    // (the ceiling is twice the pool's acquire bound: the read is answered by ONE wait for a place, not by that wait and a second one
    // behind the writers' lock_timeout; a slower host moves the answer by a second, not by a bound)
    let acquire_bound = vezha_adapter_postgres::config::DEFAULT_ACQUIRE_TIMEOUT;
    assert!(
        read_took < acquire_bound * 2,
        "the read is answered at the pool's acquire bound ({acquire_bound:?}): {read_took:?}"
    );
    for write in &writes {
        assert_busy(write, "5", "a write under the lock");
    }
    // a write waits for a connection (up to 5 s) AND then for the lock (5 s): the 503 may come after 10 s. The ceiling is those two
    // configured bounds with three times their sum as slack, as in the sixteen creates above: a hang, not a slower host.
    let configured = acquire_bound + vezha_adapter_postgres::TxOptions::default().lock_timeout;
    assert!(
        started.elapsed() < configured * 3,
        "the writes took {:?}, not within {:?}",
        started.elapsed(),
        configured * 3
    );
    let logged = log.text();
    assert!(
        logged.contains("WARN vezha_backend::http::support")
            && logged.contains("a lock could not be taken")
            && !logged.contains("ERROR vezha_backend::http::support"),
        "a lock that could not be taken is logged at warn, not error: {logged}"
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    let listed = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
}

/// FINDING F-1 of the PG2a QA, pinned as it is today: the owner lookup is a read in no transaction, so no `lock_timeout` applies (the writes
/// have 5 s), and the composition root builds the repositories' pool WITHOUT the per-connection `statement_timeout` the adapter offers
/// (`PgConfig::with_statement_timeout`): nothing bounds the statement. Under `ACCESS EXCLUSIVE` on `clusters` (a migration, a `TRUNCATE`)
/// the list is still waiting after the 5 s of a write's `lock_timeout` AND after the 15 s of a transaction's `statement_timeout`, and is
/// served when the lock is released (the old code behaved the same on the favourites port: PG1 QA, L2). A client that gave up has its
/// connection held until the lock goes; four such requests hold the whole pool of both repositories (every other call is then the pool's 503).
/// VEZHA-35 PG2b closed F-1: the pool is given the `statement_timeout` of 15 s, so this test (it was `..._has_no_bound_of_its_own`, 200
/// after 17 s) was the 500 `failed to load cluster` after 15 s, with no `Retry-After` (57014 stays the fixed 500, `## VEZHA-35 PG2a` section 2).
/// VEZHA-35 PG2c-1b (PG2c-1 QA F-2): the DIRECTORY pool the lookup reads on also carries a `lock_timeout` of 2 s, which a lock that is
/// held reaches first: the lookup ends after about 2 s as the lock class, the 503 `0x00090001` with `Retry-After: 5` (a retry may find
/// the lock gone), not the 500 after 15 s (this test was `..._ends_at_the_statement_timeout`; the statement bound is still the bound of
/// every read that waits for something else than a lock, and `pg2b_small_fixes` pins that a read behind the same lock ends at a
/// statement bound that is shorter than the lock bound).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_owner_lookup_under_an_exclusive_lock_on_clusters_ends_at_the_lock_timeout_as_a_503()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let holder = probe(&built, "qa-holder").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE clusters IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = Instant::now();
    // The lock is released when the lookup has ended (a lookup that no bound ended is answered by a release at 40 s, the 200 the
    // assertions below refuse): the window between the 15 s bound and the release is wide, not the 2 s a fixed release at 17 s left a
    // slow host.
    let (ended, ended_rx) = tokio::sync::oneshot::channel::<()>();
    let release = async {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(40)) => {}
            _ = ended_rx => {}
        }
        holder.batch_execute("ROLLBACK").await.unwrap();
    };
    let (listed, ()) = tokio::join!(
        async {
            let listed = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
            let took = started.elapsed();
            let _ = ended.send(());
            (listed, took)
        },
        release
    );
    let (listed, took) = listed;
    eprintln!(
        "qa: the owner lookup under ACCESS EXCLUSIVE on clusters (released only when it ended): {} after {took:?}",
        listed.status
    );
    // PG2c-1b (F-2): the directory pool's `lock_timeout` of 2 s ends the lookup (55P03, the port's `LockNotAvailable`): the pool's 503
    // with `Retry-After: 5`. It was the statement bound's fixed 500 after 15 s (PG2b F-1 closed).
    assert_busy(
        &listed,
        "5",
        "the owner lookup behind the lock ends at the lock bound",
    );
    // (the server's own clock: not before the lock bound; the ceiling is derived from the bounds, with slack, and a lookup that no bound
    // ended is answered by the release at 40 s, the 200 the status above refuses)
    let lock_bound = crate::bootstrap::config::DIRECTORY_LOCK_TIMEOUT;
    let acquire_bound = crate::bootstrap::config::DIRECTORY_ACQUIRE_TIMEOUT;
    assert!(
        took >= lock_bound - Duration::from_millis(100) && took < (lock_bound + acquire_bound) * 3,
        "the lock_timeout ({lock_bound:?}) ended the lookup, not the statement bound (15 s) and not the release of the lock (40 s): {took:?}"
    );
    // the connection is not left held: the same request is served once the lock is gone
    let again = call(&built, Some(Who::Owner), "GET", FAVORITES, None).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
}

// ── plain tier: what the production source of the process may and may not say ──────────────────────────────────────────────

/// ONE pool for the repositories, by construction: the production source of the business API names the adapter's repositories in
/// ONE place, the composition root's `open_pg_adapters`, which builds `PgRepositories::lazy` once. No production file builds a
/// repository, or a pool for one, by hand (`PgProcessFavorites::lazy`, `::connect`, `::new`, `PgClusterDirectory::new`, a pool of the
/// adapter).
#[test]
fn qa_no_production_file_builds_a_repository_or_a_pool_for_one_but_the_composition_root_once() {
    let corpus = crate::source_corpus::MAIN;
    assert_eq!(
        corpus.matches("PgRepositories::lazy(").count(),
        1,
        "the repositories are built once, lazily, by the composition root"
    );
    for forbidden in [
        "PgRepositories::connect(",
        "PgRepositories::new(",
        "PgProcessFavorites::",
        "PgClusterDirectory::",
        "PgClusterAccess::",
        "vezha_adapter_postgres::PgPool",
        "vezha_adapter_postgres::pool::",
    ] {
        assert!(
            !corpus.contains(forbidden),
            "a production file of the business API names `{forbidden}`: a second pool (or a repository on one) is one line away"
        );
    }
}

/// The lookup that left the favourites port at PG2a is not called by that name anywhere in the Rust sources of the workspace: no
/// definition, no call (a stale caller of the removed method, a copy in a test double, a second trait that grew it back).
#[test]
fn qa_cluster_owner_is_called_by_no_crate_of_the_workspace() {
    fn rust_files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "target") {
                    rust_files(&path, found);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(
        files.len() > 500,
        "the walk found the workspace: {} files",
        files.len()
    );
    let needle = format!("{}{}", "cluster_owner", "(");
    let mut hits = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            // `cluster_owner(` as a whole word: `cluster_owner_may_run_agents(` and `is_cluster_owner(` are other names
            for (at, _) in line.match_indices(&needle) {
                let before = line[..at].chars().next_back();
                if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    hits.push(format!("{}:{}", file.display(), n + 1));
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a definition or a call of the removed `cluster_owner`: {hits:?}"
    );
}
