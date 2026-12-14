//! VEZHA-29 S-RAW-2c: the LAB of the plan-cache finding (F-1 of the S-RAW-9 QA, the audit-insert latency of S-RAW-13). Not a gate: it
//! measures, prints tables, asserts nothing about a clock. Database tier (`#[ignore]`d), sized by the environment:
//!
//! * `SRAW2C_SERVERS` (default 3,000; the record's lab: 60,000): servers, a third of that many clusters, `5/3` as many licences, an assignment
//!   for two servers in three;
//! * `SRAW2C_CALLS` (default 12; the record: 50): calls per connection of the series;
//! * `SRAW2C_WRITERS` (default 8; the record: 32) and `SRAW2C_ROUNDS` (default 200 calls per writer): the closed loop of the hot statements;
//! * `SRAW2C_MODES` (default `auto,startup,nocache,setconfig`): the arms. `auto` is the pool as it dials with no setting (the server's
//!   `plan_cache_mode = auto`), `startup` carries `plan_cache_mode=force_custom_plan` in the startup `options`, `nocache` switches the
//!   diesel-async statement cache off on every checkout, `setconfig` runs a typed `set_config('plan_cache_mode', 'force_custom_plan', false)`
//!   on every checkout (one more round trip).
//!
//! Run one test at a time (`-- --ignored --nocapture sraw2c_lab_<name>`): the tables are the output.
mod common;

use std::time::{Duration, Instant};

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::QueryableByName;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use time::OffsetDateTime;
use uuid::Uuid;
use vezha_adapter_postgres::schema::{
    audit_log, clusters, licenses, metric_samples, server_license_assignments, servers,
};
use vezha_adapter_postgres::{PgPool, PooledConn};

diesel::define_sql_function! { fn set_config(name: Text, value: Text, local: diesel::sql_types::Bool) -> Text; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    Auto,
    Startup,
    NoCache,
    SetConfig,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Arm::Auto => "auto",
            Arm::Startup => "startup",
            Arm::NoCache => "nocache",
            Arm::SetConfig => "setconfig",
        }
    }
}

fn arms() -> Vec<Arm> {
    let text =
        std::env::var("SRAW2C_MODES").unwrap_or_else(|_| "auto,startup,nocache,setconfig".into());
    text.split(',')
        .filter_map(|name| match name.trim() {
            "auto" => Some(Arm::Auto),
            "startup" => Some(Arm::Startup),
            "nocache" => Some(Arm::NoCache),
            "setconfig" => Some(Arm::SetConfig),
            _ => None,
        })
        .collect()
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn pool_of(db: &FavoritesDb, arm: Arm, size: usize) -> PgPool {
    let url = match arm {
        Arm::Startup => format!(
            "{}?options=-c%20plan_cache_mode%3Dforce_custom_plan",
            db.url()
        ),
        _ => db.url().to_string(),
    };
    // `SRAW2C_VERIFY=5`: the connection is verified by a round trip only when it was handed out more than 5 s ago (0: every checkout)
    let verify = Duration::from_secs(env_usize("SRAW2C_VERIFY", 0) as u64);
    PgPool::build(&common::config(&url, size).with_verify_idle_after(verify)).expect("a pool")
}

/// A checkout of the arm: what each arm does at every checkout.
async fn checkout(pool: &PgPool, arm: Arm) -> PooledConn {
    let mut conn = pool.get().await.expect("a connection");
    match arm {
        Arm::NoCache => {
            diesel_async::AsyncConnection::set_prepared_statement_cache_size(
                &mut *conn,
                diesel::connection::CacheSize::Disabled,
            );
        }
        Arm::SetConfig => {
            diesel::select(set_config("plan_cache_mode", "force_custom_plan", false))
                .get_result::<String>(&mut *conn)
                .await
                .expect("set_config");
        }
        Arm::Auto | Arm::Startup => {}
    }
    conn
}

const SEED: &str = "
INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy)
  VALUES ('a0000000-0000-4000-8000-000000000001', 'big@lab.test', 'x', 'Big', false, now(), 'Free', false, 'Deny');
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at)
  SELECT md5('c' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'c-' || g, 60, now() FROM generate_series(1, :clusters) g;
INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode)
  SELECT md5('s' || g)::uuid, md5('c' || (1 + g % :clusters))::uuid, 's-' || g, now(), true, 'Active' FROM generate_series(1, :servers) g;
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at)
  SELECT md5('l' || g)::uuid, 'a0000000-0000-4000-8000-000000000001', 'Total', CURRENT_DATE - 5, 1, CURRENT_DATE + 5, 'a0000000-0000-4000-8000-000000000001', now()
  FROM generate_series(1, :licenses) g;
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, created_at)
  SELECT md5('a' || g)::uuid, md5('s' || g)::uuid, md5('l' || (1 + g % :licenses))::uuid, CURRENT_DATE - 1, now() FROM generate_series(1, :servers) g WHERE g % 3 <> 0;
ANALYZE;
";

async fn seed(db: &FavoritesDb, servers_n: usize) {
    let mut admin = db.connection().await;
    let sql = SEED
        .replace(":clusters", &(servers_n / 3).max(1).to_string())
        .replace(":servers", &servers_n.to_string())
        .replace(":licenses", &(servers_n * 5 / 3).max(1).to_string());
    admin.batch_execute(&sql).await.expect("the lab data");
}

/// The assignments read of the S-RAW-9 servers list, in the typed form: the ids of the listed servers as ONE array.
async fn assignments_of(conn: &mut AsyncPgConnection, ids: &[Uuid]) -> usize {
    server_license_assignments::table
        .inner_join(licenses::table.on(licenses::id.eq(server_license_assignments::license_id)))
        .filter(server_license_assignments::server_id.eq_any(ids))
        .order((
            server_license_assignments::server_id.asc(),
            server_license_assignments::activates_at.desc(),
            server_license_assignments::created_at.desc(),
            server_license_assignments::id.asc(),
        ))
        .select((
            server_license_assignments::server_id,
            server_license_assignments::license_id,
            licenses::level,
            licenses::is_active,
        ))
        .load::<(Uuid, Uuid, String, bool)>(conn)
        .await
        .expect("the assignments")
        .len()
}

#[derive(QueryableByName)]
struct ServerStats {
    #[diesel(sql_type = Text)]
    head: String,
    #[diesel(sql_type = BigInt)]
    calls: i64,
    #[diesel(sql_type = BigInt)]
    plans: i64,
    #[diesel(sql_type = diesel::sql_types::Double)]
    plan_ms: f64,
    #[diesel(sql_type = diesel::sql_types::Double)]
    exec_ms: f64,
}

#[derive(QueryableByName)]
struct Plans {
    #[diesel(sql_type = BigInt)]
    generic: i64,
    #[diesel(sql_type = BigInt)]
    custom: i64,
}

async fn plans_of_session(conn: &mut AsyncPgConnection, like: &str) -> (i64, i64) {
    let plans = diesel::sql_query(format!(
        "SELECT COALESCE(sum(generic_plans), 0)::bigint AS generic, COALESCE(sum(custom_plans), 0)::bigint AS custom \
         FROM pg_prepared_statements WHERE statement LIKE '%{like}%' AND statement NOT LIKE '%pg_prepared_statements%'"
    ))
    .get_result::<Plans>(conn)
    .await
    .expect("the prepared statements of the session");
    (plans.generic, plans.custom)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at]
}

/// F-1 of the S-RAW-9 QA: the same statement, N calls on ONE connection, per arm: the series of milliseconds and the generic plans the
/// session ended with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw2c_lab_assignments_series() {
    let _ = NEEDS_DATABASE;
    let servers_n = env_usize("SRAW2C_SERVERS", 3_000);
    let calls = env_usize("SRAW2C_CALLS", 12);
    let db = FavoritesDb::create().await;
    seed(&db, servers_n).await;
    let mut admin = db.connection().await;
    let ids: Vec<Uuid> = servers::table
        .select(servers::id)
        .load(&mut admin)
        .await
        .expect("the ids");
    eprintln!("lab: {} servers, {} calls per arm", ids.len(), calls);
    for arm in arms() {
        let pool = pool_of(&db, arm, 1);
        let mut conn = checkout(&pool, arm).await;
        let mut series = Vec::new();
        for _ in 0..calls {
            let started = Instant::now();
            let rows = assignments_of(&mut conn, &ids).await;
            series.push(started.elapsed().as_secs_f64() * 1000.0);
            assert!(rows > 0);
        }
        let (generic, custom) = plans_of_session(&mut conn, "server_license_assignments").await;
        let shown: Vec<String> = series.iter().map(|ms| format!("{ms:.0}")).collect();
        eprintln!(
            "ARM {:<9} generic {generic:>2} custom {custom:>2} | ms by call: {}",
            arm.name(),
            shown.join(" ")
        );
    }
}

/// One hot statement of the closed loop: its name and the typed call.
#[derive(Clone, Copy)]
enum Hot {
    AuditInsert,
    LastSeen,
    MetricsBatch,
    PkLookup,
}

impl Hot {
    fn name(self) -> &'static str {
        match self {
            Hot::AuditInsert => "audit insert",
            Hot::LastSeen => "last_seen_at update",
            Hot::MetricsBatch => "metrics batch of 100",
            Hot::PkLookup => "pk lookup (cluster)",
        }
    }
}

async fn run_hot(
    conn: &mut AsyncPgConnection,
    hot: Hot,
    cluster: Uuid,
    server: Uuid,
    server_text: &str,
) {
    match hot {
        Hot::AuditInsert => {
            diesel::insert_into(audit_log::table)
                .values((
                    audit_log::cluster_id.eq(cluster),
                    audit_log::actor_type.eq("User"),
                    audit_log::actor_id.eq(server),
                    audit_log::action.eq("lab.insert"),
                    audit_log::resource_type.eq("server"),
                    audit_log::resource_id.eq(Some(server)),
                    audit_log::ip.eq(Some("10.0.0.1")),
                ))
                .execute(conn)
                .await
                .expect("the audit insert");
        }
        Hot::LastSeen => {
            diesel::update(servers::table.find(server))
                .set((
                    servers::last_seen_at.eq(Some(OffsetDateTime::now_utc())),
                    servers::last_ip.eq(Some("10.0.0.1")),
                ))
                .execute(conn)
                .await
                .expect("the last_seen update");
        }
        Hot::MetricsBatch => {
            let at = OffsetDateTime::now_utc();
            let rows: Vec<_> = (0..100)
                .map(|n| {
                    (
                        metric_samples::server_id.eq(server_text.to_string()),
                        metric_samples::metric_key.eq(format!("lab.metric.{}", n % 10)),
                        metric_samples::metric_value.eq(n as f64),
                        metric_samples::recorded_at.eq(at),
                        metric_samples::labels_json.eq(format!("{{\"n\":{n}}}")),
                    )
                })
                .collect();
            diesel::insert_into(metric_samples::table)
                .values(&rows)
                .execute(conn)
                .await
                .expect("the metrics batch");
        }
        Hot::PkLookup => {
            clusters::table
                .find(cluster)
                .select(clusters::name)
                .first::<String>(conn)
                .await
                .expect("the cluster");
        }
    }
}

/// The closed loop at `SRAW2C_WRITERS` writers on a pool of `SRAW2C_POOL` connections (default 10), each writing as fast as it can: the
/// planning overhead of a custom plan on the hot statements, per arm. Prints p50 / p95 / p99 (ms) and the throughput of each arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw2c_lab_hot_statements() {
    let _ = NEEDS_DATABASE;
    let writers = env_usize("SRAW2C_WRITERS", 8);
    let rounds = env_usize("SRAW2C_ROUNDS", 200);
    let held_mode = env_usize("SRAW2C_HELD", 0) == 1;
    let pool_size = if held_mode {
        env_usize("SRAW2C_POOL", 10).max(writers)
    } else {
        env_usize("SRAW2C_POOL", 10)
    };
    let repeat = env_usize("SRAW2C_REPEAT", 1);
    // `SRAW2C_STATS=1`: the server's own planning and execution time per call of the busiest statements of each arm (pg_stat_statements
    // with `track_planning`, created in the admin database), reset before each arm
    let stats = env_usize("SRAW2C_STATS", 0) == 1;
    let db = FavoritesDb::create_with_metrics().await;
    // the partitioned stand-in of the hypertable has no partition for "now" until its maintenance made one: a default partition takes the rows
    db.connection()
        .await
        .batch_execute(
            "CREATE TABLE metric_samples_lab_default PARTITION OF metric_samples DEFAULT",
        )
        .await
        .expect("a default partition");
    seed(&db, 3_000).await;
    let cluster: Uuid = {
        let mut admin = db.connection().await;
        clusters::table
            .select(clusters::id)
            .first(&mut admin)
            .await
            .expect("a cluster")
    };
    let server_ids: Vec<Uuid> = {
        let mut admin = db.connection().await;
        servers::table
            .select(servers::id)
            .limit(writers as i64)
            .load(&mut admin)
            .await
            .expect("servers")
    };
    eprintln!(
        "hot statements: {writers} writers, {rounds} calls each, pool of {pool_size}, {repeat} repeats, held connection: {held_mode}"
    );
    let rounds_all = rounds;
    // `SRAW2C_ONLY=metrics,pk`: a subset of the statements (audit, lastseen, metrics, pk)
    let only = std::env::var("SRAW2C_ONLY").unwrap_or_else(|_| "audit,lastseen,metrics,pk".into());
    for hot in [
        Hot::AuditInsert,
        Hot::LastSeen,
        Hot::MetricsBatch,
        Hot::PkLookup,
    ] {
        let key = match hot {
            Hot::AuditInsert => "audit",
            Hot::LastSeen => "lastseen",
            Hot::MetricsBatch => "metrics",
            Hot::PkLookup => "pk",
        };
        if !only.split(',').any(|k| k.trim() == key) {
            continue;
        }
        // a batch of a hundred rows is a hundred times the work of a row: a fifth of the calls
        let rounds = if matches!(hot, Hot::MetricsBatch) {
            (rounds_all / 5).max(1)
        } else {
            rounds_all
        };
        for round in 0..repeat {
            for arm in arms() {
                let pool = pool_of(&db, arm, pool_size);
                // warm the pool to its size so the connects are not in the clock
                {
                    let mut held = Vec::new();
                    for _ in 0..pool_size {
                        held.push(checkout(&pool, arm).await);
                    }
                }
                if stats {
                    let mut admin = AsyncPgConnection::establish(&common::database_url())
                        .await
                        .expect("the admin connection");
                    admin
                        .batch_execute("SELECT pg_stat_statements_reset()")
                        .await
                        .expect("pg_stat_statements");
                }
                let started = Instant::now();
                let mut tasks = Vec::new();
                for w in 0..writers {
                    let pool = pool.clone();
                    let server = server_ids[w % server_ids.len()];
                    tasks.push(tokio::spawn(async move {
                        let text = server.to_string();
                        let mut millis = Vec::with_capacity(rounds);
                        // `SRAW2C_HELD=1`: one checkout for the whole loop (the statement alone, no recycle check per call)
                        let mut held = if held_mode {
                            Some(checkout(&pool, arm).await)
                        } else {
                            None
                        };
                        for _ in 0..rounds {
                            let t = Instant::now();
                            match held.as_mut() {
                                Some(conn) => run_hot(conn, hot, cluster, server, &text).await,
                                None => {
                                    let mut conn = checkout(&pool, arm).await;
                                    run_hot(&mut conn, hot, cluster, server, &text).await;
                                }
                            }
                            millis.push(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        millis
                    }));
                }
                let mut all = Vec::new();
                for task in tasks {
                    all.extend(task.await.expect("a writer"));
                }
                let elapsed = started.elapsed();
                all.sort_by(|a, b| a.partial_cmp(b).unwrap());
                eprintln!(
                    "HOT {:<22} {:<9} run {round} p50 {:>7.2} p95 {:>7.2} p99 {:>7.2} max {:>8.1} ms  {:>7.0} calls/s",
                    hot.name(),
                    arm.name(),
                    percentile(&all, 0.50),
                    percentile(&all, 0.95),
                    percentile(&all, 0.99),
                    all.last().copied().unwrap_or(0.0),
                    all.len() as f64 / elapsed.as_secs_f64().max(1e-9)
                );
                if stats {
                    let mut admin = AsyncPgConnection::establish(&common::database_url())
                        .await
                        .expect("the admin connection");
                    let rows = diesel::sql_query(
                        "SELECT left(query, 48) AS head, calls, plans, mean_plan_time AS plan_ms, mean_exec_time AS exec_ms \
                         FROM pg_stat_statements WHERE calls >= 100 AND query NOT LIKE '%pg_stat_statements%' AND query <> 'SELECT $1' AND query NOT LIKE '%ONLY%' ORDER BY calls DESC LIMIT 1",
                    )
                    .load::<ServerStats>(&mut admin)
                    .await
                    .unwrap_or_default();
                    for row in rows {
                        eprintln!(
                            "    STATS {:<9} calls {:>6} plans {:>6} planning {:>7.4} ms exec {:>7.4} ms | {}",
                            arm.name(),
                            row.calls,
                            row.plans,
                            row.plan_ms,
                            row.exec_ms,
                            row.head
                        );
                    }
                }
                pool.close();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

#[derive(QueryableByName)]
struct StatementPlans {
    #[diesel(sql_type = Text)]
    head: String,
    #[diesel(sql_type = BigInt)]
    generic: i64,
    #[diesel(sql_type = BigInt)]
    custom: i64,
}

/// The reads and writes of the MCP store (S-RAW-3) through the port, `SRAW2C_CALLS` times per arm on one connection: how the server planned
/// each prepared statement of the session (a statement that is planned generically from the sixth call shows `generic > 0`), and the
/// milliseconds of the whole series. Empty tables but the lab's servers and clusters: the point is the plan choice, not the volume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw2c_lab_mcp_series() {
    use vezha_adapter_postgres::PgMcpStore;
    use vezha_application::McpStore;
    let _ = NEEDS_DATABASE;
    let servers_n = env_usize("SRAW2C_SERVERS", 3_000);
    let calls = env_usize("SRAW2C_CALLS", 12);
    let db = FavoritesDb::create().await;
    seed(&db, servers_n).await;
    for arm in arms() {
        let pool = pool_of(&db, arm, 1);
        let store = PgMcpStore::new(pool.clone());
        let (token, cluster, user, server) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let started = Instant::now();
        for call in 0..calls {
            let hash = [call as u8; 32];
            store.find_token_by_hash(&hash).await.expect("by hash");
            store.load_call_facts(token, server).await.expect("facts");
            store.list_grant_rows(token, 500).await.expect("grants");
            store.is_explicit_owner(cluster, user).await.expect("owner");
            store.explicit_role(cluster, user).await.expect("role");
            store.list_tokens(cluster).await.expect("tokens");
            store
                .list_grants(cluster)
                .await
                .expect("grants of the cluster");
            store
                .touch_token(token, Some("10.0.0.1"))
                .await
                .expect("touch");
        }
        let total = started.elapsed().as_secs_f64() * 1000.0;
        let mut conn = pool.get().await.expect("the same session");
        let rows = diesel::sql_query(
            "SELECT left(regexp_replace(statement, '[[:space:]]+', ' ', 'g'), 90) AS head, generic_plans AS generic, custom_plans AS custom \
             FROM pg_prepared_statements WHERE statement NOT LIKE '%pg_prepared_statements%' ORDER BY statement",
        )
        .load::<StatementPlans>(&mut *conn)
        .await
        .expect("the prepared statements");
        eprintln!(
            "ARM {:<9} {calls} rounds of 8 port calls: {total:.0} ms",
            arm.name()
        );
        for row in rows {
            eprintln!(
                "    generic {:>3} custom {:>3} | {}",
                row.generic, row.custom, row.head
            );
        }
    }
}

/// A BOXED query (`into_boxed`, the shape of the audit page and its count with an optional window): diesel-async caches it by its SQL text
/// like any other, so every window shape is a statement that can go generic from the sixth call. 300,000 audit rows over 40 clusters, a
/// deep page (offset 5,000) and the count, the same calls on one connection per arm; `generic` and `custom` are the session's executions
/// of the statements that read `audit_log`, the milliseconds are each call of the series.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sraw2c_lab_boxed_page_series() {
    let _ = NEEDS_DATABASE;
    let calls = env_usize("SRAW2C_CALLS", 12);
    let rows = env_usize("SRAW2C_AUDIT_ROWS", 300_000);
    let db = FavoritesDb::create().await;
    seed(&db, 3_000).await;
    {
        let mut admin = db.connection().await;
        admin
            .batch_execute(&format!(
                "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                 SELECT gen_random_uuid(), md5('c' || (1 + g % 40))::uuid, 'User', 'a0000000-0000-4000-8000-000000000001', \
                        CASE WHEN g % 9 = 0 THEN 'mcp.call' ELSE 'cluster.update' END, 'cluster', now() - (g || ' seconds')::interval \
                 FROM generate_series(1, {rows}) g; ANALYZE audit_log;"
            ))
            .await
            .expect("the audit rows");
    }
    let cluster: Uuid = {
        let mut admin = db.connection().await;
        clusters::table
            .select(clusters::id)
            .first(&mut admin)
            .await
            .expect("a cluster")
    };
    for arm in arms() {
        let pool = pool_of(&db, arm, 1);
        let mut conn = checkout(&pool, arm).await;
        let started = Instant::now();
        let mut page_ms = Vec::new();
        let mut count_ms = Vec::new();
        for call in 0..calls {
            let since = OffsetDateTime::now_utc() - time::Duration::days(1 + (call % 2) as i64);
            let t = Instant::now();
            let page = audit_log::table
                .filter(audit_log::cluster_id.eq(cluster))
                .into_boxed()
                .filter(audit_log::created_at.ge(since))
                .order((audit_log::created_at.desc(), audit_log::id.asc()))
                .limit(50)
                .offset(5_000)
                .select(audit_log::id)
                .load::<Uuid>(&mut conn)
                .await
                .expect("the page");
            page_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            let t = Instant::now();
            let counted: i64 = audit_log::table
                .filter(audit_log::cluster_id.eq(cluster))
                .into_boxed()
                .filter(audit_log::created_at.ge(since))
                .count()
                .get_result(&mut conn)
                .await
                .expect("the count");
            count_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            assert!(counted >= page.len() as i64);
        }
        let total = started.elapsed().as_secs_f64() * 1000.0;
        let (generic, custom) = plans_of_session(&mut conn, "FROM \"audit_log\"").await;
        let fmt = |v: &[f64]| {
            v.iter()
                .map(|m| format!("{m:.0}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        eprintln!(
            "ARM {:<9} audit page+count generic {generic:>2} custom {custom:>2} total {total:.0} ms\n    page ms:  {}\n    count ms: {}",
            arm.name(),
            fmt(&page_ms),
            fmt(&count_ms)
        );
    }
}
