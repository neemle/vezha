//! VEZHA-35 PG2c-7 QA: real-network labs (a REAL kernel black hole, iptables / ip6tables, either address family). Everything here is
//! `#[ignore]`d with `real_netfault` in the name (the database tier skips it), needs `VEZHA_TEST_NETFAULT=1`, `CAP_NET_ADMIN`, a NUMERIC
//! address in `VEZHA_TEST_DATABASE_URL` and (the lab) `PG2C7_ADMIN_URL`, the same server by an address the hole does not cover.
//!
//! (Every name here carries `real_netfault`, also the one that needs no firewall, only so that the database tier skips it:
//! `scripts/ci/backend-tests.sh` has `--skip real_netfault`; they are run by hand.)
//!
//! 1. `qa_pg2c7_real_netfault_orphan_lab`: the dev's four-pool orphan lab with the hole length and the server-side settings on the
//!    command line (`QAPG2C7_HOLE` seconds, `QAPG2C7_SERVER=on|off`, `QAPG2C7_POOLS`, `QAPG2C7_POST` seconds after the heal), one row per
//!    second (`ROW t total orphans started`), by pid; `off` is a guard whose `server` is `None` = the tree before PG2c-7.
//! 2. `qa_pg2c7_real_netfault_checkout_with_k_dead_idle_connections`: F-5 with a PARTIAL hole: a firewall rule per client port, so that
//!    exactly `k` of the idle connections are swallowed and the rest answer, the swallowed ones checked first (the pool is LIFO): is a
//!    healthy request refused earlier than before?
mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use common::qa_hole::{Hole, Kind};
use common::{NEEDS_DATABASE, database_url, pg_sleep, pid};
use diesel::IntoSql;
use diesel::sql_types::{BigInt, Integer};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use vezha_adapter_postgres::{PgConfig, PgPool, ServerKeepalive, SocketGuard};

fn say(line: impl AsRef<str>) {
    eprintln!("QAPG2C7 | {}", line.as_ref());
}

fn env_f64(name: &str, default: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn product_config(size: usize, server: bool) -> PgConfig {
    let mut guard = SocketGuard::production();
    if !server {
        guard.server = None;
    } else if std::env::var("QAPG2C7_SERVER").as_deref() == Ok("nouto") {
        // only the three keepalive settings: a zero `tcp_user_timeout` is left out of the options (F-1 of the QA, fix (b))
        guard.server = Some(ServerKeepalive {
            user_timeout: Duration::ZERO,
            ..ServerKeepalive::production()
        });
    }
    let mut c = PgConfig::new(&database_url(), size)
        .expect("a usable connection string")
        .with_socket_guard(guard)
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2));
    c.acquire_timeout = Duration::from_secs(3);
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL, PG2C7_ADMIN_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c7_real_netfault_orphan_lab() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let hole_len = env_f64("QAPG2C7_HOLE", 45.0);
    let post = env_f64("QAPG2C7_POST", 60.0);
    let pools_n = env_f64("QAPG2C7_POOLS", 4.0) as usize;
    let server = std::env::var("QAPG2C7_SERVER").as_deref() != Ok("off");
    let admin_url = std::env::var("PG2C7_ADMIN_URL").expect("PG2C7_ADMIN_URL");
    let mut admin = AsyncPgConnection::establish(&admin_url)
        .await
        .expect("an admin connection");
    let hole = Hole::to(&database_url(), Kind::Full);

    let mut pools = Vec::new();
    let mut original: Vec<i32> = Vec::new();
    for _ in 0..pools_n {
        let pool = PgPool::build(&product_config(22, server)).expect("the pool");
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..22 {
            let pool = pool.clone();
            tasks.spawn(async move {
                let mut conn = pool.get().await.expect("a connection");
                let backend = pid(&mut conn).await;
                diesel::select(pg_sleep(0.5))
                    .execute(&mut *conn)
                    .await
                    .expect("sleep");
                backend
            });
        }
        while let Some(done) = tasks.join_next().await {
            original.push(done.expect("a warm-up task"));
        }
        pools.push(pool);
    }
    original.sort_unstable();
    original.dedup();
    let pid_list = original
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let view_sql = "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid())";
    let orphan_sql =
        format!("(SELECT count(*) FROM pg_stat_activity WHERE pid = ANY(ARRAY[{pid_list}]))");
    let started_sql = "(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_start > now() - interval '1 second')";
    say(format!(
        "{family} hole={hole_len}s server={server}: {} warm backends",
        original.len()
    ));

    let t0 = Instant::now();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failures = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(f64, bool)>::new()));
    let mut generators = Vec::new();
    for pool in &pools {
        let pool = pool.clone();
        let stop = stop.clone();
        let failures = failures.clone();
        generators.push(tokio::spawn(async move {
            let mut requests = tokio::task::JoinSet::new();
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                tick.tick().await;
                let pool = pool.clone();
                let failures = failures.clone();
                requests.spawn(async move {
                    let started = t0.elapsed().as_secs_f64();
                    let ok = async {
                        let mut conn = pool.get().await.map_err(|_| ())?;
                        diesel::select(1_i32.into_sql::<Integer>())
                            .get_result::<i32>(&mut *conn)
                            .await
                            .map(|_| ())
                            .map_err(|_| ())
                    }
                    .await
                    .is_ok();
                    failures.lock().unwrap().push((started, ok));
                });
            }
            while requests.join_next().await.is_some() {}
        }));
    }

    let open_at = 5.0;
    let heal_at = open_at + hole_len;
    let end_at = heal_at + post;
    let (mut opened, mut healed) = (false, false);
    let mut rows: Vec<(f64, i64, i64, i64)> = Vec::new();
    loop {
        let t = t0.elapsed().as_secs_f64();
        if !opened && t >= open_at {
            hole.open();
            opened = true;
        }
        if !healed && t >= heal_at {
            hole.heal();
            healed = true;
        }
        if t >= end_at {
            break;
        }
        let row: (i64, i64, i64) = diesel::select((
            diesel::dsl::sql::<BigInt>(view_sql),
            diesel::dsl::sql::<BigInt>(&orphan_sql),
            diesel::dsl::sql::<BigInt>(started_sql),
        ))
        .get_result(&mut admin)
        .await
        .expect("view");
        rows.push((t, row.0, row.1, row.2));
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for g in generators {
        let _ = tokio::time::timeout(Duration::from_secs(60), g).await;
    }
    for (t, total, orphans, started) in &rows {
        eprintln!(
            "QAPG2C7 | ROW {family} hole={hole_len} server={server} t={t:.1} rel_heal={:+.1} total={total} orphans={orphans} started={started}",
            t - heal_at
        );
    }
    let gone = rows
        .iter()
        .find(|(t, _, o, _)| *t > open_at + 1.0 && *o == 0)
        .map(|(t, ..)| *t - heal_at);
    let peak = rows.iter().map(|r| r.1).max().unwrap_or(0);
    let last = rows.last().copied().unwrap_or_default();
    let late_fail = failures
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, ok)| *t >= heal_at + 8.0 && !ok)
        .count();
    say(format!(
        "SUMMARY {family} hole={hole_len} server={server}: peak={peak} end_total={} end_orphans={} first_no_orphan_rel_heal={} late_failures={late_fail}",
        last.1,
        last.2,
        gone.map_or("never".into(), |g| format!("{g:+.1}"))
    ));
}

/// One firewall rule pair for ONE client port (both directions), either family.
struct PortHole {
    tool: &'static str,
    ip: String,
    server_port: String,
    client_port: u16,
}

impl PortHole {
    fn new(url: &str, client_port: u16) -> Self {
        let rest = url.split_once("://").unwrap().1;
        let authority = rest.split('/').next().unwrap().rsplit('@').next().unwrap();
        let (host, port) = authority.rsplit_once(':').unwrap();
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        Self {
            tool: if host.contains(':') {
                "ip6tables"
            } else {
                "iptables"
            },
            ip: host,
            server_port: port.to_string(),
            client_port,
        }
    }
    fn run(&self, action: &str) {
        let sp = self.client_port.to_string();
        for args in [
            vec![
                action,
                "OUTPUT",
                "-p",
                "tcp",
                "--sport",
                &sp,
                "-d",
                &self.ip,
                "--dport",
                &self.server_port,
                "-m",
                "comment",
                "--comment",
                "qapg2c7-port",
                "-j",
                "DROP",
            ],
            vec![
                action,
                "INPUT",
                "-p",
                "tcp",
                "-s",
                &self.ip,
                "--sport",
                &self.server_port,
                "--dport",
                &sp,
                "-m",
                "comment",
                "--comment",
                "qapg2c7-port",
                "-j",
                "DROP",
            ],
        ] {
            let st = Command::new(self.tool)
                .args(&args)
                .status()
                .expect("iptables");
            assert!(st.success(), "{} {args:?}", self.tool);
        }
    }
    fn open(&self) {
        self.run("-I");
    }
    fn heal(&self) {
        self.run("-D");
    }
}

/// The client port of a pooled connection, as the server sees it.
async fn client_port(conn: &mut AsyncPgConnection) -> u16 {
    diesel::select(diesel::dsl::sql::<Integer>("inet_client_port()"))
        .get_result::<i32>(conn)
        .await
        .expect("inet_client_port") as u16
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c7_real_netfault_checkout_with_k_dead_idle_connections() {
    let _ = NEEDS_DATABASE;
    assert_eq!(std::env::var("VEZHA_TEST_NETFAULT").as_deref(), Ok("1"));
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let size = env_f64("QAPG2C7_IDLE", 8.0) as usize;
    for k in 0..=size {
        // directory-pool configuration: acquire 3 s, recycle 1 s
        let mut config = product_config(size, true);
        config.acquire_timeout = Duration::from_secs(3);
        let pool = PgPool::build(&config).expect("pool");
        let mut held = Vec::new();
        for _ in 0..size {
            held.push(pool.get().await.expect("a connection"));
        }
        let mut ports = Vec::new();
        for conn in &mut held {
            ports.push(client_port(&mut *conn).await);
        }
        // the pool's queue is deadpool's default FIFO: the connection returned FIRST is checked first. Default: the k swallowed ones
        // are returned first (checked first, the worst case); QAPG2C7_DEAD_LAST=1 returns them last (a live one is found at once).
        let dead_last = std::env::var("QAPG2C7_DEAD_LAST").as_deref() == Ok("1");
        let mut dead_ports = Vec::new();
        let mut live: Vec<(u16, _)> = ports.into_iter().zip(held).collect();
        let dead: Vec<(u16, _)> = live.drain(size - k..).collect();
        if dead_last {
            for (_, c) in live {
                drop(c);
            }
            for (p, c) in dead {
                dead_ports.push(p);
                drop(c);
            }
        } else {
            for (p, c) in dead {
                dead_ports.push(p);
                drop(c);
            }
            for (_, c) in live {
                drop(c);
            }
        }
        let holes: Vec<PortHole> = dead_ports
            .iter()
            .map(|p| PortHole::new(&database_url(), *p))
            .collect();
        for h in &holes {
            h.open();
        }
        let started = Instant::now();
        let outcome = async {
            let mut conn = pool.get().await.map_err(|e| format!("{e:?}"))?;
            diesel::select(1_i32.into_sql::<Integer>())
                .get_result::<i32>(&mut *conn)
                .await
                .map_err(|e| format!("{e:?}"))
        }
        .await;
        let first = started.elapsed();
        // a second request right after (the retry of a refused caller)
        let started2 = Instant::now();
        let second = async {
            let mut conn = pool.get().await.map_err(|e| format!("{e:?}"))?;
            diesel::select(1_i32.into_sql::<Integer>())
                .get_result::<i32>(&mut *conn)
                .await
                .map_err(|e| format!("{e:?}"))
        }
        .await;
        let second_t = started2.elapsed();
        for h in &holes {
            h.heal();
        }
        say(format!(
            "CHECKOUT {family} idle={size} swallowed_first={k}: first request {} after {:.2}s; retry {} after {:.2}s",
            if outcome.is_ok() { "OK" } else { "REFUSED" },
            first.as_secs_f64(),
            if second.is_ok() { "OK" } else { "REFUSED" },
            second_t.as_secs_f64()
        ));
        drop(pool);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// What an operator sees when the server (or a pooler in front of it) refuses the startup `options` the pool sends: the fake server of
/// the QA (`fakepg.py`, mode `pgbouncer` or `pg11`) answers the startup packet with the refusal of the real thing. `QAPG2C7_FAKE_URL` is its URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the fake server of the QA (QAPG2C7_FAKE_URL)"]
async fn qa_pg2c7_real_netfault_fake_server_refuses_the_startup_options_what_the_operator_sees() {
    let url = std::env::var("QAPG2C7_FAKE_URL").expect("QAPG2C7_FAKE_URL");
    let mut c = PgConfig::new(&url, 4)
        .expect("a usable connection string")
        .with_socket_guard(SocketGuard::production())
        .with_statement_timeout(Duration::from_secs(15))
        .with_lock_timeout(Duration::from_secs(2));
    c.acquire_timeout = Duration::from_secs(3);
    let pool = PgPool::build(&c).expect("pool");
    for attempt in 1..=3 {
        let started = Instant::now();
        let failure = pool.get().await;
        say(format!(
            "FAKE attempt {attempt}: {} after {:.3}s: {}",
            if failure.is_ok() {
                "CONNECTED"
            } else {
                "refused"
            },
            started.elapsed().as_secs_f64(),
            failure
                .as_ref()
                .err()
                .map_or(String::new(), |e| format!("{e} | {e:?}"))
        ));
    }
}

/// F-5 on a real kernel, the SHORT holes the dev's table does not cover: 0.5 to 5 s, 4 and 8 idle connections, a request made at the moment
/// the hole opens (the kernel has closed nothing, every idle connection looks alive and every liveness check hangs until the hole heals
/// or the check's own 1 s bound ends it). One line per case: how long the first request took and how it ended, then the same for the
/// request that follows it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_pg2c7_real_netfault_short_hole_table() {
    let _ = NEEDS_DATABASE;
    let family = if database_url().contains('[') {
        "IPv6"
    } else {
        "IPv4"
    };
    let hole = std::sync::Arc::new(Hole::to(&database_url(), Kind::Full));
    for idle in [4usize, 8] {
        for seconds in [0.5_f64, 1.0, 2.0, 3.0, 5.0] {
            let config = product_config(idle, true);
            let pool = PgPool::build(&config).expect("pool");
            let mut held = Vec::new();
            for _ in 0..idle {
                held.push(pool.get().await.expect("a connection"));
            }
            drop(held);
            hole.open();
            let healer = {
                let hole = hole.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
                    hole.heal();
                })
            };
            let request = |pool: PgPool| async move {
                let started = Instant::now();
                let outcome = async {
                    let mut conn = pool.get().await.map_err(|e| format!("{e:?}"))?;
                    diesel::select(1_i32.into_sql::<Integer>())
                        .get_result::<i32>(&mut *conn)
                        .await
                        .map_err(|e| format!("{e:?}"))
                }
                .await;
                (started.elapsed().as_secs_f64(), outcome)
            };
            let (first_t, first) = request(pool.clone()).await;
            let (second_t, second) = request(pool.clone()).await;
            let _ = healer.await;
            hole.heal();
            let short = |r: &Result<i32, String>| match r {
                Ok(_) => "OK".to_string(),
                Err(e) => format!("REFUSED ({})", e.chars().take(60).collect::<String>()),
            };
            say(format!(
                "SHORT {family} idle={idle} hole={seconds}s: first {} after {first_t:.2}s; next {} after {second_t:.2}s",
                short(&first),
                short(&second)
            ));
            drop(pool);
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }
}
