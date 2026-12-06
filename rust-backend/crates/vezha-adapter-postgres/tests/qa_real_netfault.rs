//! VEZHA-35 PG2c-5 QA (flipped to the PG2c-6 numbers, rulebook 701.1, each flip says so): the kernel-level guard (`tcp_user_timeout` 30 s
//! since PG2c-6, 10 s in PG2c-5; keepalive 10 s idle, 5 s apart) against holes the dev's tests do not make: SHORT holes that heal (the
//! guard must not condemn a connection for a blip), holes of both address families (IPv4 and IPv6), and the port's error for a
//! statement the guard ended.
//!
//! The measurement that motivated them (PG2c-5 QA, F-2): the dev's record said "a hole shorter than 10 s changes nothing (the
//! retransmissions get through)". With the PG2c-5 numbers two kernel facts said otherwise, and these tests measured both:
//!
//! * data SENT into a hole is retransmitted at 0.2, 0.6, 1.4, 3.0, 6.2, 12.6 s ... after the first send (the retransmission timer
//!   doubles) and the kernel gives up at `tcp_user_timeout`; with 10 s there was no retransmission between 6.2 s and the 10 s mark, so a
//!   hole that healed between those two moments still ended the statement. With 30 s the next retransmission after 6.2 s is at 12.6 s,
//!   so a hole of up to 12 s is survived (the tests below assert it);
//! * a statement that is RUNNING (nothing in flight) is watched by the keepalive only, and with `TCP_USER_TIMEOUT` not above
//!   `keepalives_idle` the kernel closes the connection at the timer that follows the FIRST probe if that probe was not answered
//!   (`tcp_keepalive_timer`: more than `tcp_user_timeout` since the last packet it received and a probe outstanding): ONE lost probe
//!   ended a running statement about 5 s later. With 30 s the kernel closes at the first probe timer that finds 30 s of silence (the
//!   probes at 10, 15, 20, 25 s, closed at 30 s), so a hole that swallows three probes in a row is survived (asserted below).
//!
//! Every test makes the kernel of THIS machine drop the packets (`iptables` or `ip6tables`, `CAP_NET_ADMIN`), so each is `#[ignore]`d,
//! needs `VEZHA_TEST_NETFAULT=1`, carries `real_netfault` in its name (the database tier skips it) and is run by hand or by the QA's
//! command line in `rust-backend/TESTING.md`. The address family is the one of `VEZHA_TEST_DATABASE_URL`: give an IPv4 address
//! (`postgres://postgres@172.26.0.2:5432/postgres`) or an IPv6 one (`postgres://postgres@[fd00:c5::2]:5432/postgres`).
mod common;

use std::net::{IpAddr, ToSocketAddrs};
use std::process::Command;
use std::time::{Duration, Instant};

use common::netfault::{host_port, parse_keepalive_timers, secs};
use common::{NEEDS_DATABASE, config, database_url, pg_sleep, pid};
use diesel::IntoSql;
use diesel::sql_types::Integer;
use diesel_async::RunQueryDsl;
use vezha_adapter_postgres::{PgConfig, PgPool, PooledConn, RepoError, SocketGuard};

const TAG: &str = "qapg2c5-hole";

/// A hole between this machine and ONE server address and port, closed on `Drop`; either address family.
struct Hole {
    ip: IpAddr,
    port: u16,
    open: bool,
}

impl Hole {
    fn to(url: &str) -> Self {
        assert_eq!(
            std::env::var("VEZHA_TEST_NETFAULT").as_deref(),
            Ok("1"),
            "VEZHA_TEST_NETFAULT=1 is needed: this test changes the firewall of the machine"
        );
        let (host, port) = host_port(url);
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let ip = host.parse::<IpAddr>().unwrap_or_else(|_| {
            (host.as_str(), port)
                .to_socket_addrs()
                .expect("the host resolves")
                .next()
                .expect("an address")
                .ip()
        });
        let mut hole = Self {
            ip,
            port,
            open: false,
        };
        while hole.delete() {}
        assert!(hole.insert(), "the firewall can be changed (CAP_NET_ADMIN)");
        while hole.delete() {}
        hole.open = false;
        hole
    }

    fn tool(&self) -> &'static str {
        if self.ip.is_ipv6() {
            "ip6tables"
        } else {
            "iptables"
        }
    }

    fn rule(&self, chain: &str, dir: [&str; 2]) -> Vec<String> {
        [
            chain,
            "-p",
            "tcp",
            dir[0],
            &self.ip.to_string(),
            dir[1],
            &self.port.to_string(),
            "-m",
            "comment",
            "--comment",
            TAG,
            "-j",
            "DROP",
        ]
        .map(String::from)
        .to_vec()
    }

    fn rules(&self) -> [Vec<String>; 2] {
        [
            self.rule("OUTPUT", ["-d", "--dport"]),
            self.rule("INPUT", ["-s", "--sport"]),
        ]
    }

    fn run(&self, first: &str, rule: &[String]) -> bool {
        let mut args = vec!["-w".to_string(), "10".to_string(), first.to_string()];
        if first == "-I" {
            args.push(rule[0].clone());
            args.push("1".into());
            args.extend(rule[1..].iter().cloned());
        } else {
            args.extend(rule.iter().cloned());
        }
        Command::new(self.tool())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("`{}` could not be run: {e}", self.tool()))
            .status
            .success()
    }

    fn insert(&self) -> bool {
        self.rules().iter().all(|rule| self.run("-I", rule))
    }

    fn delete(&self) -> bool {
        let mut any = false;
        for rule in self.rules() {
            any |= self.run("-D", &rule);
        }
        any
    }

    fn open(&mut self) {
        assert!(self.insert(), "the rules were added");
        self.open = true;
    }

    fn heal(&mut self) {
        while self.delete() {}
        self.open = false;
    }

    /// Seconds still to run on the keepalive timer of every established connection to the server (`ss -o`).
    fn keepalive_timers(&self) -> Vec<f64> {
        let dst = if self.ip.is_ipv6() {
            format!("[{}]:{}", self.ip, self.port)
        } else {
            format!("{}:{}", self.ip, self.port)
        };
        let out = Command::new("ss")
            .args(["-t", "-n", "-o", "state", "established", "dst"])
            .arg(dst)
            .output()
            .expect("ss runs");
        parse_keepalive_timers(&String::from_utf8_lossy(&out.stdout))
    }
}

impl Drop for Hole {
    fn drop(&mut self) {
        while self.delete() {}
    }
}

fn guarded_config(size: usize) -> PgConfig {
    config(&database_url(), size).with_socket_guard(SocketGuard::production())
}

/// A connection handed out and used (nothing in flight, the keepalive running), not to be given back.
async fn warm_connection(pool: &PgPool) -> PooledConn {
    let mut conn = pool.get().await.expect("a connection");
    conn.condemn();
    let _ = pid(&mut conn).await;
    conn
}

/// What a statement did: did it end without an error, and how long after its start.
type Outcome = (bool, Duration);

/// Waits until the one connection's keepalive timer is about to fire its first probe (at most 0.7 s left), so that a hole opened now
/// covers the first probe: the phase is then known and the experiment repeatable.
async fn until_the_first_probe_is_near(hole: &Hole) {
    for _ in 0..400 {
        if hole
            .keepalive_timers()
            .iter()
            .any(|left| *left > 0.05 && *left <= 0.7)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the keepalive timer never came near its probe");
}

/// DATA IN FLIGHT: `SELECT 1` is sent while the hole is open and the hole heals `len` seconds later. `Ok(true)` when the statement
/// still ended without an error (the retransmissions got through).
async fn in_flight(len: u64) -> Outcome {
    let mut hole = Hole::to(&database_url());
    let pool = PgPool::build(&guarded_config(1)).expect("the pool");
    let mut conn = warm_connection(&pool).await;
    hole.open();
    let began = Instant::now();
    let statement = tokio::spawn(async move {
        let ended = diesel::select(1_i32.into_sql::<Integer>())
            .get_result::<i32>(&mut *conn)
            .await
            .is_ok();
        (ended, began.elapsed())
    });
    tokio::time::sleep(secs(len)).await;
    hole.heal();
    tokio::time::timeout(secs(90), statement)
        .await
        .expect("the statement ended")
        .expect("the task ran")
}

/// A RUNNING statement (`pg_sleep(total)`: nothing in flight), the hole opened at the first probe and healed `len` seconds later.
async fn running(len: u64, total: f64) -> Outcome {
    let mut hole = Hole::to(&database_url());
    let pool = PgPool::build(&guarded_config(1)).expect("the pool");
    let mut conn = warm_connection(&pool).await;
    let began = Instant::now();
    let statement = tokio::spawn(async move {
        let ended = diesel::select(pg_sleep(total))
            .execute(&mut *conn)
            .await
            .is_ok();
        (ended, began.elapsed())
    });
    tokio::time::sleep(secs(1)).await; // the statement runs on the server
    until_the_first_probe_is_near(&hole).await;
    hole.open();
    tokio::time::sleep(secs(len)).await;
    hole.heal();
    tokio::time::timeout(secs(120), statement)
        .await
        .expect("the statement ended")
        .expect("the task ran")
}

/// A hole that heals before the first retransmissions are spent changes nothing for data in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_a_short_hole_under_data_in_flight_is_survived() {
    let _ = NEEDS_DATABASE;
    let (ended, took) = in_flight(2).await;
    eprintln!("qa netfault | in flight, hole 2 s: ended ok {ended}, after {took:?}");
    assert!(
        ended,
        "a 2 s hole must not end a statement sent into it (retransmissions at 0.2, 0.6, 1.4 and 3.0 s)"
    );
}

/// FLIPPED in PG2c-6 (rulebook 701.1, F-2; it was `..._holes_of_four_to_nine_seconds_under_data_in_flight_measured`, which asserted that a
/// 9 s hole that healed before the 10 s mark STILL ended the statement, the PG2c-5 numbers: no retransmission fell between 6.2 s and 10 s).
/// With `tcp_user_timeout` 30 s the next retransmission after 6.2 s is at 12.6 s: holes of 4, 6, 8, 9 and 12 s are all survived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_holes_of_four_to_twelve_seconds_under_data_in_flight_are_survived() {
    let _ = NEEDS_DATABASE;
    let mut table = Vec::new();
    for len in [4_u64, 6, 8, 9, 12] {
        let (ended, took) = in_flight(len).await;
        eprintln!("qa netfault | in flight, hole {len} s: ended ok {ended}, after {took:?}");
        table.push((len, ended));
    }
    eprintln!("qa netfault | in flight (hole s, survived): {table:?}");
    assert!(
        table.iter().all(|(_, survived)| *survived),
        "a hole of up to 12 s that healed must not end the statement ({table:?})"
    );
}

/// FLIPPED in PG2c-6 (701.1, F-2; it was `..._a_one_second_hole_that_swallows_a_probe_ends_a_running_statement`, which asserted that the
/// statement ENDED with an error about 15 s in: one lost probe closed the connection at the next timer, the PG2c-5 numbers). Now a hole of
/// ONE second that swallows the first keepalive probe of a running statement changes nothing: the statement is answered at its own end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_a_one_second_hole_that_swallows_a_probe_does_not_end_a_running_statement()
 {
    let _ = NEEDS_DATABASE;
    let (ended, took) = running(1, 40.0).await;
    eprintln!(
        "qa netfault | running, hole 1 s from the first probe: ended ok {ended}, after {took:?}"
    );
    assert!(ended, "one swallowed probe must not end the statement");
    assert!(
        took >= secs(39),
        "the statement ran to its own end (40 s), it was not cut: {took:?}"
    );
}

/// FLIPPED in PG2c-6 (701.1, F-2; it was `..._a_seven_second_hole_over_two_probes_ends_a_running_statement`, which asserted an error at
/// about 16 s): a hole of 7 s (the first and the second probe) and one of 12 s (three probes) end nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_holes_over_two_and_three_probes_do_not_end_a_running_statement() {
    let _ = NEEDS_DATABASE;
    for len in [7_u64, 12] {
        let (ended, took) = running(len, 40.0).await;
        eprintln!(
            "qa netfault | running, hole {len} s from the first probe: ended ok {ended}, after {took:?}"
        );
        assert!(
            ended,
            "a hole of {len} s that covers probes and healed must not end the statement"
        );
        assert!(took >= secs(39), "{took:?}");
    }
}

/// An IDLE connection of a pool behind a 7 s hole that covers two probes. FLIPPED in PG2c-6 (701.1, F-2; it was
/// `..._an_idle_pool_connection_closed_by_a_healed_hole_is_replaced_without_an_error` and only PRINTED whether the backend changed: with
/// the PG2c-5 numbers the kernel closed the connection and the pool replaced it): now the connection is the same one afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_an_idle_pool_connection_is_not_closed_by_a_healed_hole() {
    let _ = NEEDS_DATABASE;
    let mut hole = Hole::to(&database_url());
    let pool = PgPool::build(&guarded_config(1)).expect("the pool");
    let first = {
        let mut conn = pool.get().await.expect("a connection");
        pid(&mut conn).await // not condemned: it goes back, idle
    };
    until_the_first_probe_is_near(&hole).await;
    hole.open();
    tokio::time::sleep(secs(7)).await;
    hole.heal();
    tokio::time::sleep(secs(3)).await; // the kernel's verdict is in
    let again = tokio::time::timeout(secs(30), async {
        let mut conn = pool.get().await.expect("a connection after the heal");
        pid(&mut conn).await
    })
    .await
    .expect("the request after the heal is answered");
    eprintln!(
        "qa netfault | idle connection, hole 7 s over two probes: backend pid {first} -> {again} (changed: {})",
        first != again
    );
    assert_eq!(
        first, again,
        "the kernel did not close the idle connection: the same backend answers"
    );
}

/// What the PORT says about a statement the guard ended: the adapter's error is `Unavailable(Closed)`, the port's `ConnectionLost`
/// (a READ answers the retryable 503, a WRITE the fixed 500: the outcome of a write is unknown).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_a_statement_the_guard_ended_is_connection_lost_at_the_port() {
    let _ = NEEDS_DATABASE;
    let mut hole = Hole::to(&database_url());
    let pool = PgPool::build(&guarded_config(1)).expect("the pool");
    let mut conn = warm_connection(&pool).await;
    hole.open();
    let began = Instant::now();
    let error = diesel::select(1_i32.into_sql::<Integer>())
        .get_result::<i32>(&mut *conn)
        .await
        .map_err(RepoError::from)
        .expect_err("a statement sent into the hole ends with an error");
    let took = began.elapsed();
    hole.heal();
    let adapter_error = format!("{error:?}");
    let port: vezha_application::RepoError = error.into();
    eprintln!("qa netfault | adapter error {adapter_error}, port error {port:?}, after {took:?}");
    assert!(
        matches!(port, vezha_application::RepoError::ConnectionLost),
        "{port:?}"
    );
    // (a hang guard: the kernel ends it at the 30 s user timeout, the figure is printed above and recorded in `## VEZHA-35 PG2c-6`;
    // flipped from `took < 30 s`, the PG2c-5 bound for a 10 s user timeout, rulebook 701.1)
    assert!(took < secs(45));
}

/// The kernel holds the keepalive the pool asked for, for the address family of the URL (`ss -o`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL and a real network fault (VEZHA_TEST_NETFAULT=1, CAP_NET_ADMIN)"]
async fn qa_real_netfault_the_kernel_holds_the_keepalive_for_this_address_family() {
    let _ = NEEDS_DATABASE;
    let hole = Hole::to(&database_url());
    let pool = PgPool::build(&guarded_config(2)).expect("the pool");
    let a = warm_connection(&pool).await;
    let b = warm_connection(&pool).await;
    let timers = hole.keepalive_timers();
    eprintln!(
        "qa netfault | {} keepalive timers with the guard: {timers:?}",
        if hole.ip.is_ipv6() { "IPv6" } else { "IPv4" }
    );
    drop((a, b));
    assert!(
        timers
            .iter()
            .filter(|left| **left > 0.0 && **left <= 10.5)
            .count()
            >= 2,
        "{timers:?}"
    );
}
