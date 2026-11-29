//! VEZHA-34 D2 QA: what the policy read DOES, seen from outside: the answer, the log lines it writes and the number of
//! transactions it costs the database. The same file ran unchanged against the UNSPLIT functions (`4e83cf6a`, the
//! characterization commit) and against the split ones; the trace it prints (`--nocapture`) is identical apart from the
//! one known change of order (see `TESTING.md`, `## VEZHA-34 D2 QA and TL review`, finding Q3). The expected text below
//! is that trace, so a later change of a log line, of a level, of a field, of the order of the statements or of their
//! number fails here.
//!
//! The number counted is `pg_stat_database.xact_commit` of the test database (each world has its own database; every
//! statement of the probe runs in its own transaction, so a statement costs a fixed number of them): what matters is
//! that it does not change. A statement that is added, dropped or repeated changes it.

use super::*;
use crate::auth_db_outage_tests::LogBuffer;

async fn commits(db: &tokio_postgres::Client) -> i64 {
    db.simple_query("SELECT pg_stat_force_next_flush()")
        .await
        .expect("flush the statistics");
    db.query_one(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
        &[],
    )
    .await
    .expect("read the statistics")
    .get(0)
}

/// Replaces every id of the world by its name and drops the parts that change from run to run: the ids, and the
/// licence's expiry instant (`expires=Some(<unix seconds>)`), an absolute time that depends on the day the test
/// runs on (the licence of the world ends at the database's `CURRENT_DATE + 30`, reported as 23:59:59 UTC of that
/// day). It becomes `expires=Some(end of <offset>)` with the offset counted from the database's own today
/// (`end of +30d`), the same on every date. An instant that is not the end of a day is shown as
/// `today 00:00 + <n>s`, so a change of the time of day still fails the comparison.
fn normalise(world: &World, text: &str) -> String {
    let mut text = text.to_string();
    for (name, id) in &world.ids {
        text = text.replace(&id.to_string(), &format!("<{name}>"));
    }
    symbolic_expiries(world, &text)
}

fn symbolic_expiries(world: &World, text: &str) -> String {
    const OPEN: &str = "expires=Some(";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        let (before, after) = rest.split_at(at + OPEN.len());
        out.push_str(before);
        let digits = after
            .find(|c: char| !c.is_ascii_digit() && c != '-')
            .unwrap_or(after.len());
        let (number, tail) = after.split_at(digits);
        match number.parse::<i64>() {
            Ok(secs) => out.push_str(&symbolic_instant(world, secs)),
            Err(_) => out.push_str(number),
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn symbolic_instant(world: &World, secs: i64) -> String {
    let at = datetime::from_unix(secs, 0).expect("a supported instant");
    let day = datetime::test_support::day_of(at);
    if datetime::unix_secs(datetime::end_of_day(day)) == secs {
        return format!("end of {}", world.day_offset(day));
    }
    let midnight = datetime::unix_secs(datetime::end_of_day(world.today)) - 86_399;
    format!("today 00:00 + {}s", secs - midnight)
}

struct Trace {
    out: String,
    overhead: i64,
    /// Sort the lines of a scenario (the order of two lines is not what most scenarios pin).
    sorted: bool,
}

impl Trace {
    async fn run(
        &mut self,
        world: &World,
        label: &str,
        what: impl std::future::Future<Output = String>,
    ) {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let before = commits(&world.db).await;
        let answer = symbolic_expiries(world, &what.await);
        let after = commits(&world.db).await;
        drop(guard);
        let mut lines: Vec<String> = normalise(world, &buffer.text())
            .lines()
            .filter(|l| l.contains("grpc_modes") && !l.contains("tokio_postgres"))
            .map(str::to_string)
            .collect();
        if self.sorted {
            lines.sort();
        }
        self.out.push_str(&format!(
            "== {label}\n   answer: {answer}\n   transactions: {}\n",
            after - before - self.overhead
        ));
        for line in lines {
            self.out.push_str(&format!("   log: {line}\n"));
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_policy_read_costs_the_same_statements_and_writes_the_same_log_lines() {
    let world = World::create().await;
    let reader = build_geoip(&geo_entries());
    // what two consecutive `commits()` cost by themselves
    let c0 = commits(&world.db).await;
    let c1 = commits(&world.db).await;
    let mut t = Trace {
        out: String::new(),
        overhead: c1 - c0,
        sorted: true,
    };
    let ip = |text: &str| -> Option<std::net::IpAddr> { Some(text.parse().expect("an address")) };
    let policy = |server: &'static str, addr: Option<&'static str>, with_db: bool| {
        let world = &world;
        let reader = &reader;
        async move {
            crate::grpc_modes::resolve_server_policy_probe(
                &world.db,
                world.id(server),
                addr.and_then(ip),
                with_db.then_some(reader),
            )
            .await
        }
    };

    t.run(
        &world,
        "an ordinary server, no geo rule, no database",
        policy("s_total", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "an ordinary server, no geo rule, with a database (not asked)",
        policy("s_total", Some("198.51.100.7"), true),
    )
    .await;
    t.run(
        &world,
        "an unknown level is counted and warned about once",
        policy("s_bogus", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "the same owner again: no second warning",
        policy("s_bogus", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "an owner who is blocked: no licence statement",
        policy("s_blocked_owner", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "no licence at all",
        policy("s_nolic", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "the owner's policy is Reject",
        policy("s_pinned_reject", Some("198.51.100.7"), false),
    )
    .await;
    t.run(&world, "an unknown server", policy_of_unknown(&world))
        .await;

    world
        .exec(&format!(
            "UPDATE servers SET ip_stick_mode = FALSE WHERE id = '{}'",
            world.id("s_pinned")
        ))
        .await;
    t.run(
        &world,
        "pinned, the mode is off, another address: ignored (IP_MISMATCH, logged)",
        policy("s_pinned", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "pinned, the mode is off, the pinned address",
        policy("s_pinned", Some("203.0.113.50"), false),
    )
    .await;
    world.exec("UPDATE servers SET ip_stick_mode = TRUE").await;

    world.seed_geo_rules().await;
    t.run(
        &world,
        "geo: a global block (RU), found",
        policy("s_total", Some("192.0.2.5"), true),
    )
    .await;
    t.run(
        &world,
        "geo: an owner block (Subdivision BY), found",
        policy("s_geo", Some("198.51.100.7"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, the address is allowed",
        policy("s_total", Some("198.51.100.7"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, the address is not in the database",
        policy("s_total", Some("10.1.2.3"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, IPv6 against an IPv4 database",
        policy("s_total", Some("2001:db8::1"), true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, no database",
        policy("s_total", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "geo: rules, no address",
        policy("s_total", None, true),
    )
    .await;
    t.run(
        &world,
        "geo: rules, an owner who is blocked (licence not read, geo still asked)",
        policy("s_blocked_owner", Some("192.0.2.5"), true),
    )
    .await;

    let days = |server: &'static str| {
        let world = &world;
        async move {
            let held = crate::grpc_modes::load_licence_of_server(&world.db, world.id(server))
                .await
                .map(|h| {
                    format!(
                        "days {} unknown {} winner {:?}",
                        h.days_for_metric(),
                        h.unknown_levels,
                        h.licence
                            .map(|l| (l.level.proto(), world.day_offset(l.expires_on)))
                    )
                })
                .unwrap_or_else(|e| format!("error {e}"));
            format!(
                "compute_license_days {} / {held}",
                crate::grpc_modes::compute_license_days(&world.db, world.id(server)).await
            )
        }
    };
    t.run(&world, "licence days: s_total", days("s_total"))
        .await;
    t.run(
        &world,
        "licence days: s_two (two assignments)",
        days("s_two"),
    )
    .await;
    t.run(&world, "licence days: s_nolic", days("s_nolic"))
        .await;

    // statements that fail
    world
        .exec("ALTER TABLE app_users RENAME COLUMN ip_mismatch_policy TO ip_mismatch_policy_x")
        .await;
    t.run(
        &world,
        "the owner's IP policy cannot be read: Allow, the policy is complete",
        policy("s_pinned_reject", Some("198.51.100.7"), false),
    )
    .await;
    world.exec("DROP TABLE global_geo_blocks").await;
    t.run(
        &world,
        "geo: a block table is unreadable",
        policy("s_total", Some("198.51.100.7"), true),
    )
    .await;
    world
        .exec("DROP TABLE server_license_assignments CASCADE")
        .await;
    t.run(
        &world,
        "an owner who is blocked and no assignment table: the licence is not read, no error",
        policy("s_blocked_owner", Some("198.51.100.7"), false),
    )
    .await;
    t.run(
        &world,
        "an active owner and no assignment table: the policy fails closed with the fixed status",
        policy("s_total", Some("198.51.100.7"), false),
    )
    .await;

    // The ORDER of the lines of one read (not sorted), in a world whose owner has not been warned about yet: the
    // warning about a level nobody knows is written when the policy is decided, after the loaders (the GeoIP lookup
    // line is the loader's); before the split it was written while the licence was loaded, before the lookup. The
    // one visible change of the split (finding Q3 of the QA review); no line was added, dropped or changed.
    let world2 = World::create().await;
    world2.seed_geo_rules().await;
    let mut ordered = Trace {
        out: String::new(),
        overhead: t.overhead,
        sorted: false,
    };
    ordered
        .run(
            &world2,
            "the order of the lines: an unknown level, rules, an address in the database",
            crate::grpc_modes::resolve_server_policy_probe(
                &world2.db,
                world2.id("s_bogus"),
                ip("198.51.100.7"),
                Some(&reader),
            ),
        )
        .await;

    println!("{}\n=====\n{}", t.out, ordered.out);
    let golden = GOLDEN.replace("\r\n", "\n");
    let (expected, expected_order) = golden.split_once("=====\n").expect("the two sections");
    assert_eq!(t.out, expected, "the trace of the policy read changed");
    assert_eq!(
        ordered.out, expected_order,
        "the order of the lines changed"
    );
}

async fn policy_of_unknown(world: &World) -> String {
    crate::grpc_modes::resolve_server_policy_probe(
        &world.db,
        Uuid::nil(),
        Some("198.51.100.7".parse().expect("an address")),
        None,
    )
    .await
}

/// The trace recorded from the UNSPLIT functions and from the split ones (identical, one line apart in order: see the
/// module text): the sorted scenarios, a line `=====`, the ordered scenario.
const GOLDEN: &str = include_str!("qa_d34d2_trace_expected.txt");
