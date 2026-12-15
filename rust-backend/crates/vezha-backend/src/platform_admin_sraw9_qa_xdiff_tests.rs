//! VEZHA-29 S-RAW-9 QA: the second differential of the platform-admin READ routes, in the situations the developer's matrix
//! (`platform_admin_sraw9_xdiff_tests`) does not reach. It is written to compile and run on BOTH trees (the one before the statements moved
//! behind `PlatformAdminRead`, `9c492c53`, and the moved one): it uses only the HTTP stack, the stub of the identity provider and the
//! database of a probe connection. The committed transcript was recorded on the OLD tree; the moved tree runs the same file against it.
//!
//! The situations (each on a database of its own):
//!
//! * `callers`: every GET route of the family for an anonymous caller, a non-admin who owns the resource, a non-admin of another tenant, a
//!   garbage and an expired bearer token, a blocked admin: the status and the BODY must not differ by caller beyond what the route says;
//! * `paging`: the paging edges of the customers list (page 0 / negative / huge / not a number, page size 0 / 1 / max / over / huge);
//! * `injection`: the filter and sort shapes of the customers, servers and clusters lists (quotes, `%`, `_`, backslash, Unicode, emoji, a
//!   very long value, a NUL, SQL fragments in the sort and order values);
//! * `nulls`: accounts, clusters, servers and incidents with NULL / empty optional fields, an alias that is the empty text, an owner that is
//!   deleted, a cluster whose chart list is not JSON;
//! * `licences`: the held-licence decision at its boundaries (a licence ending today / yesterday / tomorrow, starting today / tomorrow, an
//!   assignment activating tomorrow, two assignments that tie, a paused / cancelled / deleted / inactive licence, a server with none);
//! * `crowd`: one customer with 300 clusters and 900 servers, a customer with none, one with clusters that hold no server, one with
//!   several licences;
//! * `zone-*`: the DATABASE's time zone is `Pacific/Kiritimati` (UTC+14), `Etc/GMT+12` (UTC-12) and `Asia/Kolkata`, set with `ALTER
//!   DATABASE .. SET timezone` before the application connects; every date-labelled output (`isActive`, `isPending`, `licenseDaysRemaining`,
//!   the assignments) must be what the database's own `CURRENT_DATE` says, in the zone of the database;
//! * `ties`: accounts that tie on every sort column: the PAGES of every sort (page size 5) are read to the end and the transcript holds the
//!   duplicates and the gaps they show (a sort with a total order has none);
//! * `metrics`: samples on both sides of the 120 s window, repeated servers, servers the business database does not know;
//! * `unconnected`: no database at all: the order of a refusal against the pool (a bad id), the health probe, the gauges.
//!
//! `QA_SRAW9_QA_OUT=<file>` names the transcript to write instead of comparing.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use serde_json::Value;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use crate::pg_test_harness::TestDb;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/platform_admin_sraw9_qa_xdiff_matrix.txt"
);

fn uid(n: u32) -> String {
    format!("a0000000-0000-4000-8000-{n:012}")
}
fn cid(n: u32, j: u32) -> String {
    format!("b0000000-0000-4000-8000-{n:04}{j:08}")
}
fn sid(n: u32, k: u32) -> String {
    format!("c0000000-0000-4000-8000-{n:04}{k:08}")
}
fn lid(n: u32, m: u32) -> String {
    format!("d0000000-0000-4000-8000-{n:04}{m:08}")
}
fn uuid_of(n: u32) -> uuid::Uuid {
    uuid::Uuid::parse_str(&uid(n)).expect("a uuid")
}

/// A SQL text literal.
fn q(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

// ---------------------------------------------------------------------------------------------------------------------
// the seeds (test code: raw SQL is the exempt tier)
// ---------------------------------------------------------------------------------------------------------------------

struct U<'a> {
    n: u32,
    email: &'a str,
    name: &'a str,
    created: &'a str,
    admin: bool,
    deleted: bool,
    blocked: bool,
}

fn user_sql(u: &U) -> String {
    format!(
        "INSERT INTO app_users (id, email, password, name, is_admin, created_at, license_level, platform_paused, ip_mismatch_policy, blocked_at, deleted_at) \
         VALUES ('{}', {}, 'oidc:x', {}, {}, {}, 'Free', false, 'Deny', {}, {});\n",
        uid(u.n),
        q(u.email),
        q(u.name),
        u.admin,
        q(u.created),
        if u.blocked {
            "'2026-05-01 00:00:00+00'"
        } else {
            "NULL"
        },
        if u.deleted {
            "'2026-06-01 00:00:00+00'"
        } else {
            "NULL"
        },
    )
}

fn cluster_sql(n: u32, j: u32, name: &str, charts: &str) -> String {
    format!(
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at, selected_charts_json) \
         VALUES ('{}', '{}', {}, 60, '2026-03-01 00:00:00+00'::timestamptz + interval '{} minutes', {});\n",
        cid(n, j),
        uid(n),
        q(name),
        n * 1000 + j,
        charts
    )
}

fn server_sql(
    n: u32,
    j: u32,
    k: u32,
    name: &str,
    alias: &str,
    hostname: &str,
    pinned: &str,
) -> String {
    format!(
        "INSERT INTO servers (id, cluster_id, name, created_at, hostname, os, pinned_ip, platform_paused, ingest_mode, alias, ip_stick_mode) \
         VALUES ('{}', '{}', {}, '2026-03-02 00:00:00+00'::timestamptz + interval '{} minutes', {}, NULL, {}, false, 'Active', {}, true);\n",
        sid(n, k),
        cid(n, j),
        q(name),
        n * 1000 + k,
        hostname,
        pinned,
        alias
    )
}

/// A licence: `start` and `end` are SQL day expressions relative to `CURRENT_DATE` (`0` is today).
fn licence_sql(n: u32, m: u32, start: i32, end: i32, extra: &str) -> String {
    // `extra` is a list of `column = value` pairs applied after the insert
    let mut sql = format!(
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at, is_active) \
         VALUES ('{}', '{}', '{}', CURRENT_DATE + ({start}), 1, CURRENT_DATE + ({end}), '{}', '2026-04-01 00:00:00+00'::timestamptz + interval '{} minutes', true);\n",
        lid(n, m),
        uid(n),
        ["Level360", "Level720", "Total"][(m % 3) as usize],
        uid(0),
        n * 100 + m
    );
    if !extra.is_empty() {
        let _ = writeln!(
            sql,
            "UPDATE licenses SET {extra} WHERE id = '{}';",
            lid(n, m)
        );
    }
    sql
}

/// An assignment of licence `(n, m)` to server `(n, k)` that activates `activates` days from today.
fn assign_sql(
    tag: &str,
    n: u32,
    k: u32,
    m: u32,
    activates: i32,
    deactivated: Option<i32>,
) -> String {
    format!(
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at, created_at) \
         VALUES ('e{tag}000000-0000-4000-8000-{n:04}{k:08}','{}', '{}', CURRENT_DATE + ({activates}), {}, '2026-05-01 00:00:00+00'::timestamptz + interval '{} minutes');\n",
        sid(n, k),
        lid(n, m),
        match deactivated {
            Some(d) => format!("CURRENT_DATE + ({d})"),
            None => "NULL".to_string(),
        },
        k
    )
}

fn root() -> String {
    user_sql(&U {
        n: 0,
        email: "root@sraw9qa.test",
        name: "Root",
        created: "2026-01-01 00:00:00+00",
        admin: true,
        deleted: false,
        blocked: false,
    })
}

/// A small distinct world: eleven accounts with clusters and servers in the shapes the injection and paging situations read.
fn small_world() -> String {
    let mut s = root();
    let names = [
        "Alice", "bob", "Carol", "dave", "Erin", "Frank", "Grace", "heidi", "Ivan", "judy",
    ];
    for (i, name) in names.iter().enumerate() {
        let n = (i + 1) as u32;
        let _ = write!(
            s,
            "{}",
            user_sql(&U {
                n,
                email: &format!("cust{n}@sraw9qa.test"),
                name,
                created: &format!("2026-02-{:02} 00:00:00+00", 1 + n),
                admin: false,
                deleted: n == 9,
                blocked: n == 10,
            })
        );
        for j in 1..=(n % 4) {
            s.push_str(&cluster_sql(n, j, &format!("cl-{n:02}-{j}"), "NULL"));
        }
        if !n.is_multiple_of(4) {
            for k in 1..=(n % 3 + 1) {
                s.push_str(&server_sql(
                    n,
                    1,
                    k,
                    &format!("srv-{n:02}-{k}"),
                    "NULL",
                    &format!("'h-{n}-{k}'"),
                    "NULL",
                ));
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// the world and the rendering
// ---------------------------------------------------------------------------------------------------------------------

struct Opts {
    seed: String,
    zone: Option<&'static str>,
    metrics_sql: Option<&'static str>,
}

struct World {
    app: TestApp,
    probe: tokio_postgres::Client,
    days: HashMap<String, i32>,
    admin: String,
    user1: String,
    user2: String,
}

impl World {
    async fn create(opts: &Opts) -> World {
        let db = TestDb::create().await.expect("create the test database");
        if let Some(zone) = opts.zone {
            let boot = connect_postgres(db.url(), "sraw9-qa-boot")
                .await
                .expect("boot connection");
            let name: String = boot
                .query_one("SELECT current_database()", &[])
                .await
                .expect("the database name")
                .get(0);
            boot.batch_execute(&format!(
                "ALTER DATABASE \"{name}\" SET timezone TO '{zone}'"
            ))
            .await
            .expect("set the database's zone");
        }
        // a NEW session: it has the zone the database gives it
        let probe = connect_postgres(db.url(), "sraw9-qa")
            .await
            .expect("connect to the test database");
        // the dates are relative to the database's today, in its own zone AND in UTC: never run across either midnight
        let left: f64 = probe
            .query_one(
                "SELECT LEAST(EXTRACT(EPOCH FROM (date_trunc('day', now()) + interval '1 day' - now())), \
                              EXTRACT(EPOCH FROM (date_trunc('day', now() AT TIME ZONE 'UTC') + interval '1 day' - (now() AT TIME ZONE 'UTC'))))::float8",
                &[],
            )
            .await
            .expect("seconds to midnight")
            .get(0);
        if left < 300.0 {
            tokio::time::sleep(std::time::Duration::from_secs_f64(left + 2.0)).await;
        }
        probe
            .batch_execute(&opts.seed)
            .await
            .expect("seed the world");
        let days: HashMap<String, i32> = probe
            .query(
                "SELECT to_char(CURRENT_DATE + k, 'YYYY-MM-DD'), k FROM generate_series(-1500, 1500) AS k",
                &[],
            )
            .await
            .expect("the calendar")
            .iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i32>(1)))
            .collect();
        let mut builder = TestApp::builder().database(db);
        if let Some(metrics_sql) = opts.metrics_sql {
            let metrics_db = TestDb::create_empty()
                .await
                .expect("create the metrics stand-in");
            let metrics_probe = connect_postgres(metrics_db.url(), "sraw9-qa-metrics")
                .await
                .expect("connect to the metrics stand-in");
            metrics_probe
                .batch_execute(metrics_sql)
                .await
                .expect("seed the metrics stand-in");
            builder = builder.metrics_database(metrics_db);
        }
        let app = builder.build().await;
        let admin = app
            .stub
            .mint(&TokenSpec::user("root@sraw9qa.test").sub(uuid_of(0)).admin());
        let user1 = app
            .stub
            .mint(&TokenSpec::user("cust1@sraw9qa.test").sub(uuid_of(1)));
        let user2 = app
            .stub
            .mint(&TokenSpec::user("cust2@sraw9qa.test").sub(uuid_of(2)));
        World {
            app,
            probe,
            days,
            admin,
            user1,
            user2,
        }
    }

    async fn get(&self, token: Option<&str>, path: &str) -> (u16, String) {
        let mut request = TestRequest::new("GET", path).client_ip(&next_client_ip());
        if let Some(token) = token {
            request = request.bearer(token);
        }
        let response = self.app.fetch(request).await;
        (response.status.as_u16(), response.text())
    }
}

/// One line per row of the answer, as the developer's matrix renders it.
fn render(label: &str, status: u16, body: &str) -> String {
    let mut out = String::new();
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(items)) => {
            let _ = writeln!(out, "{label} | {status} | array of {}", items.len());
            for (i, item) in items.iter().enumerate() {
                let _ = writeln!(out, "{label} | {status} | [{i}] {item}");
            }
        }
        Ok(Value::Object(mut map)) if matches!(map.get("items"), Some(Value::Array(_))) => {
            let Some(Value::Array(items)) = map.remove("items") else {
                unreachable!()
            };
            let _ = writeln!(
                out,
                "{label} | {status} | page {} of {}",
                Value::Object(map),
                items.len()
            );
            for (i, item) in items.iter().enumerate() {
                let _ = writeln!(out, "{label} | {status} | [{i}] {item}");
            }
        }
        Ok(other) => {
            let _ = writeln!(out, "{label} | {status} | {other}");
        }
        Err(_) => {
            let shown: String = body.chars().take(300).collect();
            let _ = writeln!(out, "{label} | {status} | text {shown:?}");
        }
    }
    out
}

/// The status, the number of rows and a digest of the body, then the first two rows: for answers too long to print.
///
/// The digest is of the body WITH ITS DATES SCRUBBED (`scrub_dates`: the days relative to the database's today, as the printed rows are):
/// the seeds are relative to `CURRENT_DATE`, so a digest of the raw body changes at every midnight and the committed transcript is red
/// on every day but the one it was recorded on (integration 22: red on 2026-12-15, recorded on 2026-12-14).
fn render_brief(label: &str, status: u16, body: &str, days: &HashMap<String, i32>) -> String {
    let mut out = String::new();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in scrub_dates(body, days).bytes() {
        hash = (hash ^ u64::from(b)).wrapping_mul(0x100000001b3);
    }
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(items)) => {
            let _ = writeln!(
                out,
                "{label} | {status} | array of {} | fnv {hash:016x}",
                items.len()
            );
            for (i, item) in items.iter().take(2).enumerate() {
                let _ = writeln!(out, "{label} | {status} | [{i}] {item}");
            }
        }
        Ok(Value::Object(mut map)) if matches!(map.get("items"), Some(Value::Array(_))) => {
            let Some(Value::Array(items)) = map.remove("items") else {
                unreachable!()
            };
            let _ = writeln!(
                out,
                "{label} | {status} | page {} of {} | fnv {hash:016x}",
                Value::Object(map),
                items.len()
            );
            for (i, item) in items.iter().take(2).enumerate() {
                let _ = writeln!(out, "{label} | {status} | [{i}] {item}");
            }
        }
        _ => out.push_str(&render(label, status, body)),
    }
    out
}

fn scrub_dates(text: &str, days: &HashMap<String, i32>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && i + 12 <= bytes.len()
            && bytes[i + 11] == b'"'
            && text.is_char_boundary(i + 1)
            && text.is_char_boundary(i + 11)
            && let Some(k) = days.get(&text[i + 1..i + 11])
        {
            let _ = write!(out, "\"D{k:+}\"");
            i += 12;
            continue;
        }
        let ch = text[i..].chars().next().expect("a char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const BASE: &str = "/api/platform-admin";

async fn run_all(
    world: &World,
    label: &str,
    token: Option<&str>,
    caller: &str,
    paths: &[(String, String)],
) -> String {
    let mut out = String::new();
    for (name, path) in paths {
        let (status, body) = world.get(token, path).await;
        out.push_str(&render(
            &format!("{label} | {caller} | {name}"),
            status,
            &body,
        ));
    }
    out
}

async fn run_brief(world: &World, label: &str, paths: &[(String, String)]) -> String {
    let mut out = String::new();
    for (name, path) in paths {
        let (status, body) = world.get(Some(&world.admin), path).await;
        out.push_str(&render_brief(
            &format!("{label} | admin | {name}"),
            status,
            &body,
            &world.days,
        ));
    }
    out
}

fn pairs(items: &[(&str, String)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(l, p)| ((*l).to_string(), p.clone()))
        .collect()
}

/// The page of the customers list as the ids it holds, in order.
async fn ids_of(world: &World, query: &str) -> Option<Vec<String>> {
    let (status, body) = world
        .get(Some(&world.admin), &format!("{BASE}/customers?{query}"))
        .await;
    if status != 200 {
        return None;
    }
    let value: Value = serde_json::from_str(&body).ok()?;
    Some(
        value["items"]
            .as_array()?
            .iter()
            .map(|i| i["id"].as_str().unwrap_or("?").to_string())
            .collect(),
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// the situations
// ---------------------------------------------------------------------------------------------------------------------

/// Every GET route of the family, for the resource of user 1 and of user 2.
fn route_list() -> Vec<(String, String)> {
    pairs(&[
        ("users", format!("{BASE}/users")),
        ("clusters", format!("{BASE}/clusters")),
        (
            "clusters owner-1",
            format!("{BASE}/clusters?ownerId={}", uid(1)),
        ),
        ("servers", format!("{BASE}/servers")),
        (
            "servers owner-1",
            format!("{BASE}/servers?ownerId={}", uid(1)),
        ),
        (
            "servers owner-2",
            format!("{BASE}/servers?ownerId={}", uid(2)),
        ),
        ("customers", format!("{BASE}/customers")),
        ("customers search", format!("{BASE}/customers?search=cust")),
        (
            "licences of 1",
            format!("{BASE}/customers/{}/licenses", uid(1)),
        ),
        (
            "licences of 2",
            format!("{BASE}/customers/{}/licenses", uid(2)),
        ),
        (
            "licences of unknown",
            format!("{BASE}/customers/{}/licenses", uid(99)),
        ),
        (
            "assignments of 1-1",
            format!("{BASE}/servers/{}/license-assignments", sid(1, 1)),
        ),
        (
            "assignments of 2-1",
            format!("{BASE}/servers/{}/license-assignments", sid(2, 1)),
        ),
        ("geo of 1", format!("{BASE}/geo-blocks/user/{}", uid(1))),
        ("geo of 2", format!("{BASE}/geo-blocks/user/{}", uid(2))),
        ("global geo", format!("{BASE}/global-geo-blocks")),
        ("dashboard no upgrade", format!("{BASE}/dashboard")),
    ])
}

fn callers_seed() -> String {
    let mut s = small_world();
    // a blocked admin (user 11)
    s.push_str(&user_sql(&U {
        n: 11,
        email: "blocked-admin@sraw9qa.test",
        name: "Blocked Admin",
        created: "2026-02-20 00:00:00+00",
        admin: true,
        deleted: false,
        blocked: true,
    }));
    s.push_str(&licence_sql(1, 1, -5, 5, ""));
    s.push_str(&licence_sql(2, 1, -5, 5, ""));
    s.push_str(&assign_sql("0", 1, 1, 1, -1, None));
    s.push_str(&assign_sql("0", 2, 1, 1, -1, None));
    s.push_str(
        "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) VALUES \
           ('90000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000001', 'Country', 'FR', '2026-08-01 00:00:00+00'), \
           ('90000000-0000-4000-8000-000000000002', 'a0000000-0000-4000-8000-000000000002', 'Country', 'DE', '2026-08-03 00:00:00+00');",
    );
    // the second licence row of user 2 is the one the first line of `licence_sql` cannot clash with
    s
}

async fn sit_callers() -> String {
    let world = World::create(&Opts {
        seed: callers_seed(),
        zone: None,
        metrics_sql: Some(METRICS_SQL),
    })
    .await;
    let routes = route_list();
    let blocked_admin = world.app.stub.mint(
        &TokenSpec::user("blocked-admin@sraw9qa.test")
            .sub(uuid_of(11))
            .admin(),
    );
    let expired = world.app.stub.mint(
        &TokenSpec::user("root@sraw9qa.test")
            .sub(uuid_of(0))
            .admin()
            .expired(),
    );
    let mut out = String::new();
    for (caller, token) in [
        ("admin", Some(world.admin.as_str())),
        ("anonymous", None),
        ("user-owner", Some(world.user1.as_str())),
        ("user-other-tenant", Some(world.user2.as_str())),
        ("garbage-token", Some("x.y.z")),
        ("expired-admin", Some(expired.as_str())),
        ("blocked-admin", Some(blocked_admin.as_str())),
    ] {
        out.push_str(&run_all(&world, "callers", token, caller, &routes).await);
    }
    // the answers of the refused callers must be identical whatever the route and the resource: one digest line per caller
    let mut by_caller: HashMap<&str, HashSet<String>> = HashMap::new();
    for (caller, token) in [
        ("anonymous", None),
        ("user-owner", Some(world.user1.as_str())),
        ("user-other-tenant", Some(world.user2.as_str())),
    ] {
        for (_, path) in routes.iter().filter(|(n, _)| !n.starts_with("dashboard")) {
            let (status, body) = world.get(token, path).await;
            by_caller
                .entry(caller)
                .or_default()
                .insert(format!("{status} {body}"));
        }
    }
    let mut callers: Vec<_> = by_caller.into_iter().collect();
    callers.sort_by_key(|(c, _)| *c);
    for (caller, bodies) in callers {
        let _ = writeln!(
            out,
            "callers | distinct answers of {caller} over all routes | {}",
            bodies.len()
        );
    }
    scrub_dates(&out, &world.days)
}

async fn sit_paging() -> String {
    let world = World::create(&Opts {
        seed: small_world(),
        zone: None,
        metrics_sql: None,
    })
    .await;
    let mut paths: Vec<(String, String)> = Vec::new();
    for page in [
        "0",
        "-1",
        "1",
        "2",
        "3",
        "4",
        "999999",
        "2147483647",
        "2147483648",
        "4294967295",
        "4294967296",
        "9223372036854775807",
        "9223372036854775808",
        "abc",
        "",
        "1.5",
        "%201",
        "+1",
        "1e3",
        "0x10",
        "00002",
    ] {
        paths.push((
            format!("customers page={page} pageSize=3"),
            format!("{BASE}/customers?page={page}&pageSize=3"),
        ));
    }
    for size in [
        "0",
        "-1",
        "1",
        "2",
        "10",
        "11",
        "12",
        "50",
        "51",
        "99",
        "100",
        "101",
        "199",
        "200",
        "201",
        "500",
        "1000",
        "10000",
        "2147483647",
        "4294967295",
        "4294967296",
        "9223372036854775807",
        "9999999999999999999999",
        "abc",
        "",
        "2.5",
        "%2010",
    ] {
        paths.push((
            format!("customers pageSize={size}"),
            format!("{BASE}/customers?pageSize={size}"),
        ));
    }
    for (page, size) in [
        (2, 4),
        (3, 4),
        (4, 4),
        (5, 4),
        (1, 11),
        (2, 11),
        (1, 10),
        (2, 10),
        (3, 5),
        (4, 5),
    ] {
        paths.push((
            format!("customers page={page} pageSize={size} includeDeleted"),
            format!("{BASE}/customers?page={page}&pageSize={size}&includeDeleted=true"),
        ));
        paths.push((
            format!("customers page={page} pageSize={size} by clusters"),
            format!(
                "{BASE}/customers?page={page}&pageSize={size}&sortField=clusterCount&sortOrder=desc"
            ),
        ));
    }
    let mut out = run_all(&world, "paging", Some(&world.admin), "admin", &paths).await;
    out = scrub_dates(&out, &world.days);
    out
}

fn long(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

fn injection_seed() -> String {
    let mut s = root();
    let accounts: [(&str, &str); 9] = [
        ("o'brien@sraw9qa.test", "Pat O'Brien"),
        ("100%@sraw9qa.test", "Hundred % Percent"),
        ("a_b@sraw9qa.test", "Under_score"),
        ("back\\slash@sraw9qa.test", "Back\\Slash"),
        ("émile@sraw9qa.test", "Émile Zola"),
        ("e\u{301}mile2@sraw9qa.test", "Emile Combining"),
        ("emoji\u{1F600}@sraw9qa.test", "Smile \u{1F600}"),
        ("plain@sraw9qa.test", "Plain Name"),
        ("quote\"dq@sraw9qa.test", "Say \"Hi\""),
    ];
    for (i, (email, name)) in accounts.iter().enumerate() {
        let n = (i + 1) as u32;
        s.push_str(&user_sql(&U {
            n,
            email,
            name,
            created: &format!("2026-02-{:02} 00:00:00+00", n + 1),
            admin: false,
            deleted: false,
            blocked: false,
        }));
        s.push_str(&cluster_sql(n, 1, &format!("cl-{n}"), "NULL"));
        s.push_str(&server_sql(
            n,
            1,
            1,
            &format!("srv-{n}"),
            "NULL",
            &format!("'h-{n}'"),
            "NULL",
        ));
    }
    s
}

async fn sit_injection() -> String {
    let world = World::create(&Opts {
        seed: injection_seed(),
        zone: None,
        metrics_sql: None,
    })
    .await;
    let mut paths: Vec<(String, String)> = Vec::new();
    let long_a = long('a', 5000);
    let long_pct = "%25".repeat(2000);
    let long_us = "_".repeat(5000);
    let searches: Vec<(&str, String)> = vec![
        ("quote", "%27".into()),
        ("quote-or", "%27%20OR%20%271%27=%271".into()),
        ("dquote", "%22".into()),
        ("semicolon-drop", "%27;DROP%20TABLE%20app_users;--".into()),
        ("percent", "%25".into()),
        ("percent-100", "100%25".into()),
        ("underscore", "_".into()),
        ("a-underscore-b", "a_b".into()),
        ("backslash", "%5C".into()),
        ("two-backslash", "%5C%5C".into()),
        ("backslash-percent", "%5C%25".into()),
        ("backslash-underscore", "%5C_".into()),
        ("trailing-backslash", "slash%5C".into()),
        ("unicode-e-acute", "%C3%A9".into()),
        ("unicode-upper-E-acute", "%C3%89".into()),
        ("unicode-combining", "e%CC%81".into()),
        ("emoji", "%F0%9F%98%80".into()),
        ("nul", "%00".into()),
        ("nul-inside", "a%00b".into()),
        ("long-a", long_a.clone()),
        ("long-percent", long_pct),
        ("long-underscore", long_us),
        ("invalid-utf8-lone-continuation", "%80".into()),
        ("invalid-utf8-overlong", "%C0%AF".into()),
        ("invalid-utf8-ff", "%FF".into()),
        ("space-only", "%20".into()),
        ("tab", "%09".into()),
        ("newline", "%0A".into()),
        ("plus", "+".into()),
        ("dotdot", "..%2F..".into()),
        ("bracket", "[a-z]".into()),
        ("regex-dot-star", ".*".into()),
        ("like-escape-clause", "%5C%25%5C_".into()),
        ("case-upper", "PLAIN".into()),
        ("turkish-dotted-I", "%C4%B0".into()),
    ];
    for (label, search) in &searches {
        paths.push((
            format!("customers search={label}"),
            format!("{BASE}/customers?search={search}"),
        ));
        paths.push((
            format!("customers search={label} sorted"),
            format!(
                "{BASE}/customers?search={search}&sortField=email&sortOrder=asc&includeDeleted=true"
            ),
        ));
    }
    let sort_fields: Vec<(&str, String)> = vec![
        ("semicolon", "email;--".into()),
        ("space-desc", "email%20DESC".into()),
        ("dotted", "u.email".into()),
        ("subselect", "(select%201)".into()),
        ("digit", "1".into()),
        ("nul", "%00".into()),
        ("quote", "%27%20OR%20%271".into()),
        ("nul-suffix", "createdAt%00".into()),
        ("upper", "EMAIL".into()),
        ("mixed", "Email".into()),
        ("leading-space", "%20email".into()),
        ("trailing-space", "email%20".into()),
        ("comma", "email,name".into()),
        ("password", "password".into()),
        ("is_admin", "is_admin".into()),
        ("deleted_at", "deletedAt".into()),
        ("cluster-count-snake-upper", "CLUSTER_COUNT".into()),
        ("long", long_a.clone()),
        ("unicode", "%C3%A9mail".into()),
        ("pg-sleep", "pg_sleep(5)".into()),
    ];
    for (label, field) in &sort_fields {
        paths.push((
            format!("customers sortField={label}"),
            format!("{BASE}/customers?sortField={field}&sortOrder=asc"),
        ));
    }
    let orders: Vec<(&str, String)> = vec![
        ("semicolon", "asc;drop".into()),
        ("comma", "ASC,id".into()),
        ("nul", "%00".into()),
        ("digit", "1".into()),
        ("empty", "".into()),
        ("ascend", "ASCEND".into()),
        ("descend-lower", "descend".into()),
        ("mixed", "DeSc".into()),
        ("unicode-long-s", "a%C5%BFc".into()),
        ("space", "%20asc".into()),
        ("quote", "%27".into()),
        ("long", long_a.clone()),
    ];
    for (label, order) in &orders {
        paths.push((
            format!("customers sortOrder={label}"),
            format!("{BASE}/customers?sortField=name&sortOrder={order}"),
        ));
        paths.push((
            format!("servers order={label}"),
            format!("{BASE}/servers?sort=name&order={order}"),
        ));
    }
    let server_sorts: Vec<(&str, String)> = vec![
        ("semicolon", "customer;--".into()),
        ("space-desc", "name%20desc".into()),
        ("upper", "NAME".into()),
        ("mixed", "Customer".into()),
        ("nul", "%00".into()),
        ("quote", "%27".into()),
        ("empty", "".into()),
        ("email", "email".into()),
        ("dotted", "s.name".into()),
        ("alias", "alias".into()),
        ("owner", "owner".into()),
        ("pinned", "pinned_ip".into()),
        ("long", long_a.clone()),
        ("subselect", "(select%201)".into()),
        ("comma", "name,customer".into()),
    ];
    for (label, sort) in &server_sorts {
        paths.push((
            format!("servers sort={label}"),
            format!("{BASE}/servers?sort={sort}"),
        ));
        paths.push((
            format!("servers sort={label} order=asc"),
            format!("{BASE}/servers?sort={sort}&order=asc"),
        ));
    }
    let ids: Vec<(&str, String)> = vec![
        ("quote", "%27".into()),
        ("quote-or", "%27%20OR%20%271%27=%271".into()),
        ("nul", "%00".into()),
        ("empty", "".into()),
        ("upper-uuid", uid(1).to_uppercase()),
        ("braced", format!("%7B{}%7D", uid(1))),
        ("urn", format!("urn:uuid:{}", uid(1))),
        ("no-hyphens", uid(1).replace('-', "")),
        ("trailing-space", format!("{}%20", uid(1))),
        ("leading-space", format!("%20{}", uid(1))),
        ("not-hex", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz".into()),
        ("long", long_a.clone()),
        ("unicode-digit", "%D9%A1".into()),
        ("two-values", format!("{}&ownerId={}", uid(1), uid(2))),
    ];
    for (label, id) in &ids {
        paths.push((
            format!("clusters ownerId={label}"),
            format!("{BASE}/clusters?ownerId={id}"),
        ));
        paths.push((
            format!("servers ownerId={label}"),
            format!("{BASE}/servers?ownerId={id}"),
        ));
        paths.push((
            format!("servers clusterId={label}"),
            format!("{BASE}/servers?clusterId={id}"),
        ));
        paths.push((
            format!("licences of {label}"),
            format!("{BASE}/customers/{id}/licenses"),
        ));
        paths.push((
            format!("assignments of {label}"),
            format!("{BASE}/servers/{id}/license-assignments"),
        ));
        paths.push((
            format!("geo of {label}"),
            format!("{BASE}/geo-blocks/user/{id}"),
        ));
    }
    let out = run_all(&world, "injection", Some(&world.admin), "admin", &paths).await;
    // what the injections did to the data: nothing
    let mut tail = String::new();
    for (name, sql) in [
        ("users", "SELECT count(*) FROM app_users"),
        ("servers", "SELECT count(*) FROM servers"),
        ("clusters", "SELECT count(*) FROM clusters"),
    ] {
        let n: i64 = world.probe.query_one(sql, &[]).await.expect("count").get(0);
        let _ = writeln!(tail, "injection | rows | {name} {n}");
    }
    scrub_dates(&(out + &tail), &world.days)
}

fn nulls_seed() -> String {
    let mut s = root();
    // 1: an account with an empty name and no expiry; 2: a deleted owner with clusters, servers, a licence and a geo block;
    // 3: an owner whose cluster has a chart list that is not JSON and a NULL one; 4: an owner with an incident of every shape.
    s.push_str(&user_sql(&U {
        n: 1,
        email: "empty-name@sraw9qa.test",
        name: "",
        created: "2026-02-01 00:00:00+00",
        admin: false,
        deleted: false,
        blocked: false,
    }));
    s.push_str(&user_sql(&U {
        n: 2,
        email: "deleted-owner@sraw9qa.test",
        name: "Deleted Owner",
        created: "2026-02-02 00:00:00+00",
        admin: false,
        deleted: true,
        blocked: true,
    }));
    s.push_str(&user_sql(&U {
        n: 3,
        email: "charts@sraw9qa.test",
        name: "Charts",
        created: "2026-02-03 00:00:00+00",
        admin: false,
        deleted: false,
        blocked: false,
    }));
    s.push_str(&user_sql(&U {
        n: 4,
        email: "incidents@sraw9qa.test",
        name: "Incidents",
        created: "2026-02-04 00:00:00+00",
        admin: false,
        deleted: false,
        blocked: false,
    }));
    s.push_str(&cluster_sql(2, 1, "deleted-owner-cluster", "NULL"));
    s.push_str(&server_sql(2, 1, 1, "srv-deleted", "NULL", "NULL", "NULL"));
    s.push_str(&licence_sql(2, 1, -5, 5, ""));
    s.push_str(&assign_sql("0", 2, 1, 1, -1, None));
    s.push_str(
        "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) VALUES \
         ('90000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000002', 'Country', 'FR', '2026-08-01 00:00:00+00');",
    );
    s.push_str(&cluster_sql(3, 1, "charts-null", "NULL"));
    s.push_str(&cluster_sql(3, 2, "charts-not-json", "'not json at all'"));
    s.push_str(&cluster_sql(3, 3, "charts-empty-array", "'[]'"));
    s.push_str(&cluster_sql(3, 4, "charts-ok", "'[\"cpu\",\"mem\"]'"));
    s.push_str(&cluster_sql(3, 5, "Charts-Upper", "'{}'"));
    s.push_str(&cluster_sql(3, 6, "", "NULL"));
    // servers with every optional column in every state
    s.push_str(&server_sql(3, 1, 1, "n-null-all", "NULL", "NULL", "NULL"));
    s.push_str(&server_sql(3, 1, 2, "n-empty-alias", "''", "''", "''"));
    s.push_str(&server_sql(
        3,
        1,
        3,
        "n-alias",
        "'zz-alias'",
        "'host'",
        "'10.0.0.1'",
    ));
    s.push_str(&server_sql(3, 2, 4, "N-upper", "NULL", "NULL", "NULL"));
    s.push_str(&server_sql(3, 2, 5, "n-unicode-é", "'Ünï'", "NULL", "NULL"));
    s.push_str(&server_sql(
        3,
        2,
        6,
        "n-emoji-\u{1F600}",
        "NULL",
        "NULL",
        "NULL",
    ));
    s.push_str(&server_sql(3, 3, 7, "", "NULL", "NULL", "NULL"));
    // incidents: NULL started, NULL ended, same created_at (a tie on the latest)
    s.push_str(&cluster_sql(4, 1, "inc-1", "NULL"));
    s.push_str(&cluster_sql(4, 2, "inc-2", "NULL"));
    s.push_str(&cluster_sql(4, 3, "inc-3-none", "NULL"));
    for (cl, i, started, ended, hours) in [
        (1, 1, "NULL", "NULL", 1),
        (1, 2, "'2026-07-01 00:00:00+00'", "NULL", 2),
        (
            1,
            3,
            "'2026-07-01 00:00:00+00'",
            "'2026-07-02 00:00:00+00'",
            3,
        ),
        (2, 1, "NULL", "'2026-07-02 00:00:00+00'", 5),
    ] {
        let _ = writeln!(
            s,
            "INSERT INTO incidents (id, cluster_id, title, created_at, started_at, ended_at) VALUES ('f0000000-0000-4000-8000-{cl:04}{i:08}', '{}', 'inc-{cl}-{i}', '2026-07-01 00:00:00+00'::timestamptz + interval '{hours} hours', {started}, {ended});",
            cid(4, cl)
        );
    }
    s
}

async fn sit_nulls() -> String {
    let world = World::create(&Opts {
        seed: nulls_seed(),
        zone: None,
        metrics_sql: Some(METRICS_SQL),
    })
    .await;
    let mut paths = pairs(&[
        ("users", format!("{BASE}/users")),
        ("clusters", format!("{BASE}/clusters")),
        (
            "clusters owner-2 (deleted)",
            format!("{BASE}/clusters?ownerId={}", uid(2)),
        ),
        (
            "clusters owner-3",
            format!("{BASE}/clusters?ownerId={}", uid(3)),
        ),
        (
            "clusters owner-4",
            format!("{BASE}/clusters?ownerId={}", uid(4)),
        ),
        ("customers", format!("{BASE}/customers")),
        (
            "customers include-deleted",
            format!("{BASE}/customers?includeDeleted=true"),
        ),
        (
            "customers include-deleted by servers",
            format!("{BASE}/customers?includeDeleted=true&sortField=serverCount&sortOrder=desc"),
        ),
        (
            "customers name asc",
            format!("{BASE}/customers?sortField=name&sortOrder=asc"),
        ),
        (
            "licences of deleted owner",
            format!("{BASE}/customers/{}/licenses", uid(2)),
        ),
        (
            "geo of deleted owner",
            format!("{BASE}/geo-blocks/user/{}", uid(2)),
        ),
        (
            "assignments of deleted owner's server",
            format!("{BASE}/servers/{}/license-assignments", sid(2, 1)),
        ),
        (
            "servers owner-2 (deleted)",
            format!("{BASE}/servers?ownerId={}", uid(2)),
        ),
    ]);
    for sort in ["name", "customer", "cluster"] {
        for order in ["asc", "desc"] {
            paths.push((
                format!("servers sort={sort} order={order}"),
                format!("{BASE}/servers?sort={sort}&order={order}"),
            ));
        }
    }
    let mut out = run_all(&world, "nulls", Some(&world.admin), "admin", &paths).await;
    // the dashboard and the reconciliation read the deleted owner too
    match crate::build_admin_dashboard_snapshot(&world.app.state).await {
        Ok(snapshot) => {
            let _ = writeln!(
                out,
                "nulls | dashboard | ok {}",
                serde_json::to_value(&snapshot).expect("json")
            );
        }
        Err(_) => {
            let _ = writeln!(out, "nulls | dashboard | error");
        }
    }
    scrub_dates(&out, &world.days)
}

fn licences_seed() -> String {
    let mut s = root();
    s.push_str(&user_sql(&U {
        n: 1,
        email: "licences@sraw9qa.test",
        name: "Licences",
        created: "2026-02-01 00:00:00+00",
        admin: false,
        deleted: false,
        blocked: false,
    }));
    s.push_str(&cluster_sql(1, 1, "lic-cluster", "NULL"));
    // licences m = 1..=10 and the day expressions relative to today
    s.push_str(&licence_sql(1, 1, -5, 0, "")); // last day today
    s.push_str(&licence_sql(1, 2, 0, 10, "")); // first day today
    s.push_str(&licence_sql(1, 3, 1, 30, "")); // starts tomorrow
    s.push_str(&licence_sql(1, 4, -30, -1, "")); // ended yesterday
    s.push_str(&licence_sql(1, 5, -30, 1, "")); // ends tomorrow
    s.push_str(&licence_sql(
        1,
        6,
        -30,
        30,
        "paused_at = '2026-04-02 00:00:00+00', pause_reason = 'x'",
    ));
    s.push_str(&licence_sql(1, 7, -30, 30, "is_active = false"));
    s.push_str(&licence_sql(
        1,
        8,
        -30,
        30,
        "cancelled_at = '2026-04-03 00:00:00+00', cancel_reason = 'x', cancel_comment = 'y'",
    ));
    s.push_str(&licence_sql(
        1,
        9,
        -30,
        30,
        "deleted_at = '2026-04-04 00:00:00+00'",
    ));
    s.push_str(&licence_sql(1, 10, 0, 0, "")); // one day only: today
    // servers 1..=15 of the one cluster
    for k in 1..=16 {
        s.push_str(&server_sql(
            1,
            1,
            k,
            &format!("lic-{k:02}"),
            "NULL",
            "NULL",
            "NULL",
        ));
    }
    // s1..s10: licence k, activating yesterday
    for k in 1..=10u32 {
        s.push_str(&assign_sql("0", 1, k, k, -1, None));
    }
    // s11: licence 5, activating TOMORROW (pending: not held), plus an older one in force
    s.push_str(&assign_sql("1", 1, 11, 5, 1, None));
    s.push_str(&assign_sql("2", 1, 11, 2, -10, None));
    // s12: a deactivated assignment only
    s.push_str(&assign_sql("0", 1, 12, 2, -10, Some(-1)));
    // s13: activating TODAY
    s.push_str(&assign_sql("0", 1, 13, 5, 0, None));
    // s14: two assignments that tie on activates_at and created_at: the id decides
    s.push_str(&assign_sql("a", 1, 14, 2, -3, None));
    s.push_str(&assign_sql("b", 1, 14, 5, -3, None));
    // s15: deactivated TODAY / the next one is pending
    s.push_str(&assign_sql("0", 1, 15, 2, -10, Some(0)));
    s.push_str(&assign_sql("1", 1, 15, 3, 1, None));
    // s16: none
    s
}

async fn sit_licences(label: &str, zone: Option<&'static str>) -> String {
    let world = World::create(&Opts {
        seed: licences_seed(),
        zone,
        metrics_sql: None,
    })
    .await;
    let mut paths = pairs(&[
        ("clusters", format!("{BASE}/clusters")),
        (
            "clusters owner-1",
            format!("{BASE}/clusters?ownerId={}", uid(1)),
        ),
        (
            "customers by licences",
            format!("{BASE}/customers?sortField=licenseCount&sortOrder=desc"),
        ),
        (
            "licences of 1",
            format!("{BASE}/customers/{}/licenses", uid(1)),
        ),
    ]);
    for sort in ["name", "customer", "cluster"] {
        for order in ["asc", "desc"] {
            paths.push((
                format!("servers sort={sort} order={order}"),
                format!("{BASE}/servers?sort={sort}&order={order}"),
            ));
        }
    }
    for k in 1..=16 {
        paths.push((
            format!("assignments of server {k}"),
            format!("{BASE}/servers/{}/license-assignments", sid(1, k)),
        ));
    }
    let out = run_all(&world, label, Some(&world.admin), "admin", &paths).await;
    scrub_dates(&out, &world.days)
}

fn crowd_seed() -> String {
    let mut s = root();
    // 1: 300 clusters, 900 servers (3 per cluster), 12 licences (3 deleted); 2: nothing; 3: clusters without servers; 4: one cluster,
    // three servers, licences of every flavour; 5: servers with several licences each
    for (n, name) in [
        (1u32, "Crowd"),
        (2, "Nothing"),
        (3, "Empty clusters"),
        (4, "Licensed"),
        (5, "Many assignments"),
    ] {
        s.push_str(&user_sql(&U {
            n,
            email: &format!("crowd{n}@sraw9qa.test"),
            name,
            created: &format!("2026-02-{:02} 00:00:00+00", n),
            admin: false,
            deleted: false,
            blocked: false,
        }));
    }
    s.push_str(
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) \
         SELECT ('b0000000-0000-4000-8000-0001' || lpad(g::text, 8, '0'))::uuid, 'a0000000-0000-4000-8000-000000000001', 'crowd-' || lpad(g::text, 4, '0'), 60, '2026-03-01 00:00:00+00'::timestamptz + (g || ' minutes')::interval FROM generate_series(1, 300) g;\n\
         INSERT INTO servers (id, cluster_id, name, created_at, ip_stick_mode, ingest_mode) \
         SELECT ('c0000000-0000-4000-8000-0001' || lpad((g * 10 + k)::text, 8, '0'))::uuid, ('b0000000-0000-4000-8000-0001' || lpad(g::text, 8, '0'))::uuid, 'crowd-srv-' || lpad(g::text, 4, '0') || '-' || k, '2026-03-02 00:00:00+00'::timestamptz + ((g * 10 + k) || ' minutes')::interval, true, 'Active' FROM generate_series(1, 300) g, generate_series(1, 3) k;\n",
    );
    for m in 1..=12u32 {
        s.push_str(&licence_sql(
            1,
            m,
            -5,
            20,
            if m > 9 {
                "deleted_at = '2026-04-04 00:00:00+00'"
            } else {
                ""
            },
        ));
    }
    for j in 1..=3 {
        s.push_str(&cluster_sql(3, j, &format!("empty-{j}"), "NULL"));
    }
    s.push_str(&cluster_sql(4, 1, "licensed", "NULL"));
    for k in 1..=3 {
        s.push_str(&server_sql(
            4,
            1,
            k,
            &format!("lic4-{k}"),
            "NULL",
            "NULL",
            "NULL",
        ));
    }
    for m in 1..=4u32 {
        s.push_str(&licence_sql(
            4,
            m,
            -5,
            20,
            if m == 4 {
                "deleted_at = '2026-04-04 00:00:00+00'"
            } else {
                ""
            },
        ));
    }
    s.push_str(&cluster_sql(5, 1, "many", "NULL"));
    for k in 1..=2 {
        s.push_str(&server_sql(
            5,
            1,
            k,
            &format!("many-{k}"),
            "NULL",
            "NULL",
            "NULL",
        ));
    }
    for m in 1..=3u32 {
        s.push_str(&licence_sql(5, m, -50 - m as i32, 20 + m as i32, ""));
        for k in 1..=2u32 {
            s.push_str(&assign_sql(
                &m.to_string(),
                5,
                k,
                m,
                -(m as i32) * 10,
                if m == 1 { Some(-5) } else { None },
            ));
        }
    }
    s
}

async fn sit_crowd() -> String {
    let world = World::create(&Opts {
        seed: crowd_seed(),
        zone: None,
        metrics_sql: None,
    })
    .await;
    let mut out = String::new();
    let brief = pairs(&[
        ("clusters", format!("{BASE}/clusters")),
        (
            "clusters owner-1",
            format!("{BASE}/clusters?ownerId={}", uid(1)),
        ),
        ("servers", format!("{BASE}/servers")),
        (
            "servers owner-1 customer desc",
            format!("{BASE}/servers?ownerId={}&sort=customer&order=desc", uid(1)),
        ),
        (
            "servers cluster-1-1",
            format!("{BASE}/servers?clusterId={}", cid(1, 1)),
        ),
    ]);
    out.push_str(&run_brief(&world, "crowd", &brief).await);
    let mut all = Vec::new();
    for field in [
        "createdAt",
        "email",
        "name",
        "clusterCount",
        "serverCount",
        "licenseCount",
    ] {
        for order in ["asc", "desc"] {
            all.push((
                format!("customers sort={field} order={order}"),
                format!("{BASE}/customers?sortField={field}&sortOrder={order}"),
            ));
        }
    }
    out.push_str(&run_all(&world, "crowd", Some(&world.admin), "admin", &all).await);
    let small = pairs(&[
        (
            "clusters owner-3",
            format!("{BASE}/clusters?ownerId={}", uid(3)),
        ),
        (
            "clusters owner-4",
            format!("{BASE}/clusters?ownerId={}", uid(4)),
        ),
        (
            "clusters owner-5",
            format!("{BASE}/clusters?ownerId={}", uid(5)),
        ),
        (
            "servers owner-5",
            format!("{BASE}/servers?ownerId={}", uid(5)),
        ),
        (
            "licences of 4",
            format!("{BASE}/customers/{}/licenses", uid(4)),
        ),
        (
            "licences of 5",
            format!("{BASE}/customers/{}/licenses", uid(5)),
        ),
        (
            "licences of 2",
            format!("{BASE}/customers/{}/licenses", uid(2)),
        ),
        (
            "assignments of 5-1",
            format!("{BASE}/servers/{}/license-assignments", sid(5, 1)),
        ),
        (
            "assignments of 5-2",
            format!("{BASE}/servers/{}/license-assignments", sid(5, 2)),
        ),
    ]);
    out.push_str(&run_all(&world, "crowd", Some(&world.admin), "admin", &small).await);
    // the licences of the crowd: brief
    out.push_str(
        &run_brief(
            &world,
            "crowd",
            &pairs(&[(
                "licences of 1",
                format!("{BASE}/customers/{}/licenses", uid(1)),
            )]),
        )
        .await,
    );
    scrub_dates(&out, &world.days)
}

fn ties_seed() -> String {
    let mut s = root();
    // 23 accounts: every sort column ties (the same name, the same creation instant, the same counts in groups); only id and email differ
    for n in 1..=23u32 {
        s.push_str(&user_sql(&U {
            n,
            email: &format!("tie{n:02}@sraw9qa.test"),
            name: "Same Name",
            created: "2026-02-01 00:00:00+00",
            admin: false,
            deleted: false,
            blocked: false,
        }));
        // clusters: 0 for 1..=8, 1 for 9..=16, 2 for 17..=23; servers: one in every first cluster
        let clusters = match n {
            1..=8 => 0,
            9..=16 => 1,
            _ => 2,
        };
        for j in 1..=clusters {
            s.push_str(&cluster_sql(n, j, &format!("tie-{n}-{j}"), "NULL"));
        }
        if clusters > 0 {
            s.push_str(&server_sql(
                n,
                1,
                1,
                &format!("tie-srv-{n}"),
                "NULL",
                "NULL",
                "NULL",
            ));
        }
        if n.is_multiple_of(3) {
            s.push_str(&licence_sql(n, 1, -5, 5, ""));
        }
    }
    s
}

/// The pages of one sort read to the end: duplicates and gaps against the one-page answer, and whether the pages in sequence are the
/// one-page order.
async fn coverage(world: &World, sort: &str, order: &str, size: usize) -> String {
    let base = format!("sortField={sort}&sortOrder={order}");
    let all = ids_of(world, &format!("{base}&pageSize=100"))
        .await
        .unwrap_or_default();
    let mut seen: Vec<String> = Vec::new();
    let mut page = 1;
    loop {
        let Some(ids) = ids_of(world, &format!("{base}&pageSize={size}&page={page}")).await else {
            break;
        };
        if ids.is_empty() {
            break;
        }
        seen.extend(ids);
        page += 1;
        if page > 40 {
            break;
        }
    }
    let truth: HashSet<&String> = all.iter().collect();
    let got: HashSet<&String> = seen.iter().collect();
    let dups = seen.len() - got.len();
    let gaps = truth.difference(&got).count();
    // the same request five times: is the order stable?
    let first = ids_of(world, &format!("{base}&pageSize={size}&page=2")).await;
    let mut stable = true;
    for _ in 0..4 {
        if ids_of(world, &format!("{base}&pageSize={size}&page=2")).await != first {
            stable = false;
        }
    }
    format!(
        "ties | sort={sort} order={order} size={size} | rows {} | pages {} | duplicates {dups} | gaps {gaps} | in-sequence-equals-one-page {} | page 2 stable {stable}\n",
        all.len(),
        page - 1,
        seen == all
    )
}

async fn sit_ties() -> String {
    let world = World::create(&Opts {
        seed: ties_seed(),
        zone: None,
        metrics_sql: None,
    })
    .await;
    let mut out = String::new();
    for sort in [
        "createdAt",
        "email",
        "name",
        "clusterCount",
        "serverCount",
        "licenseCount",
    ] {
        for order in ["asc", "desc"] {
            for size in [5, 7] {
                out.push_str(&coverage(&world, sort, order, size).await);
            }
        }
    }
    scrub_dates(&out, &world.days)
}

const METRICS_SQL: &str = "CREATE TABLE metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, metric_value DOUBLE PRECISION NOT NULL, \
       recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), labels_json TEXT NOT NULL DEFAULT ''); \
     INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES \
       ('s1', 'cpu', 1, NOW() - interval '5 seconds'), ('s1', 'mem', 1, NOW() - interval '6 seconds'), \
       ('s2', 'cpu', 1, NOW() - interval '30 seconds'), ('s3', 'cpu', 1, NOW() - interval '90 seconds'), \
       ('s4', 'cpu', 1, NOW() - interval '600 seconds'), ('s5', 'cpu', 1, NOW() - interval '3 hours')";

const METRICS_EDGE_SQL: &str = "CREATE TABLE metric_samples (server_id TEXT NOT NULL, metric_key TEXT NOT NULL, metric_value DOUBLE PRECISION NOT NULL, \
       recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), labels_json TEXT NOT NULL DEFAULT ''); \
     INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES \
       ('e1', 'cpu', 1, NOW() - interval '110 seconds'), ('e2', 'cpu', 1, NOW() - interval '118 seconds'), \
       ('e3', 'cpu', 1, NOW() - interval '125 seconds'), ('e4', 'cpu', 1, NOW() - interval '130 seconds'), \
       ('e5', 'cpu', 1, NOW() + interval '1 hour'), ('', 'cpu', 1, NOW() - interval '1 seconds'), \
       ('e1', 'cpu', 2, NOW() - interval '1 seconds'), ('e1', 'mem', 2, NOW() - interval '2 seconds'), \
       ('E1', 'cpu', 2, NOW() - interval '2 seconds'), ('e6', 'a', 1, NOW() - interval '119 seconds')";

async fn sit_metrics() -> String {
    let world = World::create(&Opts {
        seed: small_world(),
        zone: None,
        metrics_sql: Some(METRICS_EDGE_SQL),
    })
    .await;
    let mut out = String::new();
    for scrape in 1..=2 {
        crate::refresh_db_gauges(&world.app.state).await;
        let text = world.app.state.metrics.encode();
        let mut lines: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("vezha_total_") || l.starts_with("vezha_db_up"))
            .collect();
        lines.sort_unstable();
        let _ = writeln!(
            out,
            "metrics | gauges scrape {scrape} | {}",
            lines.join(" ; ")
        );
    }
    match crate::build_admin_dashboard_snapshot(&world.app.state).await {
        Ok(snapshot) => {
            let _ = writeln!(
                out,
                "metrics | dashboard | ok {}",
                serde_json::to_value(&snapshot).expect("json")
            );
        }
        Err(_) => {
            let _ = writeln!(out, "metrics | dashboard | error");
        }
    }
    scrub_dates(&out, &world.days)
}

async fn sit_unconnected() -> String {
    let app = TestApp::unconnected().await;
    let admin = app
        .stub
        .mint(&TokenSpec::user("root@sraw9qa.test").sub(uuid_of(0)).admin());
    let user = app
        .stub
        .mint(&TokenSpec::user("cust1@sraw9qa.test").sub(uuid_of(1)));
    let mut out = String::new();
    let mut paths = route_list();
    for (label, path) in [
        (
            "clusters bad owner",
            format!("{BASE}/clusters?ownerId=nope"),
        ),
        ("servers bad owner", format!("{BASE}/servers?ownerId=nope")),
        (
            "servers bad cluster",
            format!("{BASE}/servers?clusterId=nope"),
        ),
        ("servers bad sort", format!("{BASE}/servers?sort=bogus")),
        (
            "servers bad sort and bad owner",
            format!("{BASE}/servers?sort=bogus&ownerId=nope"),
        ),
        (
            "customers bad from",
            format!("{BASE}/customers?from=yesterday"),
        ),
        ("licences bad id", format!("{BASE}/customers/nope/licenses")),
        (
            "assignments bad id",
            format!("{BASE}/servers/nope/license-assignments"),
        ),
        ("geo bad id", format!("{BASE}/geo-blocks/user/nope")),
    ] {
        paths.push((label.to_string(), path));
    }
    for (caller, token) in [
        ("admin", Some(admin.as_str())),
        ("user", Some(user.as_str())),
        ("anonymous", None),
    ] {
        for (name, path) in &paths {
            let mut request = TestRequest::new("GET", path).client_ip(&next_client_ip());
            if let Some(token) = token {
                request = request.bearer(token);
            }
            let response = app.fetch(request).await;
            let retry = response.header("retry-after").unwrap_or("-").to_string();
            out.push_str(&render(
                &format!("unconnected | {caller} | {name} | retry-after {retry}"),
                response.status.as_u16(),
                &response.text(),
            ));
        }
    }
    let health = app
        .fetch(TestRequest::new("GET", "/api/health").client_ip(&next_client_ip()))
        .await;
    let _ = writeln!(
        out,
        "unconnected | health | {} | {}",
        health.status.as_u16(),
        health.text()
    );
    crate::refresh_db_gauges(&app.state).await;
    let text = app.state.metrics.encode();
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("vezha_total_") || l.starts_with("vezha_db_up"))
        .collect();
    lines.sort_unstable();
    let _ = writeln!(out, "unconnected | gauges | {}", lines.join(" ; "));
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw9_the_platform_admin_reads_answer_the_same_in_the_situations_of_the_qa_before_and_after_the_move()
 {
    let mut out = String::new();
    out.push_str(&sit_callers().await);
    out.push_str(&sit_paging().await);
    out.push_str(&sit_injection().await);
    out.push_str(&sit_nulls().await);
    out.push_str(&sit_licences("licences", None).await);
    out.push_str(&sit_crowd().await);
    out.push_str(&sit_licences("zone-kiritimati", Some("Pacific/Kiritimati")).await);
    out.push_str(&sit_licences("zone-gmt-12", Some("Etc/GMT+12")).await);
    out.push_str(&sit_licences("zone-kolkata", Some("Asia/Kolkata")).await);
    out.push_str(&sit_ties().await);
    out.push_str(&sit_metrics().await);
    out.push_str(&sit_unconnected().await);
    eprintln!("qa sraw9 qa xdiff: {} lines", out.lines().count());
    if let Ok(path) = std::env::var("QA_SRAW9_QA_OUT") {
        std::fs::write(&path, &out).expect("write the transcript");
        return;
    }
    // The committed transcript is the one of the code BEFORE S-RAW-9 (`9c492c53`): a line that differs is a line the move owns.
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the committed transcript");
    let (recorded, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), out.lines().collect());
    let different: Vec<_> = recorded
        .iter()
        .zip(now.iter())
        .filter(|(a, b)| a != b)
        .take(20)
        .collect();
    assert!(
        different.is_empty() && recorded.len() == now.len(),
        "the transcript differs from the committed one ({} lines recorded, {} now); first differences (recorded, now): {different:#?}",
        recorded.len(),
        now.len()
    );
}

/// The two connections a replica now holds on the METRICS database for the admin dashboard's online count (`METRICS_READ_POOL_MAX_SIZE`)
/// are pinned by no other test: a change of the constant, or a pool that stops being capped by the business pool's size, changes the
/// budget of the metrics database per replica (4 of the in-tree pool + this) unseen. The business database's 22 per replica are pinned
/// by `notification_channels_tests`; this is the metrics side of the same accounting.
#[test]
fn qa_the_metrics_read_pool_holds_at_most_two_connections_per_replica() {
    use crate::bootstrap::config::{METRICS_READ_POOL_MAX_SIZE, metrics_read_pool_config};
    assert_eq!(METRICS_READ_POOL_MAX_SIZE, 2);
    for (business, want) in [(1_usize, 1_usize), (2, 2), (10, 2), (100, 2)] {
        let config = metrics_read_pool_config("postgres://u@127.0.0.1:5432/metrics", business)
            .expect("a usable metrics connection string");
        assert_eq!(config.max_size, want, "business pool of {business}");
        assert!(
            config.statement_timeout.is_some(),
            "the metrics read is bounded like every repository read"
        );
    }
}
