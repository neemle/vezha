//! VEZHA-35 PG2c-2, independent QA of the new reads of the Postgres adapter, read off a real server (database tier).
//!
//! * `qa_the_licence_reads_equal_the_statements_they_replaced_on_random_data`: the old statements are copied VERBATIM from the code before
//!   the move (`load_licence_facts` of `grpc_modes/policy.rs`, `SELECT platform_paused FROM servers`, the `licenses JOIN servers JOIN
//!   clusters` of the ownership gate and the `servers JOIN clusters` of the licence issue) and run through raw SQL on the same rows as the
//!   adapter's DSL: for 60 servers with 0 to 5 assignments each (ties on the activation day, equal creation instants, levels of every
//!   spelling, dates around today, every mark) the adapter's answer is the old statement's, row for row and in the same order, and the
//!   domain judges both to the same level.
//! * `qa_a_cancelled_read_never_leaves_its_answer_to_the_next_call`: the pool has ONE connection and a crowd of reads is dropped half
//!   way (a timeout of a few microseconds, the caller's future dropped before, during or after the statement); every read that is then
//!   run to its end answers for ITS OWN server. A connection returned with a half read protocol could answer the next caller with the
//!   facts of another server (another cluster's licence, another owner).

mod common;

use std::time::Duration;

use common::NEEDS_DATABASE;
use common::favorites_db::FavoritesDb;
use diesel::sql_types::{Bool, Date, Text, Uuid as SqlUuid};
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterDirectory, ServerOwner};
use vezha_domain::datetime::Day;
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::{LicenceFacts, decide_licence};

/// A small deterministic generator (xorshift64*): the data of a failing run is the same on the next.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

#[derive(diesel::QueryableByName)]
struct OldFactsRow {
    #[diesel(sql_type = Date)]
    db_date: time::Date,
    #[diesel(sql_type = Text)]
    level: String,
    #[diesel(sql_type = Date)]
    start_date: time::Date,
    #[diesel(sql_type = Date)]
    end_date: time::Date,
    #[diesel(sql_type = Bool)]
    is_active: bool,
    #[diesel(sql_type = Bool)]
    paused: bool,
    #[diesel(sql_type = Bool)]
    deleted: bool,
    #[diesel(sql_type = Date)]
    activates_at: time::Date,
    #[diesel(sql_type = Bool)]
    deactivated: bool,
}

#[derive(diesel::QueryableByName)]
struct OldBool {
    #[diesel(sql_type = Bool)]
    value: bool,
}

#[derive(diesel::QueryableByName)]
struct OldOwner {
    #[diesel(sql_type = SqlUuid)]
    cluster_id: Uuid,
    #[diesel(sql_type = SqlUuid)]
    owner_id: Uuid,
}

fn day(d: time::Date) -> Day {
    Day::from_date(d).expect("a supported day")
}

/// `load_licence_facts` of the old code, verbatim.
async fn old_facts(conn: &mut AsyncPgConnection, server: Uuid) -> Option<LicenceFacts> {
    let rows: Vec<OldFactsRow> = diesel::sql_query(
        "SELECT CURRENT_DATE AS db_date, l.level, l.start_date, l.end_date, l.is_active, \
                (l.paused_at IS NOT NULL) AS paused, (l.deleted_at IS NOT NULL) AS deleted, \
                sla.activates_at, (sla.deactivated_at IS NOT NULL) AS deactivated \
         FROM server_license_assignments sla \
         JOIN licenses l ON l.id = sla.license_id \
         WHERE sla.server_id = $1 \
         ORDER BY sla.activates_at DESC, sla.created_at DESC, sla.id",
    )
    .bind::<SqlUuid, _>(server)
    .load(conn)
    .await
    .expect("the old licence statement");
    let first = rows.first()?;
    let judged_on = day(first.db_date);
    let assignments = rows
        .iter()
        .map(|r| Assignment {
            level: r.level.clone(),
            start_date: day(r.start_date),
            end_date: day(r.end_date),
            is_active: r.is_active,
            paused: r.paused,
            deleted: r.deleted,
            activates_at: day(r.activates_at),
            deactivated: r.deactivated,
        })
        .collect();
    Some(LicenceFacts {
        judged_on,
        assignments,
    })
}

async fn old_paused(conn: &mut AsyncPgConnection, server: Uuid) -> Option<bool> {
    diesel::sql_query("SELECT platform_paused AS value FROM servers WHERE id = $1")
        .bind::<SqlUuid, _>(server)
        .load::<OldBool>(conn)
        .await
        .expect("the old pause statement")
        .first()
        .map(|r| r.value)
}

async fn old_owned(conn: &mut AsyncPgConnection, server: Uuid, licence: Uuid) -> Option<bool> {
    diesel::sql_query(
        "SELECT l.customer_id = c.owner_id AS value FROM licenses l \
         JOIN servers s ON s.id = $2 JOIN clusters c ON c.id = s.cluster_id WHERE l.id = $1",
    )
    .bind::<SqlUuid, _>(licence)
    .bind::<SqlUuid, _>(server)
    .load::<OldBool>(conn)
    .await
    .expect("the old ownership statement")
    .first()
    .map(|r| r.value)
}

async fn old_server_owner(conn: &mut AsyncPgConnection, server: Uuid) -> Option<ServerOwner> {
    diesel::sql_query(
        "SELECT s.cluster_id, c.owner_id FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1",
    )
    .bind::<SqlUuid, _>(server)
    .load::<OldOwner>(conn)
    .await
    .expect("the old owner statement")
    .first()
    .map(|r| ServerOwner {
        cluster: r.cluster_id,
        owner: r.owner_id,
    })
}

struct World {
    servers: Vec<Uuid>,
    licences: Vec<Uuid>,
}

const LEVELS: &[&str] = &[
    "Total",
    "total",
    "TOTAL",
    " Total ",
    "Level360",
    "360",
    "720",
    "Level720",
    "Level9999",
    "",
    "Ünïcode",
    "Free",
    "Total\n",
];

/// The data: 4 customers, 6 clusters (two per owner for some), 60 servers, 24 licences, 0 to 5 assignments per server.
async fn make_world(conn: &mut AsyncPgConnection, rng: &mut Rng) -> World {
    let customers: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
    let mut sql = String::new();
    for (i, c) in customers.iter().enumerate() {
        sql += &format!(
            "INSERT INTO app_users (id, email, password, name) VALUES ('{c}', 'c{i}-{c}@x.test', 'x', 'c{i}');\n"
        );
    }
    let clusters: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
    for (i, c) in clusters.iter().enumerate() {
        let owner = customers[i % customers.len()];
        sql += &format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{c}', '{owner}', 'k{i}', 60);\n"
        );
    }
    let servers: Vec<Uuid> = (0..60).map(|_| Uuid::new_v4()).collect();
    for (i, s) in servers.iter().enumerate() {
        let cluster = clusters[rng.below(clusters.len() as u64) as usize];
        let paused = rng.chance(4);
        sql += &format!(
            "INSERT INTO servers (id, cluster_id, name, platform_paused) VALUES ('{s}', '{cluster}', 's{i}', {paused});\n"
        );
    }
    let licences: Vec<Uuid> = (0..24).map(|_| Uuid::new_v4()).collect();
    let around = |rng: &mut Rng| -> String {
        // a date within about four years either side of today, and sometimes exactly today, yesterday or tomorrow
        match rng.below(6) {
            0 => "CURRENT_DATE".to_string(),
            1 => "CURRENT_DATE - 1".to_string(),
            2 => "CURRENT_DATE + 1".to_string(),
            _ => format!("CURRENT_DATE + {}", rng.below(2920) as i64 - 1460),
        }
    };
    for (i, l) in licences.iter().enumerate() {
        let customer = customers[rng.below(customers.len() as u64) as usize];
        let level = LEVELS[rng.below(LEVELS.len() as u64) as usize].replace('\'', "''");
        let start = around(rng);
        let end = around(rng);
        let paused = if rng.chance(6) { "NOW()" } else { "NULL" };
        let deleted = if rng.chance(8) { "NOW()" } else { "NULL" };
        let active = !rng.chance(5);
        sql += &format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, paused_at, created_by_user_id, is_active, deleted_at) \
             VALUES ('{l}', '{customer}', '{level}', {start}, 12, {end}, {paused}, '{c0}', {active}, {deleted}); -- {i}\n",
            c0 = customers[0]
        );
    }
    // the assignments: several statements in ONE transaction share `created_at` (NOW() is the transaction's), so the order falls to the
    // id for the equal activation days: both are in the data
    sql += "BEGIN;\n";
    for s in &servers {
        for _ in 0..rng.below(6) {
            let l = licences[rng.below(licences.len() as u64) as usize];
            let activates = match rng.below(4) {
                0 => "CURRENT_DATE".to_string(),
                1 => "CURRENT_DATE - 30".to_string(),
                _ => format!("CURRENT_DATE + {}", rng.below(400) as i64 - 200),
            };
            let deactivated = if rng.chance(5) {
                "CURRENT_DATE".to_string()
            } else {
                "NULL".to_string()
            };
            sql += &format!(
                "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at) \
                 VALUES ('{}', '{s}', '{l}', {activates}, {deactivated});\n",
                Uuid::new_v4()
            );
        }
        if rng.chance(3) {
            // a later transaction's creation instant: the "made later first" rule
            sql += "COMMIT;\nSELECT pg_sleep(0.002);\nBEGIN;\n";
        }
    }
    sql += "COMMIT;\n";
    conn.batch_execute(&sql).await.expect("the data");
    World { servers, licences }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_the_licence_reads_equal_the_statements_they_replaced_on_random_data() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let access = db.access(4);
    let directory = db.directory(4);
    let mut total_rows = 0usize;
    let mut with_facts = 0usize;
    let mut levels_seen = std::collections::BTreeSet::new();
    for seed in [
        0x9E37_79B9_7F4A_7C15u64,
        0xD1B5_4A32_D192_ED03,
        0x1234_5678_9ABC_DEF1,
    ] {
        let mut rng = Rng(seed);
        let world = make_world(&mut conn, &mut rng).await;
        for &server in &world.servers {
            let old = old_facts(&mut conn, server).await;
            let new = access.server_licences(server).await.expect("the new read");
            assert_eq!(new, old, "the facts of {server}");
            if let Some(f) = &old {
                with_facts += 1;
                total_rows += f.assignments.len();
                for a in &f.assignments {
                    levels_seen.insert(a.level.clone());
                }
            }
            // the same judgement
            assert_eq!(
                decide_licence(new.as_ref())
                    .licence
                    .map(|l| l.level.canonical().to_string()),
                decide_licence(old.as_ref())
                    .licence
                    .map(|l| l.level.canonical().to_string()),
                "the judged level of {server}"
            );
            assert_eq!(
                access.server_paused(server).await.unwrap(),
                old_paused(&mut conn, server).await,
                "the pause of {server}"
            );
            assert_eq!(
                directory.server_owner(server).await.unwrap(),
                old_server_owner(&mut conn, server).await,
                "the owner of {server}"
            );
            for &licence in &world.licences {
                assert_eq!(
                    access
                        .licence_of_server_owner(server, licence)
                        .await
                        .unwrap(),
                    old_owned(&mut conn, server, licence).await,
                    "the ownership of {licence} on {server}"
                );
            }
        }
        // no such server / no such licence
        let nobody = Uuid::new_v4();
        assert_eq!(access.server_licences(nobody).await, Ok(None));
        assert_eq!(access.server_paused(nobody).await, Ok(None));
        assert_eq!(directory.server_owner(nobody).await, Ok(None));
        assert_eq!(
            access
                .licence_of_server_owner(nobody, world.licences[0])
                .await,
            Ok(None)
        );
        assert_eq!(
            access
                .licence_of_server_owner(world.servers[0], nobody)
                .await,
            Ok(None)
        );
    }
    println!(
        "QA-PG2C2-ADAPTER servers with facts {with_facts}, assignments {total_rows}, levels {}",
        levels_seen.len()
    );
    assert!(
        with_facts >= 100,
        "the data reached the statements: {with_facts}"
    );
    assert!(
        total_rows >= 200,
        "the data reached the statements: {total_rows}"
    );
    assert!(
        levels_seen.len() >= 8,
        "the data has levels of every spelling"
    );
}

/// A date the domain cannot hold (a year past its range, or `infinity`) in the licence of a server is an ERROR of the port, never a
/// panic (the old `Row::get` of `load_licence_facts` panicked) and never a clamped date: a gate that judged by a clamped day would be a
/// wrong gate. Every other server of the same database is still answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_date_beyond_the_domains_range_in_a_licence_is_an_error_of_the_port_not_a_decision() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let access = db.access(2);
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    let creator = Uuid::new_v4();
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{owner}', 'o-{owner}@x.test', 'x', 'o'), ('{creator}', 'c-{creator}@x.test', 'x', 'c');\n\
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'k', 60);\n"
    );
    let mut servers = Vec::new();
    for (i, (start, end, activates)) in [
        ("2020-01-01", "infinity", "2020-01-01"),
        ("2020-01-01", "2099-12-31", "infinity"),
        ("-infinity", "2099-12-31", "2020-01-01"),
        ("2020-01-01", "270000-12-31", "2020-01-01"),
        ("2020-01-01", "2099-12-31", "2020-01-01"),
    ]
    .into_iter()
    .enumerate()
    {
        let (server, licence) = (Uuid::new_v4(), Uuid::new_v4());
        sql += &format!(
            "INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's{i}');\n\
             INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
             VALUES ('{licence}', '{owner}', 'Total', '{start}', 12, '{end}', '{creator}');\n\
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES ('{}', '{server}', '{licence}', '{activates}');\n",
            Uuid::new_v4()
        );
        servers.push(server);
    }
    conn.batch_execute(&sql).await.expect("the data");
    for (i, server) in servers.iter().enumerate() {
        let read = access.server_licences(*server).await;
        if i < 4 {
            match read {
                Err(vezha_application::RepoError::Internal(_)) => {}
                other => panic!(
                    "server {i}: a date the domain cannot hold must be an Internal failure, never a decision: {other:?}"
                ),
            }
        } else {
            let facts = read.expect("a healthy licence").expect("facts");
            assert_eq!(facts.assignments.len(), 1);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_cancelled_read_never_leaves_its_answer_to_the_next_call() {
    let _ = NEEDS_DATABASE;
    let db = FavoritesDb::create().await;
    let mut conn = db.connection().await;
    let mut rng = Rng(0xA5A5_5A5A_DEAD_BEEF);
    let world = make_world(&mut conn, &mut rng).await;
    // what every server's answers are, before the storm
    let mut expected = Vec::new();
    for &server in &world.servers {
        let facts = old_facts(&mut conn, server).await;
        let paused = old_paused(&mut conn, server).await;
        let owner = old_server_owner(&mut conn, server).await;
        let owned = old_owned(&mut conn, server, world.licences[0]).await;
        expected.push((server, facts, paused, owner, owned));
    }
    // ONE connection: every dropped call leaves it to the next
    let access = db.access(1);
    let directory = db.directory(1);
    let mut cancelled = 0usize;
    let mut completed = 0usize;
    // 400 rounds at least; how many reads a cut hits depends on the speed of the host (11 of 400 on a hosted
    // runner), so the storm goes on, up to 6000 rounds, until both kinds of outcome were seen 20 times
    for round in 0..6000usize {
        if round >= 400 && cancelled >= 20 && completed >= 20 {
            break;
        }
        let (victim, ..) = &expected[rng.below(expected.len() as u64) as usize];
        let victim = *victim;
        let micros = rng.below(6000);
        let cut = Duration::from_micros(micros);
        let which = rng.below(4);
        let outcome = match which {
            0 => tokio::time::timeout(cut, access.server_licences(victim))
                .await
                .map(|r| r.map(|_| ())),
            1 => tokio::time::timeout(cut, access.server_paused(victim))
                .await
                .map(|r| r.map(|_| ())),
            2 => tokio::time::timeout(cut, directory.server_owner(victim))
                .await
                .map(|r| r.map(|_| ())),
            _ => tokio::time::timeout(
                cut,
                access.licence_of_server_owner(victim, world.licences[0]),
            )
            .await
            .map(|r| r.map(|_| ())),
        };
        match outcome {
            Err(_) => cancelled += 1,
            Ok(r) => {
                r.expect("a read that finished answered");
                completed += 1;
            }
        }
        // the next call, run to its end, is for ITS server
        let (server, facts, paused, owner, owned) =
            &expected[rng.below(expected.len() as u64) as usize];
        let got_facts = access.server_licences(*server).await.expect("facts");
        assert_eq!(
            &got_facts, facts,
            "round {round}: the licences of {server} after a cancelled read"
        );
        assert_eq!(
            &access.server_paused(*server).await.unwrap(),
            paused,
            "round {round}: pause"
        );
        assert_eq!(
            &directory.server_owner(*server).await.unwrap(),
            owner,
            "round {round}: owner"
        );
        assert_eq!(
            &access
                .licence_of_server_owner(*server, world.licences[0])
                .await
                .unwrap(),
            owned,
            "round {round}: ownership"
        );
    }
    println!("QA-PG2C2-ADAPTER cancelled {cancelled}, completed {completed}");
    assert!(cancelled >= 20, "the storm cancelled calls: {cancelled}");
    assert!(completed >= 20, "the storm let calls finish: {completed}");
}
