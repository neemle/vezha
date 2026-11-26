//! VEZHA-33 wave B D3, independent QA: the redeem statement of the join ALONE (database tier).
//!
//! Since D3 the joins of one owner take the owner's trial lock first, so two joins of one code can
//! no longer reach the statement at the same time through the gRPC API: the three forced-race join
//! tests of `grpc_ingress_tests` (`joins_held_at_the_write`, whose predicate D3 widened to count a
//! join waiting for the advisory lock) now force the SERIALISED order, and would stay green if the
//! statement stopped being one atomic claim. The statement is still what protects a rolling
//! deployment (a replica of the previous version takes no owner lock), so its own race is pinned
//! here: N connections run it at the same moment on one code, held at the table lock of `servers`
//! until every one of them waits, then let go together. Exactly one wins, and one server, one
//! trial licence, one assignment exist.
//!
//! Lives under `grpc_modes` because `redeem_join_otp_sql` is private to it.

use super::super::*;
use crate::connect_postgres;
use crate::pg_test_harness::TestDb;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_redeem_statement_alone_has_one_winner_when_four_connections_run_it_at_once() {
    for full_columns in [true, false] {
        let db = TestDb::create().await.expect("a database");
        let admin = connect_postgres(db.url(), "d3-qa-statement-admin")
            .await
            .expect("admin connection");
        let owner = crate::oidc_stub::SeedUser::new("d3-qa-owner@test");
        owner.insert(&admin).await;
        let cluster = Uuid::new_v4();
        admin
            .batch_execute(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                   VALUES ('{cluster}', '{}', 'd3-qa', 300);
                 INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) \
                   VALUES ('{cluster}', '222222', NOW() + interval '10 minutes');
                 INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
                   VALUES ('cluster_join', '{cluster}', '222222', NOW() + interval '10 minutes');",
                owner.id
            ))
            .await
            .expect("seed");
        let locker = connect_postgres(db.url(), "d3-qa-statement-locker")
            .await
            .expect("lock connection");
        locker
            .batch_execute("BEGIN; LOCK TABLE servers IN ACCESS EXCLUSIVE MODE;")
            .await
            .expect("take the table lock");
        const RACERS: i64 = 4;
        let sql = redeem_join_otp_sql(full_columns);
        let mut tasks = Vec::new();
        for n in 0..RACERS {
            let url = db.url().to_string();
            let sql = sql.clone();
            let owner_id = owner.id;
            tasks.push(tokio::spawn(async move {
                let client = connect_postgres(&url, "d3-qa-statement-racer")
                    .await
                    .expect("racer connection");
                let server = Uuid::new_v4();
                let (license, assignment) = (Uuid::new_v4(), Uuid::new_v4());
                let hostname = format!("racer-{n}");
                let now = crate::datetime::now();
                let params: [&(dyn tokio_postgres::types::ToSql + Sync); 9] = [
                    &cluster,
                    &"222222",
                    &now,
                    &server,
                    &hostname,
                    &owner_id,
                    &license,
                    &assignment,
                    &"linux",
                ];
                let used = if full_columns { 9 } else { 8 };
                let row = client
                    .query_opt(sql.as_str(), &params[..used])
                    .await
                    .expect("the statement runs");
                row.map(|_| server)
            }));
        }
        // every racer waits for a lock (one at the table, the others for the code's row): the
        // race is forced, not hoped for
        let started = std::time::Instant::now();
        loop {
            let waiting: i64 = admin
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event_type = 'Lock' AND query LIKE 'WITH claimed AS%'",
                    &[],
                )
                .await
                .expect("pg_stat_activity")
                .get(0);
            if waiting == RACERS {
                break;
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(60),
                "{waiting} of {RACERS} racers waiting on a lock"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        locker.batch_execute("COMMIT").await.expect("release");
        let mut winners = 0;
        for task in tasks {
            if task.await.expect("racer task").is_some() {
                winners += 1;
            }
        }
        assert_eq!(
            winners, 1,
            "full_columns={full_columns}: exactly one winner"
        );
        let count = |sql: String| {
            let admin = &admin;
            async move {
                admin
                    .query_one(sql.as_str(), &[])
                    .await
                    .unwrap()
                    .get::<_, i64>(0)
            }
        };
        assert_eq!(
            count(format!(
                "SELECT count(*) FROM servers WHERE cluster_id = '{cluster}'"
            ))
            .await,
            1
        );
        assert_eq!(
            count(format!(
                "SELECT count(*) FROM licenses WHERE customer_id = '{}' AND is_trial",
                owner.id
            ))
            .await,
            1
        );
        assert_eq!(
            count(format!(
                "SELECT count(*) FROM server_license_assignments sla \
                 JOIN servers s ON s.id = sla.server_id WHERE s.cluster_id = '{cluster}'"
            ))
            .await,
            1
        );
        assert_eq!(
            count("SELECT count(*) FROM cluster_join_otps".to_string()).await,
            0,
            "the code is spent"
        );
    }
}
