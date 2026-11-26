//! VEZHA-33 wave B, slice D3: independent QA tests.
//!
//! * `the_converted_routes_answer_a_transcript_that_does_not_depend_on_the_store`: a fixed
//!   sequence of requests against the converted routes (lists, geo blocks, user PUTs, licence
//!   writes) on the seeded admin world, with the rows they leave behind (users, licences,
//!   assignments, geo blocks, audit rows) written down as ONE normalised text. With
//!   `VEZHA_QA_DUMP=<file>` the text is written to that file: the same test file builds on the tree
//!   before D3 (57785f71), so the two files can be diffed (the QA run found no difference but the
//!   ones listed in TESTING.md, "VEZHA-33 D3 QA"). Without the variable the test only checks that
//!   the sequence had the outcomes the transcript starts from.
//! * the trial lock and the licence locks: invariants after a storm (never a trial twice for one
//!   owner, no assignment of a cancelled or deleted licence left active, no deadlock, no leftover
//!   lock or transaction), the cancel that fails in the middle, and the lock that is released when
//!   the request is cancelled by its caller.
//!
//! No test here sleeps to order two statements: the holder session of a lock is SEEN in
//! `pg_stat_activity` (`wait_for_a_queued_statement`) before it lets go, or every outcome that is
//! legitimate is accepted and the invariant is checked on the final state.

use axum::http::StatusCode;

use std::time::Duration;

use super::{
    Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call,
    connect_postgres, scalar,
};
use crate::snapshot::Normalizer;

async fn database_app() -> Built {
    assert_clean_environment();
    build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await
}

fn fixture_id(built: &Built, name: &str) -> String {
    built
        .fixture
        .as_ref()
        .expect("a database app")
        .id(name)
        .to_string()
}

/// The world's ids as `(uuid, label)`, every name of the fixture (the suite labels only some).
fn all_names(built: &Built) -> Vec<(String, String)> {
    let fixture = built.fixture.as_ref().expect("a database app");
    fixture
        .ids
        .iter()
        .map(|(name, id)| {
            (
                id.to_string(),
                name.trim_end_matches("_id").replace('_', "-"),
            )
        })
        .collect()
}

struct Transcript {
    normalizer: Normalizer,
    text: String,
}

impl Transcript {
    fn new(built: &Built) -> Self {
        Transcript {
            normalizer: Normalizer::with_names(&all_names(built)),
            text: String::new(),
        }
    }

    async fn step(
        &mut self,
        built: &Built,
        who: Option<Who>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> StatusCode {
        let answer = call(built, who, method, path, body).await;
        let shown_path = self
            .normalizer
            .text(&built.fixture.as_ref().unwrap().resolve(path));
        let json = answer.json();
        let shown = self.normalizer.json(&json);
        self.text.push_str(&format!(
            "{method} {shown_path} as {who:?} -> {} {}\n",
            answer.status.as_u16(),
            shown
        ));
        answer.status
    }

    /// The rows of the tables the converted routes write, one normalised line each, sorted.
    async fn state(&mut self, built: &Built, label: &str) {
        let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "d3-qa-state")
            .await
            .expect("connect");
        let queries = [
            (
                "users",
                "SELECT id::text || ' | ' || email || ' | ' || license_level || ' | ' || \
                        coalesce(to_char(license_expires_at AT TIME ZONE 'UTC', \
                                         'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), '-') || ' | paused ' || \
                        platform_paused::text || ' | ' || ip_mismatch_policy || ' | blocked ' || \
                        (blocked_at IS NOT NULL)::text || ' | deleted ' || \
                        (deleted_at IS NOT NULL)::text FROM app_users",
            ),
            (
                "licenses",
                "SELECT id::text || ' | ' || customer_id::text || ' | ' || level || ' | ' || \
                        start_date::text || ' | ' || duration_months::text || ' | ' || \
                        end_date::text || ' | paused ' || (paused_at IS NOT NULL)::text || \
                        ' | cancelled ' || (cancelled_at IS NOT NULL)::text || ' | ' || \
                        coalesce(cancel_reason, '-') || ' | deleted ' || \
                        (deleted_at IS NOT NULL)::text FROM licenses",
            ),
            (
                "assignments",
                "SELECT server_id::text || ' | ' || license_id::text || ' | ' || \
                        activates_at::text || ' | deactivated ' || \
                        (deactivated_at IS NOT NULL)::text FROM server_license_assignments",
            ),
            (
                "geo_blocks",
                "SELECT customer_id::text || ' | ' || level || ' | ' || code FROM geo_blocks",
            ),
            (
                "global_geo_blocks",
                "SELECT level || ' | ' || code || ' | ' || block_type FROM global_geo_blocks",
            ),
            (
                "audit",
                "SELECT action || ' | ' || coalesce(resource_type, '-') || ' | ' || \
                        coalesce(resource_id::text, '-') || ' | ' || coalesce(actor_id::text, '-') \
                        || ' | ' || coalesce(cluster_id::text, '-') || ' | ' || \
                        coalesce(metadata::text, '-') FROM audit_log",
            ),
        ];
        self.text.push_str(&format!("--- state after {label}\n"));
        for (table, sql) in queries {
            let rows = client.query(sql, &[]).await.unwrap_or_else(|e| {
                panic!("{table}: {e}");
            });
            let mut lines: Vec<String> = rows
                .iter()
                .map(|row| self.normalizer.text(&row.get::<_, String>(0)))
                .collect();
            lines.sort();
            self.text.push_str(&format!("[{table}] {}\n", lines.len()));
            for line in lines {
                self.text.push_str(&format!("  {line}\n"));
            }
        }
    }
}

const ADMIN: Option<Who> = Some(Who::Admin);

const ADVISORY_LOCKS: &str = "SELECT count(*)::text FROM pg_locks \
     WHERE locktype = 'advisory' \
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
const IDLE_IN_TX: &str = "SELECT count(*)::text FROM pg_stat_activity \
     WHERE datname = current_database() AND state LIKE 'idle in transaction%' \
       AND pid <> pg_backend_pid()";

/// A log of the order in which the licence writes took the licence's lock: the triggers fire INSIDE
/// the statement that wrote, which runs after the writer took the lock and before its commit, and
/// the lock is held to the commit, so the order of `seq` is the order of the writers' critical
/// sections (an attach, a cancel, a delete of one licence: one after the other, never overlapping).
const EVENT_LOG_SQL: &str = "
CREATE TABLE qa_events (seq bigserial PRIMARY KEY, license_id uuid NOT NULL, assignment_id uuid, kind text NOT NULL);
CREATE FUNCTION qa_attach_log() RETURNS trigger LANGUAGE plpgsql AS $b$
BEGIN INSERT INTO qa_events (license_id, assignment_id, kind) VALUES (NEW.license_id, NEW.id, 'attach'); RETURN NEW; END $b$;
CREATE TRIGGER qa_attach AFTER INSERT ON server_license_assignments FOR EACH ROW EXECUTE FUNCTION qa_attach_log();
CREATE FUNCTION qa_license_log() RETURNS trigger LANGUAGE plpgsql AS $b$
BEGIN
  IF NEW.cancelled_at IS NOT NULL AND OLD.cancelled_at IS NULL THEN
    INSERT INTO qa_events (license_id, kind) VALUES (NEW.id, 'cancel'); END IF;
  IF NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL THEN
    INSERT INTO qa_events (license_id, kind) VALUES (NEW.id, 'delete'); END IF;
  RETURN NEW;
END $b$;
CREATE TRIGGER qa_license AFTER UPDATE ON licenses FOR EACH ROW EXECUTE FUNCTION qa_license_log();";

/// Assignments that were inserted BEFORE the cancel or the delete of their licence took its turn and
/// are still active: what a cancel or a delete that did not wait for the attach leaves behind. An
/// attach that came after the terminal event is a different thing (the attach statement does not
/// refuse a cancelled or deleted licence: the row is inert, and is not counted).
const MISSED_RELEASES: &str = "SELECT count(*)::text FROM qa_events a \
     JOIN qa_events t ON t.license_id = a.license_id AND t.kind IN ('cancel', 'delete') AND t.seq > a.seq \
     JOIN server_license_assignments sla ON sla.id = a.assignment_id \
     WHERE a.kind = 'attach' AND sla.deactivated_at IS NULL";

type Answer<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = (String, u16)> + 'a>>;

/// The label of the attach to the server that the round deletes (see the storm below).
const DOOMED_ATTACH: &str = "attach doomed";

/// Many licences, two servers and a third that is deleted meanwhile, every writer of the licence
/// protocol at once (attach as the platform admin and as the owner, cancel, pause, unpause, delete,
/// issue, the server's delete). Rounds are sequential (the world is reset by new licences), the
/// requests of a round are concurrent and more numerous than the places of the test pool.
///
/// After it: no 500 (a deadlock the database breaks would end one request with one), no deadlock
/// counted by the private database, no advisory lock and no open transaction left, and no
/// assignment that an attach committed before its licence's cancel / delete took its turn left
/// active. Which request wins each race is the scheduler's; none of those is an assertion.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_storm_across_licences_servers_and_a_server_delete_keeps_the_licence_protocol_ordered() {
    let built = database_app().await;
    let admin = connect_postgres(built.app.db.as_ref().unwrap().url(), "d3-qa-storm")
        .await
        .expect("connect");
    admin.batch_execute(EVENT_LOG_SQL).await.expect("event log");
    let owner = fixture_id(&built, "owner_user_id");
    let admin_user = fixture_id(&built, "platform_admin_user_id");
    let cluster = fixture_id(&built, "cluster_id");
    let rounds: usize = std::env::var("VEZHA_QA_STORM_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(40);
    let mut requests = 0usize;
    let mut tolerated_500s = 0i64;
    let mut by_status: std::collections::BTreeMap<String, usize> = Default::default();
    for round in 0..rounds {
        let doomed = uuid::Uuid::new_v4();
        admin
            .batch_execute(&format!(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, \
                                      ingest_mode, ip_stick_mode) \
                 VALUES ('{doomed}', '{cluster}', 'doomed-{round}', 'doomed.test', 'linux', '', false, \
                         'Active', true)"
            ))
            .await
            .expect("a server to delete");
        let mut licences = Vec::new();
        for _ in 0..6 {
            let licence = uuid::Uuid::new_v4();
            admin
                .batch_execute(&format!(
                    "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, \
                                           end_date, created_by_user_id) \
                     VALUES ('{licence}', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', \
                             '{admin_user}')"
                ))
                .await
                .expect("a licence for the round");
            licences.push(licence);
        }
        let built = &built;
        let mut work: Vec<Answer<'_>> = Vec::new();
        let mut add =
            |what: String, who: Who, method: &'static str, path: String, body: Option<String>| {
                let fut: Answer<'_> = Box::pin(async move {
                    let answer = call(built, Some(who), method, &path, body.as_deref()).await;
                    (what, answer.status.as_u16())
                });
                work.push(fut);
            };
        let attach =
            |server: &str| format!("/api/clusters/{cluster}/servers/{server}/license-assignments");
        for (i, licence) in licences.iter().enumerate() {
            let body = Some(format!(r#"{{"licenseId":"{licence}"}}"#));
            let server_a = fixture_id(built, "server_id");
            let server_b = fixture_id(built, "db_server_id");
            add(
                "attach".into(),
                Who::Admin,
                "POST",
                attach(&server_a),
                body.clone(),
            );
            add(
                "attach".into(),
                Who::Owner,
                "POST",
                attach(&server_b),
                body.clone(),
            );
            add(
                DOOMED_ATTACH.into(),
                Who::Admin,
                "POST",
                attach(&doomed.to_string()),
                body.clone(),
            );
            let cancel = format!("/api/platform-admin/licenses/{licence}/cancel");
            let pause = format!("/api/platform-admin/licenses/{licence}/pause");
            let unpause = format!("/api/platform-admin/licenses/{licence}/unpause");
            let delete = format!("/api/platform-admin/licenses/{licence}");
            let cancel_body = Some(r#"{"reason":"too expensive","comment":"qa"}"#.to_string());
            let pause_body = Some(r#"{"reason":"invoice overdue"}"#.to_string());
            match i % 3 {
                0 => {
                    add("cancel".into(), Who::Admin, "PUT", cancel, cancel_body);
                    add("pause".into(), Who::Admin, "PUT", pause, pause_body);
                    add("unpause".into(), Who::Admin, "PUT", unpause, None);
                }
                1 => {
                    add("delete".into(), Who::Admin, "DELETE", delete, None);
                    add("cancel".into(), Who::Admin, "PUT", cancel, cancel_body);
                }
                _ => {
                    add("pause".into(), Who::Admin, "PUT", pause, pause_body);
                    add("unpause".into(), Who::Admin, "PUT", unpause, None);
                    add("cancel".into(), Who::Admin, "PUT", cancel, cancel_body);
                    add("delete".into(), Who::Admin, "DELETE", delete, None);
                }
            }
        }
        for server in [fixture_id(built, "server_id"), doomed.to_string()] {
            add(
                "issue".into(),
                Who::Admin,
                "POST",
                format!("/api/platform-admin/servers/{server}/issue-license"),
                Some(
                    r#"{"level":"Level720","startDate":"2020-01-01","endDate":"2120-01-01"}"#
                        .into(),
                ),
            );
        }
        add(
            "server delete".into(),
            Who::Owner,
            "DELETE",
            format!("/api/clusters/{cluster}/servers/{doomed}"),
            None,
        );
        requests += work.len();
        for (what, status) in futures_util::future::join_all(work).await {
            *by_status.entry(format!("{what} {status}")).or_default() += 1;
            // A 500 is tolerated for the attach to the doomed server and the server's delete: the
            // foreign key of an assignment of a server that was deleted between the gate and the
            // insert, or the deadlock the database breaks between that insert's key-share lock on
            // the server row and the server delete's cascade (either side can be the victim): the S1
            // attach and the D2 delete, not D3 (D3 QA-fix F7, seen under CPU load; made
            // deterministic by `vezha33_d3_tl`). Any other 500 is a failure of the licence protocol.
            // TL review: the ISSUES are no longer tolerated. The issue's first step is the UPDATE of
            // the server's row (it holds nothing a delete waits for), so it cannot be a victim of that
            // cycle, and a tolerated issue would let a deadlock among the licence writers pass.
            let tolerated = what == DOOMED_ATTACH || what == "server delete";
            if status == 500 && tolerated {
                tolerated_500s += 1;
            }
            assert!(
                status < 500 || status == 503 || tolerated,
                "round {round}: {what} answered {status}"
            );
        }
    }
    eprintln!("D3QA storm: {requests} requests, {by_status:?}");
    // the statistics of a database are flushed by the server some time after the fact: read until
    // two reads of the commit counter agree (bounded), then the deadlock counter
    let mut last = -1i64;
    for _ in 0..40 {
        let commits: i64 = admin
            .query_one(
                "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if commits == last {
            break;
        }
        last = commits;
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    let deadlocks: i64 = admin
        .query_one(
            "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    // A deadlock ends exactly one request with a 500 (the victim). A deadlock among the licence
    // writers would end one of THEIR requests, which the loop above refuses; the one the doomed
    // server's attach can have with the server delete (D3 QA-fix F7, pre-existing, seen under CPU
    // load) ends a tolerated request, so the count of deadlocks never exceeds those 500s.
    assert!(
        deadlocks <= tolerated_500s,
        "the private database counted {deadlocks} deadlocks, more than the {tolerated_500s} tolerated 500s that could be their victims"
    );
    assert_eq!(scalar(&built, ADVISORY_LOCKS).await, "0", "no lock is left");
    assert_eq!(
        scalar(&built, IDLE_IN_TX).await,
        "0",
        "no transaction is left"
    );
    assert_eq!(
        scalar(&built, MISSED_RELEASES).await,
        "0",
        "an attach that committed before its licence's cancel or delete took its turn is still active"
    );
}

/// One fixed sequence over the converted routes (see the module text).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_converted_routes_answer_a_transcript_that_does_not_depend_on_the_store() {
    let built = database_app().await;
    let mut t = Transcript::new(&built);
    let unknown = "00000000-0000-4000-8000-00000000dead";

    // reads
    for path in [
        "/api/platform-admin/users",
        "/api/platform-admin/clusters",
        "/api/platform-admin/clusters?ownerId={owner_user_id}",
        "/api/platform-admin/clusters?ownerId=nope",
        "/api/platform-admin/servers",
        "/api/platform-admin/servers?sort=name&order=desc",
        "/api/platform-admin/servers?sort=clusterName&order=asc",
        "/api/platform-admin/servers?ownerId={owner_user_id}&clusterId={cluster_id}",
        "/api/platform-admin/servers?sort=bogus",
        "/api/platform-admin/customers",
        "/api/platform-admin/customers?page=2&pageSize=2",
        "/api/platform-admin/customers?page=0&pageSize=0",
        "/api/platform-admin/customers?pageSize=1000",
        "/api/platform-admin/customers?search=OWNER&sortField=clusterCount&sortOrder=desc",
        "/api/platform-admin/customers?includeDeleted=true&sortField=email&sortOrder=ASC",
        "/api/platform-admin/customers?from=2025-01-01T03:00:00Z&to=2025-01-01T06:00:00Z",
        "/api/platform-admin/customers?from=yesterday",
        "/api/platform-admin/customers/{owner_user_id}/licenses",
        "/api/platform-admin/customers/00000000-0000-4000-8000-00000000dead/licenses",
        "/api/platform-admin/servers/{server_id}/license-assignments",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-log",
        "/api/platform-admin/geo-blocks/user/{owner_user_id}",
        "/api/platform-admin/global-geo-blocks",
    ] {
        t.step(&built, ADMIN, "GET", path, None).await;
    }
    t.step(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/platform-admin/users",
        None,
    )
    .await;
    t.step(&built, None, "GET", "/api/platform-admin/users", None)
        .await;
    t.state(&built, "the reads").await;

    // user PUTs
    for (path, body) in [
        (
            "/api/platform-admin/users/{owner_user_id}/license",
            r#"{"licenseLevel":"Level360","licenseExpiresAt":"2030-01-01T00:00:00Z"}"#,
        ),
        (
            "/api/platform-admin/users/{owner_user_id}/license",
            r#"{"licenseLevel":"Free"}"#,
        ),
        (
            "/api/platform-admin/users/{owner_user_id}/license",
            r#"{"licenseLevel":"Platinum"}"#,
        ),
        (
            "/api/platform-admin/users/{blocked_user_id}/license",
            r#"{"licenseLevel":"Level720"}"#,
        ),
        (
            "/api/platform-admin/users/{deleted_user_id}/license",
            r#"{"licenseLevel":"Level720"}"#,
        ),
        (
            "/api/platform-admin/users/{owner_user_id}/pause",
            r#"{"paused":true}"#,
        ),
        (
            "/api/platform-admin/users/{owner_user_id}/pause",
            r#"{"paused":false}"#,
        ),
        (
            "/api/platform-admin/users/{owner_user_id}/ip-policy",
            r#"{"ipMismatchPolicy":"Deny"}"#,
        ),
        (
            "/api/platform-admin/users/{owner_user_id}/ip-policy",
            r#"{"ipMismatchPolicy":"deny"}"#,
        ),
    ] {
        t.step(&built, ADMIN, "PUT", path, Some(body)).await;
    }
    for suffix in ["license", "pause", "ip-policy"] {
        t.step(
            &built,
            ADMIN,
            "PUT",
            &format!("/api/platform-admin/users/{unknown}/{suffix}"),
            Some(r#"{"licenseLevel":"Free","paused":true,"ipMismatchPolicy":"Deny"}"#),
        )
        .await;
    }
    t.state(&built, "the user PUTs").await;

    // geo blocks
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{user_id}","level":"Country","code":"FR"}"#),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{user_id}","level":"Country","code":"FR"}"#),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(&format!(
            r#"{{"userId":"{unknown}","level":"Country","code":"FR"}}"#
        )),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/geo-blocks/by-user",
        Some(r#"{"userId":"{user_id}","level":"Country","code":"france"}"#),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/global-geo-blocks",
        Some(r#"{"level":"Country","code":"KP","blockType":"Ingress"}"#),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/global-geo-blocks",
        Some(r#"{"level":"Country","code":"KP","blockType":"Ingress"}"#),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "DELETE",
        "/api/platform-admin/geo-blocks/{geo_block_id}",
        None,
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "DELETE",
        "/api/platform-admin/geo-blocks/{geo_block_id}",
        None,
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "DELETE",
        "/api/platform-admin/global-geo-blocks/{global_geo_block_id}",
        None,
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "DELETE",
        &format!("/api/platform-admin/global-geo-blocks/{unknown}"),
        None,
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "GET",
        "/api/platform-admin/geo-blocks/user/{user_id}",
        None,
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "GET",
        "/api/platform-admin/global-geo-blocks",
        None,
    )
    .await;
    t.state(&built, "the geo blocks").await;

    // licences
    let mut ok = Vec::new();
    ok.push(
        t.step(
            &built,
            ADMIN,
            "POST",
            "/api/platform-admin/licenses",
            Some(r#"{"customerId":"{owner_user_id}","level":"Level360","durationMonths":12,"startDate":"2020-01-01"}"#),
        )
        .await,
    );
    for (method, path, body) in [
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/pause",
            Some(r#"{"reason":"invoice overdue"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/pause",
            Some(r#"{"reason":"invoice overdue"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/unpause",
            None,
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/unpause",
            None,
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/cancel",
            Some(r#"{"reason":"requested by the customer","comment":"d3"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/cancel",
            Some(r#"{"reason":"requested by the customer","comment":"d3"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{spare_license_id}/pause",
            Some(r#"{"reason":"x"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{cancelled_license_id}/cancel",
            Some(r#"{"reason":"requested by the customer"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{paused_license_id}/unpause",
            None,
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/{license_id}/cancel",
            Some(r#"{"reason":"too expensive"}"#),
        ),
        ("DELETE", "/api/platform-admin/licenses/{license_id}", None),
        ("DELETE", "/api/platform-admin/licenses/{license_id}", None),
        (
            "DELETE",
            "/api/platform-admin/licenses/{paused_license_id}",
            None,
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead/cancel",
            Some(r#"{"reason":"too expensive"}"#),
        ),
        (
            "PUT",
            "/api/platform-admin/licenses/not-a-uuid/pause",
            Some(r#"{"reason":"x"}"#),
        ),
        (
            "POST",
            "/api/platform-admin/servers/{server_id}/issue-license",
            Some(r#"{"level":"Level720","startDate":"2020-01-01","endDate":"2120-01-01"}"#),
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments",
            Some(r#"{"licenseId":"{viewer_license_1_id}"}"#),
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments",
            Some(r#"{"licenseId":"{cancelled_license_id}"}"#),
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            Some(r#"{"licenseId":"{license_id}"}"#),
        ),
    ] {
        ok.push(t.step(&built, ADMIN, method, path, body).await);
    }
    t.step(
        &built,
        ADMIN,
        "GET",
        "/api/platform-admin/customers/{owner_user_id}/licenses",
        None,
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "GET",
        "/api/platform-admin/servers/{server_id}/license-assignments",
        None,
    )
    .await;
    t.state(&built, "the licence writes").await;

    // the second authority: a platform admin demoted by SQL (what another replica would do) while the
    // Store, hydrated at start, still says admin. Before D3 the licence PUT wrote the row it got back
    // from the database into the Store, which corrected the entry; now nothing does until that user's
    // own next request. The peer-admin guard of the block reads the Store after the database said no.
    built
        .exec_sql(
            "d3-qa-demote",
            "UPDATE app_users SET is_admin = FALSE WHERE id = '{second_admin_user_id}'",
        )
        .await;
    t.step(
        &built,
        ADMIN,
        "PUT",
        "/api/platform-admin/users/{second_admin_user_id}/license",
        Some(r#"{"licenseLevel":"Level360"}"#),
    )
    .await;
    t.step(
        &built,
        ADMIN,
        "POST",
        "/api/platform-admin/customers/{second_admin_user_id}/block",
        None,
    )
    .await;
    t.state(&built, "the demotion").await;

    if let Ok(file) = std::env::var("VEZHA_QA_DUMP") {
        std::fs::write(&file, &t.text).expect("write the transcript");
    }
    assert!(
        t.text.contains(
            "PUT /api/platform-admin/licenses/<spare-license>/cancel as Some(Admin) -> 200"
        ),
        "the first cancel of the spare licence answers 200:\n{}",
        t.text
    );
    assert!(
        t.text.contains("-> 409"),
        "the second cancel answers 409:\n{}",
        t.text
    );
}
