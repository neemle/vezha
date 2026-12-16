//! VEZHA-29 S-RAW-7: the differential of the server routes (`http/servers.rs`, `http/server_ops.rs`), recorded on the tree
//! BEFORE their statements moved behind the `ServerRegistry` port and committed as `sraw7_http_xdiff_matrix.txt`. The tree that
//! moves the statements runs the SAME file against that transcript, so a line that changes is a line the move owns (TESTING.md
//! `## VEZHA-29 S-RAW-7` lists every one). It uses only what exists on BOTH trees: the HTTP stack, the world of the ingress tests and
//! a probe connection with SQL of the test's own (test code may hold SQL).
//!
//! Per situation (a FRESH world, so a situation never sees the writes of the one before) and for six callers (anonymous, a user
//! outside the cluster, a Viewer, an Admin, the owner, a platform admin): the list of the servers of the cluster, one server, one
//! server through the path of another cluster, the update (name, alias set, alias cleared, ingest mode, an invalid ingest mode, an
//! empty body), the pause and the un-pause, the upgrade, and then the DELETE of a server that has incidents, events and a reconnect
//! code. After EVERY write the rows the table holds are read back with the probe (the DATABASE STATE, snapshotted AFTER the
//! situation was set up and after each request).
//!
//! The situations turn over what the routes read: the owner of the cluster (deleted, blocked, platform-paused), the licence tables
//! (the lookup of the licence level fails: the answer says no level), the delete's dependents (incidents, events, `otps`: a missing
//! table must fail the whole delete and leave the server), the legacy `enrollment_otps` table (present, with a row that blocks the
//! server's row, and unreadable), a trigger that refuses the update, the pause and the delete.
//!
//! `QA_SRAW7_OUT_HTTP=<file>` names the transcript to write instead of comparing.

use super::*;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/grpc_ingress_tests/sraw7_http_xdiff_matrix.txt"
);

struct Situation {
    label: &'static str,
    set: &'static str,
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "fixture",
        set: "",
    },
    Situation {
        label: "owner-deleted",
        set: "UPDATE app_users SET deleted_at = now() WHERE email = 'owner@vezha.test'",
    },
    Situation {
        label: "owner-blocked",
        set: "UPDATE app_users SET blocked_at = now() WHERE email = 'owner@vezha.test'",
    },
    Situation {
        label: "owner-platform-paused",
        set: "UPDATE app_users SET platform_paused = TRUE WHERE email = 'owner@vezha.test'",
    },
    Situation {
        label: "server-paused-and-ignored",
        set: "UPDATE servers SET platform_paused = TRUE, ingest_mode = 'Ignore' WHERE name = 's_total'",
    },
    Situation {
        label: "no-licence-assignments",
        set: "DELETE FROM server_license_assignments",
    },
    Situation {
        label: "licenses-table-missing",
        set: "ALTER TABLE licenses RENAME TO licenses_x",
    },
    Situation {
        label: "assignments-table-missing",
        set: "ALTER TABLE server_license_assignments RENAME TO server_license_assignments_x",
    },
    Situation {
        label: "incidents-table-missing",
        set: "ALTER TABLE incidents RENAME TO incidents_x",
    },
    Situation {
        label: "incident-events-table-missing",
        set: "ALTER TABLE incident_events RENAME TO incident_events_x",
    },
    Situation {
        label: "otps-table-missing",
        set: "ALTER TABLE otps RENAME TO otps_x",
    },
    Situation {
        label: "legacy-enrollment-otps-blocking-row",
        set: "CREATE TABLE enrollment_otps (id UUID PRIMARY KEY, cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE, server_id UUID REFERENCES servers(id)); \
              INSERT INTO enrollment_otps (id, cluster_id, server_id) SELECT gen_random_uuid(), cluster_id, id FROM servers WHERE name = 's_total'",
    },
    Situation {
        label: "legacy-enrollment-otps-unreadable",
        set: "CREATE TABLE enrollment_otps (id UUID PRIMARY KEY, cluster_id UUID NOT NULL REFERENCES clusters(id) ON DELETE CASCADE, server_id UUID REFERENCES servers(id)); \
              INSERT INTO enrollment_otps (id, cluster_id, server_id) SELECT gen_random_uuid(), cluster_id, id FROM servers WHERE name = 's_total'; \
              ALTER TABLE enrollment_otps RENAME COLUMN server_id TO server_id_x",
    },
    Situation {
        label: "update-refused-by-a-trigger",
        set: "CREATE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses'; END $$; \
              CREATE TRIGGER sraw7_refuse_update BEFORE UPDATE ON servers FOR EACH ROW EXECUTE FUNCTION sraw7_refuse()",
    },
    Situation {
        label: "delete-refused-by-a-trigger",
        set: "CREATE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses'; END $$; \
              CREATE TRIGGER sraw7_refuse_delete BEFORE DELETE ON servers FOR EACH ROW EXECUTE FUNCTION sraw7_refuse()",
    },
    Situation {
        label: "incident-delete-refused-by-a-trigger",
        set: "CREATE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses'; END $$; \
              CREATE TRIGGER sraw7_refuse_incident BEFORE DELETE ON incidents FOR EACH ROW EXECUTE FUNCTION sraw7_refuse()",
    },
];

/// What every world gets before the situation: two members of `c_main` and, for the server that is deleted last, an incident with
/// two events, its reconnect code in both tables, and a metric snapshot (the dependents `delete_server` removes).
async fn seed(world: &World) {
    world
        .exec(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{c}', '{viewer}', 'Viewer'), ('{c}', '{admin}', 'Admin');
             INSERT INTO incidents (id, cluster_id, title, server_id, type, severity, is_global, started_at)
               VALUES ('{inc}', '{c}', 'cpu high', '{s}', 'Alert', 'warning', FALSE, now());
             INSERT INTO incident_events (id, incident_id, event_type, message) VALUES (gen_random_uuid(), '{inc}', 'Opened', 'o'), (gen_random_uuid(), '{inc}', 'Notified', 'n');
             INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{s}', '123456', now() + interval '1 hour');
             INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('server_reconnect', '{s}', '123456', now() + interval '1 hour');",
            c = world.id("c_main"),
            s = world.id("s_total"),
            viewer = world.id("owner_ignore"),
            admin = world.id("owner_geo"),
            inc = Uuid::new_v4(),
        ))
        .await;
}

/// The callers: a label and the bearer token (none for the anonymous).
fn callers(world: &World) -> Vec<(&'static str, Option<String>)> {
    vec![
        ("anonymous", None),
        ("outsider", Some(world.token_of("owner_reject"))),
        ("viewer", Some(world.token_of("owner_ignore"))),
        ("admin", Some(world.token_of("owner_geo"))),
        ("owner", Some(world.token_of("owner"))),
        ("platform-admin", Some(world.token_of("root"))),
    ]
}

fn compact(body: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(body) {
        // a list is said in ORDER, one short entry per server (the order of the list is part of the answer), then the first entry in full
        Ok(serde_json::Value::Array(items)) => {
            let word = |item: &serde_json::Value, key: &str| {
                item.get(key)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            };
            // the order among servers created in ONE instant is not a promise (two runs of the old tree differ): the entries are said sorted
            let mut sorted: Vec<&serde_json::Value> = items.iter().collect();
            sorted.sort_by_key(|i| word(i, "name"));
            let said: Vec<String> = sorted
                .iter()
                .map(|i| {
                    format!(
                        "{}:{}:{}:{}",
                        word(i, "name"),
                        word(i, "effectiveLicenseLevel"),
                        word(i, "ingestBlockedReason"),
                        word(i, "platformPaused")
                    )
                })
                .collect();
            format!(
                "list[{}] {} first={}",
                items.len(),
                said.join(" "),
                sorted.first().map(|v| v.to_string()).unwrap_or_default()
            )
        }
        Ok(value) => value.to_string(),
        Err(_) => format!("text {:?}", &body[..body.len().min(120)]),
    }
}

async fn call(
    world: &World,
    token: &Option<String>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> String {
    let mut request = TestRequest::new(method, path).client_ip(&next_client_ip());
    if let Some(token) = token {
        request = request.bearer(token);
    }
    if let Some(body) = body {
        request = request.json_body(body);
    }
    let response = world.app.fetch(request).await;
    let text = response.text();
    let shown = compact(&text);
    format!(
        "{} {}",
        response.status.as_u16(),
        &shown[..shown.len().min(2600)]
    )
}

/// The rows the writes touch, as the probe reads them.
async fn server_row(world: &World) -> String {
    match world
        .db
        .query_opt(
            "SELECT name, alias, ingest_mode, platform_paused, ip_stick_mode, pinned_ip FROM servers WHERE id = $1",
            &[&world.id("s_total")],
        )
        .await
    {
        Ok(Some(row)) => format!(
            "name={:?} alias={:?} ingest={:?} paused={} stick={} pinned={:?}",
            row.get::<_, String>(0),
            row.get::<_, Option<String>>(1),
            row.get::<_, String>(2),
            row.get::<_, bool>(3),
            row.get::<_, bool>(4),
            row.get::<_, Option<String>>(5),
        ),
        Ok(None) => "no row".to_string(),
        Err(error) => format!("probe failed: {}", error.as_db_error().map_or("?", |e| e.message())),
    }
}

async fn counts(world: &World) -> String {
    let mut parts = Vec::new();
    for (label, table) in [
        ("servers", "servers"),
        ("incidents", "incidents"),
        ("events", "incident_events"),
        ("otps", "otps"),
        ("reconnect", "server_reconnect_otps"),
        ("assignments", "server_license_assignments"),
        ("legacy", "enrollment_otps"),
    ] {
        let shown = match world
            .db
            .query_one(&format!("SELECT count(*)::bigint FROM {table}"), &[])
            .await
        {
            Ok(row) => row.get::<_, i64>(0).to_string(),
            Err(_) => "n/a".to_string(),
        };
        parts.push(format!("{label}={shown}"));
    }
    parts.join(" ")
}

async fn situation_lines(situation: &Situation) -> String {
    let world = World::create().await;
    seed(&world).await;
    if !situation.set.is_empty() {
        world.exec(situation.set).await;
    }
    let (c, other, s, secret) = (
        world.id("c_main"),
        world.id("c_other"),
        world.id("s_total"),
        world.id("s_secret"),
    );
    let mut out = format!("== situation {}\n", situation.label);
    out.push_str(&format!("   state: {}\n", server_row(&world).await));
    out.push_str(&format!("   counts: {}\n", counts(&world).await));
    for (who, token) in callers(&world) {
        let writes = [
            (
                "PUT name",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(format!(r#"{{"name":"renamed-by-{who}"}}"#)),
            ),
            (
                "PUT alias",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(format!(r#"{{"alias":"alias-of-{who}"}}"#)),
            ),
            (
                "PUT alias-empty",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(r#"{"alias":""}"#.to_string()),
            ),
            (
                "PUT name+mode",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(format!(r#"{{"name":"both-{who}","ingestMode":"Ignore"}}"#)),
            ),
            (
                "PUT mode-invalid",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(r#"{"ingestMode":"bogus"}"#.to_string()),
            ),
            (
                "PUT empty",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some("{}".to_string()),
            ),
            (
                "PUT other-cluster-path",
                "PUT",
                format!("/api/clusters/{other}/servers/{s}"),
                Some(r#"{"name":"x"}"#.to_string()),
            ),
            (
                "PUT pause",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/pause"),
                Some(r#"{"platformPaused":true}"#.to_string()),
            ),
            (
                "PUT unpause",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/pause"),
                Some(r#"{"platformPaused":false}"#.to_string()),
            ),
            (
                "PUT unknown-server",
                "PUT",
                format!("/api/clusters/{c}/servers/{}", Uuid::new_v4()),
                Some(r#"{"name":"x"}"#.to_string()),
            ),
        ];
        out.push_str(&format!("-- caller {who}\n"));
        for (label, path) in [
            ("GET list", format!("/api/clusters/{c}/servers")),
            (
                "GET list other-cluster",
                format!("/api/clusters/{other}/servers"),
            ),
            ("GET one", format!("/api/clusters/{c}/servers/{s}")),
            (
                "GET one secret-server",
                format!("/api/clusters/{c}/servers/{secret}"),
            ),
            (
                "GET one other-cluster-path",
                format!("/api/clusters/{other}/servers/{s}"),
            ),
            (
                "GET one unknown",
                format!("/api/clusters/{c}/servers/{}", Uuid::new_v4()),
            ),
        ] {
            out.push_str(&format!(
                "{label}: {}\n",
                call(&world, &token, "GET", &path, None).await
            ));
        }
        for (label, method, path, body) in writes {
            out.push_str(&format!(
                "{label}: {}\n   row: {}\n",
                call(&world, &token, method, &path, body.as_deref()).await,
                server_row(&world).await
            ));
        }
        out.push_str(&format!(
            "POST upgrade: {}\n",
            call(
                &world,
                &token,
                "POST",
                &format!("/api/clusters/{c}/servers/{s}/upgrade"),
                None
            )
            .await
        ));
        out.push_str(&format!("   after the caller: {}\n", counts(&world).await));
    }
    // the deletes: the four callers that may not, a path of another cluster, an unknown server, then the owner
    out.push_str("-- deletes\n");
    for (who, token) in callers(&world).into_iter().take(4) {
        out.push_str(&format!(
            "DELETE as {who}: {}\n   counts: {}\n",
            call(
                &world,
                &token,
                "DELETE",
                &format!("/api/clusters/{c}/servers/{s}"),
                None
            )
            .await,
            counts(&world).await
        ));
    }
    let owner = Some(world.token_of("owner"));
    for (label, path) in [
        (
            "DELETE as owner other-cluster-path",
            format!("/api/clusters/{other}/servers/{s}"),
        ),
        (
            "DELETE as owner unknown",
            format!("/api/clusters/{c}/servers/{}", Uuid::new_v4()),
        ),
        ("DELETE as owner", format!("/api/clusters/{c}/servers/{s}")),
        (
            "DELETE as owner again",
            format!("/api/clusters/{c}/servers/{s}"),
        ),
        (
            "DELETE as owner secret-server",
            format!("/api/clusters/{c}/servers/{secret}"),
        ),
    ] {
        out.push_str(&format!(
            "{label}: {}\n   counts: {}\n   row: {}\n",
            call(&world, &owner, "DELETE", &path, None).await,
            counts(&world).await,
            server_row(&world).await,
        ));
    }
    world.norm().text(&out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_the_server_routes_answer_the_same_before_and_after_their_statements_moved_behind_the_port()
 {
    let mut transcript = String::new();
    for situation in SITUATIONS {
        transcript.push_str(&situation_lines(situation).await);
    }
    if let Ok(path) = std::env::var("QA_SRAW7_OUT_HTTP") {
        std::fs::write(&path, &transcript).expect("write the transcript");
        return;
    }
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the recorded transcript");
    let (recorded, now): (Vec<&str>, Vec<&str>) =
        (recorded.lines().collect(), transcript.lines().collect());
    for (i, (old, new)) in recorded.iter().zip(now.iter()).enumerate() {
        assert_eq!(old, new, "line {} of the transcript differs", i + 1);
    }
    assert_eq!(
        recorded.len(),
        now.len(),
        "the transcripts differ in length"
    );
}
