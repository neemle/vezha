//! VEZHA-29 S-RAW-7 QA: an EXTENSION of the dev's HTTP differential (the server routes) with new situations and hostile bodies, valid on
//! BOTH trees. The transcript is written to `QA_SRAW7_QA_HTTP_OUT` on the base tree (17ee4c99) and on the tip, and the two files are
//! compared by the QA (diff): a line that differs is a line the move owns. No recorded matrix.

use super::*;

struct Situation {
    label: &'static str,
    set: &'static str,
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "h01-two-hundred-servers-in-one-instant",
        set: "INSERT INTO servers (id, cluster_id, name) SELECT gen_random_uuid(), (SELECT id FROM clusters WHERE name = 'c_main'), 'bulk-' || n FROM generate_series(1, 200) n",
    },
    Situation {
        label: "h02-server-with-nulls-and-unicode",
        set: "UPDATE servers SET hostname = NULL, os = NULL, arch = NULL, last_ip = NULL, agent_version = NULL, has_gui = NULL, last_seen_at = NULL, alias = 'ünï 日本語 🙂' WHERE name = 's_total'",
    },
    Situation {
        label: "h05-the-server-is-moved-to-another-cluster-after-the-seed",
        set: "UPDATE servers SET cluster_id = (SELECT id FROM clusters WHERE name = 'c_other') WHERE name = 's_total'",
    },
    Situation {
        label: "h06-owner-of-the-cluster-is-an-admin-and-paused",
        set: "UPDATE app_users SET is_admin = TRUE, platform_paused = TRUE WHERE email = 'owner@vezha.test'",
    },
    Situation {
        label: "h07-licence-assigned-twice-and-one-deleted",
        set: "UPDATE licenses SET deleted_at = now() WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id IN (SELECT id FROM servers WHERE name = 's_total') LIMIT 1)",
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
                "PUT name-with-NUL",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(r#"{"name":"nul\u0000inside"}"#.to_string()),
            ),
            (
                "PUT name-huge",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(format!(r#"{{"name":"{}"}}"#, "n".repeat(10_000))),
            ),
            (
                "PUT name-blank",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(r#"{"name":"   "}"#.to_string()),
            ),
            (
                "PUT alias-unicode-long",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(format!(r#"{{"alias":"{}"}}"#, "日本語🙂".repeat(300))),
            ),
            (
                "PUT mode-case-and-padding",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(r#"{"ingestMode":" active "}"#.to_string()),
            ),
            (
                "PUT mode-null-alias-null",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}"),
                Some(r#"{"ingestMode":null,"alias":null,"name":null}"#.to_string()),
            ),
            (
                "PUT pause-garbage-body",
                "PUT",
                format!("/api/clusters/{c}/servers/{s}/pause"),
                Some(r#"{"platformPaused":"yes"}"#.to_string()),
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
async fn qa_sraw7_the_extended_http_transcript() {
    // opt-in: it writes a transcript for the QA to compare between two trees; it asserts nothing, so without the variable it does nothing
    let Ok(path) = std::env::var("QA_SRAW7_QA_HTTP_OUT") else {
        return;
    };
    let mut transcript = String::new();
    for situation in SITUATIONS {
        transcript.push_str(&situation_lines(situation).await);
    }
    std::fs::write(&path, &transcript).expect("write the transcript");
}

/// Situations the OLD tree cannot even record: its row reader PANICS on a timestamp that is `infinity` (`http/dto/convert.rs:50`, a handler
/// that panics aborts the test harness). Run on the new tree only: the answer must be a clean status, never a panic.
const OLD_PANICS: &[Situation] = &[
    Situation {
        label: "h03-last-seen-infinity-and-ancient-creation",
        set: "UPDATE servers SET last_seen_at = 'infinity', created_at = '1971-01-01 00:00:00+00' WHERE name = 's_total'",
    },
    Situation {
        label: "h04-created-at-infinity",
        set: "UPDATE servers SET created_at = 'infinity' WHERE name = 's_total'",
    },
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_infinity_timestamps_are_a_clean_status_on_the_new_tree() {
    let mut transcript = String::new();
    for situation in OLD_PANICS {
        transcript.push_str(&situation_lines(situation).await);
    }
    if let Ok(path) = std::env::var("QA_SRAW7_QA_HTTP_OUT2") {
        std::fs::write(&path, &transcript).expect("write the transcript");
    }
    assert!(
        !transcript.contains("panicked"),
        "no handler panicked: the answers are statuses"
    );
}
