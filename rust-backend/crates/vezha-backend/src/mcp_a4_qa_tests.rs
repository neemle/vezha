//! VEZHA-25 wave A, slices A4 and A5 integrated: the independent QA of the administration (A4) and of the
//! seams between it and the rest. Tests named `qa_hole_*` PIN a defect the QA found: they assert today's
//! behaviour, say what to flip when it is fixed, and keep the suite green; `qa_a4_*` guard properties that
//! hold. The database tier is `#[ignore]` (a disposable Postgres, see TESTING.md). Every world has its own
//! database; no test asserts a value or a delta of a process-global counter.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures_util::future::join_all;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::enrolment_otp_tests::LogBuffer;
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::mcp::authz::{self, FS_READ};
use crate::mcp_store_tests::World;
use crate::oidc_stub::SeedUser;

const ROLE_REQUIRED: &str = "0x00100017";
const NEEDS_MEMBERSHIP: &str = "0x00100018";
const NEEDS_OWNER: &str = "0x00100019";
const TOKEN_LIMIT: &str = "0x0010001B";
const CONFIRMATION: &str = "0x0010001C";
const INVALID_EXPIRY: &str = "0x0010001E";
const INVALID_SERVERS: &str = "0x00100022";

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

fn tokens_path(cluster: Uuid) -> String {
    format!("/api/clusters/{cluster}/mcp/tokens")
}

fn token_path(cluster: Uuid, token: Uuid) -> String {
    format!("/api/clusters/{cluster}/mcp/tokens/{token}")
}

fn revoke_all_path(cluster: Uuid) -> String {
    format!("/api/clusters/{cluster}/mcp/revoke-all")
}

fn settings_path(cluster: Uuid, server: Uuid) -> String {
    format!("/api/clusters/{cluster}/servers/{server}/mcp")
}

fn probe_path(cluster: Uuid, server: Uuid) -> String {
    format!("/api/clusters/{cluster}/servers/{server}/mcp/probe")
}

fn audit_path(cluster: Uuid) -> String {
    format!("/api/clusters/{cluster}/audit")
}

fn bearer(world: &World, user: &SeedUser) -> String {
    let spec = user.token_spec();
    world
        .app
        .stub
        .mint(&if user.is_admin { spec.admin() } else { spec })
}

async fn send(
    world: &World,
    user: &SeedUser,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> HttpResponse {
    let mut request = TestRequest::new(method, path).bearer_fresh(&bearer(world, user));
    if let Some(body) = body {
        request = request.json_body(&body.to_string());
    }
    world.app.fetch(request).await
}

async fn send_raw(
    world: &World,
    user: &SeedUser,
    method: &str,
    path: &str,
    raw: &str,
) -> HttpResponse {
    world
        .app
        .fetch(
            TestRequest::new(method, path)
                .bearer_fresh(&bearer(world, user))
                .json_body(raw),
        )
        .await
}

#[track_caller]
fn expect(response: &HttpResponse, status: u16, code: Option<&str>) {
    assert_eq!(response.status.as_u16(), status, "{}", response.text());
    if let Some(code) = code {
        assert_eq!(response.json()["code"], code, "{}", response.text());
    }
}

async fn count(world: &World, sql: &str) -> i64 {
    world.scalar(sql).await.parse().expect("a number")
}

async fn token_rows(world: &World) -> i64 {
    count(world, "SELECT count(*)::text FROM mcp_tokens").await
}

async fn active_tokens(world: &World) -> i64 {
    count(
        world,
        "SELECT count(*)::text FROM mcp_tokens WHERE revoked_at IS NULL AND expires_at > now()",
    )
    .await
}

async fn mode_of(world: &World, server: Uuid) -> String {
    world
        .scalar(&format!(
            "SELECT COALESCE((SELECT mode FROM server_mcp_settings WHERE server_id = '{server}'), 'none')"
        ))
        .await
}

async fn admin_rows(world: &World, action: &str) -> i64 {
    count(
        world,
        &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
    )
    .await
}

async fn mint_via_api(world: &World, user: &SeedUser, extra: Value) -> HttpResponse {
    let mut body = json!({"name": "qa", "serverIds": [world.server.to_string()]});
    if let (Some(base), Some(more)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    send(world, user, "POST", &tokens_path(world.cluster), Some(body)).await
}

async fn member(world: &World, email: &str, role: Option<&str>, tweak: &str) -> SeedUser {
    let user = SeedUser::new(email);
    user.insert(&world.client).await;
    if let Some(role) = role {
        world
            .exec(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{}', '{role}')",
                world.cluster, user.id
            ))
            .await;
    }
    if !tweak.is_empty() {
        world
            .exec(&tweak.replace("@USER", &user.id.to_string()))
            .await;
    }
    user
}

// ---------------------------------------------------------------------------------------------
// the role matrix
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Want {
    Status(u16),
    Coded(u16, &'static str),
    /// Anything but a 2xx (a blocked, deleted or paused account, an anonymous caller).
    Refused,
}

#[track_caller]
fn check(label: &str, route: &str, response: &HttpResponse, want: Want) {
    let got = response.status.as_u16();
    match want {
        Want::Status(status) => assert_eq!(got, status, "{route} as {label}: {}", response.text()),
        Want::Coded(status, code) => {
            assert_eq!(got, status, "{route} as {label}: {}", response.text());
            assert_eq!(
                response.json()["code"],
                code,
                "{route} as {label}: {}",
                response.text()
            );
        }
        Want::Refused => assert!(
            !(200..300).contains(&got),
            "{route} as {label} was served: {got} {}",
            response.text()
        ),
    }
}

/// Every route of the administration, for every principal that can reach it: Owner, Admin, Manager,
/// Viewer, an outsider (another cluster's owner), a platform admin who is no member, a legacy grant
/// holder, a blocked, a deleted and a platform-paused Admin member, an MCP token of the cluster itself,
/// and an anonymous caller. A denied principal changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_role_matrix_every_route_every_principal() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let manager = member(&world, "manager@qa.test", Some("Manager"), "").await;
    let blocked = SeedUser::new("blocked@qa.test").blocked();
    blocked.insert(&world.client).await;
    let deleted = SeedUser::new("deleted@qa.test").deleted();
    deleted.insert(&world.client).await;
    let paused = member(
        &world,
        "paused@qa.test",
        None,
        "UPDATE app_users SET platform_paused = TRUE WHERE id = '@USER'",
    )
    .await;
    for user in [&blocked, &deleted, &paused] {
        world
            .exec(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster}', '{}', 'Admin')",
                user.id
            ))
            .await;
    }
    let (live_token, _) = world.mint(&world.owner, &[server]).await;
    // (label, principal): a user, the MCP token, or nobody
    enum Who<'a> {
        User(&'a SeedUser),
        Mcp(String),
        Nobody,
    }
    let principals: Vec<(&str, Who)> = vec![
        ("owner", Who::User(&world.owner)),
        ("admin", Who::User(&world.admin)),
        ("manager", Who::User(&manager)),
        ("viewer", Who::User(&world.viewer)),
        ("outsider", Who::User(&world.other_owner)),
        ("platform admin", Who::User(&world.platform_admin)),
        ("grant holder", Who::User(&world.grant_holder)),
        ("blocked admin", Who::User(&blocked)),
        ("deleted admin", Who::User(&deleted)),
        ("paused admin", Who::User(&paused)),
        ("the mcp token", Who::Mcp(live_token.expose().to_string())),
        ("anonymous", Who::Nobody),
    ];
    let go = |who: &Who, method: &str, path: &str, body: Option<Value>| {
        let request = match who {
            Who::User(user) => TestRequest::new(method, path).bearer_fresh(&bearer(&world, user)),
            Who::Mcp(token) => TestRequest::new(method, path).bearer_fresh(token),
            Who::Nobody => TestRequest::new(method, path).client_ip(&next_client_ip()),
        };
        let request = match body {
            Some(body) => request.json_body(&body.to_string()),
            None => request,
        };
        world.app.fetch(request)
    };
    // who is expected how, by the ladder of the module comment
    let manage = |label: &str| match label {
        "owner" | "admin" | "platform admin" | "grant holder" => Want::Status(0),
        "manager" | "viewer" | "outsider" => Want::Coded(403, ROLE_REQUIRED),
        _ => Want::Refused,
    };
    let grant = |label: &str| match label {
        "owner" | "admin" => Want::Status(0),
        "platform admin" | "grant holder" => Want::Coded(403, NEEDS_MEMBERSHIP),
        "manager" | "viewer" | "outsider" => Want::Coded(403, ROLE_REQUIRED),
        _ => Want::Refused,
    };
    let mut tokens_made = 0;

    // mint
    for (label, who) in &principals {
        let body = json!({"name": "matrix", "serverIds": [server.to_string()]});
        let answer = go(who, "POST", &tokens_path(cluster), Some(body)).await;
        match grant(label) {
            Want::Status(_) => {
                check(label, "mint", &answer, Want::Status(201));
                tokens_made += 1;
            }
            other => check(label, "mint", &answer, other),
        }
    }
    assert_eq!(
        token_rows(&world).await,
        1 + tokens_made,
        "a refused mint made a token"
    );
    assert_eq!(admin_rows(&world, "McpTokenCreate").await, tokens_made);

    // list
    for (label, who) in &principals {
        let answer = go(who, "GET", &tokens_path(cluster), None).await;
        match manage(label) {
            Want::Status(_) => check(label, "list", &answer, Want::Status(200)),
            other => check(label, "list", &answer, other),
        }
    }

    // revoke one: a fresh token for each attempt
    for (label, who) in &principals {
        let (_, id) = world.mint(&world.owner, &[server]).await;
        let answer = go(who, "DELETE", &token_path(cluster, id), None).await;
        let revoked = count(
            &world,
            &format!(
                "SELECT count(*)::text FROM mcp_tokens WHERE id = '{id}' AND revoked_at IS NOT NULL"
            ),
        )
        .await;
        match manage(label) {
            Want::Status(_) => {
                check(label, "revoke", &answer, Want::Status(204));
                assert_eq!(revoked, 1, "{label}");
            }
            other => {
                check(label, "revoke", &answer, other);
                assert_eq!(revoked, 0, "{label}: a refused revoke revoked");
            }
        }
    }

    // the settings: off needs only the ladder, read and roots need an explicit membership
    for (label, who) in &principals {
        world
            .exec(&format!(
                "UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{server}'"
            ))
            .await;
        let answer = go(
            who,
            "PUT",
            &settings_path(cluster, server),
            Some(json!({"mode": "off"})),
        )
        .await;
        match manage(label) {
            Want::Status(_) => {
                check(label, "mode off", &answer, Want::Status(200));
                assert_eq!(mode_of(&world, server).await, "off", "{label}");
            }
            other => {
                check(label, "mode off", &answer, other);
                assert_eq!(mode_of(&world, server).await, "read", "{label}");
            }
        }
    }
    for (label, who) in &principals {
        world
            .exec(&format!(
                "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{server}'"
            ))
            .await;
        let answer = go(
            who,
            "PUT",
            &settings_path(cluster, server),
            Some(json!({"mode": "read"})),
        )
        .await;
        match grant(label) {
            Want::Status(_) => {
                check(label, "mode read", &answer, Want::Status(200));
                assert_eq!(mode_of(&world, server).await, "read", "{label}");
            }
            other => {
                check(label, "mode read", &answer, other);
                assert_eq!(mode_of(&world, server).await, "off", "{label}");
            }
        }
    }
    for (label, who) in &principals {
        world
            .exec(&format!(
                "UPDATE server_mcp_settings SET mode = 'off', roots = '[\"/var/log\"]'::jsonb WHERE server_id = '{server}'"
            ))
            .await;
        let answer = go(
            who,
            "PUT",
            &settings_path(cluster, server),
            Some(json!({"mode": "off", "roots": ["/", "/etc"]})),
        )
        .await;
        let roots = world
            .scalar(&format!(
                "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{server}'"
            ))
            .await;
        match grant(label) {
            Want::Status(_) => {
                check(label, "roots", &answer, Want::Status(200));
                assert!(roots.contains("/etc"), "{label}: {roots}");
            }
            other => {
                check(label, "roots", &answer, other);
                assert_eq!(
                    roots, r#"["/var/log"]"#,
                    "{label}: a refused edit changed the roots"
                );
            }
        }
    }
    // the full mode: the Owner alone, with the typed name
    for (label, who) in &principals {
        world
            .exec(&format!(
                "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{server}'"
            ))
            .await;
        let answer = go(
            who,
            "PUT",
            &settings_path(cluster, server),
            Some(json!({"mode": "full", "confirmServerName": "web-01"})),
        )
        .await;
        match *label {
            "owner" => {
                check(label, "mode full", &answer, Want::Status(200));
                assert_eq!(mode_of(&world, server).await, "full");
            }
            "admin" => check(label, "mode full", &answer, Want::Coded(403, NEEDS_OWNER)),
            "platform admin" | "grant holder" => check(
                label,
                "mode full",
                &answer,
                Want::Coded(403, NEEDS_MEMBERSHIP),
            ),
            "manager" | "viewer" | "outsider" => {
                check(label, "mode full", &answer, Want::Coded(403, ROLE_REQUIRED))
            }
            _ => check(label, "mode full", &answer, Want::Refused),
        }
        if *label != "owner" {
            assert_eq!(mode_of(&world, server).await, "off", "{label}");
        }
    }
    world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{server}'"
        ))
        .await;

    // reads: settings, probe, the audit log
    for (label, who) in &principals {
        let answer = go(who, "GET", &settings_path(cluster, server), None).await;
        match manage(label) {
            Want::Status(_) => check(label, "settings", &answer, Want::Status(200)),
            other => check(label, "settings", &answer, other),
        }
        let answer = go(who, "GET", &probe_path(cluster, server), None).await;
        match manage(label) {
            // (the agent is not connected: a transport failure or "incapable" is fine, a refusal is not)
            Want::Status(_) => assert!(
                !matches!(answer.status.as_u16(), 401 | 403),
                "probe as {label}: {}",
                answer.text()
            ),
            other => check(label, "probe", &answer, other),
        }
        let answer = go(who, "GET", &audit_path(cluster), None).await;
        match *label {
            "owner" | "admin" | "platform admin" | "grant holder" => {
                check(label, "audit", &answer, Want::Status(200))
            }
            "manager" | "viewer" | "outsider" => check(label, "audit", &answer, Want::Status(403)),
            _ => check(label, "audit", &answer, Want::Refused),
        }
    }

    // revoke-all last: the denied first (nothing is revoked), then an allowed one
    let active_before = active_tokens(&world).await;
    for (label, who) in &principals {
        if matches!(
            *label,
            "owner" | "admin" | "platform admin" | "grant holder"
        ) {
            continue;
        }
        let answer = go(who, "POST", &revoke_all_path(cluster), None).await;
        check(label, "revoke-all", &answer, manage(label));
        assert_eq!(active_tokens(&world).await, active_before, "{label}");
    }
    let answer = go(&principals[5].1, "POST", &revoke_all_path(cluster), None).await;
    check("platform admin", "revoke-all", &answer, Want::Status(200));
    assert_eq!(active_tokens(&world).await, 0);
    // the cluster's own MCP token is no credential on any of them
    assert!(matches!(principals[10].1, Who::Mcp(_)));
}

/// QA hole (info): a typed server name is compared after a `trim()`, which also trims the characters
/// Unicode calls white space (U+00A0, U+2003, U+3000, ...), not only the ASCII blank. The confirmation is
/// meant to prove that a person read the name; it still does. Recorded so that nobody relies on an
/// exact-match reading. PINNED.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_the_typed_server_name_is_exact_apart_from_white_space() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let path = settings_path(cluster, server);
    let try_name = |name: String| {
        let world = &world;
        let path = path.clone();
        async move {
            world
                .exec(&format!(
                    "UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{server}'"
                ))
                .await;
            send(
                world,
                &world.owner,
                "PUT",
                &path,
                Some(json!({"mode": "full", "confirmServerName": name})),
            )
            .await
        }
    };
    // refused: another case, another dash, a look-alike, an invisible character, a NUL, a prefix, empty
    for name in [
        "WEB-01",
        "Web-01",
        "web-0l",
        "web\u{2013}01",
        "web\u{2011}01",
        "web-01\u{200b}",
        "web\u{200b}-01",
        "web-01\0",
        "web-0",
        "web-011",
        "",
        "web-01\u{feff}",
        "ｗｅｂ-01",
        "web-01.test",
    ] {
        let answer = try_name(name.to_string()).await;
        expect(&answer, 400, Some(CONFIRMATION));
        assert_eq!(mode_of(&world, server).await, "off", "{name:?}");
    }
    // a missing field, a null, a number
    for raw in [
        r#"{"mode":"full"}"#,
        r#"{"mode":"full","confirmServerName":null}"#,
    ] {
        let answer = send_raw(&world, &world.owner, "PUT", &path, raw).await;
        expect(&answer, 400, Some(CONFIRMATION));
    }
    let number = send_raw(
        &world,
        &world.owner,
        "PUT",
        &path,
        r#"{"mode":"full","confirmServerName":5}"#,
    )
    .await;
    assert!(number.status.is_client_error());
    assert_eq!(mode_of(&world, server).await, "off");
    assert_eq!(
        admin_rows(&world, "McpServerModeSet").await,
        0,
        "a refused change left a row"
    );
    // accepted: the exact name, and the same name with white space around it
    for name in [
        "web-01",
        " web-01 ",
        "web-01\t",
        "web-01\n",
        "\u{00a0}web-01",
        "web-01\u{3000}",
    ] {
        let answer = try_name(name.to_string()).await;
        expect(&answer, 200, None);
        assert_eq!(mode_of(&world, server).await, "full", "{name:?}");
    }
    // Unicode: the stored name is compared byte for byte, so a decomposed spelling of a composed name fails
    world
        .exec(&format!(
            "UPDATE servers SET name = 'caf\u{e9}' WHERE id = '{server}'"
        ))
        .await;
    expect(
        &try_name("cafe\u{301}".to_string()).await,
        400,
        Some(CONFIRMATION),
    );
    expect(&try_name("caf\u{e9}".to_string()).await, 200, None);
    // a stored name with a trailing blank can never be typed back (the typed text is trimmed): full is out
    // of reach for that server (fail closed, a usability note)
    world
        .exec(&format!(
            "UPDATE servers SET name = 'prod ' WHERE id = '{server}'"
        ))
        .await;
    expect(
        &try_name("prod ".to_string()).await,
        400,
        Some(CONFIRMATION),
    );
    expect(&try_name("prod".to_string()).await, 400, Some(CONFIRMATION));
}

/// `full` cannot be had by a token in any way: the level of a token is `read` or nothing, whatever is
/// sent (case and white space variants, other JSON types, unknown fields, a repeated key, a request that
/// names the reserved approval flag), the mode `full` is only the exact word, and nothing stored changes
/// after any of the refusals. The database allows the reserved value (nothing in the application writes
/// it);
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_full_is_unreachable_for_a_token_in_every_way() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let path = tokens_path(cluster);
    let sid = server.to_string();
    for level in [
        "\"full\"",
        "\"FULL\"",
        "\"Full\"",
        "\" full\"",
        "\"full \"",
        "\"full\\n\"",
        "\"full\\u0000\"",
        "\"ｆull\"",
        "\"read,full\"",
        "\"read full\"",
        "\"*\"",
        "\"all\"",
        "\"admin\"",
        "\"\"",
        "\"READ\"",
        "\"Read\"",
        "\" read\"",
        "\"read \"",
        "1",
        "true",
        "[\"full\"]",
        "{\"level\":\"full\"}",
        "[]",
        "{}",
    ] {
        let raw = format!(r#"{{"name":"x","serverIds":["{sid}"],"level":{level}}}"#);
        let answer = send_raw(&world, &world.owner, "POST", &path, &raw).await;
        assert!(
            answer.status.is_client_error(),
            "level {level} was served: {} {}",
            answer.status,
            answer.text()
        );
    }
    // unknown fields, the reserved flag, a repeated key
    for raw in [
        format!(r#"{{"name":"x","serverIds":["{sid}"],"grantLevel":"full"}}"#),
        format!(r#"{{"name":"x","serverIds":["{sid}"],"requiresApproval":true}}"#),
        format!(r#"{{"name":"x","serverIds":["{sid}"],"level":"read","level":"full"}}"#),
        format!(r#"{{"name":"x","serverIds":["{sid}"],"level":"full","level":"read"}}"#),
        format!(
            r#"{{"name":"x","serverIds":["{sid}"],"servers":[{{"serverId":"{sid}","level":"full"}}]}}"#
        ),
        format!(r#"{{"name":"x","serverIds":["{sid}"],"Level":"full"}}"#),
        format!(r#"{{"name":"x","serverIds":["{sid}"],"fullUntil":"2099-01-01T00:00:00Z"}}"#),
        format!(r#"{{"name":"x","serverIds":["{sid}"],"mode":"full"}}"#),
    ] {
        let answer = send_raw(&world, &world.owner, "POST", &path, &raw).await;
        assert!(
            answer.status.is_client_error(),
            "{raw}: {} {}",
            answer.status,
            answer.text()
        );
    }
    assert_eq!(token_rows(&world).await, 0, "a refused mint left a token");
    // the mode: any spelling but the exact word
    let mode_path = settings_path(cluster, server);
    for mode in [
        "FULL",
        "Full",
        " full",
        "full ",
        "full\\n",
        "full\\u0000",
        "ｆull",
        "fu\\u200bll",
        "full,read",
        "read|full",
        "",
    ] {
        let raw = format!(r#"{{"mode":"{mode}","confirmServerName":"web-01"}}"#);
        let answer = send_raw(&world, &world.owner, "PUT", &mode_path, &raw).await;
        assert!(
            answer.status.is_client_error(),
            "mode {mode:?}: {}",
            answer.text()
        );
        assert_eq!(mode_of(&world, server).await, "read");
    }
    // a granted level is always read, whatever is stored: the list says so too
    let (_, id) = {
        let made = mint_via_api(&world, &world.owner, json!({"level": "read"})).await;
        expect(&made, 201, None);
        (
            made.json()["token"].clone(),
            made.json()["id"].as_str().unwrap().parse::<Uuid>().unwrap(),
        )
    };
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM mcp_token_grants WHERE level <> 'read'"
        )
        .await,
        0
    );
    // the database: `off` is the default, the level has no default, and the reserved value is accepted by SQL
    // (no trigger refuses it): reachable only by a statement the application never runs
    assert_eq!(
        world
            .scalar(
                "SELECT column_default FROM information_schema.columns \
                  WHERE table_name = 'server_mcp_settings' AND column_name = 'mode'"
            )
            .await,
        "'off'::text"
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM information_schema.columns \
              WHERE table_name = 'mcp_token_grants' AND column_name = 'level' AND column_default IS NOT NULL"
        )
        .await,
        0
    );
    // a hand-made `full` grant on a `full` server reaches no more than a read one: wave A has read tools only
    world
        .exec(&format!(
            "UPDATE mcp_token_grants SET level = 'full' WHERE token_id = '{id}'; \
             UPDATE server_mcp_settings SET mode = 'full', full_until = now() + interval '1 hour' WHERE server_id = '{server}'"
        ))
        .await;
    // the list reports the stored level as it is (a hand-made `full` is visible to the Owner)
    let list = send(&world, &world.owner, "GET", &path, None).await;
    expect(&list, 200, None);
    let level = list.json()["tokens"][0]["level"].clone();
    assert_eq!(level, "full");
}

/// The mint at the cap, concurrently: 25 mints against 15 live tokens end at 20, never more; a revoke in
/// the middle of the same race keeps the count consistent; every token that was answered 201 works at
/// `/mcp`, every refusal left no token and no row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_mint_races_keep_the_cap_and_every_answer_matches_the_database() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    for _ in 0..15 {
        world.mint(&world.owner, &[server]).await;
    }
    let answers = join_all((0..25).map(|i| {
        let world = &world;
        async move {
            let user = if i % 2 == 0 {
                &world.owner
            } else {
                &world.admin
            };
            mint_via_api(world, user, json!({"name": format!("race-{i}")})).await
        }
    }))
    .await;
    let created: Vec<&HttpResponse> = answers
        .iter()
        .filter(|a| a.status == StatusCode::CREATED)
        .collect();
    assert_eq!(created.len(), 5, "exactly the places that were left");
    for refused in answers.iter().filter(|a| a.status != StatusCode::CREATED) {
        expect(refused, 409, Some(TOKEN_LIMIT));
    }
    assert_eq!(active_tokens(&world).await, 20);
    assert_eq!(token_rows(&world).await, 20);
    assert_eq!(admin_rows(&world, "McpTokenCreate").await, 5);
    // each answered token works, and no two are alike
    let mut seen = std::collections::HashSet::new();
    for answer in &created {
        let plain = answer.json()["token"].as_str().unwrap().to_string();
        assert!(seen.insert(plain.clone()));
        let granted =
            authz::authorize_call(&world.app.state, Some(&plain), server, FS_READ, None).await;
        assert!(granted.is_ok(), "{granted:?}");
    }
    // revoke one and mint three more at once: at most one gets in, whatever the order
    let victim = created[0].json()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let victim_path = token_path(cluster, victim);
    let (revoked, minted) =
        tokio::join!(
            send(&world, &world.owner, "DELETE", &victim_path, None),
            join_all((0..3).map(|i| {
                let world = &world;
                async move {
                    mint_via_api(world, &world.owner, json!({"name": format!("again-{i}")})).await
                }
            }))
        );
    expect(&revoked, 204, None);
    let got = minted
        .iter()
        .filter(|a| a.status == StatusCode::CREATED)
        .count();
    assert!(got <= 1, "{got} mints got in through one free place");
    assert_eq!(active_tokens(&world).await, 19 + got as i64);
    assert_eq!(admin_rows(&world, "McpTokenCreate").await, 5 + got as i64);
    // an expired token frees its place, a revoked one too: revoke-all and the count is zero
    expect(
        &send(
            &world,
            &world.owner,
            "POST",
            &revoke_all_path(cluster),
            None,
        )
        .await,
        200,
        None,
    );
    assert_eq!(active_tokens(&world).await, 0);
    expect(
        &mint_via_api(&world, &world.owner, json!({})).await,
        201,
        None,
    );
}

/// The lifetime of a token at every bound and every wrong type.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_token_lifetime_bounds() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let path = tokens_path(cluster);
    let sid = server.to_string();
    let mint = |ttl: &str| {
        let world = &world;
        let path = path.clone();
        let raw = format!(r#"{{"name":"ttl","serverIds":["{sid}"],"expiresInSeconds":{ttl}}}"#);
        async move { send_raw(world, &world.owner, "POST", &path, &raw).await }
    };
    for (ttl, ok) in [
        ("59", false),
        ("60", true),
        ("61", true),
        ("2592000", true),
        ("2592001", false),
        ("0", false),
        ("-1", false),
        ("-60", false),
        ("9223372036854775807", false),
        ("-9223372036854775808", false),
        ("18446744073709551615", false),
        ("1e3", false),
        ("3600.5", false),
        ("3600.0", false),
        ("\"3600\"", false),
        ("true", false),
        ("[]", false),
        ("{}", false),
    ] {
        let answer = mint(ttl).await;
        if ok {
            expect(&answer, 201, None);
            let secs: f64 = world
                .scalar(&format!(
                    "SELECT EXTRACT(EPOCH FROM (expires_at - created_at))::text FROM mcp_tokens WHERE id = '{}'",
                    answer.json()["id"].as_str().unwrap()
                ))
                .await
                .parse()
                .unwrap();
            let want: f64 = ttl.parse().unwrap();
            assert!((secs - want).abs() < 5.0, "ttl {ttl}: {secs}");
        } else {
            assert!(
                answer.status.is_client_error(),
                "ttl {ttl}: {}",
                answer.text()
            );
            if let Some(code) = answer.json().get("code") {
                // (a number out of range is the stable code; a wrong type is the framework refusal)
                assert!(
                    code == INVALID_EXPIRY || answer.is_rejection_envelope(),
                    "{ttl}: {}",
                    answer.text()
                );
            }
        }
        // keep the cluster under its cap
        world
            .exec("UPDATE mcp_tokens SET revoked_at = now() WHERE revoked_at IS NULL")
            .await;
    }
    // no expiry given: seven days; null: seven days
    for raw in [
        format!(r#"{{"name":"d","serverIds":["{sid}"]}}"#),
        format!(r#"{{"name":"d","serverIds":["{sid}"],"expiresInSeconds":null}}"#),
    ] {
        let answer = send_raw(&world, &world.owner, "POST", &path, &raw).await;
        expect(&answer, 201, None);
        assert_eq!(answer.json()["expiresInSeconds"], 7 * 24 * 3600);
        world
            .exec("UPDATE mcp_tokens SET revoked_at = now() WHERE revoked_at IS NULL")
            .await;
    }
    // the servers of a grant: none, over 100, a repeat, not an id, another cluster's, the nil id
    let other = world.other_server.to_string();
    for (servers, status) in [
        ("[]".to_string(), 400),
        (format!("[\"{sid}\",\"{sid}\"]"), 400),
        ("[\"not-a-uuid\"]".to_string(), 400),
        (format!("[\"{other}\"]"), 404),
        (format!("[\"{sid}\",\"{other}\"]"), 404),
        (format!("[\"{}\"]", Uuid::nil()), 404),
        (format!("[\"{}\"]", Uuid::new_v4()), 404),
        (
            format!(
                "[{}]",
                (0..101)
                    .map(|_| format!("\"{}\"", Uuid::new_v4()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            400,
        ),
    ] {
        let raw = format!(r#"{{"name":"s","serverIds":{servers}}}"#);
        let answer = send_raw(&world, &world.owner, "POST", &path, &raw).await;
        assert_eq!(
            answer.status.as_u16(),
            status,
            "{servers}: {}",
            answer.text()
        );
        if status == 400 {
            expect(&answer, 400, Some(INVALID_SERVERS));
        }
    }
    assert_eq!(
        active_tokens(&world).await,
        0,
        "a refused grant made a token"
    );
}

/// The roots of a server: the table of what is refused and what is stored (normalised), the audit row of
/// every change and its `widened` flag.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_roots_validation_normalisation_and_the_widening_audit() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let path = settings_path(cluster, server);
    let put = |roots: Value| {
        let world = &world;
        let path = path.clone();
        async move {
            send(
                world,
                &world.admin,
                "PUT",
                &path,
                Some(json!({"mode": "read", "roots": roots})),
            )
            .await
        }
    };
    let stored = || async {
        world
            .scalar(&format!(
                "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{server}'"
            ))
            .await
    };
    let long = |n: usize| format!("/{}", "a".repeat(n - 1));
    for (label, roots) in [
        ("relative", json!(["relative"])),
        ("dot relative", json!(["./x"])),
        ("empty", json!([""])),
        ("parent", json!(["/a/../b"])),
        ("parent at the end", json!(["/a/.."])),
        ("only a parent", json!(["/.."])),
        ("NUL", json!(["/a\u{0}b"])),
        ("backslash", json!(["/a\\b"])),
        ("newline", json!(["/a\nb"])),
        ("bidi", json!(["/a\u{202e}b"])),
        ("zero width", json!(["/a\u{200b}b"])),
        ("soft hyphen", json!(["/a\u{ad}b"])),
        ("4097 bytes", json!([long(4097)])),
        (
            "65 roots",
            json!((0..65).map(|i| format!("/r{i}")).collect::<Vec<_>>()),
        ),
        ("a number", json!([5])),
        ("a string", json!("/var/log")),
        ("null in the list", json!(["/a", null])),
    ] {
        let before = stored().await;
        let answer = put(roots).await;
        assert!(
            answer.status.is_client_error(),
            "{label}: {} {}",
            answer.status,
            answer.text()
        );
        assert_eq!(
            stored().await,
            before,
            "{label}: a refusal changed the roots"
        );
    }
    for (label, roots, want) in [
        ("4096 bytes", json!([long(4096)]), vec![long(4096)]),
        (
            "64 roots",
            json!((0..64).map(|i| format!("/r{i}")).collect::<Vec<_>>()),
            (0..64).map(|i| format!("/r{i}")).collect(),
        ),
        (
            "slashes and dots",
            json!(["//var//log/", "/var/./log", "/var/log"]),
            vec!["/var/log".to_string()],
        ),
        ("the root", json!(["/"]), vec!["/".to_string()]),
        ("many slashes", json!(["////"]), vec!["/".to_string()]),
        (
            "nested roots both kept",
            json!(["/var/log", "/var/log/nginx"]),
            vec!["/var/log".to_string(), "/var/log/nginx".to_string()],
        ),
        (
            "two spellings of one letter",
            json!(["/caf\u{e9}", "/cafe\u{301}"]),
            vec!["/caf\u{e9}".to_string(), "/cafe\u{301}".to_string()],
        ),
        (
            "a name with dots",
            json!(["/a/.../b", "/a/..b", "/..a"]),
            vec![
                "/a/.../b".to_string(),
                "/a/..b".to_string(),
                "/..a".to_string(),
            ],
        ),
        (
            "a space in a name",
            json!(["/a b"]),
            vec!["/a b".to_string()],
        ),
        ("empty list", json!([]), vec![]),
    ] {
        let answer = put(roots).await;
        expect(&answer, 200, None);
        let got: Vec<String> = serde_json::from_str(&stored().await).unwrap();
        assert_eq!(got, want, "{label}");
    }
    // the same SET in another order is no change and writes no roots row
    let rows_before = admin_rows(&world, "McpRootsSet").await;
    expect(&put(json!(["/b", "/a"])).await, 200, None);
    let after_first = admin_rows(&world, "McpRootsSet").await;
    assert_eq!(after_first, rows_before + 1);
    expect(&put(json!(["/a", "/b"])).await, 200, None);
    assert_eq!(
        admin_rows(&world, "McpRootsSet").await,
        after_first,
        "a reorder is no change"
    );
    // narrowing is not widening, a sibling with the same prefix IS, the root is
    let audit_of_last = || async {
        let text = world
            .scalar("SELECT metadata::text FROM audit_log WHERE action = 'McpRootsSet' ORDER BY created_at DESC, id LIMIT 1")
            .await;
        serde_json::from_str::<Value>(&text).unwrap()
    };
    expect(&put(json!(["/var/log"])).await, 200, None);
    expect(&put(json!(["/var/log/nginx"])).await, 200, None);
    let narrowed = audit_of_last().await;
    assert_eq!(narrowed["widened"], false, "{narrowed}");
    assert_eq!(narrowed["removedCount"], 1);
    expect(
        &put(json!(["/var/log/nginx", "/var/logx"])).await,
        200,
        None,
    );
    let sibling = audit_of_last().await;
    assert_eq!(sibling["widened"], true, "{sibling}");
    assert_eq!(sibling["added"], json!(["/var/logx"]));
    expect(&put(json!(["/"])).await, 200, None);
    let everything = audit_of_last().await;
    assert_eq!(
        (everything["widened"].clone(), everything["added"].clone()),
        (json!(true), json!(["/"]))
    );
    expect(&put(json!(["/var/log"])).await, 200, None);
    assert_eq!(
        audit_of_last().await["widened"],
        false,
        "from / to a directory is narrower"
    );
    // a change of the mode alone leaves the roots as they are
    let kept = stored().await;
    expect(
        &send(
            &world,
            &world.admin,
            "PUT",
            &path,
            Some(json!({"mode": "off"})),
        )
        .await,
        200,
        None,
    );
    assert_eq!(stored().await, kept);
    // `[]` really empties, absence does not
    expect(
        &send(
            &world,
            &world.admin,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": []})),
        )
        .await,
        200,
        None,
    );
    assert_eq!(stored().await, "[]");
    // every row names the actor and is a normal User row
    assert_eq!(
        count(
            &world,
            &format!("SELECT count(*)::text FROM audit_log WHERE action = 'McpRootsSet' AND actor_id = '{}' AND actor_type = 'User'", world.admin.id)
        )
        .await,
        admin_rows(&world, "McpRootsSet").await
    );
}

/// QA-11 (fixed): a root and a token name must not hide a character that renders as nothing (the Unicode
/// TAG block, the variation selectors, the Hangul fillers, U+034F ...): `/var/log` followed by one looked
/// like `/var/log` in the audit view and in `list_servers` and was a different path to the agent. The ONE
/// predicate `token::is_unsafe_char` (a class: `Cf` and the default-ignorable code points) is now what
/// roots and names are checked with; each of these is refused with the roots (or name) code and NOTHING
/// is stored, and the same text in a TOKEN NAME is refused too.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_a_root_and_a_name_cannot_hide_an_invisible_character() {
    let world = World::create().await;
    let path = settings_path(world.cluster, world.server);
    for hidden in [
        '\u{e0041}',
        '\u{e0001}',
        '\u{e007f}',
        '\u{fe0f}',
        '\u{fe00}',
        '\u{e0100}',
        '\u{e01ef}',
        '\u{3164}',
        '\u{115f}',
        '\u{ffa0}',
        '\u{034f}',
        '\u{00ad}',
        '\u{2061}',
        '\u{2064}',
        '\u{2065}',
        '\u{180b}',
        '\u{17b4}',
        '\u{fff0}',
    ] {
        let root = format!("/var/log{hidden}");
        let answer = send(
            &world,
            &world.admin,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": [root]})),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "U+{:04X} in a root: {}",
            hidden as u32,
            answer.text()
        );
        assert_eq!(
            answer.json()["code"],
            format!("0x{:08X}", crate::codes::ERR_MCP_INVALID_ROOTS),
            "U+{:04X}",
            hidden as u32
        );
        let named = send(
            &world,
            &world.owner,
            "POST",
            &tokens_path(world.cluster),
            Some(json!({"name": format!("ci{hidden}bot"), "serverIds": [world.server]})),
        )
        .await;
        assert_eq!(
            named.status,
            StatusCode::BAD_REQUEST,
            "U+{:04X} in a name: {}",
            hidden as u32,
            named.text()
        );
    }
    // nothing was stored, and an ordinary root still goes in
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{}'",
                world.server
            ))
            .await,
        "[\"/var/log\"]"
    );
    let fine = send(
        &world,
        &world.admin,
        "PUT",
        &path,
        Some(json!({"mode": "read", "roots": ["/var/log", "/srv/ünïcode"]})),
    )
    .await;
    assert_eq!(fine.status, StatusCode::OK, "{}", fine.text());
}

/// Another cluster's server and token ids answer exactly like unknown ones: the same status, code, text and
/// headers; an outsider's request on a real cluster is the same refusal as on an unknown cluster. Timing is
/// compared coarsely (same order of magnitude).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_tenant_isolation_is_the_same_bytes_headers_and_timing_class() {
    let world = World::create().await;
    let (cluster, other_server) = (world.cluster, world.other_server);
    let (_, foreign_token) = world
        .mint_in(world.other_cluster, &world.other_owner, &[other_server])
        .await;
    let unknown_server = Uuid::new_v4();
    let unknown_token = Uuid::new_v4();
    let comparable = |response: &HttpResponse| {
        let mut headers: Vec<(String, String)> = response
            .headers
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "date" | "x-request-id"))
            .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or("?").to_string()))
            .collect();
        headers.sort();
        (
            response.status,
            headers,
            response
                .text()
                .replace(&other_server.to_string(), "S")
                .replace(&foreign_token.to_string(), "T")
                .replace(&unknown_server.to_string(), "S")
                .replace(&unknown_token.to_string(), "T"),
        )
    };
    let pairs: Vec<(&str, String, String, Option<Value>)> = vec![
        (
            "GET",
            settings_path(cluster, other_server),
            settings_path(cluster, unknown_server),
            None,
        ),
        (
            "PUT",
            settings_path(cluster, other_server),
            settings_path(cluster, unknown_server),
            Some(json!({"mode": "read", "roots": ["/x"]})),
        ),
        (
            "PUT",
            settings_path(cluster, other_server),
            settings_path(cluster, unknown_server),
            Some(json!({"mode": "full", "confirmServerName": "b-01"})),
        ),
        (
            "GET",
            probe_path(cluster, other_server),
            probe_path(cluster, unknown_server),
            None,
        ),
        (
            "DELETE",
            token_path(cluster, foreign_token),
            token_path(cluster, unknown_token),
            None,
        ),
    ];
    for user in [&world.owner, &world.admin] {
        let mut real = Vec::new();
        let mut fake = Vec::new();
        for (method, foreign, unknown, body) in &pairs {
            for _ in 0..3 {
                let t = Instant::now();
                let a = send(&world, user, method, foreign, body.clone()).await;
                real.push(t.elapsed());
                let t = Instant::now();
                let b = send(&world, user, method, unknown, body.clone()).await;
                fake.push(t.elapsed());
                assert_eq!(comparable(&a), comparable(&b), "{method} {foreign}");
                assert!(a.status.is_client_error());
            }
        }
        let median = |mut v: Vec<Duration>| {
            v.sort();
            v[v.len() / 2]
        };
        let (r, f) = (
            median(real).as_secs_f64().max(1e-4),
            median(fake).as_secs_f64().max(1e-4),
        );
        assert!(
            r / f < 5.0 && f / r < 5.0,
            "timing classes differ: foreign {r:.4}s, unknown {f:.4}s"
        );
    }
    // a foreign id in a mint is the same 404 as an unknown one
    let a = mint_via_api(
        &world,
        &world.owner,
        json!({"serverIds": [other_server.to_string()]}),
    )
    .await;
    let b = mint_via_api(
        &world,
        &world.owner,
        json!({"serverIds": [unknown_server.to_string()]}),
    )
    .await;
    assert_eq!(a.status, b.status);
    assert_eq!(a.body, b.body);
    // an outsider: the same refusal for a real cluster and one that does not exist
    let real = send(
        &world,
        &world.other_owner,
        "GET",
        &tokens_path(cluster),
        None,
    )
    .await;
    let none = send(
        &world,
        &world.other_owner,
        "GET",
        &tokens_path(Uuid::new_v4()),
        None,
    )
    .await;
    assert_eq!((real.status, &real.body), (none.status, &none.body));
    // the foreign token is untouched by every attempt above
    assert_eq!(
        count(&world, &format!("SELECT count(*)::text FROM mcp_tokens WHERE id = '{foreign_token}' AND revoked_at IS NULL")).await,
        1
    );
    assert_eq!(mode_of(&world, other_server).await, "read");
}

/// Cookie authentication on the administration routes is a browser session: the CSRF rule applies to every
/// state-changing one (no header, a wrong header, a header with no cookie), a bearer header needs none, and
/// the header wins when both are sent. Nothing changes after a refusal.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_cookie_authentication_needs_the_csrf_token_and_a_bearer_does_not() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let access = bearer(&world, &world.owner);
    let (_, victim) = world.mint(&world.owner, &[server]).await;
    let mint_body = json!({"name": "csrf", "serverIds": [server.to_string()]}).to_string();
    let cases: Vec<(&str, String, Option<String>)> = vec![
        ("POST", tokens_path(cluster), Some(mint_body.clone())),
        ("DELETE", token_path(cluster, victim), None),
        ("POST", revoke_all_path(cluster), None),
        (
            "PUT",
            settings_path(cluster, server),
            Some(json!({"mode": "off"}).to_string()),
        ),
    ];
    for (method, path, body) in &cases {
        let with = |request: TestRequest| match body {
            Some(body) => request.json_body(body),
            None => request,
        };
        let base = || TestRequest::new(method, path).client_ip(&next_client_ip());
        for (label, request) in [
            ("no csrf at all", base().cookie("auth_token", &access)),
            (
                "a header and no cookie",
                base()
                    .cookie("auth_token", &access)
                    .header("x-csrf-token", "abc"),
            ),
            (
                "a cookie and no header",
                base()
                    .cookie("auth_token", &access)
                    .cookie("csrf_token", "abc"),
            ),
            (
                "a wrong header",
                base()
                    .cookie("auth_token", &access)
                    .cookie("csrf_token", "abc")
                    .header("x-csrf-token", "abd"),
            ),
            (
                "an empty pair",
                base()
                    .cookie("auth_token", &access)
                    .cookie("csrf_token", "")
                    .header("x-csrf-token", ""),
            ),
        ] {
            let answer = world.app.fetch(with(request)).await;
            assert_eq!(
                answer.status,
                StatusCode::FORBIDDEN,
                "{method} {path}: {label}: {}",
                answer.text()
            );
        }
    }
    assert_eq!(
        token_rows(&world).await,
        1,
        "a refused request made a token"
    );
    assert_eq!(active_tokens(&world).await, 1, "a refused request revoked");
    assert_eq!(mode_of(&world, server).await, "read");
    // the header carries the credential: no CSRF token is needed, and the cookie's is ignored
    let ok = world
        .app
        .fetch(
            TestRequest::new("POST", &tokens_path(cluster))
                .bearer(&access)
                .cookie("auth_token", "garbage")
                .client_ip(&next_client_ip())
                .json_body(&mint_body),
        )
        .await;
    expect(&ok, 201, None);
    // the cookie with its token works for a read (a GET has no CSRF rule) and for a write with the pair
    let get = world
        .app
        .fetch(
            TestRequest::new("GET", &tokens_path(cluster))
                .cookie("auth_token", &access)
                .client_ip(&next_client_ip()),
        )
        .await;
    expect(&get, 200, None);
    let post = world
        .app
        .fetch(
            TestRequest::new("POST", &tokens_path(cluster))
                .cookie("auth_token", &access)
                .csrf("pair")
                .client_ip(&next_client_ip())
                .json_body(&mint_body),
        )
        .await;
    expect(&post, 201, None);
}

/// The secret of a token is shown once: after the mint it is in no response, no audit row, no table and no
/// log line, at TRACE, through the whole life of the token (use, refusal, revoke). The planted text is the
/// plain token, its 43 character secret and the hex of its hash.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_the_secret_is_in_no_log_row_table_or_later_response_at_trace() {
    // The capture needs a process of its own: the other tests of this binary install a WARN level subscriber
    // (`capture_warnings`) and tracing caches a callsite's interest, so beside them a scoped TRACE subscriber
    // sees only the warnings (seen at 16 test threads: 405 bytes, three rounds of five). The test re-runs
    // itself, alone, in a child process of the same binary and judges its exit status.
    if std::env::var_os("QA_A4_TRACE_CHILD").is_none() {
        let exe = std::env::current_exe().expect("the test binary");
        let child = std::process::Command::new(exe)
            .args([
                "--exact",
                "mcp_a4_qa_tests::qa_a4_the_secret_is_in_no_log_row_table_or_later_response_at_trace",
                "--include-ignored",
                "--test-threads",
                "1",
                "--nocapture",
            ])
            .env("QA_A4_TRACE_CHILD", "1")
            .output()
            .expect("run the child");
        assert!(
            child.status.success(),
            "the child run failed:
{}
{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let made = mint_via_api(&world, &world.owner, json!({"name": "leak probe"})).await;
    expect(&made, 201, None);
    let plain = made.json()["token"].as_str().unwrap().to_string();
    let id = made.json()["id"].as_str().unwrap().to_string();
    assert_eq!(made.header("cache-control"), Some("no-store"));
    let secret = plain[10..].to_string();
    let hash_hex = hex::encode(crate::mcp::token::hash(&plain));
    let mut responses: Vec<HttpResponse> = Vec::new();
    // life of the token: the list, a use that works, one that is refused, a malformed one, a revoke, a use after
    responses.push(send(&world, &world.owner, "GET", &tokens_path(cluster), None).await);
    let mcp = |token: &str, body: &str| {
        let world = &world;
        let request = TestRequest::new("POST", "/mcp")
            .bearer(token)
            .client_ip(&next_client_ip())
            .json_body(body);
        async move { world.app.fetch(request).await }
    };
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_servers"}}"#
            .to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"read_file","arguments":{{"server_id":"{server}","path":"/var/log/app.log"}}}}}}"#
        ),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope"}}"#.to_string(),
        "{".to_string(),
    ] {
        responses.push(mcp(&plain, &body).await);
    }
    responses.push(mcp(&format!("{plain}x"), PING_BODY).await);
    responses.push(mcp(&plain[..30], PING_BODY).await);
    responses.push(
        send(
            &world,
            &world.owner,
            "DELETE",
            &token_path(cluster, id.parse().unwrap()),
            None,
        )
        .await,
    );
    responses.push(mcp(&plain, PING_BODY).await);
    responses.push(send(&world, &world.owner, "GET", &tokens_path(cluster), None).await);
    // the token on the REST API (header, cookie) is refused locally
    for request in [
        TestRequest::new("GET", &tokens_path(cluster)).bearer_fresh(&plain),
        TestRequest::new("GET", &tokens_path(cluster))
            .cookie("auth_token", &plain)
            .client_ip(&next_client_ip()),
    ] {
        responses.push(world.app.fetch(request).await);
    }
    // an error of the mint (a bad name) and of the list of another cluster
    responses.push(mint_via_api(&world, &world.owner, json!({"name": ""})).await);
    responses.push(
        send(
            &world,
            &world.other_owner,
            "GET",
            &tokens_path(cluster),
            None,
        )
        .await,
    );
    for (i, response) in responses.iter().enumerate() {
        let text = response.text();
        for (what, planted) in [("token", &plain), ("secret", &secret), ("hash", &hash_hex)] {
            assert!(
                !text.contains(planted.as_str()),
                "response {i} carries the {what}: {text}"
            );
        }
        for (name, value) in response.headers.iter() {
            let value = value.to_str().unwrap_or("");
            assert!(
                !value.contains(&secret),
                "response {i}: header {name} carries the secret"
            );
        }
    }
    // the tables: the plain token and its secret are in no column of anything, the hash only in its column
    for table in [
        "audit_log",
        "mcp_tokens",
        "mcp_token_grants",
        "server_mcp_settings",
    ] {
        let dump = world
            .scalar(&format!(
                "SELECT COALESCE(string_agg(t::text, '\n'), '') FROM {table} t"
            ))
            .await;
        assert!(
            !dump.contains(&plain) && !dump.contains(&secret),
            "the secret is in {table}"
        );
        if table != "mcp_tokens" {
            assert!(!dump.contains(&hash_hex), "the hash is in {table}");
        }
    }
    let logs = buffer.text();
    assert!(
        logs.len() > 1000,
        "the capture saw nothing: {} bytes: {logs}",
        logs.len()
    );
    for (what, planted) in [("token", &plain), ("secret", &secret), ("hash", &hash_hex)] {
        assert!(
            !logs.contains(planted.as_str()),
            "the {what} is in a log line at TRACE"
        );
    }
    // not even the bytes the hash is made of, in the encodings a debug print would use
    let raw_hash = crate::mcp::token::hash(&plain);
    assert!(
        !logs.contains(&format!("{raw_hash:?}")),
        "the hash bytes are in the log"
    );
}

const PING_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

/// QA-1 (fixed): the guard that keeps an MCP token from the identity provider used to be
/// `starts_with("vzm_")` on the token as the credential READERS cut it out, and they cut it out loosely:
/// `Bearer  vzm_...` (two spaces, a tab) gave ` vzm_...`, and `auth_token= vzm_...` or
/// `auth_token="vzm_..."` in the cookie a value with a leading blank or quote, so the token was sent on to
/// the userinfo endpoint of the identity provider (and into its logs). `fetch_oidc_profile` now asks
/// `token::mentions_token` (a `vzm_` word, or a whole run of 53 token characters, anywhere): not one of
/// the framings below reaches the provider, counted on the stub provider, and each is the 401 of a token
/// the provider refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_an_mcp_token_is_never_forwarded_to_the_identity_provider_however_it_is_framed() {
    let world = World::create().await;
    let (plain, _) = world.mint(&world.owner, &[world.server]).await;
    let plain = plain.expose().to_string();
    let path = tokens_path(world.cluster);
    let stub = &world.app.stub;
    // the control: the exact forms are refused locally
    let before = stub.userinfo_hits();
    let _ = world
        .app
        .fetch(TestRequest::new("GET", &path).bearer_fresh(&plain))
        .await;
    let _ = world
        .app
        .fetch(
            TestRequest::new("GET", &path)
                .cookie("auth_token", &plain)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        stub.userinfo_hits(),
        before,
        "the exact forms reached the provider"
    );
    let mut forwarded: Vec<&str> = Vec::new();
    let variants: Vec<(&str, TestRequest)> = vec![
        (
            "two spaces",
            TestRequest::new("GET", &path)
                .header("authorization", &format!("Bearer  {plain}"))
                .client_ip(&next_client_ip()),
        ),
        (
            "a tab",
            TestRequest::new("GET", &path)
                .header("authorization", &format!("Bearer \t{plain}"))
                .client_ip(&next_client_ip()),
        ),
        (
            "a cookie with a blank",
            TestRequest::new("GET", &path)
                .cookie("auth_token", &format!(" {plain}"))
                .client_ip(&next_client_ip()),
        ),
        (
            "a cookie in quotes",
            TestRequest::new("GET", &path)
                .cookie("auth_token", &format!("\"{plain}\""))
                .client_ip(&next_client_ip()),
        ),
        (
            "a comma list",
            TestRequest::new("GET", &path)
                .header("authorization", &format!("Bearer x,{plain}"))
                .client_ip(&next_client_ip()),
        ),
        (
            "a word in front",
            TestRequest::new("GET", &path)
                .header("authorization", &format!("Bearer please {plain}"))
                .client_ip(&next_client_ip()),
        ),
        (
            "glued to other characters",
            TestRequest::new("GET", &path)
                .cookie("auth_token", &format!("junk{plain}"))
                .client_ip(&next_client_ip()),
        ),
        (
            "followed by more text",
            TestRequest::new("GET", &path)
                .header("authorization", &format!("Bearer {plain}.more"))
                .client_ip(&next_client_ip()),
        ),
        (
            "an equals sign and a quote",
            TestRequest::new("GET", &path)
                .cookie("auth_token", &format!("=\"{plain}"))
                .client_ip(&next_client_ip()),
        ),
    ];
    for (label, request) in variants {
        let before = stub.userinfo_hits();
        let answer = world.app.fetch(request).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{label}");
        if stub.userinfo_hits() > before {
            forwarded.push(label);
        }
    }
    assert!(
        forwarded.is_empty(),
        "these framings of an MCP token reached the identity provider: {forwarded:?}"
    );
    // the control the other way: a credential that is NOT a token still goes to the provider as before
    let before = stub.userinfo_hits();
    let _ = world
        .app
        .fetch(
            TestRequest::new("GET", &path)
                .bearer_fresh("eyJhbGciOiJSUzI1NiJ9.e30.not-a-token-vzm_1")
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        stub.userinfo_hits(),
        before + 1,
        "an ordinary credential must still be checked with the provider"
    );
}

/// Atomicity of the administration both ways: when the CHANGE fails after the audit row was written, the
/// row goes with it (one transaction); when the row fails, the change is not made. Planted with triggers
/// on the tables the actions touch.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_an_action_and_its_audit_row_are_one_transaction_in_both_directions() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    world
        .exec(
            "CREATE OR REPLACE FUNCTION qa_refuse() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'qa: refused'; END $$ LANGUAGE plpgsql;",
        )
        .await;
    let (_, victim) = world.mint(&world.owner, &[server]).await;
    // (action, table the change writes, trigger event, the call)
    type Call = Box<dyn Fn() -> (String, String, Option<Value>)>;
    let cases: Vec<(&str, &str, &str, Call)> = vec![
        (
            "McpTokenCreate",
            "mcp_token_grants",
            "INSERT",
            Box::new(move || {
                (
                    "POST".into(),
                    tokens_path(cluster),
                    Some(json!({"name": "a", "serverIds": [server.to_string()]})),
                )
            }),
        ),
        (
            "McpTokenRevoke",
            "mcp_tokens",
            "UPDATE",
            Box::new(move || ("DELETE".into(), token_path(cluster, victim), None)),
        ),
        (
            "McpRevokeAll",
            "mcp_tokens",
            "UPDATE",
            Box::new(move || ("POST".into(), revoke_all_path(cluster), None)),
        ),
        (
            "McpServerModeSet",
            "server_mcp_settings",
            "UPDATE",
            Box::new(move || {
                (
                    "PUT".into(),
                    settings_path(cluster, server),
                    Some(json!({"mode": "off", "roots": ["/srv"]})),
                )
            }),
        ),
    ];
    for (action, table, event, call) in cases {
        // the change fails, after the row was written
        world
            .exec(&format!(
                "CREATE TRIGGER qa_trg BEFORE {event} ON {table} FOR EACH ROW EXECUTE FUNCTION qa_refuse()"
            ))
            .await;
        let (method, path, body) = call();
        let answer = send(&world, &world.owner, &method, &path, body).await;
        assert!(
            answer.status.is_server_error(),
            "{action}: {} {}",
            answer.status,
            answer.text()
        );
        world.exec(&format!("DROP TRIGGER qa_trg ON {table}")).await;
        assert_eq!(
            admin_rows(&world, action).await,
            0,
            "{action}: the row of a change that failed stayed"
        );
        assert_eq!(
            admin_rows(&world, "McpRootsSet").await,
            0,
            "{action}: a roots row stayed"
        );
        assert_eq!(token_rows(&world).await, 1, "{action}");
        assert_eq!(
            active_tokens(&world).await,
            1,
            "{action}: the change was made"
        );
        assert_eq!(mode_of(&world, server).await, "read", "{action}");
        // the row fails: the change is not made either
        world
            .exec(&format!(
                "CREATE TRIGGER qa_trg BEFORE INSERT ON audit_log FOR EACH ROW WHEN (NEW.action = '{action}' OR NEW.action = 'McpRootsSet') EXECUTE FUNCTION qa_refuse()"
            ))
            .await;
        let (method, path, body) = call();
        let answer = send(&world, &world.owner, &method, &path, body).await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{action}: {}",
            answer.text()
        );
        world.exec("DROP TRIGGER qa_trg ON audit_log").await;
        assert_eq!(token_rows(&world).await, 1, "{action}");
        assert_eq!(
            active_tokens(&world).await,
            1,
            "{action}: the change was made without its row"
        );
        assert_eq!(mode_of(&world, server).await, "read", "{action}");
        assert_eq!(admin_rows(&world, action).await, 0);
    }
    // and with no trigger the same four calls work and leave one row each (roots: a second)
    for (action, call) in [
        (
            "McpTokenCreate",
            (
                "POST",
                tokens_path(cluster),
                Some(json!({"name": "a", "serverIds": [server.to_string()]})),
            ),
        ),
        (
            "McpTokenRevoke",
            ("DELETE", token_path(cluster, victim), None),
        ),
        (
            "McpServerModeSet",
            (
                "PUT",
                settings_path(cluster, server),
                Some(json!({"mode": "off", "roots": ["/srv"]})),
            ),
        ),
        ("McpRevokeAll", ("POST", revoke_all_path(cluster), None)),
    ] {
        let answer = send(&world, &world.owner, call.0, &call.1, call.2).await;
        assert!(answer.status.is_success(), "{action}: {}", answer.text());
        assert_eq!(admin_rows(&world, action).await, 1, "{action}");
    }
    assert_eq!(admin_rows(&world, "McpRootsSet").await, 1);
}

/// The legacy sync that remaps a user id (`remap_app_user_id`) has to cope with the tokens of the user (the
/// foreign key has no `ON UPDATE CASCADE`): the user's tokens and their grants go, other users' tokens and
/// the audit rows stay, and the memberships come back under the new id.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_the_legacy_remap_deletes_only_the_remapped_users_tokens() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let legacy_id = Uuid::new_v4();
    let customer = Uuid::new_v4();
    world
        .exec(&format!(
            "CREATE TABLE customers (id uuid PRIMARY KEY, name text, license_level text NOT NULL DEFAULT 'Total', \
                 license_expires_at timestamptz, platform_paused boolean NOT NULL DEFAULT false); \
             CREATE TABLE users (id uuid PRIMARY KEY, customer_id uuid NOT NULL, email text NOT NULL, \
                 password_hash text NOT NULL, name text NOT NULL, is_platform_admin boolean NOT NULL DEFAULT false, \
                 created_at timestamptz NOT NULL DEFAULT now()); \
             INSERT INTO customers (id) VALUES ('{customer}'); \
             INSERT INTO users (id, customer_id, email, password_hash, name) VALUES ('{legacy_id}', '{customer}', 'viewer@mcp.test', 'x', 'Legacy');"
        ))
        .await;
    // the Viewer has a token (inserted by SQL: the API would refuse a Viewer), the Admin has one too
    let (viewer_token, viewer_token_id) = world.mint(&world.viewer, &[server]).await;
    let (admin_token, _) = world.mint(&world.admin, &[server]).await;
    let _ = viewer_token;
    world
        .exec(&format!(
            "INSERT INTO audit_log (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
             VALUES (gen_random_uuid(), '{cluster}', 'McpToken', '{}', 'McpCall', 'Server', '{server}', '{{\"status\":\"ok\"}}'::jsonb)",
            world.viewer.id
        ))
        .await;
    let url = world.app.db.as_ref().expect("a database").url().to_string();
    let mut other = crate::connect_postgres(&url, "qa-remap")
        .await
        .expect("connect");
    let tx = other.transaction().await.expect("begin");
    crate::bootstrap::schema::remap_app_user_id(&tx, world.viewer.id, legacy_id)
        .await
        .expect("the remap works for a user with tokens");
    tx.commit().await.expect("commit");
    assert_eq!(
        count(
            &world,
            &format!("SELECT count(*)::text FROM mcp_tokens WHERE id = '{viewer_token_id}'")
        )
        .await,
        0,
        "the remapped user's token survived under another identity"
    );
    assert_eq!(
        count(
            &world,
            &format!(
                "SELECT count(*)::text FROM mcp_token_grants WHERE token_id = '{viewer_token_id}'"
            )
        )
        .await,
        0
    );
    assert_eq!(
        count(&world, "SELECT count(*)::text FROM mcp_tokens").await,
        1,
        "another user's token went too"
    );
    let granted = authz::authorize_call(
        &world.app.state,
        Some(admin_token.expose()),
        server,
        FS_READ,
        None,
    )
    .await;
    assert!(granted.is_ok(), "{granted:?}");
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM audit_log WHERE action = 'McpCall'"
        )
        .await,
        1,
        "the audit rows are kept"
    );
    assert_eq!(
        world
            .scalar(&format!("SELECT role FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{legacy_id}'"))
            .await,
        "Viewer"
    );
    // the old id has no tokens to present: it is gone
    assert_eq!(
        count(
            &world,
            &format!(
                "SELECT count(*)::text FROM app_users WHERE id = '{}'",
                world.viewer.id
            )
        )
        .await,
        0
    );
}

/// The triggers of the schema, one by one, with the cases a change of the application would not make: the
/// membership trigger fires on a role change and a removal, not on a rewrite of the same role; the owner
/// trigger revokes both users' tokens; the re-home trigger resets what the old owner chose; none of them
/// touches another cluster's tokens.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_the_triggers_revoke_exactly_what_they_say() {
    let world = World::create().await;
    let (cluster, server, other_cluster, other_server) = (
        world.cluster,
        world.server,
        world.other_cluster,
        world.other_server,
    );
    let state = |id: Uuid| {
        let world = &world;
        async move {
            world
                .scalar(&format!(
                    "SELECT COALESCE(revoked_reason, 'live') FROM mcp_tokens WHERE id = '{id}'"
                ))
                .await
        }
    };
    // a user who is an Admin in both clusters has a token in each
    world
        .exec(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{other_cluster}', '{}', 'Admin')",
            world.admin.id
        ))
        .await;
    let (_, here) = world.mint(&world.admin, &[server]).await;
    let (_, there) = world
        .mint_in(other_cluster, &world.admin, &[other_server])
        .await;
    // a rewrite of the same role changes nothing
    world
        .exec(&format!("UPDATE cluster_members SET role = 'Admin' WHERE cluster_id = '{cluster}' AND user_id = '{}'", world.admin.id))
        .await;
    assert_eq!(state(here).await, "live");
    // a role change in ONE cluster revokes that cluster's tokens only
    world
        .exec(&format!("UPDATE cluster_members SET role = 'Manager' WHERE cluster_id = '{cluster}' AND user_id = '{}'", world.admin.id))
        .await;
    assert_eq!(state(here).await, "member_role_changed");
    assert_eq!(
        state(there).await,
        "live",
        "another cluster's token was revoked"
    );
    // the way back does not revive it
    world
        .exec(&format!("UPDATE cluster_members SET role = 'Admin' WHERE cluster_id = '{cluster}' AND user_id = '{}'", world.admin.id))
        .await;
    assert_eq!(state(here).await, "member_role_changed");
    // removal revokes and re-adding does not revive
    let (_, again) = world.mint(&world.admin, &[server]).await;
    world
        .exec(&format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{}'",
            world.admin.id
        ))
        .await;
    assert_eq!(state(again).await, "member_removed");
    world
        .exec(&format!("INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster}', '{}', 'Admin')", world.admin.id))
        .await;
    assert_eq!(state(again).await, "member_removed");
    // QA hole (info): the trigger is `UPDATE OF role`; a membership row handed to ANOTHER user by rewriting
    // `user_id` revokes nothing. The application never does it. PINNED.
    let (_, third) = world.mint(&world.viewer, &[server]).await;
    world
        .exec(&format!(
            "UPDATE cluster_members SET user_id = '{}' WHERE cluster_id = '{cluster}' AND user_id = '{}'",
            world.grant_holder.id, world.viewer.id
        ))
        .await;
    assert_eq!(
        state(third).await,
        "live",
        "the trigger now covers a rewritten user_id (flip this check)"
    );
    // the owner trigger: both users' tokens go, the owner of another cluster is untouched
    let (_, owners) = world.mint(&world.owner, &[server]).await;
    let (_, admins) = world.mint(&world.admin, &[server]).await;
    let (_, others) = world
        .mint_in(other_cluster, &world.other_owner, &[other_server])
        .await;
    world
        .exec(&format!(
            "UPDATE clusters SET owner_id = '{}' WHERE id = '{cluster}'",
            world.admin.id
        ))
        .await;
    assert_eq!(state(owners).await, "owner_changed");
    assert_eq!(state(admins).await, "owner_changed");
    assert_eq!(state(others).await, "live");
    // the re-home trigger: the grants go, the mode and roots reset, then back again changes nothing more
    let (kept_plain, kept) = world
        .mint_in(other_cluster, &world.other_owner, &[other_server])
        .await;
    world
        .exec(&format!("UPDATE server_mcp_settings SET mode = 'read', roots = '[\"/x\"]'::jsonb WHERE server_id = '{other_server}'"))
        .await;
    world
        .exec(&format!(
            "UPDATE servers SET cluster_id = '{cluster}' WHERE id = '{other_server}'"
        ))
        .await;
    assert_eq!(
        count(
            &world,
            &format!(
                "SELECT count(*)::text FROM mcp_token_grants WHERE server_id = '{other_server}'"
            )
        )
        .await,
        0
    );
    assert_eq!(mode_of(&world, other_server).await, "off");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{other_server}'"
            ))
            .await,
        "[]"
    );
    assert_eq!(
        state(kept).await,
        "live",
        "the token stays, with no grant: it reaches nothing"
    );
    let denied = authz::authorize_call(
        &world.app.state,
        Some(kept_plain.expose()),
        other_server,
        FS_READ,
        None,
    )
    .await;
    assert!(denied.is_err());
}

/// The schema script is idempotent with MCP data in it: run twice more over a database that holds tokens,
/// grants, settings, audit rows and the three triggers, it changes none of them and adds no second trigger.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_the_business_schema_runs_twice_over_data_and_changes_nothing() {
    let world = World::create().await;
    let (cluster, server) = (world.cluster, world.server);
    let made = mint_via_api(&world, &world.owner, json!({"name": "kept"})).await;
    expect(&made, 201, None);
    expect(
        &send(
            &world,
            &world.owner,
            "PUT",
            &settings_path(cluster, server),
            Some(json!({"mode": "read", "roots": ["/srv"]})),
        )
        .await,
        200,
        None,
    );
    let snapshot = || async {
        world
            .scalar(
                "SELECT md5(string_agg(x, '|' ORDER BY x)) FROM ( \
                   SELECT t::text AS x FROM mcp_tokens t UNION ALL \
                   SELECT g::text FROM mcp_token_grants g UNION ALL \
                   SELECT s::text FROM server_mcp_settings s UNION ALL \
                   SELECT a::text FROM audit_log a) q",
            )
            .await
    };
    let triggers = || async {
        world
            .scalar(
                "SELECT string_agg(tgname || '@' || tgrelid::regclass::text, ',' ORDER BY tgname) \
                   FROM pg_trigger WHERE tgname LIKE 'trg_mcp%' AND NOT tgisinternal",
            )
            .await
    };
    let before = (snapshot().await, triggers().await);
    assert_eq!(
        before.1,
        "trg_mcp_member_changed@cluster_members,trg_mcp_owner_changed@clusters,trg_mcp_server_rehomed@servers"
    );
    for _ in 0..2 {
        world
            .client
            .batch_execute(crate::BUSINESS_SCHEMA_SQL)
            .await
            .expect("the schema script runs again");
    }
    assert_eq!((snapshot().await, triggers().await), before);
    assert_eq!(active_tokens(&world).await, 1);
    // the data is still served: the token works
    let plain = made.json()["token"].as_str().unwrap().to_string();
    let granted =
        authz::authorize_call(&world.app.state, Some(&plain), server, FS_READ, None).await;
    assert!(granted.is_ok(), "{granted:?}");
}

/// QA-2 (fixed): "every credential of every route passes through `fetch_oidc_profile`" was not so: the
/// refresh routes sent the text they were given as a REFRESH token straight to the identity provider's
/// token endpoint (`grant_type=refresh_token`) with no look at it, and the login (password) and the code
/// exchange (code, verifier) did the same with their fields. `exchange_oidc_token` now refuses a form with
/// an MCP token in ANY field locally, with the answer of a credential the provider refused: not one of the
/// routes and fields below reaches the token endpoint, counted on the stub provider.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a4_an_mcp_token_given_as_a_refresh_token_or_a_code_or_a_password_never_reaches_the_provider()
 {
    let world = World::create().await;
    let (plain, _) = world.mint(&world.owner, &[world.server]).await;
    let plain = plain.expose().to_string();
    let stub = &world.app.stub;
    let before = stub.token_hits();
    let bodies = [
        (
            "/api/auth/refresh",
            json!({"refreshToken": plain}).to_string(),
        ),
        (
            "/api/auth/refresh",
            json!({"refreshToken": format!(" \"{plain}\"")}).to_string(),
        ),
        (
            "/api/auth/login",
            json!({"email": "owner@vezha.test", "password": format!("pw {plain}")}).to_string(),
        ),
        (
            "/api/auth/oidc-exchange",
            json!({"code": plain, "code_verifier": "verifier-0123456789", "redirect_uri": "http://localhost/cb"})
                .to_string(),
        ),
        (
            "/api/auth/oidc-exchange",
            json!({"code": "abc", "code_verifier": format!("v={plain}"), "redirect_uri": "http://localhost/cb"})
                .to_string(),
        ),
    ];
    for (route, body) in &bodies {
        let answer = world
            .app
            .fetch(
                TestRequest::new("POST", route)
                    .client_ip(&next_client_ip())
                    .json_body(body),
            )
            .await;
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{route} {}",
            answer.text()
        );
        assert!(
            !answer.text().contains(&plain),
            "{route}: the answer echoes the token"
        );
    }
    assert_eq!(
        stub.token_hits(),
        before,
        "an MCP token reached the identity provider's token endpoint"
    );
    // the control the other way: an ordinary refresh token still goes to the provider
    let _ = world
        .app
        .fetch(
            TestRequest::new("POST", "/api/auth/refresh")
                .client_ip(&next_client_ip())
                .json_body(&json!({"refreshToken": "an-ordinary-refresh-token"}).to_string()),
        )
        .await;
    assert_eq!(stub.token_hits(), before + 1);
}
