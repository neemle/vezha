//! The REST administration of MCP (VEZHA-25 A4), against a real Postgres and the real HTTP stack.
//!
//! The acceptance criteria of the slice, each a named test (database tier: `#[ignore]`, it needs
//! `VEZHA_TEST_DATABASE_URL`, see rust-backend/TESTING.md):
//!
//! * the Owner / Admin matrix on mode `full`, the typed server name, `read` and `off` for the principals
//!   that may manage (`full_is_the_owners_alone_and_asks_the_typed_server_name`,
//!   `read_is_set_by_owner_and_admin_and_off_by_every_principal_that_may_manage`,
//!   `the_platform_admin_and_the_grant_holder_may_list_and_revoke_but_not_mint_or_edit`);
//! * a token is shown once and never again, its lifetime (`a_token_is_shown_once_and_the_list_never_shows_it_again`,
//!   `the_lifetime_defaults_to_seven_days_and_is_refused_above_thirty`);
//! * revoke and revoke-all at the NEXT call (`revoke_and_revoke_all_take_effect_at_the_next_call`);
//! * 20 active tokens (`a_cluster_holds_at_most_twenty_active_tokens`, `concurrent_mints_cannot_pass_the_cap`);
//! * the audit row of every action, fail closed and atomic (`every_administrative_action_leaves_one_row_with_its_actor`,
//!   `when_the_audit_row_cannot_be_written_the_action_is_not_performed`);
//! * only the signed-in user (`an_mcp_token_and_an_anonymous_caller_are_no_credential_on_the_administration_routes`,
//!   `with_mcp_off_the_administration_routes_answer_404_and_change_nothing`);
//! * validation and roots (`every_input_is_validated_and_a_refusal_changes_nothing`,
//!   `the_roots_are_normalised_edited_by_an_admin_and_a_widening_is_audited`);
//! * tenant isolation (`another_clusters_server_and_token_answer_like_unknown_ones`);
//! * the probe (`the_probe_asks_a_capable_agent_and_never_an_incapable_one`).
//!
//! Every test has a database of its own (`World`), so nothing here reads or asserts a process-global
//! counter. The plain-tier checks of the pure functions are in `mcp/admin.rs`.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::enrolment_otp_tests::capture_warnings;
use crate::fake_agent::{AgentScript, FakeAgent, Ingress, Received, default_hello};
use crate::http_harness::{HttpResponse, TestRequest, next_client_ip};
use crate::mcp::authz::{self, Denial, FS_READ};
use crate::mcp_store_tests::World;
use crate::oidc_stub::SeedUser;
use crate::proto::v1 as grpc;

const ROLE_REQUIRED: &str = "0x00100017";
const NEEDS_MEMBERSHIP: &str = "0x00100018";
const NEEDS_OWNER: &str = "0x00100019";
const TOKEN_NOT_FOUND: &str = "0x0010001A";
const TOKEN_LIMIT: &str = "0x0010001B";
const CONFIRMATION: &str = "0x0010001C";
const INVALID_NAME: &str = "0x0010001D";
const INVALID_EXPIRY: &str = "0x0010001E";
const INVALID_ROOTS: &str = "0x0010001F";
const INVALID_MODE: &str = "0x00100020";
const INVALID_LEVEL: &str = "0x00100021";
const INVALID_SERVERS: &str = "0x00100022";
const INVALID_WINDOW: &str = "0x00100023";
const SERVER_NOT_FOUND: &str = "0x00100007";
const AUDIT_UNAVAILABLE: &str = "0x00100015";
const DISABLED: &str = "0x0010000F";

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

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

/// The access token of `user` (a platform admin's carries the admin claim, which the backend reads on
/// every request).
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

/// Asserts the status and, for an error, the stable code of the answer.
#[track_caller]
fn expect(response: &HttpResponse, status: u16, code: Option<&str>) {
    assert_eq!(response.status.as_u16(), status, "{}", response.text());
    if let Some(code) = code {
        assert_eq!(response.json()["code"], code, "{}", response.text());
    }
}

/// A new token of `user`: the status and the answer. `servers` default to the world's server.
async fn mint_via_api(world: &World, user: &SeedUser, name: &str, extra: Value) -> HttpResponse {
    let mut body = json!({"name": name, "serverIds": [world.server.to_string()]});
    if let (Some(base), Some(more)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    send(world, user, "POST", &tokens_path(world.cluster), Some(body)).await
}

/// `(plain token, id)` of a mint that must have worked.
#[track_caller]
fn minted(response: &HttpResponse) -> (String, Uuid) {
    expect(response, 201, None);
    let body = response.json();
    (
        body["token"].as_str().expect("the token").to_string(),
        body["id"].as_str().expect("the id").parse().expect("an id"),
    )
}

async fn mode_of(world: &World, server: Uuid) -> String {
    world
        .scalar(&format!(
            "SELECT COALESCE((SELECT mode FROM server_mcp_settings WHERE server_id = '{server}'), 'none')"
        ))
        .await
}

async fn count(world: &World, sql: &str) -> i64 {
    world.scalar(sql).await.parse().expect("a count")
}

async fn token_rows(world: &World) -> i64 {
    count(world, "SELECT count(*)::text FROM mcp_tokens").await
}

async fn audit_rows(world: &World, action: &str) -> Vec<tokio_postgres::Row> {
    world
        .client
        .query(
            "SELECT actor_id::text AS actor_id, actor_type, cluster_id::text AS cluster_id, \
                    resource_type, resource_id::text AS resource_id, metadata::text AS metadata, ip \
               FROM audit_log WHERE action = $1 ORDER BY created_at",
            &[&action],
        )
        .await
        .expect("read the audit rows")
}

async fn call_with(world: &World, plain: &str) -> Result<authz::Granted, Denial> {
    authz::authorize_call(&world.app.state, Some(plain), world.server, FS_READ, None).await
}

/// Makes the audit insert of one action fail (a CHECK constraint the row violates), and undoes it.
async fn plant_audit_failure(world: &World, action: &str) {
    world
        .exec(&format!(
            "ALTER TABLE audit_log ADD CONSTRAINT planted_audit_failure CHECK (action <> '{action}') NOT VALID"
        ))
        .await;
}

async fn unplant_audit_failure(world: &World) {
    world
        .exec("ALTER TABLE audit_log DROP CONSTRAINT planted_audit_failure")
        .await;
}

// ---------------------------------------------------------------------------
// the matrix on `full`, `read` and `off`
// ---------------------------------------------------------------------------

/// Mode `full` is the EXPLICIT cluster Owner's alone: an Admin is refused (`0x00100019`) even with the
/// right confirmation, the platform admin and the legacy grant holder (who rank Owner on the ladder but
/// are no member) are refused (`0x00100018`), a Viewer and an outsider are below Admin (`0x00100017`).
/// The Owner needs the typed server name, and the time box is 1 to 480 minutes. A refusal changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn full_is_the_owners_alone_and_asks_the_typed_server_name() {
    let world = World::create().await;
    let path = settings_path(world.cluster, world.server);
    let enable = json!({"mode": "full", "confirmServerName": "web-01"});
    assert_eq!(mode_of(&world, world.server).await, "read");
    capture_warnings();

    for (who, code) in [
        (&world.admin, NEEDS_OWNER),
        (&world.platform_admin, NEEDS_MEMBERSHIP),
        (&world.grant_holder, NEEDS_MEMBERSHIP),
        (&world.viewer, ROLE_REQUIRED),
        (&world.other_owner, ROLE_REQUIRED),
    ] {
        let response = send(&world, who, "PUT", &path, Some(enable.clone())).await;
        expect(&response, 403, Some(code));
        assert_eq!(
            mode_of(&world, world.server).await,
            "read",
            "{} changed the mode",
            who.email
        );
        // a role refusal is logged like every other one (`refuse_role`): one line, with the code
        let lines = capture_warnings()
            .text()
            .lines()
            .filter(|line| {
                line.contains("role gate refused the request")
                    && line.contains(&format!("user_id={} ", who.id))
                    && line.contains(&format!("code={code} "))
            })
            .count();
        assert_eq!(
            lines, 1,
            "{}: the refusal {code} was not logged once",
            who.email
        );
    }
    assert!(audit_rows(&world, "McpServerModeSet").await.is_empty());

    // the Owner: the typed name is required, and it must be the server's own
    for body in [
        json!({"mode": "full"}),
        json!({"mode": "full", "confirmServerName": ""}),
        json!({"mode": "full", "confirmServerName": "web-02"}),
        json!({"mode": "full", "confirmServerName": "WEB-01"}),
        json!({"mode": "full", "confirmServerName": "web-01-"}),
    ] {
        let response = send(&world, &world.owner, "PUT", &path, Some(body.clone())).await;
        expect(&response, 400, Some(CONFIRMATION));
        assert_eq!(mode_of(&world, world.server).await, "read", "{body}");
    }
    // the time box: 1 to 480 minutes, and it belongs to `full` only
    for minutes in [json!(0), json!(-1), json!(481), json!(100_000)] {
        let response = send(
            &world,
            &world.owner,
            "PUT",
            &path,
            Some(json!({"mode": "full", "confirmServerName": "web-01", "fullForMinutes": minutes})),
        )
        .await;
        expect(&response, 400, Some(INVALID_WINDOW));
    }
    let response = send(
        &world,
        &world.owner,
        "PUT",
        &path,
        Some(json!({"mode": "read", "fullForMinutes": 5})),
    )
    .await;
    expect(&response, 400, Some(INVALID_WINDOW));
    assert_eq!(mode_of(&world, world.server).await, "read");

    let response = send(&world, &world.owner, "PUT", &path, Some(enable.clone())).await;
    expect(&response, 200, None);
    let body = response.json();
    assert_eq!(
        (body["mode"].as_str(), body["effectiveMode"].as_str()),
        (Some("full"), Some("full"))
    );
    assert_eq!(body["fullActive"], true);
    assert!(body["fullUntil"].is_string());
    assert_eq!(mode_of(&world, world.server).await, "full");
    // the default box is 60 minutes (the database's clock)
    let seconds: i64 = world
        .scalar(&format!(
            "SELECT extract(epoch FROM full_until - updated_at)::bigint::text \
               FROM server_mcp_settings WHERE server_id = '{}'",
            world.server
        ))
        .await
        .parse()
        .unwrap();
    assert_eq!(seconds, 3600);
    // 480 minutes is the longest, and an Admin may always LOWER the mode (full -> read -> off)
    let response = send(
        &world,
        &world.owner,
        "PUT",
        &path,
        Some(json!({"mode": "full", "confirmServerName": " web-01 ", "fullForMinutes": 480})),
    )
    .await;
    expect(&response, 200, None);
    let response = send(
        &world,
        &world.admin,
        "PUT",
        &path,
        Some(json!({"mode": "read"})),
    )
    .await;
    expect(&response, 200, None);
    assert_eq!(mode_of(&world, world.server).await, "read");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT (full_until IS NULL)::text FROM server_mcp_settings WHERE server_id = '{}'",
                world.server
            ))
            .await,
        "true",
        "leaving full clears its time box"
    );
}

/// `read` is set by the Owner and by an explicit Admin; `off` (roots untouched) also by the platform admin
/// and the legacy grant holder, who may not enable anything; a Viewer and an outsider may do nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn read_is_set_by_owner_and_admin_and_off_by_every_principal_that_may_manage() {
    let world = World::create().await;
    let path = settings_path(world.cluster, world.server);
    let set = |mode: &'static str| json!({"mode": mode});

    for who in [&world.platform_admin, &world.grant_holder] {
        let response = send(&world, who, "PUT", &path, Some(set("off"))).await;
        expect(&response, 200, None);
        assert_eq!(mode_of(&world, world.server).await, "off", "{}", who.email);
        let response = send(&world, &world.owner, "PUT", &path, Some(set("read"))).await;
        expect(&response, 200, None);
    }
    for who in [&world.platform_admin, &world.grant_holder] {
        let response = send(&world, who, "PUT", &path, Some(set("read"))).await;
        expect(&response, 403, Some(NEEDS_MEMBERSHIP));
        // `off` WITH roots is an edit of the roots: not theirs either
        let response = send(
            &world,
            who,
            "PUT",
            &path,
            Some(json!({"mode": "off", "roots": ["/srv"]})),
        )
        .await;
        expect(&response, 403, Some(NEEDS_MEMBERSHIP));
        assert_eq!(mode_of(&world, world.server).await, "read", "{}", who.email);
    }
    for who in [&world.viewer, &world.other_owner] {
        for mode in ["off", "read"] {
            let response = send(&world, who, "PUT", &path, Some(set(mode))).await;
            expect(&response, 403, Some(ROLE_REQUIRED));
        }
    }
    assert_eq!(mode_of(&world, world.server).await, "read");

    // the explicit Admin and the Owner: off and read, both ways
    for who in [&world.admin, &world.owner] {
        for mode in ["off", "read"] {
            let response = send(&world, who, "PUT", &path, Some(set(mode))).await;
            expect(&response, 200, None);
            assert_eq!(mode_of(&world, world.server).await, mode, "{}", who.email);
            assert_eq!(response.json()["mode"], mode);
        }
    }
    // an unknown mode is never `off` for the gate: the platform admin gets the membership refusal first
    let response = send(
        &world,
        &world.platform_admin,
        "PUT",
        &path,
        Some(set("exec")),
    )
    .await;
    expect(&response, 403, Some(NEEDS_MEMBERSHIP));
    let response = send(&world, &world.admin, "PUT", &path, Some(set("exec"))).await;
    expect(&response, 400, Some(INVALID_MODE));
    assert_eq!(mode_of(&world, world.server).await, "read");
}

/// Decision Q3: the principals that rank Owner without being a member list and revoke (one token, all
/// of them), and mint nothing; a Viewer and an outsider do none of it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_platform_admin_and_the_grant_holder_may_list_and_revoke_but_not_mint_or_edit() {
    let world = World::create().await;
    let (_, first) = minted(&mint_via_api(&world, &world.owner, "first", json!({})).await);
    let (_, second) = minted(&mint_via_api(&world, &world.admin, "second", json!({})).await);

    for who in [&world.viewer, &world.other_owner] {
        expect(
            &send(&world, who, "GET", &tokens_path(world.cluster), None).await,
            403,
            Some(ROLE_REQUIRED),
        );
        expect(
            &send(
                &world,
                who,
                "DELETE",
                &token_path(world.cluster, first),
                None,
            )
            .await,
            403,
            Some(ROLE_REQUIRED),
        );
        expect(
            &send(&world, who, "POST", &revoke_all_path(world.cluster), None).await,
            403,
            Some(ROLE_REQUIRED),
        );
        expect(
            &send(
                &world,
                who,
                "GET",
                &settings_path(world.cluster, world.server),
                None,
            )
            .await,
            403,
            Some(ROLE_REQUIRED),
        );
        expect(
            &send(
                &world,
                who,
                "GET",
                &probe_path(world.cluster, world.server),
                None,
            )
            .await,
            403,
            Some(ROLE_REQUIRED),
        );
        expect(
            &mint_via_api(&world, who, "no", json!({})).await,
            403,
            Some(ROLE_REQUIRED),
        );
    }
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM mcp_tokens WHERE revoked_at IS NULL"
        )
        .await,
        2
    );

    for who in [&world.platform_admin, &world.grant_holder] {
        expect(
            &mint_via_api(&world, who, "no", json!({})).await,
            403,
            Some(NEEDS_MEMBERSHIP),
        );
        let list = send(&world, who, "GET", &tokens_path(world.cluster), None).await;
        expect(&list, 200, None);
        assert_eq!(list.json()["tokens"].as_array().unwrap().len(), 2);
        let settings = send(
            &world,
            who,
            "GET",
            &settings_path(world.cluster, world.server),
            None,
        )
        .await;
        expect(&settings, 200, None);
    }
    assert_eq!(token_rows(&world).await, 2, "nothing was minted");

    // revoke one (the platform admin), then all (the grant holder)
    let response = send(
        &world,
        &world.platform_admin,
        "DELETE",
        &token_path(world.cluster, first),
        None,
    )
    .await;
    expect(&response, 204, None);
    let response = send(
        &world,
        &world.grant_holder,
        "POST",
        &revoke_all_path(world.cluster),
        None,
    )
    .await;
    expect(&response, 200, None);
    assert_eq!(response.json()["revoked"], 1);
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM mcp_tokens WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
    let _ = second;
    // an Admin lists and revokes too
    let list = send(
        &world,
        &world.admin,
        "GET",
        &tokens_path(world.cluster),
        None,
    )
    .await;
    expect(&list, 200, None);
}

// ---------------------------------------------------------------------------
// the token: shown once, never again
// ---------------------------------------------------------------------------

/// The secret is in the response of the mint and nowhere else: not in the list, not in the settings, not in
/// the database, not in the audit row; the list has the prefix, name, level, expiry and last use.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_is_shown_once_and_the_list_never_shows_it_again() {
    let world = World::create().await;
    let response = mint_via_api(
        &world,
        &world.owner,
        "claude desktop",
        json!({"level": "read"}),
    )
    .await;
    let (plain, id) = minted(&response);
    assert!(plain.starts_with("vzm_") && crate::mcp::token::looks_like_token(&plain));
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let created = response.json();
    assert_eq!(
        created["prefix"],
        plain[..crate::mcp::token::DISPLAY_PREFIX_LEN]
    );
    assert_eq!(created["name"], "claude desktop");
    assert_eq!(created["level"], "read");
    assert_eq!(created["serverIds"], json!([world.server.to_string()]));
    assert!(created["expiresAt"].is_string());
    assert!(
        response.text().matches(&plain).count() == 1,
        "the token is in the answer once"
    );

    // the token works (the minting user is the Owner; mode read; a Total licence)
    call_with(&world, &plain)
        .await
        .expect("the new token is granted");

    let list = send(
        &world,
        &world.owner,
        "GET",
        &tokens_path(world.cluster),
        None,
    )
    .await;
    expect(&list, 200, None);
    let text = list.text();
    assert!(!text.contains(&plain), "the list shows the token");
    assert!(
        !text.contains(&plain[4..]),
        "the list shows the secret part of the token"
    );
    assert!(
        !text.contains(&hex::encode(crate::mcp::token::hash(&plain))),
        "the list shows the hash"
    );
    assert!(
        text.contains(&plain[..crate::mcp::token::DISPLAY_PREFIX_LEN]),
        "the control: the prefix IS shown"
    );
    let body = list.json();
    let item = &body["tokens"][0];
    assert_eq!(item["id"], id.to_string());
    assert_eq!(item["name"], "claude desktop");
    assert_eq!(
        item["prefix"],
        plain[..crate::mcp::token::DISPLAY_PREFIX_LEN]
    );
    assert_eq!(item["level"], "read");
    assert_eq!(item["status"], "active");
    assert_eq!(
        item["servers"],
        json!([{"serverId": world.server.to_string(), "level": "read"}])
    );
    assert!(item["expiresAt"].is_string());
    assert_eq!(item["createdBy"], world.owner.id.to_string());
    assert!(
        item["lastUsedAt"].is_string(),
        "the call above was recorded"
    );
    assert_eq!(
        (body["activeCount"].as_i64(), body["limit"].as_i64()),
        (Some(1), Some(20))
    );
    // nothing but the documented keys
    let mut keys: Vec<&str> = item
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "createdAt",
            "createdBy",
            "expiresAt",
            "id",
            "lastUsedAt",
            "lastUsedIp",
            "level",
            "name",
            "prefix",
            "revokedAt",
            "servers",
            "status"
        ]
    );

    // not in the settings, the database or the audit: the stored text of every table
    let settings = send(
        &world,
        &world.owner,
        "GET",
        &settings_path(world.cluster, world.server),
        None,
    )
    .await;
    assert!(!settings.text().contains(&plain[4..]));
    let stored = world
        .scalar(
            "SELECT coalesce(string_agg(x, E'\\n'), '') FROM ( \
               SELECT row_to_json(t)::text AS x FROM mcp_tokens t \
               UNION ALL SELECT row_to_json(g)::text FROM mcp_token_grants g \
               UNION ALL SELECT row_to_json(a)::text FROM audit_log a) rows",
        )
        .await;
    assert!(!stored.contains(&plain[4..]), "the token is stored");
    assert!(
        stored.contains(&plain[..crate::mcp::token::DISPLAY_PREFIX_LEN]),
        "the control: the prefix is stored"
    );
}

/// 7 days by default, 30 at most (refused above, not shortened), a minute at least; the clock is the
/// database's (`created_at` and `expires_at` of one statement).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_lifetime_defaults_to_seven_days_and_is_refused_above_thirty() {
    let world = World::create().await;
    let lifetime = |id: Uuid| {
        let sql = format!(
            "SELECT extract(epoch FROM expires_at - created_at)::bigint::text FROM mcp_tokens WHERE id = '{id}'"
        );
        let world = &world;
        async move { world.scalar(&sql).await.parse::<i64>().unwrap() }
    };
    let (_, id) = minted(&mint_via_api(&world, &world.owner, "default", json!({})).await);
    assert_eq!(lifetime(id).await, 7 * 24 * 3600);
    let (_, id) = minted(
        &mint_via_api(
            &world,
            &world.owner,
            "thirty",
            json!({"expiresInSeconds": 30 * 24 * 3600}),
        )
        .await,
    );
    assert_eq!(lifetime(id).await, 30 * 24 * 3600);
    let (_, id) = minted(
        &mint_via_api(
            &world,
            &world.owner,
            "minute",
            json!({"expiresInSeconds": 60}),
        )
        .await,
    );
    assert_eq!(lifetime(id).await, 60);
    let before = token_rows(&world).await;
    for bad in [
        json!(30 * 24 * 3600 + 1),
        json!(31 * 24 * 3600),
        json!(i64::MAX),
        json!(59),
        json!(0),
        json!(-1),
    ] {
        let response = mint_via_api(
            &world,
            &world.owner,
            "bad",
            json!({"expiresInSeconds": bad}),
        )
        .await;
        expect(&response, 400, Some(INVALID_EXPIRY));
    }
    assert_eq!(
        token_rows(&world).await,
        before,
        "a refused lifetime mints nothing"
    );
}

// ---------------------------------------------------------------------------
// revoke
// ---------------------------------------------------------------------------

/// Revoke and revoke-all act at the NEXT call (the per-call decision of A3 is the witness), only inside
/// the cluster, and a second revoke is quiet.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn revoke_and_revoke_all_take_effect_at_the_next_call() {
    let world = World::create().await;
    world.licence(world.other_server, Some("Total")).await;
    let (a, a_id) = minted(&mint_via_api(&world, &world.owner, "a", json!({})).await);
    let (b, _) = minted(&mint_via_api(&world, &world.admin, "b", json!({})).await);
    let (c, _) = minted(&mint_via_api(&world, &world.owner, "c", json!({})).await);
    // a token of ANOTHER cluster: the revoke-all of this one never touches it
    let (foreign, _) = world
        .mint_in(
            world.other_cluster,
            &world.other_owner,
            &[world.other_server],
        )
        .await;
    for plain in [&a, &b, &c] {
        call_with(&world, plain)
            .await
            .expect("granted before the revoke");
    }

    let response = send(
        &world,
        &world.owner,
        "DELETE",
        &token_path(world.cluster, a_id),
        None,
    )
    .await;
    expect(&response, 204, None);
    assert_eq!(
        call_with(&world, &a).await.unwrap_err(),
        Denial::TokenRevoked
    );
    call_with(&world, &b)
        .await
        .expect("the others are untouched");
    // revoking it again is quiet: 204, and no second row of the audit
    let response = send(
        &world,
        &world.owner,
        "DELETE",
        &token_path(world.cluster, a_id),
        None,
    )
    .await;
    expect(&response, 204, None);
    assert_eq!(audit_rows(&world, "McpTokenRevoke").await.len(), 1);

    let response = send(
        &world,
        &world.admin,
        "POST",
        &revoke_all_path(world.cluster),
        None,
    )
    .await;
    expect(&response, 200, None);
    assert_eq!(
        response.json()["revoked"],
        2,
        "the one revoked before is not counted again"
    );
    for plain in [&b, &c] {
        assert_eq!(
            call_with(&world, plain).await.unwrap_err(),
            Denial::TokenRevoked
        );
    }
    authz::authorize_call(
        &world.app.state,
        Some(foreign.expose()),
        world.other_server,
        FS_READ,
        None,
    )
    .await
    .expect("another cluster's token is untouched");
    // the list says so, and revoked tokens do not count as active
    let list = send(
        &world,
        &world.owner,
        "GET",
        &tokens_path(world.cluster),
        None,
    )
    .await;
    let body = list.json();
    assert_eq!(body["activeCount"], 0);
    assert!(
        body["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["status"] == "revoked" && t["revokedAt"].is_string())
    );
}

// ---------------------------------------------------------------------------
// the cap
// ---------------------------------------------------------------------------

/// 20 ACTIVE tokens: not revoked and not expired. The 21st is a 409 with its own code; a revoke or an
/// expiry makes room.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_holds_at_most_twenty_active_tokens() {
    let world = World::create().await;
    let mut ids = Vec::new();
    for _ in 0..20 {
        ids.push(world.mint(&world.owner, &[world.server]).await.1);
    }
    let refused = mint_via_api(&world, &world.owner, "twenty-first", json!({})).await;
    expect(&refused, 409, Some(TOKEN_LIMIT));
    assert_eq!(token_rows(&world).await, 20);
    assert!(
        audit_rows(&world, "McpTokenCreate").await.is_empty(),
        "a refused mint leaves no row"
    );

    // another cluster has its own count
    let other = send(
        &world,
        &world.other_owner,
        "POST",
        &tokens_path(world.other_cluster),
        Some(json!({"name": "mine", "serverIds": [world.other_server.to_string()]})),
    )
    .await;
    expect(&other, 201, None);

    // a revoke makes room for one
    expect(
        &send(
            &world,
            &world.owner,
            "DELETE",
            &token_path(world.cluster, ids[0]),
            None,
        )
        .await,
        204,
        None,
    );
    expect(
        &mint_via_api(&world, &world.owner, "fits", json!({})).await,
        201,
        None,
    );
    expect(
        &mint_via_api(&world, &world.owner, "does not", json!({})).await,
        409,
        Some(TOKEN_LIMIT),
    );
    // an expired token is no active token
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET expires_at = now() - interval '1 second' WHERE id IN ('{}', '{}')",
            ids[1], ids[2]
        ))
        .await;
    expect(
        &mint_via_api(&world, &world.owner, "one", json!({})).await,
        201,
        None,
    );
    expect(
        &mint_via_api(&world, &world.owner, "two", json!({})).await,
        201,
        None,
    );
    expect(
        &mint_via_api(&world, &world.owner, "three", json!({})).await,
        409,
        Some(TOKEN_LIMIT),
    );
}

/// The cap cannot be raced past: five mints at once with room for one make exactly one token.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_mints_cannot_pass_the_cap() {
    let world = World::create().await;
    for _ in 0..19 {
        world.mint(&world.owner, &[world.server]).await;
    }
    let names: Vec<String> = (0..5).map(|n| format!("race {n}")).collect();
    let attempts = names
        .iter()
        .map(|name| mint_via_api(&world, &world.owner, name, json!({})));
    let answers = futures_util::future::join_all(attempts).await;
    let created = answers
        .iter()
        .filter(|r| r.status == StatusCode::CREATED)
        .count();
    let refused = answers
        .iter()
        .filter(|r| r.status == StatusCode::CONFLICT)
        .count();
    assert_eq!(
        (created, refused),
        (1, 4),
        "{:?}",
        answers.iter().map(|r| r.text()).collect::<Vec<_>>()
    );
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM mcp_tokens WHERE revoked_at IS NULL"
        )
        .await,
        20
    );
}

// ---------------------------------------------------------------------------
// the audit
// ---------------------------------------------------------------------------

/// One row per action: `User` actor (the signed-in person), the cluster, the resource, the address and the
/// ids and counts of the action, never the token; a refused action leaves none.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_administrative_action_leaves_one_row_with_its_actor() {
    let world = World::create().await;
    let ip = next_client_ip();
    let as_user = |user: &SeedUser, method: &str, path: &str, body: Option<Value>| {
        let mut request = TestRequest::new(method, path)
            .bearer(&bearer(&world, user))
            .client_ip(&ip);
        if let Some(body) = body {
            request = request.json_body(&body.to_string());
        }
        world.app.fetch(request)
    };

    // a refused action first: no row
    expect(
        &as_user(
            &world.viewer,
            "POST",
            &tokens_path(world.cluster),
            Some(json!({"name": "no", "serverIds": [world.server.to_string()]})),
        )
        .await,
        403,
        None,
    );
    assert!(audit_rows(&world, "McpTokenCreate").await.is_empty());

    let created = as_user(
        &world.owner,
        "POST",
        &tokens_path(world.cluster),
        Some(json!({"name": "audited", "serverIds": [world.server.to_string()], "expiresInSeconds": 3600})),
    )
    .await;
    let (plain, id) = minted(&created);
    let rows = audit_rows(&world, "McpTokenCreate").await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<_, String>("actor_id"), world.owner.id.to_string());
    assert_eq!(
        row.get::<_, Option<String>>("actor_type").as_deref(),
        Some("User")
    );
    assert_eq!(
        row.get::<_, String>("cluster_id"),
        world.cluster.to_string()
    );
    assert_eq!(
        row.get::<_, Option<String>>("resource_type").as_deref(),
        Some("McpToken")
    );
    assert_eq!(
        row.get::<_, Option<String>>("resource_id"),
        Some(id.to_string())
    );
    assert_eq!(
        row.get::<_, Option<String>>("ip").as_deref(),
        Some(ip.as_str())
    );
    let meta: Value = serde_json::from_str(&row.get::<_, String>("metadata")).unwrap();
    assert_eq!(meta["tokenId"], id.to_string());
    assert_eq!(meta["tokenName"], "audited");
    assert_eq!(
        meta["prefix"],
        plain[..crate::mcp::token::DISPLAY_PREFIX_LEN]
    );
    assert_eq!(meta["level"], "read");
    assert_eq!(meta["serverIds"], json!([world.server.to_string()]));
    assert_eq!(meta["expiresInSeconds"], 3600);
    assert!(
        !row.get::<_, String>("metadata").contains(&plain[4..]),
        "the token is in the audit row"
    );

    // revoke (by the platform admin: the actor is the person, not the minting user)
    expect(
        &as_user(
            &world.platform_admin,
            "DELETE",
            &token_path(world.cluster, id),
            None,
        )
        .await,
        204,
        None,
    );
    let rows = audit_rows(&world, "McpTokenRevoke").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get::<_, String>("actor_id"),
        world.platform_admin.id.to_string()
    );
    assert_eq!(
        rows[0].get::<_, Option<String>>("resource_id"),
        Some(id.to_string())
    );
    let meta: Value = serde_json::from_str(&rows[0].get::<_, String>("metadata")).unwrap();
    assert_eq!(
        (meta["tokenId"].as_str(), meta["tokenName"].as_str()),
        (Some(id.to_string().as_str()), Some("audited"))
    );

    // revoke-all (a count, even when it is 0)
    expect(
        &as_user(&world.admin, "POST", &revoke_all_path(world.cluster), None).await,
        200,
        None,
    );
    let rows = audit_rows(&world, "McpRevokeAll").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get::<_, String>("actor_id"),
        world.admin.id.to_string()
    );
    assert_eq!(
        rows[0].get::<_, Option<String>>("resource_type").as_deref(),
        Some("Cluster")
    );
    let meta: Value = serde_json::from_str(&rows[0].get::<_, String>("metadata")).unwrap();
    assert_eq!(meta["revoked"], 0);

    // a mode and roots: two rows
    expect(
        &as_user(
            &world.admin,
            "PUT",
            &settings_path(world.cluster, world.server),
            Some(json!({"mode": "off", "roots": ["/srv/app"]})),
        )
        .await,
        200,
        None,
    );
    let rows = audit_rows(&world, "McpServerModeSet").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get::<_, String>("actor_id"),
        world.admin.id.to_string()
    );
    assert_eq!(
        rows[0].get::<_, Option<String>>("resource_type").as_deref(),
        Some("Server")
    );
    assert_eq!(
        rows[0].get::<_, Option<String>>("resource_id"),
        Some(world.server.to_string())
    );
    let meta: Value = serde_json::from_str(&rows[0].get::<_, String>("metadata")).unwrap();
    assert_eq!(
        (meta["from"].as_str(), meta["to"].as_str()),
        (Some("read"), Some("off"))
    );
    assert_eq!(meta["serverName"], "web-01");
    let rows = audit_rows(&world, "McpRootsSet").await;
    assert_eq!(rows.len(), 1);
    let meta: Value = serde_json::from_str(&rows[0].get::<_, String>("metadata")).unwrap();
    assert_eq!(meta["widened"], true);
    assert_eq!(meta["added"], json!(["/srv/app"]));
    assert_eq!(meta["removed"], json!(["/var/log"]));

    // the rows are kept by the `Mcp` retention (180 days), and none of them is an `McpToken` actor
    assert_eq!(
        count(&world, "SELECT count(*)::text FROM audit_log WHERE action LIKE 'Mcp%' AND actor_type = 'McpToken'").await,
        0
    );
}

/// FAIL CLOSED and ATOMIC. When the audit row cannot be written the action is NOT performed (503
/// `0x00100015`), whichever action it is; and when the action itself fails after the row, the row does
/// not stay (one transaction). The control: with the failure gone the same call works.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn when_the_audit_row_cannot_be_written_the_action_is_not_performed() {
    let world = World::create().await;
    let (existing, existing_id) =
        minted(&mint_via_api(&world, &world.owner, "existing", json!({})).await);
    let before_tokens = token_rows(&world).await;

    // mint
    plant_audit_failure(&world, "McpTokenCreate").await;
    let refused = mint_via_api(&world, &world.owner, "never", json!({})).await;
    expect(&refused, 503, Some(AUDIT_UNAVAILABLE));
    assert_eq!(
        token_rows(&world).await,
        before_tokens,
        "the token was minted without a row"
    );
    assert_eq!(
        count(&world, "SELECT count(*)::text FROM mcp_token_grants").await,
        1
    );
    assert!(!refused.text().contains("vzm_"));
    unplant_audit_failure(&world).await;
    expect(
        &mint_via_api(&world, &world.owner, "now", json!({})).await,
        201,
        None,
    );

    // revoke
    plant_audit_failure(&world, "McpTokenRevoke").await;
    let refused = send(
        &world,
        &world.owner,
        "DELETE",
        &token_path(world.cluster, existing_id),
        None,
    )
    .await;
    expect(&refused, 503, Some(AUDIT_UNAVAILABLE));
    call_with(&world, &existing)
        .await
        .expect("the token was not revoked");
    unplant_audit_failure(&world).await;
    expect(
        &send(
            &world,
            &world.owner,
            "DELETE",
            &token_path(world.cluster, existing_id),
            None,
        )
        .await,
        204,
        None,
    );
    assert_eq!(
        call_with(&world, &existing).await.unwrap_err(),
        Denial::TokenRevoked
    );

    // revoke-all
    let (survivor, _) = minted(&mint_via_api(&world, &world.owner, "survivor", json!({})).await);
    plant_audit_failure(&world, "McpRevokeAll").await;
    let refused = send(
        &world,
        &world.owner,
        "POST",
        &revoke_all_path(world.cluster),
        None,
    )
    .await;
    expect(&refused, 503, Some(AUDIT_UNAVAILABLE));
    call_with(&world, &survivor)
        .await
        .expect("nothing was revoked");
    unplant_audit_failure(&world).await;
    expect(
        &send(
            &world,
            &world.owner,
            "POST",
            &revoke_all_path(world.cluster),
            None,
        )
        .await,
        200,
        None,
    );
    assert_eq!(
        call_with(&world, &survivor).await.unwrap_err(),
        Denial::TokenRevoked
    );

    // mode (and the roots row: either one failing stops the change, with the same stable answer: a mode
    // row that fails with no roots in the request, and each of the two rows when both are written)
    let path = settings_path(world.cluster, world.server);
    for (action, body) in [
        ("McpServerModeSet", json!({"mode": "off"})),
        (
            "McpServerModeSet",
            json!({"mode": "off", "roots": ["/srv/new"]}),
        ),
        ("McpRootsSet", json!({"mode": "off", "roots": ["/srv/new"]})),
    ] {
        plant_audit_failure(&world, action).await;
        let refused = send(&world, &world.owner, "PUT", &path, Some(body)).await;
        expect(&refused, 503, Some(AUDIT_UNAVAILABLE));
        assert_eq!(mode_of(&world, world.server).await, "read", "{action}");
        assert_eq!(
            world
                .scalar(&format!(
                    "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{}'",
                    world.server
                ))
                .await,
            "[\"/var/log\"]",
            "{action}: the roots changed without a row"
        );
        assert!(
            audit_rows(&world, "McpServerModeSet").await.is_empty(),
            "{action}: a row stayed"
        );
        unplant_audit_failure(&world).await;
    }
    expect(
        &send(
            &world,
            &world.owner,
            "PUT",
            &path,
            Some(json!({"mode": "off", "roots": ["/srv/new"]})),
        )
        .await,
        200,
        None,
    );
    assert_eq!(mode_of(&world, world.server).await, "off");

    // atomic the other way: the action fails AFTER its row (the grant insert), nothing stays
    let tokens = token_rows(&world).await;
    let rows = audit_rows(&world, "McpTokenCreate").await.len();
    world
        .exec("ALTER TABLE mcp_token_grants ADD CONSTRAINT planted_grant_failure CHECK (false) NOT VALID")
        .await;
    let failed = mint_via_api(&world, &world.owner, "half", json!({})).await;
    assert!(failed.status.is_server_error(), "{}", failed.text());
    assert_eq!(
        token_rows(&world).await,
        tokens,
        "a token without its grant stayed"
    );
    assert_eq!(
        audit_rows(&world, "McpTokenCreate").await.len(),
        rows,
        "a row for a mint that failed stayed"
    );
    world
        .exec("ALTER TABLE mcp_token_grants DROP CONSTRAINT planted_grant_failure")
        .await;
    // ...and a failure that does NOT abort the transaction (the grant insert is silently skipped, as if
    // the server had gone since the check): the row and the token were written, the answer is an error,
    // and only the rollback keeps them out
    world
        .exec(
            "CREATE FUNCTION planted_skip_grants() RETURNS trigger AS $planted$ \
             BEGIN RETURN NULL; END $planted$ LANGUAGE plpgsql; \
             CREATE TRIGGER planted_skip_grants BEFORE INSERT ON mcp_token_grants \
             FOR EACH ROW EXECUTE FUNCTION planted_skip_grants()",
        )
        .await;
    let skipped = mint_via_api(&world, &world.owner, "skipped", json!({})).await;
    expect(&skipped, 404, Some(SERVER_NOT_FOUND));
    assert_eq!(
        token_rows(&world).await,
        tokens,
        "a token whose grant was skipped stayed"
    );
    assert_eq!(
        audit_rows(&world, "McpTokenCreate").await.len(),
        rows,
        "a row for a mint that failed stayed"
    );
    world
        .exec(
            "DROP TRIGGER planted_skip_grants ON mcp_token_grants; \
             DROP FUNCTION planted_skip_grants()",
        )
        .await;
    expect(
        &mint_via_api(&world, &world.owner, "whole", json!({})).await,
        201,
        None,
    );
}

// ---------------------------------------------------------------------------
// who is signed in
// ---------------------------------------------------------------------------

fn admin_routes(world: &World, token: Uuid) -> Vec<(&'static str, String, Option<Value>)> {
    vec![
        (
            "POST",
            tokens_path(world.cluster),
            Some(json!({"name": "x", "serverIds": [world.server.to_string()]})),
        ),
        ("GET", tokens_path(world.cluster), None),
        ("DELETE", token_path(world.cluster, token), None),
        ("POST", revoke_all_path(world.cluster), None),
        ("GET", settings_path(world.cluster, world.server), None),
        (
            "PUT",
            settings_path(world.cluster, world.server),
            Some(json!({"mode": "off"})),
        ),
        ("GET", probe_path(world.cluster, world.server), None),
    ]
}

/// The Keycloak user only: an anonymous caller and an MCP token (header or cookie) get the 401 of every
/// route under `/api`, and nothing changes; an MCP token never reaches a handler.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_mcp_token_and_an_anonymous_caller_are_no_credential_on_the_administration_routes() {
    let world = World::create().await;
    let (plain, id) = world.mint(&world.owner, &[world.server]).await;
    let routes = admin_routes(&world, id);
    assert_eq!(routes.len(), 7);
    for (method, path, body) in routes {
        let with = |request: TestRequest| match &body {
            Some(body) => request.json_body(&body.to_string()),
            None => request,
        };
        let anonymous = world
            .app
            .fetch(with(
                TestRequest::new(method, &path).client_ip(&next_client_ip()),
            ))
            .await;
        expect(&anonymous, 401, Some("0x00010023"));
        let as_bearer = world
            .app
            .fetch(with(
                TestRequest::new(method, &path).bearer_fresh(plain.expose()),
            ))
            .await;
        expect(&as_bearer, 401, None);
        assert!(
            !as_bearer.text().contains("vzm_") && as_bearer.json().get("token").is_none(),
            "{method} {path}"
        );
        // the cookie: GET only (a cookie on a write needs the CSRF header first, a 403 before any handler)
        if method == "GET" {
            let as_cookie = world
                .app
                .fetch(with(
                    TestRequest::new(method, &path)
                        .cookie("auth_token", plain.expose())
                        .client_ip(&next_client_ip()),
                ))
                .await;
            expect(&as_cookie, 401, None);
        }
    }
    assert_eq!(token_rows(&world).await, 1);
    assert_eq!(mode_of(&world, world.server).await, "read");
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM audit_log WHERE action LIKE 'Mcp%'"
        )
        .await,
        0
    );
    // and the user's own access token works (the control)
    expect(
        &send(
            &world,
            &world.owner,
            "GET",
            &tokens_path(world.cluster),
            None,
        )
        .await,
        200,
        None,
    );
}

/// `MCP_ENABLED` unset: every route answers 404 `0x0010000F` to a signed-in user (after the sign-in), with
/// every body, and changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn with_mcp_off_the_administration_routes_answer_404_and_change_nothing() {
    let world = World::create_with(&[]).await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    for (method, path, body) in admin_routes(&world, id) {
        let answer = send(&world, &world.owner, method, &path, body).await;
        expect(&answer, 404, Some(DISABLED));
    }
    assert_eq!(token_rows(&world).await, 1);
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM mcp_tokens WHERE revoked_at IS NOT NULL"
        )
        .await,
        0
    );
    assert_eq!(mode_of(&world, world.server).await, "read");
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM audit_log WHERE action LIKE 'Mcp%'"
        )
        .await,
        0
    );
}

// ---------------------------------------------------------------------------
// validation
// ---------------------------------------------------------------------------

/// Every field of every request is validated; a refusal has its own stable code and changes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_input_is_validated_and_a_refusal_changes_nothing() {
    let world = World::create().await;
    let server = world.server.to_string();
    let tokens = tokens_path(world.cluster);
    let post = |body: Value| send(&world, &world.owner, "POST", &tokens, Some(body));

    // names
    for name in [
        json!(""),
        json!("   "),
        json!("x".repeat(65)),
        json!("line\nbreak"),
        json!("nul\u{0}byte"),
        json!("rtl\u{202E}override"),
        json!("zero\u{200B}width"),
    ] {
        expect(
            &post(json!({"name": name, "serverIds": [server]})).await,
            400,
            Some(INVALID_NAME),
        );
    }
    // the servers of the grant
    for servers in [
        json!([]),
        json!(["not-an-id"]),
        json!([server, server]),
        json!(
            (0..101)
                .map(|_| Uuid::new_v4().to_string())
                .collect::<Vec<_>>()
        ),
        json!([""]),
    ] {
        expect(
            &post(json!({"name": "ok", "serverIds": servers})).await,
            400,
            Some(INVALID_SERVERS),
        );
    }
    // a well-formed id of no server of this cluster
    expect(
        &post(json!({"name": "ok", "serverIds": [Uuid::new_v4().to_string()]})).await,
        404,
        Some(SERVER_NOT_FOUND),
    );
    // the level: only `read` exists for a grant in this release
    for level in ["full", "exec", "write", "READ", "", "*"] {
        expect(
            &post(json!({"name": "ok", "serverIds": [server], "level": level})).await,
            400,
            Some(INVALID_LEVEL),
        );
    }
    expect(
        &post(json!({"name": "ok", "serverIds": [server], "level": null})).await,
        201,
        None,
    );
    // the shape of the body: unknown fields, wrong types and a missing field are refused, no token
    let before = token_rows(&world).await;
    for body in [
        json!({"name": "ok", "serverIds": [server], "admin": true}),
        json!({"name": "ok", "serverIds": [server], "createdBy": world.admin.id.to_string()}),
        json!({"name": 5, "serverIds": [server]}),
        json!({"name": "ok", "serverIds": "x"}),
        json!({"name": "ok", "serverIds": [server], "expiresInSeconds": "3600"}),
        json!({"name": "ok", "serverIds": [server], "expiresInSeconds": 1.5}),
        json!({"serverIds": [server]}),
        json!({"name": "ok"}),
        json!([]),
    ] {
        let response = post(body.clone()).await;
        assert!(
            response.status.is_client_error(),
            "{body}: {}",
            response.text()
        );
    }
    assert_eq!(
        token_rows(&world).await,
        before,
        "a refused request minted a token"
    );

    // the settings
    let path = settings_path(world.cluster, world.server);
    let put = |body: Value| send(&world, &world.owner, "PUT", &path, Some(body));
    for mode in ["", "Off", "exec", "write", "on", "readonly", "full ", "*"] {
        expect(&put(json!({"mode": mode})).await, 400, Some(INVALID_MODE));
    }
    let long_root = format!("/{}", "a".repeat(4096));
    let too_many: Vec<String> = (0..65).map(|n| format!("/r{n}")).collect();
    for roots in [
        json!(["relative"]),
        json!([""]),
        json!(["/a/../b"]),
        json!(["/.."]),
        json!(["/nul\u{0}"]),
        json!(["/line\nbreak"]),
        json!(["/back\\slash"]),
        json!(["/bidi\u{202E}"]),
        json!([long_root]),
        json!(too_many),
    ] {
        expect(
            &put(json!({"mode": "read", "roots": roots.clone()})).await,
            400,
            Some(INVALID_ROOTS),
        );
    }
    for body in [
        json!({"mode": "read", "extra": 1}),
        json!({"mode": "read", "roots": "/var/log"}),
        json!({"mode": 3}),
        json!({"roots": []}),
        json!({"mode": "read", "fullForMinutes": "5"}),
    ] {
        let response = put(body.clone()).await;
        assert!(
            response.status.is_client_error(),
            "{body}: {}",
            response.text()
        );
    }
    assert_eq!(mode_of(&world, world.server).await, "read");
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{}'",
                world.server
            ))
            .await,
        "[\"/var/log\"]"
    );
    assert!(audit_rows(&world, "McpServerModeSet").await.is_empty());
    // a path that is no id
    expect(
        &send(
            &world,
            &world.owner,
            "DELETE",
            &format!("/api/clusters/{}/mcp/tokens/not-an-id", world.cluster),
            None,
        )
        .await,
        400,
        Some("0x00FF0006"),
    );
    expect(
        &send(
            &world,
            &world.owner,
            "GET",
            "/api/clusters/not-an-id/mcp/tokens",
            None,
        )
        .await,
        400,
        Some("0x00FF0006"),
    );
}

/// The cloud roots: normalised on the way in (what the agent would make of them), an Admin edits them, a
/// platform admin does not, absent means unchanged and `[]` means none, and a change that WIDENS the access
/// is flagged in its own audit row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_roots_are_normalised_edited_by_an_admin_and_a_widening_is_audited() {
    let world = World::create().await;
    let path = settings_path(world.cluster, world.server);
    let roots_in_db = || async {
        world
            .scalar(&format!(
                "SELECT roots::text FROM server_mcp_settings WHERE server_id = '{}'",
                world.server
            ))
            .await
    };
    let rows = || audit_rows(&world, "McpRootsSet");

    // normalised: `//`, `.` and the trailing slash go, repeats go
    let response = send(
        &world,
        &world.admin,
        "PUT",
        &path,
        Some(json!({"mode": "read", "roots": ["/var//log/", "/var/./log", "/etc/nginx/"]})),
    )
    .await;
    expect(&response, 200, None);
    assert_eq!(response.json()["roots"], json!(["/var/log", "/etc/nginx"]));
    assert_eq!(roots_in_db().await, "[\"/var/log\", \"/etc/nginx\"]");
    // `/var/log` was there: only `/etc/nginx` is new, so this IS a widening
    let all = rows().await;
    assert_eq!(all.len(), 1);
    let meta: Value = serde_json::from_str(&all[0].get::<_, String>("metadata")).unwrap();
    assert_eq!(
        (meta["widened"].as_bool(), meta["added"].clone()),
        (Some(true), json!(["/etc/nginx"]))
    );
    assert_eq!(meta["count"], 2);

    // absent: unchanged, and no roots row
    let response = send(
        &world,
        &world.owner,
        "PUT",
        &path,
        Some(json!({"mode": "read"})),
    )
    .await;
    expect(&response, 200, None);
    assert_eq!(response.json()["roots"], json!(["/var/log", "/etc/nginx"]));
    assert_eq!(rows().await.len(), 1);
    // the same set in another order: no row either (the set is the value)
    expect(
        &send(
            &world,
            &world.owner,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": ["/etc/nginx", "/var/log"]})),
        )
        .await,
        200,
        None,
    );
    assert_eq!(rows().await.len(), 1);
    // narrowing: inside an old root and dropping the other
    expect(
        &send(
            &world,
            &world.admin,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": ["/var/log/app"]})),
        )
        .await,
        200,
        None,
    );
    let all = rows().await;
    let last: Value =
        serde_json::from_str(&all.last().unwrap().get::<_, String>("metadata")).unwrap();
    assert_eq!(last["widened"], false);
    assert_eq!(last["addedCount"], 0);
    assert_eq!(roots_in_db().await, "[\"/var/log/app\"]");
    // widening again (the parent of what was there)
    expect(
        &send(
            &world,
            &world.admin,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": ["/var"]})),
        )
        .await,
        200,
        None,
    );
    let all = rows().await;
    let last: Value =
        serde_json::from_str(&all.last().unwrap().get::<_, String>("metadata")).unwrap();
    assert_eq!(last["widened"], true);
    assert_eq!(last["added"], json!(["/var"]));
    // none: `[]` means no file access
    expect(
        &send(
            &world,
            &world.owner,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": []})),
        )
        .await,
        200,
        None,
    );
    assert_eq!(roots_in_db().await, "[]");
    // the platform admin and the grant holder edit no roots, an outsider and a viewer neither
    let before = rows().await.len();
    for who in [&world.platform_admin, &world.grant_holder] {
        expect(
            &send(
                &world,
                who,
                "PUT",
                &path,
                Some(json!({"mode": "read", "roots": ["/"]})),
            )
            .await,
            403,
            Some(NEEDS_MEMBERSHIP),
        );
    }
    expect(
        &send(
            &world,
            &world.viewer,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": ["/"]})),
        )
        .await,
        403,
        Some(ROLE_REQUIRED),
    );
    assert_eq!(rows().await.len(), before);
    assert_eq!(roots_in_db().await, "[]");
    // the file system root is a legal cloud root (the host roots still cut it); the Owner may set it
    expect(
        &send(
            &world,
            &world.owner,
            "PUT",
            &path,
            Some(json!({"mode": "read", "roots": ["//"]})),
        )
        .await,
        200,
        None,
    );
    assert_eq!(roots_in_db().await, "[\"/\"]");
}

// ---------------------------------------------------------------------------
// tenant isolation
// ---------------------------------------------------------------------------

/// Another cluster's server and token answer EXACTLY like unknown ones (status, code, text, every header
/// but the date), through every route that takes them; the other cluster's data is untouched.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn another_clusters_server_and_token_answer_like_unknown_ones() {
    let world = World::create().await;
    world.licence(world.other_server, Some("Total")).await;
    let (foreign_token, foreign_id) = world
        .mint_in(
            world.other_cluster,
            &world.other_owner,
            &[world.other_server],
        )
        .await;
    let unknown = Uuid::new_v4();

    // servers: GET, PUT, probe, and the grant of a mint
    let same = |a: &HttpResponse, b: &HttpResponse, what: &str| {
        assert_eq!(a.status, b.status, "{what}: {} / {}", a.text(), b.text());
        assert_eq!(a.body, b.body, "{what}");
        assert_eq!(a.header("content-type"), b.header("content-type"), "{what}");
    };
    let put_body = json!({"mode": "off"});
    for (method, builder, body) in [
        ("GET", settings_path as fn(Uuid, Uuid) -> String, None),
        ("PUT", settings_path, Some(put_body)),
        ("GET", probe_path, None),
    ] {
        let foreign = send(
            &world,
            &world.owner,
            method,
            &builder(world.cluster, world.other_server),
            body.clone(),
        )
        .await;
        let none = send(
            &world,
            &world.owner,
            method,
            &builder(world.cluster, unknown),
            body,
        )
        .await;
        expect(&foreign, 404, Some(SERVER_NOT_FOUND));
        same(&foreign, &none, method);
    }
    let grant = |server: Uuid| json!({"name": "probe", "serverIds": [server.to_string()]});
    let foreign = send(
        &world,
        &world.owner,
        "POST",
        &tokens_path(world.cluster),
        Some(grant(world.other_server)),
    )
    .await;
    let none = send(
        &world,
        &world.owner,
        "POST",
        &tokens_path(world.cluster),
        Some(grant(unknown)),
    )
    .await;
    expect(&foreign, 404, Some(SERVER_NOT_FOUND));
    same(&foreign, &none, "mint");
    // a grant that lists one server of the cluster and one of another changes nothing at all
    let mixed = send(
        &world,
        &world.owner,
        "POST",
        &tokens_path(world.cluster),
        Some(json!({"name": "mixed", "serverIds": [world.server.to_string(), world.other_server.to_string()]})),
    )
    .await;
    expect(&mixed, 404, Some(SERVER_NOT_FOUND));
    assert_eq!(
        count(
            &world,
            &format!(
                "SELECT count(*)::text FROM mcp_tokens WHERE cluster_id = '{}'",
                world.cluster
            )
        )
        .await,
        0
    );
    assert_eq!(
        mode_of(&world, world.other_server).await,
        "read",
        "the other cluster's server was touched"
    );

    // tokens: another cluster's token id on this cluster's path is an unknown token
    let foreign = send(
        &world,
        &world.owner,
        "DELETE",
        &token_path(world.cluster, foreign_id),
        None,
    )
    .await;
    let none = send(
        &world,
        &world.owner,
        "DELETE",
        &token_path(world.cluster, unknown),
        None,
    )
    .await;
    expect(&foreign, 404, Some(TOKEN_NOT_FOUND));
    same(&foreign, &none, "revoke");
    authz::authorize_call(
        &world.app.state,
        Some(foreign_token.expose()),
        world.other_server,
        FS_READ,
        None,
    )
    .await
    .expect("the other cluster's token was revoked");
    // the list shows this cluster's tokens only, and the other cluster's owner sees only his own
    let (mine, _) = minted(&mint_via_api(&world, &world.owner, "mine", json!({})).await);
    let list = send(
        &world,
        &world.owner,
        "GET",
        &tokens_path(world.cluster),
        None,
    )
    .await;
    let body = list.json();
    assert_eq!(body["tokens"].as_array().unwrap().len(), 1);
    assert!(!list.text().contains(&foreign_id.to_string()));
    let theirs = send(
        &world,
        &world.other_owner,
        "GET",
        &tokens_path(world.other_cluster),
        None,
    )
    .await;
    assert_eq!(theirs.json()["tokens"].as_array().unwrap().len(), 1);
    assert!(!theirs.text().contains(&mine[..12]));
    // and a cluster that is not the caller's is a cluster that does not exist
    let foreign = send(
        &world,
        &world.other_owner,
        "GET",
        &tokens_path(world.cluster),
        None,
    )
    .await;
    let none = send(
        &world,
        &world.other_owner,
        "GET",
        &tokens_path(unknown),
        None,
    )
    .await;
    expect(&foreign, 403, Some(ROLE_REQUIRED));
    same(&foreign, &none, "cluster");
    let foreign = send(
        &world,
        &world.other_owner,
        "POST",
        &revoke_all_path(world.cluster),
        None,
    )
    .await;
    let none = send(
        &world,
        &world.other_owner,
        "POST",
        &revoke_all_path(unknown),
        None,
    )
    .await;
    same(&foreign, &none, "revoke-all");
    call_with(&world, &mine)
        .await
        .expect("this cluster's token was revoked by an outsider");
}

// ---------------------------------------------------------------------------
// the probe
// ---------------------------------------------------------------------------

fn probe_answer(
    world: &World,
    success: bool,
    output: &str,
    error: &str,
    command_id: String,
) -> grpc::agent_to_server::Payload {
    let _ = world;
    grpc::agent_to_server::Payload::CommandResult(grpc::CommandResult {
        command_id,
        success,
        output: output.to_string(),
        error: error.to_string(),
        exit_code: 0,
    })
}

/// The probe asks the agent (command 38, no parameters) and shows what it says; an agent that did not
/// advertise `mcp_fs_v1` is never asked (409 `0x00100010`); a refusal of the agent is a 200 with its state.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_probe_asks_a_capable_agent_and_never_an_incapable_one() {
    use base64::Engine as _;
    use prost::Message as _;

    let world = World::create().await;
    let path = probe_path(world.cluster, world.server);
    // the agent of the world's server: no identity secret needed for this one
    let server = Uuid::new_v4();
    world
        .exec(&format!(
            "INSERT INTO servers (id, cluster_id, name, hostname, os, agent_capabilities, last_seen_at) \
             VALUES ('{server}', '{}', 'probe-01', 'probe-01.test', 'linux', ARRAY['mcp_fs_v1'], now())",
            world.cluster
        ))
        .await;
    world.licence(server, Some("Total")).await;
    let path_of = probe_path(world.cluster, server);

    // offline: the route family's own transport answer, not an MCP code
    let offline = send(&world, &world.owner, "GET", &path_of, None).await;
    expect(&offline, 502, Some("0x000D0011"));

    let ingress = Ingress::start(&world.app.state).await;
    // an admitted Hello REPLACES the capabilities of the server with what it advertises (A3, N2)
    let hello = grpc::Hello {
        capabilities: vec!["mcp_fs_v1".to_string()],
        ..default_hello(server)
    };
    let agent = FakeAgent::connect_as(&ingress, hello, AgentScript::Silent).await;
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT agent_capabilities::text FROM servers WHERE id = '{server}'"
            ))
            .await,
        "{mcp_fs_v1}"
    );

    let ask = |script: Option<(bool, String, String)>| {
        let (world, agent, path_of) = (&world, &agent, &path_of);
        async move {
            let mark = agent.mark();
            let bearer = bearer(world, &world.admin);
            let fetch = world
                .app
                .fetch(TestRequest::new("GET", path_of).bearer_fresh(&bearer));
            let answer =
                async {
                    let (id, params) =
                        agent
                            .wait_for("the probe command", mark, Duration::from_secs(15), |r| {
                                match r {
                                    Received::Command {
                                        command_id,
                                        command_type: 38,
                                        params,
                                    } => Some((command_id.clone(), params.clone())),
                                    _ => None,
                                }
                            })
                            .await;
                    assert!(params.is_empty(), "the probe sends no request: {params:?}");
                    if let Some((success, output, error)) = script {
                        agent
                            .send_payload(probe_answer(world, success, &output, &error, id))
                            .await;
                    }
                };
            let (response, ()) = tokio::join!(fetch, answer);
            response
        }
    };

    let probe = grpc::McpProbeResponse {
        error: 0,
        root_count: 2,
        max_read_bytes: 262_144,
        max_list_entries: 1000,
        platform_supported: true,
        capabilities: vec!["mcp_fs_v1".to_string()],
    };
    let output = base64::engine::general_purpose::STANDARD.encode(probe.encode_to_vec());
    let ok = ask(Some((true, output, String::new()))).await;
    expect(&ok, 200, None);
    let body = ok.json();
    assert_eq!(body["state"], "ok");
    assert_eq!(body["rootCount"], 2);
    assert_eq!(body["maxReadBytes"], 262_144);
    assert_eq!(body["maxListEntries"], 1000);
    assert_eq!(body["platformSupported"], true);
    assert_eq!(body["capabilities"], json!(["mcp_fs_v1"]));
    assert_eq!(body["serverId"], server.to_string());
    assert!(
        !ok.text().contains('/'),
        "a path or a root is never in the probe: {}",
        ok.text()
    );

    let off = ask(Some((false, String::new(), "mcp_fs_disabled".to_string()))).await;
    expect(&off, 200, None);
    assert_eq!(off.json()["state"], "disabled");
    assert_eq!(off.json()["reason"], "mcp_fs_disabled");
    let odd = ask(Some((
        false,
        String::new(),
        "root password is hunter2".to_string(),
    )))
    .await;
    expect(&odd, 200, None);
    assert_eq!(odd.json()["state"], "error");
    assert!(
        !odd.text().contains("hunter2"),
        "text the agent made up is not echoed"
    );

    // an agent that did not advertise the capability is never asked
    world
        .exec(&format!(
            "UPDATE servers SET agent_capabilities = '{{}}' WHERE id = '{server}'"
        ))
        .await;
    let mark = agent.mark();
    let incapable = send(&world, &world.owner, "GET", &path_of, None).await;
    expect(&incapable, 409, Some("0x00100010"));
    assert!(
        agent
            .received_since(mark)
            .iter()
            .all(|r| !matches!(r, Received::Command { .. })),
        "an incapable agent was sent a command"
    );
    // the role gate and the cluster scope
    expect(
        &send(&world, &world.viewer, "GET", &path_of, None).await,
        403,
        Some(ROLE_REQUIRED),
    );
    expect(
        &send(
            &world,
            &world.owner,
            "GET",
            &probe_path(world.other_cluster, server),
            None,
        )
        .await,
        403,
        Some(ROLE_REQUIRED),
    );
    // the probe changes nothing and writes no row
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM audit_log WHERE action LIKE 'Mcp%'"
        )
        .await,
        0
    );
    let _ = path;
}

// ---------------------------------------------------------------------------
// the identity provider and the owner's standing
// ---------------------------------------------------------------------------

/// TL-A3-03 (BA control 5): an MCP token sent to ANY `/api` route is refused locally and never forwarded to
/// the identity provider's userinfo endpoint (a client whose base URL is wrong would otherwise hand a live
/// token to Keycloak and its logs). Counted on the stub provider: the header, the cookie and a `vzm_` text of
/// any shape cost no call; the answer is the one of a token the provider refused; a Keycloak token is
/// still sent (the control).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_mcp_token_on_the_rest_api_is_refused_locally_and_never_sent_to_the_identity_provider() {
    let world = World::create().await;
    let (plain, _) = world.mint(&world.owner, &[world.server]).await;
    let stub = &world.app.stub;
    let path = tokens_path(world.cluster);
    let refused_by_provider = world
        .app
        .fetch(TestRequest::new("GET", &path).bearer_fresh("not-a-token-at-all"))
        .await;
    expect(&refused_by_provider, 401, None);

    let before = stub.userinfo_hits();
    let mut answers = Vec::new();
    for credential in [
        plain.expose().to_string(),
        "vzm_".to_string(),
        "vzm_short".to_string(),
    ] {
        let by_header = world
            .app
            .fetch(TestRequest::new("GET", &path).bearer_fresh(&credential))
            .await;
        let by_cookie = world
            .app
            .fetch(
                TestRequest::new("GET", &path)
                    .cookie("auth_token", &credential)
                    .client_ip(&next_client_ip()),
            )
            .await;
        for answer in [by_header, by_cookie] {
            expect(&answer, 401, None);
            answers.push(answer);
        }
    }
    // a write route too, with a body that fits (the layer re-checks the credential before an extractor error)
    let write = world
        .app
        .fetch(
            TestRequest::new("POST", &path)
                .bearer_fresh(plain.expose())
                .json_body("{}"),
        )
        .await;
    expect(&write, 401, None);
    assert_eq!(
        stub.userinfo_hits(),
        before,
        "an MCP token reached the identity provider"
    );
    // the answer is the one of a token the provider refused: same status and bytes
    for answer in &answers {
        assert_eq!(answer.body, refused_by_provider.body);
    }
    assert!(
        answers.iter().all(|a| !a.text().contains("vzm_")),
        "the answer echoes the token"
    );
    // the control: a Keycloak token IS sent
    expect(
        &send(&world, &world.owner, "GET", &path, None).await,
        200,
        None,
    );
    assert!(
        stub.userinfo_hits() > before,
        "the control call never reached the provider"
    );
}

/// The owner's standing (VEZHA-81, the owner_gate family): a cluster whose OWNER is deleted is hidden from its
/// members, so an Admin member is refused everywhere in the administration like an outsider (and can mint
/// nothing), while a platform admin still sees and switches it off; nothing changes for the refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_whose_owner_is_deleted_is_hidden_from_the_administration() {
    let world = World::create().await;
    let (_, id) = minted(&mint_via_api(&world, &world.admin, "kept", json!({})).await);
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = now() WHERE id = '{}'",
            world.owner.id
        ))
        .await;
    let path = settings_path(world.cluster, world.server);
    for (method, route, body) in [
        ("GET", tokens_path(world.cluster), None),
        ("DELETE", token_path(world.cluster, id), None),
        ("POST", revoke_all_path(world.cluster), None),
        ("GET", path.clone(), None),
        ("PUT", path.clone(), Some(json!({"mode": "off"}))),
        ("GET", probe_path(world.cluster, world.server), None),
    ] {
        let answer = send(&world, &world.admin, method, &route, body).await;
        expect(&answer, 403, Some(ROLE_REQUIRED));
    }
    expect(
        &mint_via_api(&world, &world.admin, "no", json!({})).await,
        403,
        Some(ROLE_REQUIRED),
    );
    assert_eq!(mode_of(&world, world.server).await, "read");
    assert_eq!(
        count(
            &world,
            "SELECT count(*)::text FROM mcp_tokens WHERE revoked_at IS NULL"
        )
        .await,
        1
    );
    // a platform admin still sees the cluster and may switch it off, but mints nothing (no explicit role)
    expect(
        &send(
            &world,
            &world.platform_admin,
            "GET",
            &tokens_path(world.cluster),
            None,
        )
        .await,
        200,
        None,
    );
    expect(
        &send(
            &world,
            &world.platform_admin,
            "PUT",
            &path,
            Some(json!({"mode": "off"})),
        )
        .await,
        200,
        None,
    );
    expect(
        &mint_via_api(&world, &world.platform_admin, "no", json!({})).await,
        403,
        Some(NEEDS_MEMBERSHIP),
    );
}
