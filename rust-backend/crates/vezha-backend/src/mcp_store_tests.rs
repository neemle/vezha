//! The MCP tables, the audit row and the retention (VEZHA-25 A3), against a real Postgres, and the
//! fixture the authorisation tests of `authz_tests.rs` use.
//!
//! Database tier (`#[ignore]`: it needs `VEZHA_TEST_DATABASE_URL`, see rust-backend/TESTING.md). Every test
//! has a database of its own, so nothing here reads or asserts a process-global counter.

use std::time::Duration;

use uuid::Uuid;

use crate::connect_postgres;
use crate::http_harness::{TestApp, TestRequest};
use crate::mcp::audit::{self, CallRecord, Outcome};
use crate::mcp::authz::{self, Denial, FS_READ, Granted};
use crate::mcp::token::{self, GeneratedToken};
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;

const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// A cluster with an owner, an Admin, a Viewer, a platform admin who is NOT a member, a holder of a
/// legacy `cluster_access_grants` row, and a server that passes every layer of the gate (identity
/// secret, `mcp_fs_v1`, a Total licence, mode `read`, roots). A second cluster has its own owner and a
/// server. `app` is the real HTTP stack over the same database, with MCP switched on.
pub(crate) struct World {
    pub(crate) app: TestApp,
    pub(crate) client: tokio_postgres::Client,
    pub(crate) cluster: Uuid,
    pub(crate) other_cluster: Uuid,
    pub(crate) owner: SeedUser,
    pub(crate) admin: SeedUser,
    pub(crate) viewer: SeedUser,
    pub(crate) platform_admin: SeedUser,
    pub(crate) grant_holder: SeedUser,
    pub(crate) other_owner: SeedUser,
    pub(crate) server: Uuid,
    pub(crate) other_server: Uuid,
}

impl World {
    pub(crate) async fn create() -> World {
        Self::create_with(&[("MCP_ENABLED", "1")]).await
    }

    pub(crate) async fn create_with(config: &[(&str, &str)]) -> World {
        let db = TestDb::create().await.expect("create the test database");
        let client = connect_postgres(db.url(), "mcp-world")
            .await
            .expect("connect to the test database");
        let owner = SeedUser::new("owner@mcp.test");
        let admin = SeedUser::new("admin@mcp.test");
        let viewer = SeedUser::new("viewer@mcp.test");
        let platform_admin = SeedUser::new("platform-admin@mcp.test").platform_admin();
        let grant_holder = SeedUser::new("grant-holder@mcp.test");
        let other_owner = SeedUser::new("other-owner@mcp.test");
        for user in [
            &owner,
            &admin,
            &viewer,
            &platform_admin,
            &grant_holder,
            &other_owner,
        ] {
            user.insert(&client).await;
        }
        let (cluster, other_cluster) = (Uuid::new_v4(), Uuid::new_v4());
        let (server, other_server) = (Uuid::new_v4(), Uuid::new_v4());
        // the legacy table of grants is not part of the schema script (an older deployment's table)
        client
            .batch_execute(&format!(
                "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
                 INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES \
                   ('{cluster}', '{}', 'mcp-cluster', 300), ('{other_cluster}', '{}', 'other-cluster', 300); \
                 INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
                   ('{cluster}', '{}', 'Admin'), ('{cluster}', '{}', 'Viewer'); \
                 INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{}'); \
                 INSERT INTO servers (id, cluster_id, name, hostname, os, identity_secret, agent_capabilities, last_seen_at) VALUES \
                   ('{server}', '{cluster}', 'web-01', 'web-01.test', 'linux', decode('{SECRET_HEX}', 'hex'), ARRAY['mcp_fs_v1'], now()), \
                   ('{other_server}', '{other_cluster}', 'b-01', 'b-01.test', 'linux', decode('{SECRET_HEX}', 'hex'), ARRAY['mcp_fs_v1'], now()); \
                 INSERT INTO server_mcp_settings (server_id, mode, roots) VALUES \
                   ('{server}', 'read', '[\"/var/log\"]'::jsonb), ('{other_server}', 'read', '[]'::jsonb);",
                owner.id, other_owner.id, admin.id, viewer.id, grant_holder.id
            ))
            .await
            .expect("seed the world");
        let mut builder = TestApp::builder().database(db);
        for (key, value) in config {
            builder = builder.config_value(key, value);
        }
        let app = builder.build().await;
        let world = World {
            app,
            client,
            cluster,
            other_cluster,
            owner,
            admin,
            viewer,
            platform_admin,
            grant_holder,
            other_owner,
            server,
            other_server,
        };
        world.licence(world.server, Some("Total")).await;
        world
    }

    /// Replaces the licence of `server`: none, or one of `Level360`, `Level720`, `Total`.
    pub(crate) async fn licence(&self, server: Uuid, level: Option<&str>) {
        self.client
            .execute(
                "DELETE FROM server_license_assignments WHERE server_id = $1",
                &[&server],
            )
            .await
            .unwrap();
        if let Some(level) = level {
            let licence = Uuid::new_v4();
            self.client
                .execute(
                    "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
                     VALUES ($1, $2, $3, '2020-01-01', 12, '2099-12-31', $2)",
                    &[&licence, &self.owner.id, &level],
                )
                .await
                .unwrap();
            self.client
                .execute(
                    "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
                     VALUES (gen_random_uuid(), $1, $2, '2020-01-01')",
                    &[&server, &licence],
                )
                .await
                .unwrap();
        }
    }

    /// Mints a token of `user` in `cluster` with a `read` grant on each of `servers`.
    pub(crate) async fn mint(&self, user: &SeedUser, servers: &[Uuid]) -> (GeneratedToken, Uuid) {
        self.mint_in(self.cluster, user, servers).await
    }

    pub(crate) async fn mint_in(
        &self,
        cluster: Uuid,
        user: &SeedUser,
        servers: &[Uuid],
    ) -> (GeneratedToken, Uuid) {
        let generated = token::generate().expect("a token");
        let id = Uuid::new_v4();
        // (seeded by the statements the module's store ran before S-RAW-3, as a fixture: no audit row, no lock, and a grant on a server of
        // another cluster is no row, as `McpStore::mint_token` refuses it)
        self.client
            .execute(
                "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'ci bot', $4, $5, now() + make_interval(secs => 3600::DOUBLE PRECISION))",
                &[
                    &id,
                    &cluster,
                    &user.id,
                    &generated.prefix,
                    &generated.hash.as_slice(),
                ],
            )
            .await
            .expect("insert the token");
        for server in servers {
            self.client
                .execute(
                    "INSERT INTO mcp_token_grants (token_id, server_id, level, requires_approval) \
                     SELECT t.id, s.id, 'read', FALSE FROM mcp_tokens t JOIN servers s ON s.cluster_id = t.cluster_id \
                      WHERE t.id = $1 AND s.id = $2",
                    &[&id, server],
                )
                .await
                .expect("grant");
        }
        (generated, id)
    }

    /// The audit row of an administrative action of a test (the unit of the store writes it with the change).
    pub(crate) fn admin_row(
        cluster: Uuid,
        actor: Uuid,
        action: &str,
        resource: Option<Uuid>,
    ) -> vezha_application::mcp_store::AdminAuditRow {
        vezha_application::mcp_store::AdminAuditRow {
            cluster_id: cluster,
            actor_id: actor,
            action: action.to_string(),
            resource_type: "McpToken".to_string(),
            resource_id: resource,
            metadata_json: "{}".to_string(),
            ip: None,
        }
    }

    /// The MCP store of the app under test (the port the module reads and writes through).
    pub(crate) fn store(&self) -> &dyn vezha_application::McpStore {
        &*self.app.state.ports.mcp_store
    }

    /// Revokes `token` of `cluster` as a fixture: the marks of a revoke, no audit row (the administration's own revoke is
    /// `McpStore::revoke_token`, which writes one).
    pub(crate) async fn revoke(&self, cluster: Uuid, token: Uuid, reason: &str) -> u64 {
        self.client
            .execute(
                "UPDATE mcp_tokens SET revoked_at = now(), revoked_reason = $3 \
                  WHERE id = $1 AND cluster_id = $2 AND revoked_at IS NULL",
                &[&token, &cluster, &reason],
            )
            .await
            .expect("revoke the token")
    }

    pub(crate) async fn exec(&self, sql: &str) {
        self.client
            .batch_execute(sql)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    pub(crate) async fn scalar(&self, sql: &str) -> String {
        self.client
            .query_one(sql, &[])
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
            .get::<_, String>(0)
    }
}

/// A read call with `token` (the plain text), through the real entry point.
async fn call_str(world: &World, token: &str) -> Result<Granted, Denial> {
    authz::authorize_call(&world.app.state, Some(token), world.server, FS_READ, None).await
}

fn record<'a>(world: &World, token_id: Uuid, user: Uuid) -> CallRecord<'a> {
    CallRecord {
        cluster_id: world.cluster,
        minting_user: user,
        token_id,
        token_name: "ci bot",
        server_id: Some(world.server),
        tool: "read_file",
        outcome: Outcome::Ok,
        reason: None,
        path: Some("/var/log/app.log"),
        offset: Some(0),
        length: Some(100),
        bytes: Some(42),
        sha256: Some("0f"),
        duration_ms: 3,
        coalesced: 0,
        ip: Some("203.0.113.9"),
    }
}

// ---------------------------------------------------------------------------
// hash-only storage
// ---------------------------------------------------------------------------

/// Every text-like column of every table that could hold a token (and the audit log), as one string.
async fn everything_stored(world: &World) -> String {
    world
        .scalar(
            "SELECT coalesce(string_agg(x, E'\\n'), '') FROM ( \
               SELECT row_to_json(t)::text AS x FROM mcp_tokens t \
               UNION ALL SELECT row_to_json(g)::text FROM mcp_token_grants g \
               UNION ALL SELECT row_to_json(s)::text FROM server_mcp_settings s \
               UNION ALL SELECT row_to_json(a)::text FROM audit_log a \
               UNION ALL SELECT row_to_json(v)::text FROM servers v) rows",
        )
        .await
}

/// Acceptance: no column holds the plain token. The hash and the prefix are stored, the token is not
/// (planted failure: a token written into any column, here the audit metadata, IS found by the scan,
/// so the scan can fail).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn only_the_hash_of_a_token_is_stored_never_the_token() {
    let world = World::create().await;
    let (generated, id) = world.mint(&world.owner, &[world.server]).await;
    let plain = generated.expose().to_string();
    assert!(plain.starts_with("vzm_") && token::looks_like_token(&plain));
    audit::write(world.store(), &record(&world, id, world.owner.id))
        .await
        .expect("an audit row");

    let stored = everything_stored(&world).await;
    assert!(
        !stored.contains(&plain),
        "the plain token is in the database"
    );
    assert!(
        !stored.contains(&plain[4..]),
        "the secret part of the token is in the database"
    );
    // what IS stored: the hash (32 bytes) and the 10-character prefix (`vzm_` and the public id)
    let row = world
        .client
        .query_one(
            "SELECT token_prefix, token_hash, length(token_hash) AS hash_len FROM mcp_tokens WHERE id = $1",
            &[&id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>("token_prefix"), generated.prefix);
    assert_eq!(
        row.get::<_, String>("token_prefix").len(),
        token::DISPLAY_PREFIX_LEN
    );
    assert_eq!(row.get::<_, Vec<u8>>("token_hash"), generated.hash.to_vec());
    assert_eq!(row.get::<_, i32>("hash_len"), 32);
    assert_eq!(generated.hash, token::hash(&plain));

    // no column of the MCP tables is named like a place for the token itself
    let columns = world
        .scalar(
            "SELECT string_agg(table_name || '.' || column_name, ',' ORDER BY table_name, column_name) \
             FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name IN ('mcp_tokens', 'mcp_token_grants', 'server_mcp_settings')",
        )
        .await;
    for column in columns.split(',') {
        let name = column.split('.').nth(1).unwrap();
        assert!(
            !matches!(name, "token" | "secret" | "plain" | "bearer" | "credential"),
            "{column}"
        );
    }

    // the control: the scan DOES find a token that is planted into a column
    world
        .client
        .execute(
            "UPDATE audit_log SET metadata = jsonb_build_object('planted', $1::text)",
            &[&plain],
        )
        .await
        .unwrap();
    assert!(
        everything_stored(&world).await.contains(&plain),
        "the scan cannot see a planted token: it proves nothing"
    );
}

/// A token is never in a log line: every way a call ends (granted, expired, revoked, unknown, malformed,
/// refused by a later rule, a database that cannot answer) runs with a subscriber at TRACE level, and
/// neither the plain token, nor its secret part, nor its hash in hex appears in what was logged.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_planted_token_never_reaches_a_log_line() {
    use crate::auth_db_outage_tests::LogBuffer;

    let world = World::create().await;
    let (live, _) = world.mint(&world.owner, &[world.server]).await;
    let (expired, expired_id) = world.mint(&world.owner, &[world.server]).await;
    let (revoked, revoked_id) = world.mint(&world.owner, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_tokens SET expires_at = now() - interval '1 second' WHERE id = '{expired_id}'"
        ))
        .await;
    world.revoke(world.cluster, revoked_id, "test").await;
    let (stranger, _) = world.mint(&world.platform_admin, &[world.server]).await;
    let unknown = token::generate().unwrap();

    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    assert!(call_str(&world, live.expose()).await.is_ok());
    assert!(call_str(&world, expired.expose()).await.is_err());
    assert!(call_str(&world, revoked.expose()).await.is_err());
    assert!(call_str(&world, stranger.expose()).await.is_err());
    assert!(call_str(&world, unknown.expose()).await.is_err());
    assert!(call_str(&world, "vzm_not-a-token").await.is_err());
    // a database that cannot answer: the facts' read fails (the call is refused, and logs its cause)
    world
        .exec("ALTER TABLE mcp_token_grants RENAME TO mcp_token_grants_away")
        .await;
    assert_eq!(
        call_str(&world, live.expose()).await.unwrap_err(),
        authz::Denial::Unavailable
    );
    world
        .exec("ALTER TABLE mcp_token_grants_away RENAME TO mcp_token_grants")
        .await;
    drop(guard);

    let logged = buffer.text();
    assert!(
        !logged.is_empty(),
        "the capture saw nothing: it proves nothing"
    );
    for (label, token) in [
        ("live", &live),
        ("expired", &expired),
        ("revoked", &revoked),
        ("stranger", &stranger),
        ("unknown", &unknown),
    ] {
        let plain = token.expose();
        assert!(!logged.contains(plain), "the {label} token is in the log");
        assert!(
            !logged.contains(&plain[4..]),
            "the secret of the {label} token is in the log"
        );
        assert!(
            !logged.to_lowercase().contains(&hex::encode(token.hash)),
            "the hash of the {label} token is in the log"
        );
    }
}

// ---------------------------------------------------------------------------
// cascade
// ---------------------------------------------------------------------------

async fn counts(world: &World) -> (i64, i64, i64) {
    let row = world
        .client
        .query_one(
            "SELECT (SELECT count(*) FROM mcp_tokens), (SELECT count(*) FROM mcp_token_grants), \
                    (SELECT count(*) FROM server_mcp_settings)",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

/// Deleting a server takes its grants and its settings with it, and leaves the token (it may hold
/// grants on other servers). Deleting the cluster takes every token, grant and setting.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn deleting_a_server_or_a_cluster_removes_its_tokens_grants_and_settings() {
    let world = World::create().await;
    let second = Uuid::new_v4();
    world
        .exec(&format!(
            "INSERT INTO servers (id, cluster_id, name) VALUES ('{second}', '{}', 'web-02'); \
             INSERT INTO server_mcp_settings (server_id, mode) VALUES ('{second}', 'read')",
            world.cluster
        ))
        .await;
    let (_, token_id) = world.mint(&world.owner, &[world.server, second]).await;
    let (_, other_token) = world
        .mint_in(
            world.other_cluster,
            &world.other_owner,
            &[world.other_server],
        )
        .await;
    // 2 tokens, 3 grants (two for the first token), 3 settings (server, second, other server)
    assert_eq!(counts(&world).await, (2, 3, 3));

    world
        .exec(&format!("DELETE FROM servers WHERE id = '{second}'"))
        .await;
    assert_eq!(
        counts(&world).await,
        (2, 2, 2),
        "the server's grant and settings went, the tokens stayed"
    );
    let remaining: i64 = world
        .client
        .query_one(
            "SELECT count(*) FROM mcp_token_grants WHERE token_id = $1",
            &[&token_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining, 1);

    // the cluster: its servers must be gone first (BR-015 is the route's rule; the cascade is the
    // table's), here the delete is of the cluster row itself
    world
        .exec(&format!(
            "DELETE FROM clusters WHERE id = '{}'",
            world.cluster
        ))
        .await;
    assert_eq!(
        counts(&world).await,
        (1, 1, 1),
        "the cluster's token, grant and settings went with it; the other cluster's stayed"
    );
    let survivor: Uuid = world
        .client
        .query_one("SELECT id FROM mcp_tokens", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(survivor, other_token);
}

/// A user who is deleted from `app_users` takes the tokens he minted. (The platform tombstones users,
/// it does not delete them; the foreign key is the table's own safety.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_never_outlives_the_user_it_acts_as() {
    let world = World::create().await;
    let (_, _) = world.mint(&world.admin, &[world.server]).await;
    world
        .exec(&format!(
            "DELETE FROM cluster_members WHERE user_id = '{0}'; DELETE FROM app_users WHERE id = '{0}'",
            world.admin.id
        ))
        .await;
    assert_eq!(counts(&world).await.0, 0);
}

/// A grant of a server of ANOTHER cluster is refused (the mint of `McpStore::mint_token` is refused whole, `ServerNotFound`, and writes
/// nothing): a token never holds a grant outside its own cluster, whoever calls.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_grant_on_a_server_of_another_cluster_is_refused_at_insert() {
    use vezha_application::mcp_store::{AdminAuditRow, MintOutcome, MintToken, NewToken};
    let world = World::create().await;
    let (_, token_id) = world.mint(&world.owner, &[]).await;
    let mint = |servers: Vec<Uuid>| {
        let generated = token::generate().expect("a token");
        let id = Uuid::new_v4();
        let new = NewToken {
            id,
            cluster_id: world.cluster,
            created_by: world.owner.id,
            name: "ci bot".to_string(),
            prefix: generated.prefix.clone(),
            hash: generated.hash.to_vec(),
            ttl_secs: 3600,
        };
        let audit = AdminAuditRow {
            cluster_id: world.cluster,
            actor_id: world.owner.id,
            action: "McpTokenCreate".to_string(),
            resource_type: "McpToken".to_string(),
            resource_id: Some(id),
            metadata_json: "{}".to_string(),
            ip: None,
        };
        let world = &world;
        async move {
            let outcome = world
                .store()
                .mint_token(MintToken {
                    token: &new,
                    servers: &servers,
                    max_active: 20,
                    audit: &audit,
                })
                .await
                .expect("the unit ran");
            (outcome, id)
        }
    };
    let (outcome, refused) = mint(vec![world.other_server]).await;
    assert_eq!(outcome, MintOutcome::ServerNotFound);
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::TEXT FROM mcp_tokens WHERE id = '{refused}'"
            ))
            .await,
        "0",
        "the refused mint stored the token"
    );
    let (outcome, granted) = mint(vec![world.server]).await;
    assert!(
        matches!(outcome, MintOutcome::Minted(_)),
        "the control: a server of the token's own cluster is granted"
    );
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::TEXT FROM mcp_token_grants WHERE token_id = '{granted}'"
            ))
            .await,
        "1"
    );
    // and the table itself refuses a level that is not an enum value
    let bad = world
        .client
        .execute(
            "INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ($1, $2, 'write')",
            &[&token_id, &world.server],
        )
        .await;
    assert!(
        bad.is_err(),
        "level is an enum: 'write' must not be storable"
    );
    let bad_mode = world
        .client
        .execute(
            "UPDATE server_mcp_settings SET mode = 'admin' WHERE server_id = $1",
            &[&world.server],
        )
        .await;
    assert!(
        bad_mode.is_err(),
        "mode is an enum: 'admin' must not be storable"
    );
}

// ---------------------------------------------------------------------------
// the audit row
// ---------------------------------------------------------------------------

/// The row is `actor_type = McpToken`, `actor_id` the minting user, action `McpCall`, resource the
/// server; the metadata has the documented keys and no content.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_mcp_call_leaves_one_metadata_only_row_acting_as_the_token() {
    let world = World::create().await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    audit::write(world.store(), &record(&world, id, world.owner.id))
        .await
        .expect("the row");
    let row = world
        .client
        .query_one(
            "SELECT actor_type, actor_id, action, resource_type, resource_id, metadata::text AS meta, ip \
               FROM audit_log",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>("actor_type"), "McpToken");
    assert_eq!(row.get::<_, Uuid>("actor_id"), world.owner.id);
    assert_eq!(row.get::<_, String>("action"), "McpCall");
    assert_eq!(row.get::<_, String>("resource_type"), "Server");
    assert_eq!(
        row.get::<_, Option<Uuid>>("resource_id"),
        Some(world.server)
    );
    assert_eq!(
        row.get::<_, Option<String>>("ip").as_deref(),
        Some("203.0.113.9")
    );
    let meta: serde_json::Value = serde_json::from_str(&row.get::<_, String>("meta")).unwrap();
    assert_eq!(meta["tokenId"], id.to_string());
    assert_eq!(meta["tokenName"], "ci bot");
    assert_eq!(meta["tool"], "read_file");
    assert_eq!(meta["status"], "ok");
    assert_eq!(meta["bytes"], 42);
    assert_eq!(meta["path"], "/var/log/app.log");
}

/// FAIL CLOSED. The audit insert fails (planted: the row names a cluster that does not exist, so the
/// foreign key refuses it) and the call is not performed: `audited` returns the failure, the action
/// never ran, and no row exists. Control: the same call with a real cluster writes its row and runs.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn when_the_audit_row_cannot_be_written_the_call_is_not_performed() {
    let world = World::create().await;
    let (plain, _) = world.mint(&world.owner, &[world.server]).await;
    let granted = call_str(&world, plain.expose()).await.expect("granted");
    let request = audit::CallRequest {
        tool: "read_file",
        path: Some("/var/log/app.log"),
        offset: Some(0),
        length: Some(100),
        ip: Some("203.0.113.9"),
    };
    let performed = std::sync::atomic::AtomicBool::new(false);
    // planted: the table refuses every `McpCall` row (a constraint), so the intent row cannot be written
    world
        .exec("ALTER TABLE audit_log ADD CONSTRAINT planted_refusal CHECK (action <> 'McpCall')")
        .await;
    let failed = audit::audited(world.store(), &granted, &request, async |_permit| {
        performed.store(true, std::sync::atomic::Ordering::SeqCst);
        ((), audit::CallOutcome::ok(0, String::new()))
    })
    .await;
    let failure = failed.expect_err("the insert must fail");
    assert!(!failure.cause.is_empty());
    assert!(
        !performed.load(std::sync::atomic::Ordering::SeqCst),
        "the call ran although its audit row was not written"
    );
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM audit_log").await,
        "0"
    );
    let api = failure.into_api_error();
    assert_eq!(api.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(api.code, crate::codes::ERR_MCP_AUDIT_UNAVAILABLE);

    // the control: with the constraint gone the row is written, the call runs, the outcome is recorded
    world
        .exec("ALTER TABLE audit_log DROP CONSTRAINT planted_refusal")
        .await;
    let done = audit::audited(world.store(), &granted, &request, async |permit| {
        performed.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(permit.granted().server_id(), world.server);
        (7, audit::CallOutcome::ok(42, "0f".repeat(32)))
    })
    .await;
    assert_eq!(done, Ok(7));
    assert!(performed.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM audit_log").await,
        "1"
    );
}

/// QA-A3-14 / TL-A3-01. ONE row per performed call, in two steps. A failed call leaves `error` with its
/// reason word; a successful read leaves `ok` with `bytes`, `sha256` and a duration, and the row that said
/// `started` BEFORE the call (planted: the call looks at its own row while it runs) is the same row; a
/// finish that cannot be written leaves `started`, counted (the pipeline's gauge, never asserted here), and
/// the result of the call stands; a second finish cannot rewrite the first.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_performed_call_has_one_row_started_before_and_finished_after() {
    let world = World::create().await;
    let (plain, id) = world.mint(&world.owner, &[world.server]).await;
    let granted = call_str(&world, plain.expose()).await.expect("granted");
    let request = audit::CallRequest {
        tool: "read_file",
        path: Some("/var/log/app.log"),
        offset: Some(0),
        length: Some(100),
        ip: Some("203.0.113.9"),
    };
    async fn status_of(world: &World) -> (serde_json::Value, i64) {
        let row = world
            .client
            .query_one(
                "SELECT metadata::text AS meta, (SELECT count(*) FROM audit_log) AS n FROM audit_log",
                &[],
            )
            .await
            .expect("exactly one row");
        (
            serde_json::from_str(&row.get::<_, String>("meta")).unwrap(),
            row.get::<_, i64>("n"),
        )
    }

    // 1. a call that returns bytes: `started` while it runs, `ok` with bytes and digest after it
    let digest = "ab".repeat(32);
    let while_running = std::sync::Mutex::new(None);
    let value = audit::audited(world.store(), &granted, &request, async |_permit| {
        *while_running.lock().unwrap() = Some(status_of(&world).await);
        (11u8, audit::CallOutcome::ok(1200, digest.clone()))
    })
    .await;
    assert_eq!(value, Ok(11));
    let (during, rows) = while_running.lock().unwrap().take().unwrap();
    assert_eq!(rows, 1);
    assert_eq!(during["status"], "started");
    assert!(during.get("bytes").is_none() && during.get("sha256").is_none());
    assert_eq!(during["tool"], "read_file");
    assert_eq!(during["tokenId"], id.to_string());
    let (after, rows) = status_of(&world).await;
    assert_eq!(rows, 1, "the same row, not a second one");
    assert_eq!(after["status"], "ok");
    assert_eq!(after["bytes"], 1200);
    assert_eq!(after["sha256"], digest);
    assert!(after["durationMs"].is_u64());
    assert_eq!(
        after["path"], "/var/log/app.log",
        "the intent's fields stay"
    );
    world.exec("DELETE FROM audit_log").await;

    // 2. a call that fails: `error` with the reason word, no bytes
    let value: Result<Result<u8, &str>, _> =
        audit::audited(world.store(), &granted, &request, async |_permit| {
            (
                Err("the agent did not answer"),
                audit::CallOutcome::error("mcp_fs_io"),
            )
        })
        .await;
    assert_eq!(value, Ok(Err("the agent did not answer")));
    let (failed, rows) = status_of(&world).await;
    assert_eq!(rows, 1);
    assert_eq!(failed["status"], "error");
    assert_eq!(failed["reason"], "mcp_fs_io");
    assert!(failed.get("bytes").is_none());
    world.exec("DELETE FROM audit_log").await;

    // 3. the finish cannot be written (planted: the row is gone when the call ends): the call's result
    //    stands and nothing is recorded (the row, if it were there, would stay `started`)
    let value = audit::audited(world.store(), &granted, &request, async |_permit| {
        world.exec("DELETE FROM audit_log").await;
        (5u8, audit::CallOutcome::ok(1, "00".to_string()))
    })
    .await;
    assert_eq!(value, Ok(5), "a failing finish never fails the call");
    assert_eq!(
        world.scalar("SELECT count(*)::text FROM audit_log").await,
        "0"
    );

    // 3b. the finish is refused by the table (planted constraint on `ok` rows): the row stays `started`
    world
        .exec(
            "ALTER TABLE audit_log ADD CONSTRAINT planted_no_ok \
             CHECK (metadata->>'status' IS DISTINCT FROM 'ok')",
        )
        .await;
    let value = audit::audited(world.store(), &granted, &request, async |_permit| {
        (6u8, audit::CallOutcome::ok(1, "00".to_string()))
    })
    .await;
    assert_eq!(value, Ok(6), "the result stands");
    let (left, rows) = status_of(&world).await;
    assert_eq!(rows, 1);
    assert_eq!(
        left["status"], "started",
        "the outcome could not be recorded"
    );
    world
        .exec("ALTER TABLE audit_log DROP CONSTRAINT planted_no_ok")
        .await;

    // 4. a finish is once: the row that is finished is not rewritten by a second one
    let permit = audit::begin_call(world.store(), &granted, &request)
        .await
        .expect("the intent row");
    let row_id = permit.call_id();
    let first = audit::finish_call(
        world.store(),
        permit,
        &audit::CallOutcome::ok(3, "aa".to_string()),
    )
    .await;
    assert_eq!(first, audit::Finished::Recorded);
    let patch = audit::outcome_metadata_json(&audit::CallOutcome::error("late"));
    let rows = world
        .store()
        .finish_audit_row(row_id.row_id(), "error", &patch)
        .await
        .unwrap();
    assert_eq!(rows, 0, "only a started row can be finished");
}

/// A `started` row older than the bound is SHOWN as `unknown` by the audit read (the stored row is not
/// changed); a recent one stays `started`; finished rows keep their status.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unfinished_call_is_shown_as_unknown_once_it_is_old_enough() {
    let world = World::create().await;
    let (plain, _) = world.mint(&world.owner, &[world.server]).await;
    let granted = call_str(&world, plain.expose()).await.expect("granted");
    let request = audit::CallRequest {
        tool: "read_file",
        ..Default::default()
    };
    for _ in 0..3 {
        audit::begin_call(world.store(), &granted, &request)
            .await
            .expect("an intent row");
    }
    // one row recent, one 10 minutes old, one 10 minutes old but finished
    world
        .exec(
            "WITH rows AS (SELECT id, row_number() OVER (ORDER BY id) AS n FROM audit_log) \
             UPDATE audit_log a SET created_at = now() - interval '10 minutes', \
                    metadata = CASE WHEN rows.n = 3 THEN metadata || '{\"status\": \"ok\"}'::jsonb ELSE metadata END \
               FROM rows WHERE a.id = rows.id AND rows.n IN (2, 3)",
        )
        .await;
    let bearer = world.app.stub.mint(&world.owner.token_spec());
    let answer = world
        .app
        .fetch(
            TestRequest::new(
                "GET",
                &format!("/api/clusters/{}/audit?pageSize=50", world.cluster),
            )
            .bearer_fresh(&bearer),
        )
        .await;
    assert_eq!(
        answer.status,
        axum::http::StatusCode::OK,
        "{}",
        answer.text()
    );
    let body = answer.json();
    let mut shown: Vec<String> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["action"] == "McpCall")
        .map(|item| item["metadata"]["status"].as_str().unwrap().to_string())
        .collect();
    shown.sort();
    assert_eq!(shown, ["ok", "started", "unknown"], "{body}");
    // the stored rows are as they were
    assert_eq!(
        world
            .scalar("SELECT count(*)::text FROM audit_log WHERE metadata->>'status' = 'started'")
            .await,
        "2"
    );
}

// ---------------------------------------------------------------------------
// retention of the Mcp rows (Q8) and the audit read
// ---------------------------------------------------------------------------

#[test]
fn the_mcp_retention_in_the_statements_is_the_constant() {
    let days = crate::audit_retention::MCP_RETENTION_DAYS;
    assert_eq!(days, 180);
    // TL-V25-01: the Mcp statement and the Mcp half of the report carry the constant (the longer of it and
    // the global setting); the ordinary statement carries none.
    // (VEZHA-29 S-RAW-13: the statements are the typed ones of the store; the constant is the port's and the class applies
    // `max(days, 180)` as the interval it binds, so the text of an Mcp statement at a global 30 days binds 180 days, at 365 binds 365)
    use vezha_adapter_postgres::audit_retention::{doomed_statement, listing_statement};
    use vezha_application::audit_retention::RowClass;
    for sql in [
        doomed_statement(RowClass::Mcp, 30, 10),
        listing_statement(RowClass::Mcp, 30),
    ] {
        assert!(sql.contains(&format!("days: {days}")), "{sql}");
        assert!(
            sql.contains("left(\"audit_log\".\"action\", $") && sql.contains(") = $"),
            "{sql}"
        );
    }
    for sql in [
        doomed_statement(RowClass::Ordinary, 30, 10),
        listing_statement(RowClass::Ordinary, 30),
    ] {
        assert!(sql.contains(") != $"), "{sql}");
        assert!(!sql.contains(&format!("days: {days}")), "{sql}");
    }
    assert!(doomed_statement(RowClass::Mcp, 365, 10).contains("days: 365"));
}

/// Rows whose action starts with `Mcp` are kept for 180 days while the others go at 30; past 180 they
/// go too; a global setting longer than 180 keeps them as long as everything else.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn mcp_audit_rows_are_kept_180_days_and_the_others_30() {
    use crate::audit_retention::RunLimits;
    use crate::audit_retention_test_support::run_once;
    let world = World::create().await;
    let seed = |action: &'static str, age_days: i32| {
        let (client, cluster, actor) = (&world.client, world.cluster, world.owner.id);
        async move {
            client
                .execute(
                    "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
                     VALUES ($1, 'User', $2, $3, 'Server', NOW() - make_interval(days => $4))",
                    &[&cluster, &actor, &action, &age_days],
                )
                .await
                .unwrap();
        }
    };
    for (action, age) in [
        ("McpCall", 40),
        ("McpCall", 200),
        ("McpTokenCreate", 100),
        ("McpTokenRevoke", 181),
        ("TerminalOpen", 40),
        ("TerminalOpen", 10),
        ("Mc", 40),
        ("mcpCall", 40),
    ] {
        seed(action, age).await;
    }
    let limits = RunLimits {
        batch_rows: 100,
        max_rows_per_run: 1000,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(30),
    };
    let left = |filter: &'static str| {
        let client = &world.client;
        async move {
            client
                .query_one(
                    &format!("SELECT count(*) FROM audit_log WHERE {filter}"),
                    &[],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    let outcome = run_once(&world.client, 30, &limits).await;
    assert!(!outcome.failed);
    // gone: the two Mcp rows past 180 days, the 40-day rows of every other action
    assert_eq!(outcome.deleted, 5, "{outcome:?}");
    assert_eq!(
        left("action = 'McpCall'").await,
        1,
        "McpCall of 40 days stays, of 200 days goes"
    );
    assert_eq!(left("action = 'McpTokenCreate'").await, 1);
    assert_eq!(left("action = 'McpTokenRevoke'").await, 0);
    assert_eq!(
        left("action = 'TerminalOpen'").await,
        1,
        "the 10-day row stays, the 40-day row goes"
    );
    assert_eq!(
        left("action IN ('Mc', 'mcpCall')").await,
        0,
        "only the exact prefix `Mcp` is kept longer"
    );

    // a longer global setting wins: 365 days keeps the 100-day row of any action and the Mcp rows
    seed("TerminalOpen", 100).await;
    let outcome = run_once(&world.client, 365, &limits).await;
    assert_eq!(outcome.deleted, 0, "{outcome:?}");
}

/// TL-V25-01 (the split): the `Mcp` class follows the LONGER of the global days and 180 (a global setting of
/// 190 days removes an `Mcp` row of 200 days and keeps one of 185), the ordinary class the global days, and
/// both classes share the one cap of a run (the ordinary rows first, then the `Mcp` rows in the runs that
/// follow). `count_due` reports both halves.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tl_the_mcp_class_follows_the_longer_of_the_global_days_and_180_and_the_two_classes_share_the_cap()
 {
    use crate::audit_retention::RunLimits;
    use crate::audit_retention_test_support::{count_due, run_once};
    let world = World::create().await;
    let seed = |action: &'static str, age_days: i32, n: i32| {
        let sql = format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, created_at) \
             SELECT '{}', 'User', '{}', '{action}', 'Server', NOW() - make_interval(days => {age_days}) \
             FROM generate_series(1, {n})",
            world.cluster, world.owner.id
        );
        let world = &world;
        async move { world.exec(&sql).await }
    };
    let count = |action_like: &'static str| {
        let sql = format!("SELECT count(*)::text FROM audit_log WHERE action LIKE '{action_like}'");
        let world = &world;
        async move { world.scalar(&sql).await }
    };
    let limits = |batch_rows: i64, max_rows_per_run: i64| RunLimits {
        batch_rows,
        max_rows_per_run,
        pause: Duration::ZERO,
        statement_timeout: Duration::from_secs(30),
    };
    seed("TerminalOpen", 195, 30).await;
    seed("McpCall", 185, 30).await;
    seed("McpCall", 200, 30).await;
    // the report: 30 ordinary rows are older than 190 days, and one Mcp half of 30 (200 days)
    let due = count_due(&world.client, 190).await.unwrap();
    assert_eq!(due.rows, 60, "{due:?}");
    let outcome = run_once(&world.client, 190, &limits(25, 1_000)).await;
    assert!(!outcome.failed && !outcome.capped, "{outcome:?}");
    assert_eq!(outcome.deleted, 60, "{outcome:?}");
    assert_eq!(count("TerminalOpen").await, "0");
    assert_eq!(
        count("McpCall").await,
        "30",
        "only the 185-day rows are left"
    );
    // a global setting of 30 days leaves the Mcp rows to their own 180: the 185-day rows go now
    let outcome = run_once(&world.client, 30, &limits(25, 1_000)).await;
    assert_eq!(outcome.deleted, 30, "{outcome:?}");
    assert_eq!(count("McpCall").await, "0");

    // one cap for the two classes: 40 ordinary and 40 Mcp rows due, 50 per run
    seed("TerminalOpen", 100, 40).await;
    seed("McpCall", 300, 40).await;
    let first = run_once(&world.client, 30, &limits(10, 50)).await;
    assert_eq!((first.deleted, first.capped), (50, true), "{first:?}");
    assert_eq!(
        count("TerminalOpen").await,
        "0",
        "the ordinary rows go first"
    );
    assert_eq!(count("McpCall").await, "30");
    let second = run_once(&world.client, 30, &limits(10, 50)).await;
    assert_eq!((second.deleted, second.capped), (30, false), "{second:?}");
    assert_eq!(count("Mcp%").await, "0");
}

/// The audit read shows the TOKEN's name as the actor of an MCP row, never the e-mail of the human the
/// token acts as; other rows are unchanged.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_read_names_the_token_not_the_human_for_an_mcp_row() {
    let world = World::create().await;
    let (_, id) = world.mint(&world.owner, &[world.server]).await;
    audit::write(world.store(), &record(&world, id, world.owner.id))
        .await
        .unwrap();
    world
        .exec(&format!(
            "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type) \
             VALUES ('{}', 'User', '{}', 'CreateCluster', 'Cluster')",
            world.cluster, world.owner.id
        ))
        .await;
    let bearer = world.app.stub.mint(&world.owner.token_spec());
    let answer = world
        .app
        .fetch(
            TestRequest::new("GET", &format!("/api/clusters/{}/audit", world.cluster))
                .bearer_fresh(&bearer),
        )
        .await;
    assert_eq!(
        answer.status,
        axum::http::StatusCode::OK,
        "{}",
        answer.text()
    );
    let body = answer.json();
    let items = body["items"].as_array().expect("items");
    assert_eq!(items.len(), 2, "{body}");
    let mcp = items
        .iter()
        .find(|i| i["action"] == "McpCall")
        .expect("the MCP row");
    assert_eq!(mcp["actorType"], "McpToken");
    assert_eq!(mcp["actorId"], "MCP token: ci bot");
    let human = items
        .iter()
        .find(|i| i["action"] == "CreateCluster")
        .unwrap();
    assert_eq!(human["actorId"], "owner@mcp.test");
    assert!(
        !answer.text().contains("MCP token: ci bot owner@mcp.test"),
        "nothing joins the two"
    );
}

#[test]
fn the_actor_label_of_a_token_row_comes_from_its_metadata() {
    use crate::http::audit::mcp_token_actor_label;
    assert_eq!(
        mcp_token_actor_label(&serde_json::json!({"tokenName": "ci bot"})),
        "MCP token: ci bot"
    );
    for odd in [
        serde_json::json!({}),
        serde_json::json!({"tokenName": ""}),
        serde_json::json!({"tokenName": 5}),
        serde_json::Value::Null,
    ] {
        assert_eq!(mcp_token_actor_label(&odd), "MCP token", "{odd}");
    }
}

// ---------------------------------------------------------------------------
// the schema script
// ---------------------------------------------------------------------------

/// The script is idempotent: run again on a database that has it, nothing changes (columns, indexes,
/// constraints and the trigger of the MCP tables are the same).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_script_of_the_mcp_tables_is_idempotent() {
    let world = World::create().await;
    let before = schema_fingerprint(&world).await;
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    world.exec(crate::BUSINESS_SCHEMA_SQL).await;
    assert_eq!(schema_fingerprint(&world).await, before);
    // the triggers exist exactly once each: the members, the owner of a cluster (QA-A3-11) and the
    // re-homing of a server (QA-A3-16)
    for (trigger, table) in [
        ("trg_mcp_member_changed", "cluster_members"),
        ("trg_mcp_owner_changed", "clusters"),
        ("trg_mcp_server_rehomed", "servers"),
    ] {
        assert_eq!(
            world
                .scalar(&format!(
                    "SELECT count(*)::text FROM pg_trigger \
                      WHERE tgname = '{trigger}' AND tgrelid = '{table}'::regclass"
                ))
                .await,
            "1",
            "{trigger}"
        );
    }
    assert_eq!(
        world
            .scalar(
                "SELECT count(*)::text FROM pg_constraint \
                  WHERE conname = 'mcp_tokens_last_used_ip_len'"
            )
            .await,
        "1"
    );
}

/// The schema as the catalogue shows it: columns, indexes, constraints, triggers and functions, hashed.
async fn schema_fingerprint(world: &World) -> String {
    world
        .client
        .query_one(
                    "SELECT md5(\
                       (SELECT coalesce(string_agg(table_name || ':' || column_name || ':' || data_type || ':' \
                            || is_nullable || ':' || coalesce(column_default, ''), ',' ORDER BY table_name, column_name), '') \
                          FROM information_schema.columns WHERE table_schema = 'public') || '|' || \
                       (SELECT coalesce(string_agg(indexdef, ',' ORDER BY indexname), '') \
                          FROM pg_indexes WHERE schemaname = 'public') || '|' || \
                       (SELECT coalesce(string_agg(conname || ':' || contype::text || ':' || pg_get_constraintdef(oid), ',' ORDER BY conname), '') \
                          FROM pg_constraint WHERE connamespace = 'public'::regnamespace) || '|' || \
                       (SELECT coalesce(string_agg(tgname || ':' || pg_get_triggerdef(oid), ',' ORDER BY tgname), '') \
                          FROM pg_trigger WHERE NOT tgisinternal) || '|' || \
                       (SELECT coalesce(string_agg(proname, ',' ORDER BY proname), '') \
                          FROM pg_proc WHERE pronamespace = 'public'::regnamespace))",
                    &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0)
}
