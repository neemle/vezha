//! VEZHA-25 A3 QA: the PRODUCTION migration path of the slice, `vezha-backend migrate up`, run as a real
//! process against a database that already holds data in the shape of the previous release (no MCP table,
//! no `servers.agent_capabilities`, no trigger on `cluster_members`). It must upgrade it without touching a
//! row, give the same catalogue as a fresh database, and be safe to run again and from several processes at
//! once (the start-up lock). Database tier (`#[ignore]`).

use std::process::{Command, Stdio};

const OLD_SHAPE: &str = "
DROP TRIGGER IF EXISTS trg_mcp_owner_changed ON clusters;
DROP FUNCTION IF EXISTS mcp_revoke_tokens_of_changed_owner();
DROP TRIGGER IF EXISTS trg_mcp_server_rehomed ON servers;
DROP FUNCTION IF EXISTS mcp_reset_server_on_rehome();
DROP TRIGGER IF EXISTS trg_mcp_member_changed ON cluster_members;
DROP FUNCTION IF EXISTS mcp_revoke_tokens_of_changed_member();
DROP TABLE IF EXISTS mcp_token_grants;
DROP TABLE IF EXISTS mcp_tokens;
DROP TABLE IF EXISTS server_mcp_settings;
ALTER TABLE servers DROP COLUMN IF EXISTS agent_capabilities;
";

const FINGERPRINT: &str = "SELECT md5(\
   (SELECT coalesce(string_agg(table_name || ':' || column_name || ':' || data_type || ':' \
        || is_nullable || ':' || coalesce(column_default, ''), ',' ORDER BY table_name, column_name), '') \
      FROM information_schema.columns WHERE table_schema = 'public') || '|' || \
   (SELECT coalesce(string_agg(indexdef, ',' ORDER BY indexname), '') \
      FROM pg_indexes WHERE schemaname = 'public') || '|' || \
   (SELECT coalesce(string_agg(conname || ':' || contype::text || ':' || pg_get_constraintdef(oid), ',' ORDER BY conname), '') \
      FROM pg_constraint WHERE connamespace = 'public'::regnamespace) || '|' || \
   (SELECT coalesce(string_agg(tgname || ':' || pg_get_triggerdef(oid), ',' ORDER BY tgname), '') \
      FROM pg_trigger WHERE NOT tgisinternal) || '|' || \
   (SELECT coalesce(string_agg(proname || ':' || md5(prosrc), ',' ORDER BY proname), '') \
      FROM pg_proc WHERE pronamespace = 'public'::regnamespace))";

fn migrate(url: &str) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_vezha-backend"))
        .env_clear()
        .env("ConnectionStrings__BusinessDb", url)
        .env("RUST_LOG", "info")
        .args(["migrate", "up"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start `migrate up`")
}

fn run_ok(url: &str) -> String {
    let output = migrate(url).wait_with_output().expect("wait");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "`migrate up` failed ({}): {text}",
        output.status
    );
    text
}

#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn qa_migrate_up_upgrades_a_database_with_data_and_is_repeatable_and_safe_in_parallel() {
    let admin_url = std::env::var("VEZHA_TEST_DATABASE_URL").expect("VEZHA_TEST_DATABASE_URL");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let name = format!(
        "vezha_qa_a3_migrate_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (admin, connection) = runtime
        .block_on(tokio_postgres::connect(&admin_url, tokio_postgres::NoTls))
        .expect("connect to the disposable Postgres");
    runtime.spawn(async move {
        let _ = connection.await;
    });
    runtime
        .block_on(admin.batch_execute(&format!("CREATE DATABASE {name}")))
        .expect("create the database of the test");
    let (prefix, _) = admin_url.rsplit_once('/').expect("a URL with a database");
    let url = format!("{prefix}/{name}");

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (client, connection) = runtime
            .block_on(tokio_postgres::connect(&url, tokio_postgres::NoTls))
            .expect("connect to the test database");
        runtime.spawn(async move {
            let _ = connection.await;
        });
        let scalar = |sql: &str| -> String {
            runtime
                .block_on(client.query_one(sql, &[]))
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .get::<_, String>(0)
        };
        let exec = |sql: &str| {
            runtime
                .block_on(client.batch_execute(sql))
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
        };

        // 1. a fresh database: the script from nothing; this is the reference catalogue
        run_ok(&url);
        let fresh = scalar(FINGERPRINT);
        assert_eq!(
            scalar("SELECT count(*)::text FROM pg_trigger WHERE tgname = 'trg_mcp_member_changed'"),
            "1"
        );

        // 2. the shape of the previous release, with data in it
        exec(OLD_SHAPE);
        // VEZHA-29 S-RAW-1: a database the PREVIOUS release built has no bookkeeping table at all (the facility is new with this release):
        // without this the baseline is recorded from step 1 and a start applies nothing, which is not the upgrade this test is about
        exec("DROP TABLE __diesel_schema_migrations");
        assert_ne!(scalar(FINGERPRINT), fresh, "the old shape must differ");
        exec(
            "INSERT INTO app_users (id, email, password, name, is_admin) VALUES \
               ('00000000-0000-4000-8000-000000000001', 'o@qa.test', 'x', 'o', false), \
               ('00000000-0000-4000-8000-000000000002', 'a@qa.test', 'x', 'a', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES \
               ('00000000-0000-4000-8000-0000000000c1', '00000000-0000-4000-8000-000000000001', 'c', 300); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('00000000-0000-4000-8000-0000000000c1', '00000000-0000-4000-8000-000000000002', 'Admin'); \
             INSERT INTO servers (id, cluster_id, name) VALUES \
               ('00000000-0000-4000-8000-0000000000e1', '00000000-0000-4000-8000-0000000000c1', 's1'), \
               ('00000000-0000-4000-8000-0000000000e2', '00000000-0000-4000-8000-0000000000c1', 's2'); \
             INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type) VALUES \
               ('00000000-0000-4000-8000-0000000000c1', 'User', '00000000-0000-4000-8000-000000000001', 'CreateCluster', 'Cluster');",
        );
        let data = "SELECT (SELECT count(*) FROM app_users) || '/' || (SELECT count(*) FROM clusters) || '/' || \
                    (SELECT count(*) FROM cluster_members) || '/' || (SELECT count(*) FROM servers) || '/' || \
                    (SELECT count(*) FROM audit_log)";
        assert_eq!(scalar(data), "2/1/1/2/1");

        // 3. three `migrate up` at once on the old shape (the lock serialises them)
        let mut children: Vec<_> = (0..3).map(|_| migrate(&url)).collect();
        for child in children.drain(..) {
            let output = child.wait_with_output().expect("wait");
            assert!(
                output.status.success(),
                "a parallel `migrate up` failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert_eq!(
            scalar(FINGERPRINT),
            fresh,
            "the same catalogue as a fresh database"
        );
        assert_eq!(scalar(data), "2/1/1/2/1", "no row was touched");
        assert_eq!(
            scalar("SELECT count(*)::text FROM pg_trigger WHERE tgname = 'trg_mcp_member_changed'"),
            "1",
            "one trigger, not one per process"
        );
        // the new column is empty and NOT NULL on the rows that were there
        assert_eq!(
            scalar("SELECT count(*)::text FROM servers WHERE agent_capabilities = '{}'"),
            "2"
        );

        // 4. it works at once on the migrated data: a token of the member dies with his role
        exec(
            "INSERT INTO mcp_tokens (id, cluster_id, created_by, name, token_prefix, token_hash, expires_at) VALUES \
               ('00000000-0000-4000-8000-0000000000f1', '00000000-0000-4000-8000-0000000000c1', \
                '00000000-0000-4000-8000-000000000002', 't', 'vzm_abcdefgh', decode(repeat('ab', 32), 'hex'), now() + interval '1 day'); \
             UPDATE cluster_members SET role = 'Viewer';",
        );
        assert_eq!(
            scalar("SELECT revoked_reason FROM mcp_tokens"),
            "member_role_changed"
        );

        // 5. once more: nothing changes
        let before = scalar(FINGERPRINT);
        let text = run_ok(&url);
        assert_eq!(scalar(FINGERPRINT), before);
        assert_eq!(
            scalar("SELECT count(*)::text FROM mcp_tokens"),
            "1",
            "a token survives a re-run"
        );
        // the log of the run names no secret and no row
        assert!(!text.contains("vzm_"), "{text}");
        assert!(!text.contains("a@qa.test"), "{text}");
    }));

    runtime
        .block_on(admin.batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
        .expect("drop the database of the test");
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
