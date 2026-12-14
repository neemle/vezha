//! VEZHA-206: the cap on the stored command text (`audit_command`): the part that needs the database. The pure tests of
//! the cap moved with the rule into the domain crate (VEZHA-34 D1: crates/vezha-domain/src/audit_command_tests.rs, the
//! same module name, so no test path changed).

use super::audit_command::AUDIT_COMMAND_MAX_CHARS;

const CAP: usize = AUDIT_COMMAND_MAX_CHARS;

// ---- the writer task (database tier) ------------------------------------------------------------

/// The writer task caps the text of EVERY line right before the INSERT, whatever the caller
/// queued: the parser caps too, but the guarantee of the row is the writer's.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_writer_caps_a_line_that_reaches_it_uncapped() {
    use super::pg_test_harness::TestDb;
    use uuid::Uuid;

    let db = TestDb::create().await.expect("a test database");
    let client = crate::connect_postgres(db.url(), "audit-command-test")
        .await
        .unwrap();
    let (owner, cluster) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .batch_execute(&format!(
            "INSERT INTO app_users (id, email, password, name, is_admin) \
             VALUES ('{owner}', '{owner}@command.test', 'x', 'u', false); \
             INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300)"
        ))
        .await
        .unwrap();
    // (VEZHA-29 S-RAW-13: the writer goes through the audit port, over a pool of the Postgres adapter on this database)
    let pool: std::sync::Arc<dyn vezha_application::AuditLog> =
        std::sync::Arc::new(vezha_adapter_postgres::PgAuditLog::new(
            vezha_adapter_postgres::PgPool::build(
                &vezha_adapter_postgres::PgConfig::new(db.url(), 2).unwrap(),
            )
            .unwrap(),
        ));
    let mut audit = crate::TerminalAuditCtx {
        pool: Some(pool),
        cluster_id: cluster,
        user_id: owner,
        server_id: Uuid::new_v4(),
        ip: None,
        user_email: "op@command.test".to_string(),
        cmd_buf: String::new(),
        cmd_over: Default::default(),
        in_escape: false,
        writer: None,
        input: Default::default(),
    };
    audit.audit_lines(vec![
        "m".repeat(399_000),
        "ls".to_string(),
        "é".repeat(CAP + 1),
    ]);
    audit.finish().await;
    let rows: Vec<String> = client
        .query(
            "SELECT metadata->>'command' FROM audit_log WHERE action = 'TerminalCommand' \
             ORDER BY created_at",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        rows,
        vec![
            format!("{}…[truncated 394904 chars]", "m".repeat(CAP)),
            "ls".to_string(),
            format!("{}…[truncated 1 chars]", "é".repeat(CAP)),
        ]
    );
}
